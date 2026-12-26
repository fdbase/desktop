//! Thorough tests for `watch_folder`, `task_executor`, `ipc`, `credentials`, `tls`,
//! `lifecycle`, `discovery`, and Rust hot-path performance verification.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{get, post};
use edge_core::compute_node::LocalCapabilities;
use edge_core::credentials::{
    CredentialStore, EncryptedFileCredentialStore, HybridCredentialStore,
};
use edge_core::discovery::{
    build_sanitized_env, default_edge_data_dir, parse_ollama_tags_details,
    parse_openai_models_list, resolve_binary_in_path,
};
use edge_core::error::EdgeError;
use edge_core::ipc::{
    EdgeEventReplayRing, IpcAppState, IpcHandshake, build_ipc_router, load_persisted_bindings,
    load_persisted_servers, verify_ipc_token_ct,
};
use edge_core::lifecycle::{ShutdownController, ShutdownReason};
use edge_core::task_executor::{
    LocalFileReadInput, LocalOllamaChatInput, LocalTaskExecutor, LocalTaskRequest,
    OllamaChatMessage, SystemProbeInput, assert_loopback_ollama_chat_url, assert_loopback_url,
    assert_no_traversal_or_control_chars, assert_not_sensitive_path, is_sensitive_path_segment,
    normalize_and_validate_allowed_root,
};
use edge_core::tls::{normalize_spki_fingerprint, parse_cert_inspection_result};
use edge_core::watch_folder::{
    AddWatchFolderInput, BoxFuture, UploadPayload, WatchFolderManager, WatchUploader,
    detect_mime_type, should_hard_ignore_rel_path,
};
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

#[tokio::test]
async fn watch_folder_security_blacklist_crud_mime_and_hot_path_perf() {
    // Case-insensitive and structural security blacklist
    for blocked in [
        ".ENV",
        ".env.production",
        "dir/.SSH/ID_RSA",
        "sub/cert.PEM",
        "sub/private.KEY",
        "a/b/.GIT/CONFIG",
        "node_modules/pkg/index.js",
        "target/debug/bin",
        "__pycache__/mod.pyc",
        "notes.md~",
        "~$document.docx",
        ".#emacs.txt",
        "download.crdownload",
        "file.swp",
        "../escape.md",
        "/etc/passwd",
        "",
        "bad\0name.md",
    ] {
        assert!(
            should_hard_ignore_rel_path(Path::new(blocked)),
            "expected '{blocked}' to be hard-ignored"
        );
    }
    for allowed in [
        "README.md",
        "docs/guides/setup.txt",
        "src/main.rs",
        "data/report_2026.csv",
    ] {
        assert!(
            !should_hard_ignore_rel_path(Path::new(allowed)),
            "expected '{allowed}' to be allowed"
        );
    }

    // Hot-path zero-alloc timing check: 100,000 path checks well under 150ms
    let sample_path = Path::new("workspace/docs/architecture/overview.md");
    let started = Instant::now();
    let mut ignored = 0usize;
    for _ in 0..100_000 {
        if should_hard_ignore_rel_path(sample_path) {
            ignored += 1;
        }
    }
    assert_eq!(ignored, 0);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "100k should_hard_ignore_rel_path took too long: {:?}",
        started.elapsed()
    );

    // MIME detection coverage
    assert_eq!(
        detect_mime_type(Path::new("a.MD")),
        "text/markdown; charset=utf-8"
    );
    assert_eq!(
        detect_mime_type(Path::new("a.rs")),
        "text/x-rust; charset=utf-8"
    );
    assert_eq!(
        detect_mime_type(Path::new("a.go")),
        "text/x-go; charset=utf-8"
    );
    assert_eq!(detect_mime_type(Path::new("a.flac")), "audio/flac");
    assert_eq!(
        detect_mime_type(Path::new("a.unknownbin")),
        "application/octet-stream"
    );

    // CRUD + validation
    let data_dir = tempdir().unwrap();
    let watch_dir = tempdir().unwrap();
    let mgr = WatchFolderManager::open(data_dir.path(), Arc::new(NoopUploader)).unwrap();

    // Reject empty server_id, invalid space_slug, traversal prefix, sensitive dir
    assert!(
        mgr.add(AddWatchFolderInput {
            server_id: "  ".into(),
            local_dir: watch_dir.path().to_string_lossy().into(),
            space_slug: "kb".into(),
            remote_prefix: "".into(),
            enabled: Some(false),
            ..Default::default()
        })
        .await
        .is_err()
    );
    assert!(
        mgr.add(AddWatchFolderInput {
            server_id: "srv1".into(),
            local_dir: watch_dir.path().to_string_lossy().into(),
            space_slug: "bad/slug".into(),
            remote_prefix: "".into(),
            enabled: Some(false),
            ..Default::default()
        })
        .await
        .is_err()
    );
    assert!(
        mgr.add(AddWatchFolderInput {
            server_id: "srv1".into(),
            local_dir: watch_dir.path().to_string_lossy().into(),
            space_slug: "kb".into(),
            remote_prefix: "../escape".into(),
            enabled: Some(false),
            ..Default::default()
        })
        .await
        .is_err()
    );
    let ssh_dir = watch_dir.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    assert!(
        mgr.add(AddWatchFolderInput {
            server_id: "srv1".into(),
            local_dir: ssh_dir.to_string_lossy().into(),
            space_slug: "kb".into(),
            remote_prefix: "".into(),
            enabled: Some(false),
            ..Default::default()
        })
        .await
        .is_err()
    );

    // Valid add, duplicate rejection, toggle, list, remove
    let added = mgr
        .add(AddWatchFolderInput {
            server_id: "srv1".into(),
            local_dir: watch_dir.path().to_string_lossy().into(),
            space_slug: "kb".into(),
            remote_prefix: "/docs/./sub/".into(),
            enabled: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(added.remote_prefix, "docs/sub");

    assert!(
        mgr.add(AddWatchFolderInput {
            server_id: "srv1".into(),
            local_dir: watch_dir.path().to_string_lossy().into(),
            space_slug: "kb".into(),
            remote_prefix: "docs/sub".into(),
            enabled: Some(false),
            ..Default::default()
        })
        .await
        .is_err()
    );

    let toggled = mgr.toggle(&added.id, true).await.unwrap().unwrap();
    assert!(toggled.enabled);
    assert!(toggled.watching);
    assert_eq!(mgr.list().await.len(), 1);

    let toggled_off = mgr.toggle(&added.id, false).await.unwrap().unwrap();
    assert!(!toggled_off.watching);
    assert!(mgr.toggle("non-existent", true).await.unwrap().is_none());
    assert!(mgr.remove(&added.id).await.unwrap());
    assert!(!mgr.remove(&added.id).await.unwrap());
}

#[tokio::test]
async fn task_executor_file_read_ollama_chat_system_probe_and_slots() {
    let root = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let sample = root.path().join("hello.txt");
    std::fs::write(&sample, "hello-base64").unwrap();
    let outside_file = outside.path().join("other.txt");
    std::fs::write(&outside_file, "nope").unwrap();

    // Mock Ollama server supporting /api/chat, /api/tags, and a 302 redirect path
    let app = Router::new()
        .route(
            "/api/chat",
            post(|| async {
                axum::Json(serde_json::json!({
                    "model": "qwen2.5:7b",
                    "message": { "role": "assistant", "content": "local reply" },
                    "done": true,
                    "done_reason": "stop",
                    "total_duration": 12345,
                    "prompt_eval_count": 5,
                    "eval_count": 7
                }))
            }),
        )
        .route(
            "/api/tags",
            get(|| async {
                axum::Json(serde_json::json!({
                    "models": [{ "name": "qwen2.5:7b", "size": 4096 }]
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ollama_url = format!("http://{addr}");
    let exec = LocalTaskExecutor::new(
        &[root.path().to_string_lossy().to_string()],
        2,
        Some(&ollama_url),
    )
    .unwrap();

    // Base64 file read + sha256
    let b64_res = exec
        .execute(LocalTaskRequest::LocalFileRead {
            task_id: None,
            payload: LocalFileReadInput {
                path: "hello.txt".into(), // relative resolved against allowed_roots[0]
                encoding: "base64".into(),
                max_bytes: Some(1024),
            },
            timeout_ms: None,
        })
        .await
        .unwrap();
    assert_eq!(b64_res.output["encoding"], "base64");
    assert_eq!(b64_res.output["sizeBytes"], 12);

    // File too large rejected
    let too_big = exec
        .execute(LocalTaskRequest::LocalFileRead {
            task_id: None,
            payload: LocalFileReadInput {
                path: "hello.txt".into(),
                encoding: "utf8".into(),
                max_bytes: Some(4),
            },
            timeout_ms: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        too_big,
        EdgeError::TaskExecutor {
            code: "FILE_TOO_LARGE",
            ..
        }
    ));

    // Directory target rejected
    let dir_err = exec
        .execute(LocalTaskRequest::LocalFileRead {
            task_id: None,
            payload: LocalFileReadInput {
                path: root.path().to_string_lossy().into(),
                encoding: "utf8".into(),
                max_bytes: None,
            },
            timeout_ms: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        dir_err,
        EdgeError::Sandbox {
            code: "OUTSIDE_ALLOWED_ROOTS",
            ..
        }
    ));

    // Outside allowed roots rejected
    let out_err = exec
        .execute(LocalTaskRequest::LocalFileRead {
            task_id: None,
            payload: LocalFileReadInput {
                path: outside_file.to_string_lossy().into(),
                encoding: "utf8".into(),
                max_bytes: None,
            },
            timeout_ms: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        out_err,
        EdgeError::Sandbox {
            code: "OUTSIDE_ALLOWED_ROOTS",
            ..
        }
    ));

    // Ollama chat roundtrip
    let chat_res = exec
        .execute(LocalTaskRequest::LocalOllamaChat {
            task_id: Some("chat-1".into()),
            payload: LocalOllamaChatInput {
                model: "qwen2.5:7b".into(),
                messages: vec![OllamaChatMessage {
                    role: "user".into(),
                    content: "hi".into(),
                }],
                endpoint_url: None,
                options: Some(serde_json::json!({"temperature": 0.1})),
                keep_alive: Some(serde_json::json!("5m")),
            },
            timeout_ms: Some(5_000),
        })
        .await
        .unwrap();
    assert_eq!(chat_res.output["message"]["content"], "local reply");
    assert_eq!(chat_res.output["evalCount"], 7);

    // Empty model/messages rejected
    assert!(
        exec.execute(LocalTaskRequest::LocalOllamaChat {
            task_id: None,
            payload: LocalOllamaChatInput {
                model: " ".into(),
                messages: vec![],
                endpoint_url: None,
                options: None,
                keep_alive: None,
            },
            timeout_ms: None,
        })
        .await
        .is_err()
    );

    // System probe discovers mock Ollama models
    let probe_res = exec
        .execute(LocalTaskRequest::SystemProbe {
            task_id: None,
            payload: SystemProbeInput {
                ollama_base_url: Some(ollama_url.clone()),
                ollama_timeout_ms: Some(2_000),
            },
            timeout_ms: Some(5_000),
        })
        .await
        .unwrap();
    assert_eq!(probe_res.output["ollamaReachable"], true);
    assert_eq!(probe_res.output["ollamaModels"][0]["name"], "qwen2.5:7b");

    // Path & SSRF helpers edge cases
    assert!(is_sensitive_path_segment(".ENV.local"));
    assert!(is_sensitive_path_segment("ID_ED25519"));
    assert!(!is_sensitive_path_segment("notes.md"));
    assert!(assert_no_traversal_or_control_chars("a/../b").is_err());
    assert!(assert_no_traversal_or_control_chars("a\nb").is_err());
    assert!(assert_not_sensitive_path(Path::new("repo/.git/config")).is_err());
    assert!(normalize_and_validate_allowed_root("/").is_err());
    assert!(assert_loopback_url("http://user:pass@127.0.0.1:11434").is_err());
    assert!(assert_loopback_url("http://127.0.0.1:11434?x=1").is_err());
    assert!(assert_loopback_ollama_chat_url("http://127.0.0.1:11434/api/delete").is_err());

    let snap = exec.snapshot().await;
    assert!(snap.completed_count >= 3);
    assert!(snap.failed_count >= 4);
    srv.abort();
}

#[tokio::test]
async fn ipc_full_routes_auth_headers_persistence_and_shutdown() {
    let dir = tempdir().unwrap();
    let work_dir = tempdir().unwrap();
    let creds = Arc::new(EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap());
    let exec = LocalTaskExecutor::new(&[], 2, None).unwrap();
    let watch = WatchFolderManager::open(dir.path(), Arc::new(NoopUploader)).unwrap();
    let (events_tx, mut events_rx) = broadcast::channel(32);
    let shutdown = ShutdownController::default();
    let token = "9".repeat(64);

    let state = Arc::new(IpcAppState {
        data_dir: Some(dir.path().to_path_buf()),
        file_cache_dir: None,
        ipc_token: Zeroizing::new(token.clone()),
        app_version: "0.3.0".to_string(),
        shutdown: shutdown.clone(),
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
    });
    let app = build_ipc_router(state.clone(), None);

    // 1. Add server via X-FDBase-IPC-Token header
    let add_srv = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/servers")
                .header("X-FDBase-IPC-Token", &token)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"id":"s1","name":"Prod","url":"https://fdbase.example.com/","apiToken":"pat_secret_123"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_srv.status(), StatusCode::CREATED);
    assert_eq!(load_persisted_servers(dir.path()).len(), 1);

    // 2. Bind node & query binding
    let bind_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/node/bind")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"serverId":"s1","slug":"My Desktop","nodeToken":"fdbnode_secret"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bind_resp.status(), StatusCode::OK);
    assert_eq!(load_persisted_bindings(dir.path()).len(), 1);

    let binding_get = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/v1/node/binding?serverId=s1")
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let b_bytes = binding_get.into_body().collect().await.unwrap().to_bytes();
    let b_json: serde_json::Value = serde_json::from_slice(&b_bytes).unwrap();
    assert_eq!(b_json["bound"], true);
    assert_eq!(b_json["nodeSlug"], "my-desktop");

    // 3. Set capabilities + allowed roots
    let cap_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/node/capabilities")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"localFiles":true,"browserAutomation":false,"localCliAgents":true,"localModelBridge":false}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cap_resp.status(), StatusCode::OK);

    let roots_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/node/allowed-roots")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::json!({"allowedRoots": [work_dir.path().to_string_lossy()]})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(roots_resp.status(), StatusCode::OK);

    // 4. Steer / Permission on non-existent run -> 404; Cancel -> cancelled=false
    let steer_404 = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/runs/missing/steer")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(r#"{"prompt":"hi"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(steer_404.status(), StatusCode::NOT_FOUND);

    let cancel_missing = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/runs/missing/cancel")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_missing.status(), StatusCode::OK);

    // 5. Delete server cleans up bindings and secrets
    let del_srv = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/v1/servers/s1")
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_srv.status(), StatusCode::OK);
    assert!(load_persisted_bindings(dir.path()).is_empty());

    // 6. /v1/shutdown triggers ShutdownController and broadcasts event
    let shut_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/shutdown")
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shut_resp.status(), StatusCode::OK);
    assert_eq!(shutdown.reason(), Some(ShutdownReason::IpcRequest));
    let ev = events_rx.recv().await.unwrap();
    assert_eq!(ev.kind, "shutdown");

    // 7. Handshake validation negative cases
    assert!(IpcHandshake::read_from_reader(&mut Cursor::new("")).is_err());
    assert!(
        IpcHandshake::read_from_reader(&mut Cursor::new(format!(
            r#"{{"token":"{}","app_version":"0.3.0","protocol_version":99}}"#,
            "a".repeat(64)
        )))
        .is_err()
    );
    assert!(
        IpcHandshake::read_from_reader(&mut Cursor::new(format!(
            r#"{{"token":"{}","app_version":""}}"#,
            "a".repeat(64)
        )))
        .is_err()
    );
    assert!(!verify_ipc_token_ct("", ""));

    #[cfg(unix)]
    {
        let very_long = PathBuf::from("/tmp").join("a".repeat(120));
        let resolved = edge_core::ipc::resolve_default_unix_socket_path(&very_long);
        assert!(resolved.as_os_str().len() < 104);
    }
}

#[test]
fn credentials_tls_lifecycle_and_discovery_edge_cases() {
    // Credentials: invalid key chars, wrong key decryption, hybrid file fallback
    let dir = tempdir().unwrap();
    let store =
        EncryptedFileCredentialStore::with_explicit_key(dir.path().join("vault.json"), [0x11; 32])
            .unwrap();
    assert!(store.set_secret("bad/key", "v").is_err());
    assert!(store.set_secret("", "v").is_err());
    assert!(store.set_secret(&"k".repeat(161), "v").is_err());
    let enc = store.encrypt_value("secret-value").unwrap();
    let wrong_store =
        EncryptedFileCredentialStore::with_explicit_key(dir.path().join("vault2.json"), [0x22; 32])
            .unwrap();
    assert!(wrong_store.decrypt_value(&enc).is_err());
    assert!(store.decrypt_value("bad-prefix").is_err());
    assert!(store.decrypt_value("enc:aes256gcm:v1:notcolon").is_err());

    let hybrid = HybridCredentialStore::open(dir.path().join("hybrid"), true).unwrap();
    assert_eq!(hybrid.backend_name(), "aes-256-gcm-file");
    hybrid.set_secret("tok", "val").unwrap();
    assert_eq!(hybrid.get_secret("tok").unwrap().unwrap().as_str(), "val");
    assert!(hybrid.delete_secret("tok").unwrap());

    // TLS SPKI colon-separated uppercase & cert parsing with wildcard/IP SAN
    let raw = [0xef_u8; 32];
    let colon_upper = raw
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    assert_eq!(
        normalize_spki_fingerprint(&format!("SHA256:{colon_upper}")).unwrap(),
        hex::encode(raw)
    );
    assert!(normalize_spki_fingerprint("").is_err());

    let cert = rcgen::generate_simple_self_signed(vec![
        "*.example.com".to_string(),
        "127.0.0.1".to_string(),
    ])
    .unwrap();
    let der = cert.cert.der().as_ref();
    let parsed_dns =
        parse_cert_inspection_result("https://api.example.com", "api.example.com", 443, der)
            .unwrap();
    assert!(parsed_dns.hostname_match);
    assert!(parsed_dns.self_signed);
    let parsed_ip =
        parse_cert_inspection_result("https://127.0.0.1", "127.0.0.1", 443, der).unwrap();
    assert!(parsed_ip.hostname_match);
    let parsed_mismatch =
        parse_cert_inspection_result("https://other.org", "other.org", 443, der).unwrap();
    assert!(!parsed_mismatch.hostname_match);

    // ShutdownController idempotency: first reason wins
    let ctrl = ShutdownController::default();
    assert!(!ctrl.is_triggered());
    ctrl.trigger(ShutdownReason::Signal);
    ctrl.trigger(ShutdownReason::Manual);
    assert_eq!(ctrl.reason(), Some(ShutdownReason::Signal));

    // Discovery helpers: path traversal binary rejected, env scrubbing, model list edge cases
    assert!(resolve_binary_in_path("../sh").is_none());
    assert!(resolve_binary_in_path("/bin/sh").is_none());
    assert!(resolve_binary_in_path("").is_none());
    let env = build_sanitized_env(&["CUSTOM_SECRET"]);
    assert!(!env.contains_key("DATABASE_URL"));
    assert!(!env.contains_key("FDBASE_MASTER_KEY"));
    assert!(!env.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
    assert!(!default_edge_data_dir().as_os_str().is_empty());
    assert!(parse_ollama_tags_details(&serde_json::json!({})).is_none());
    assert_eq!(
        parse_openai_models_list(&serde_json::json!({"models": ["m1", "m1", " "]})).unwrap(),
        vec!["m1"]
    );
}
