//! End-to-end CLI contract tests for the `fdbase-node` headless binary.

use std::io::Write;
use std::process::{Command, Stdio};

use tempfile::tempdir;

#[test]
fn version_command_reports_headless_ring_metadata() {
    let out = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("version")
        .output()
        .expect("run fdbase-node version");
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["binary"], "fdbase-node");
    assert_eq!(json["protocol_version"], "1.0");
    assert_eq!(json["tls_provider"], "rustls/ring");
    assert_eq!(json["audio_linked"], false);
}

#[test]
fn pair_via_stdin_encrypts_token_and_status_reports_paired() {
    let dir = tempdir().unwrap();
    let secret_token = "fdbnode_super_secret_cli_test_token";

    // 1. Status before pairing reports paired=false
    let st0 = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("status")
        .arg("--json")
        .output()
        .unwrap();
    assert!(st0.status.success());
    let st0_json: serde_json::Value = serde_json::from_slice(&st0.stdout).unwrap();
    assert_eq!(st0_json["paired"], false);
    assert_eq!(st0_json["credential_backend"], "aes-256-gcm-file");

    // 2. Pair reading secret via stdin (never argv)
    let mut pair = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("pair")
        .arg("--server")
        .arg("https://fdbase.example.com/")
        .arg("--slug")
        .arg("My_GPU_Rig!!")
        .env_remove("FDBASE_NODE_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(pair.stdin.as_mut().unwrap(), "{secret_token}").unwrap();
    drop(pair.stdin.take());
    let pair_out = pair.wait_with_output().unwrap();
    assert!(
        pair_out.status.success(),
        "pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_json: serde_json::Value = serde_json::from_slice(&pair_out.stdout).unwrap();
    assert_eq!(pair_json["paired"], true);
    assert_eq!(pair_json["slug"], "my_gpu_rig");
    assert_eq!(pair_json["server"], "https://fdbase.example.com");

    // Verify ZERO plaintext token anywhere on disk in data_dir!
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            let content = std::fs::read_to_string(&p).unwrap_or_default();
            assert!(
                !content.contains(secret_token),
                "plaintext secret leaked into {}",
                p.display()
            );
        }
    }

    // 3. Status after pairing reports paired=true (JSON and human text)
    let st1 = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("status")
        .arg("--json")
        .output()
        .unwrap();
    assert!(st1.status.success());
    let st1_json: serde_json::Value = serde_json::from_slice(&st1.stdout).unwrap();
    assert_eq!(st1_json["paired"], true);
    assert_eq!(st1_json["profile"]["slug"], "my_gpu_rig");

    let st_human = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("status")
        .output()
        .unwrap();
    assert!(st_human.status.success());
    assert!(String::from_utf8_lossy(&st_human.stdout).contains("my_gpu_rig"));
}

#[test]
fn run_without_server_or_token_fails_cleanly() {
    let dir = tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("run")
        .env_remove("FDBASE_SERVER_URL")
        .env_remove("FDBASE_NODE_TOKEN")
        .output()
        .unwrap();
    assert!(!out.status.success());

    let out_no_tok = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("run")
        .arg("--server")
        .arg("http://127.0.0.1:8080")
        .env_remove("FDBASE_NODE_TOKEN")
        .output()
        .unwrap();
    assert!(!out_no_tok.status.success());
}

#[test]
fn doctor_command_reports_ring_provider_and_hardware_json() {
    let dir = tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("doctor")
        .output()
        .expect("run fdbase-node doctor");
    assert!(
        out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["tls_provider"], "rustls/ring");
    assert_eq!(json["credential_backend"], "aes-256-gcm-file");
    assert!(json["hardware"]["cpuCount"].as_u64().unwrap() >= 1);
    assert!(json["local_models"].is_array());
}

#[tokio::test]
async fn run_daemon_offboards_wipes_credential_and_exits_on_401_ws_revocation() {
    let dir = tempdir().unwrap();
    let secret_token = "fdbnode_offboard_wipe_test_tok";

    // Pair first so token is persisted in encrypted file store
    let mut pair = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("pair")
        .arg("--server")
        .arg("http://127.0.0.1:1")
        .arg("--slug")
        .arg("wipe-node")
        .env_remove("FDBASE_NODE_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    writeln!(pair.stdin.as_mut().unwrap(), "{secret_token}").unwrap();
    drop(pair.stdin.take());
    assert!(pair.wait().unwrap().success());

    // Start local HTTP server that rejects WS upgrade with 401 Unauthorized -> triggers 4401 offboarding!
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..4 {
            if let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        }
    });

    let data_dir = dir.path().to_path_buf();
    let server_url = format!("http://{addr}");
    let run_status = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
                .arg("--data-dir")
                .arg(&data_dir)
                .arg("--file-keystore")
                .arg("run")
                .arg("--server")
                .arg(&server_url)
                .arg("--slug")
                .arg("wipe-node")
                .env_remove("FDBASE_NODE_TOKEN")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
        }),
    )
    .await
    .expect("fdbase-node must exit promptly upon 401 offboarding")
    .unwrap();
    assert!(
        run_status.success(),
        "offboarded daemon should exit gracefully"
    );

    // Verify stored token was wiped by offboarding hook (status now reports paired=false!)
    let st = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("status")
        .arg("--json")
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(
        st_json["paired"], false,
        "offboarding must wipe stored credential"
    );
    srv.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn run_daemon_live_wire_v2_handshake_heartbeat_dispatch_malformed_and_reconnect() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    let dir = tempdir().unwrap();
    let work_dir = dir.path().join("workspace");
    let fake_bin_dir = dir.path().join("fake-bin");
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&fake_bin_dir).unwrap();

    // Mock `pi` executable on PATH for real `run.dispatch` execution inside `fdbase-node`
    let mock_pi = fake_bin_dir.join("pi");
    std::fs::write(
        &mock_pi,
        "#!/bin/sh\nIFS= read -r _prompt\nprintf '{\"type\":\"text_delta\",\"delta\":\"node-wire-v2-ok\"}\\n'\nprintf '{\"type\":\"agent_end\",\"stopReason\":\"end_turn\"}\\n'\n",
    )
    .unwrap();
    std::fs::set_permissions(&mock_pi, std::fs::Permissions::from_mode(0o755)).unwrap();

    let token = "fdbnode_wire_v2_live_e2e_token";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let saw_online_hb = Arc::new(AtomicBool::new(false));
    let saw_offline_hb = Arc::new(AtomicBool::new(false));
    let ws_connections = Arc::new(AtomicUsize::new(0));
    let saw_parse_err = Arc::new(AtomicBool::new(false));
    let saw_invalid_req = Arc::new(AtomicBool::new(false));
    let saw_dispatch_ack = Arc::new(AtomicBool::new(false));
    let saw_run_done = Arc::new(AtomicBool::new(false));
    let reconnected_notify = Arc::new(Notify::new());
    let offline_notify = Arc::new(Notify::new());

    let hb_online_srv = Arc::clone(&saw_online_hb);
    let hb_offline_srv = Arc::clone(&saw_offline_hb);
    let ws_conns_srv = Arc::clone(&ws_connections);
    let parse_err_srv = Arc::clone(&saw_parse_err);
    let invalid_req_srv = Arc::clone(&saw_invalid_req);
    let disp_ack_srv = Arc::clone(&saw_dispatch_ack);
    let run_done_srv = Arc::clone(&saw_run_done);
    let reconn_srv = Arc::clone(&reconnected_notify);
    let offline_srv = Arc::clone(&offline_notify);
    let work_dir_srv = work_dir.clone();

    // Dual-mode mock server handling both HTTP POST /api/v1/compute-nodes/heartbeat
    // and Reverse WS upgrades on /api/v1/compute-nodes/wire-node/ws.
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hb_on = Arc::clone(&hb_online_srv);
            let hb_off = Arc::clone(&hb_offline_srv);
            let ws_conns = Arc::clone(&ws_conns_srv);
            let parse_err = Arc::clone(&parse_err_srv);
            let inv_req = Arc::clone(&invalid_req_srv);
            let disp_ack = Arc::clone(&disp_ack_srv);
            let run_done = Arc::clone(&run_done_srv);
            let reconn = Arc::clone(&reconn_srv);
            let off_n = Arc::clone(&offline_srv);
            let wd = work_dir_srv.clone();

            tokio::spawn(async move {
                let mut peek_buf = [0u8; 256];
                let Ok(n) = stream.peek(&mut peek_buf).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&peek_buf[..n]);
                if head.starts_with("POST /api/v1/compute-nodes/heartbeat") {
                    let mut stream = stream;
                    let mut req_buf = vec![0u8; 16 * 1024];
                    let Ok(rn) = stream.read(&mut req_buf).await else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(&req_buf[..rn]);
                    assert!(
                        req_str.contains(&format!("authorization: Bearer {token}"))
                            || req_str.contains(&format!("Authorization: Bearer {token}")),
                        "heartbeat missing bearer token"
                    );
                    if req_str.contains(r#""status":"online""#) {
                        hb_on.store(true, Ordering::SeqCst);
                    }
                    if req_str.contains(r#""status":"offline""#) {
                        hb_off.store(true, Ordering::SeqCst);
                        off_n.notify_waiters();
                    }
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                // Reverse WS connection
                let Ok(ws) = accept_hdr_async(
                    stream,
                    move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                        assert_eq!(req.uri().path(), "/api/v1/compute-nodes/wire-node/ws");
                        assert_eq!(
                            req.headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok()),
                            Some(format!("Bearer {token}").as_str())
                        );
                        Ok(resp)
                    },
                )
                .await
                else {
                    return;
                };

                let conn_num = ws_conns.fetch_add(1, Ordering::SeqCst) + 1;
                let (mut sink, mut read) = ws.split();

                // 1. Handshake: expect `node.register_capabilities` immediately on every connect
                let Some(Ok(Message::Text(cap_txt))) = read.next().await else {
                    return;
                };
                let cap_json: serde_json::Value = serde_json::from_str(&cap_txt).unwrap();
                assert_eq!(cap_json["method"], "node.register_capabilities");
                assert_eq!(cap_json["params"]["slug"], "wire-node");
                let ack = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": cap_json["id"],
                    "result": { "ok": true, "slug": "wire-node" }
                });
                sink.send(Message::Text(ack.to_string().into()))
                    .await
                    .unwrap();

                if conn_num == 1 {
                    // 2. Malformed JSON -> expect -32700 PARSE_ERROR
                    sink.send(Message::Text("{malformed".into())).await.unwrap();
                    if let Some(Ok(Message::Text(err1))) = read.next().await {
                        let v: serde_json::Value = serde_json::from_str(&err1).unwrap();
                        if v["error"]["code"] == -32700 {
                            parse_err.store(true, Ordering::SeqCst);
                        }
                    }

                    // 3. Invalid jsonrpc version -> expect -32600 INVALID_REQUEST
                    sink.send(Message::Text(
                        r#"{"jsonrpc":"1.0","id":"bad-ver","method":"run.cancel"}"#.into(),
                    ))
                    .await
                    .unwrap();
                    if let Some(Ok(Message::Text(err2))) = read.next().await {
                        let v: serde_json::Value = serde_json::from_str(&err2).unwrap();
                        if v["error"]["code"] == -32600 {
                            inv_req.store(true, Ordering::SeqCst);
                        }
                    }

                    // 4. Task dispatch -> real mock `pi` execution streaming `run.event` frames
                    let disp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": "disp-e2e-1",
                        "method": "run.dispatch",
                        "params": {
                            "run_id": "wire-run-1",
                            "engine": "pi",
                            "cwd": wd.to_string_lossy(),
                            "prompt": "hello from mock server",
                            "args": []
                        }
                    });
                    sink.send(Message::Text(disp.to_string().into()))
                        .await
                        .unwrap();

                    for _ in 0..10 {
                        let Ok(Some(Ok(Message::Text(txt)))) =
                            tokio::time::timeout(Duration::from_secs(4), read.next()).await
                        else {
                            break;
                        };
                        let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
                        if v["id"] == "disp-e2e-1" && v["result"]["status"] == "dispatched" {
                            disp_ack.store(true, Ordering::SeqCst);
                        }
                        if v["method"] == "run.event" && v["params"]["kind"] == "done" {
                            assert_eq!(v["params"]["payload"]["content_md"], "node-wire-v2-ok");
                            run_done.store(true, Ordering::SeqCst);
                            break;
                        }
                    }

                    // 5. Clean non-terminal disconnect (1012 Service Restart) -> triggers reconnect backoff
                    let _ = sink
                        .send(Message::Close(Some(CloseFrame {
                            code: CloseCode::Restart,
                            reason: "rolling_restart".into(),
                        })))
                        .await;
                } else {
                    // Connection #2 succeeded after reconnect backoff!
                    reconn.notify_waiters();
                    // Keep socket open until client shuts down cleanly
                    while let Some(Ok(_)) = read.next().await {}
                }
            });
        }
    });

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let custom_path = format!("{}:{orig_path}", fake_bin_dir.display());

    let mut child = Command::new(env!("CARGO_BIN_EXE_fdbase-node"))
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--file-keystore")
        .arg("run")
        .arg("--server")
        .arg(format!("http://{addr}"))
        .arg("--slug")
        .arg("wire-node")
        .arg("--allowed-root")
        .arg(&work_dir)
        .arg("--enable-cli-agents")
        .env("FDBASE_NODE_TOKEN", token)
        .env("PATH", custom_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fdbase-node");

    // Wait reactively for connection #2 (proving handshake + malformed + dispatch + disconnect + reconnect!)
    let reconnect_wait = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let notified = reconnected_notify.notified();
            if ws_connections.load(Ordering::SeqCst) >= 2 {
                return;
            }
            notified.await;
        }
    })
    .await;

    // Send SIGTERM for clean daemon shutdown + offline heartbeat release
    let pid = child.id() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }

    let exit_status = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait().unwrap()),
    )
    .await
    .expect("fdbase-node must exit cleanly on SIGTERM")
    .unwrap();

    // Give offline heartbeat handler a tiny moment if still finishing
    if !saw_offline_hb.load(Ordering::SeqCst) {
        let _ = tokio::time::timeout(Duration::from_millis(300), offline_notify.notified()).await;
    }

    srv_task.abort();

    reconnect_wait.expect("fdbase-node must reconnect after non-terminal WS disconnect");
    assert!(exit_status.success(), "expected clean exit on SIGTERM");
    assert!(
        saw_online_hb.load(Ordering::SeqCst),
        "missing online heartbeat"
    );
    assert!(
        saw_offline_hb.load(Ordering::SeqCst),
        "missing offline heartbeat on SIGTERM"
    );
    assert!(
        saw_parse_err.load(Ordering::SeqCst),
        "missing -32700 parse error response"
    );
    assert!(
        saw_invalid_req.load(Ordering::SeqCst),
        "missing -32600 invalid request response"
    );
    assert!(
        saw_dispatch_ack.load(Ordering::SeqCst),
        "missing run.dispatch ack"
    );
    assert!(
        saw_run_done.load(Ordering::SeqCst),
        "missing run.event done with mock pi output"
    );
    assert!(
        ws_connections.load(Ordering::SeqCst) >= 2,
        "expected reconnect attempt"
    );
}
