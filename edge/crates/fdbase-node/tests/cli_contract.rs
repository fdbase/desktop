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
