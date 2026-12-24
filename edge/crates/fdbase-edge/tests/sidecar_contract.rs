//! End-to-end binary contract tests for `fdbase-edge` verifying 100% compatibility
//! with `desktop/src/edge-supervisor.ts` (stdin first-line JSON handshake, stdout
//! JSON readiness announcement, UDS `0600` IPC auth, `/health`, `/v1/audio/status`,
//! `/v1/shutdown`, and stdin EOF orphan-process auto-exit defense).

#[cfg(unix)]
mod unix_e2e {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    async fn uds_request(sock: &std::path::Path, req: &str) -> String {
        let mut stream = UnixStream::connect(sock).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[tokio::test]
    async fn sidecar_stdin_handshake_uds_ipc_and_graceful_shutdown_contract() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("edge.sock");
        let token = "7".repeat(64);

        let mut child = Command::new(env!("CARGO_BIN_EXE_fdbase-edge"))
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--ipc-path")
            .arg(&sock_path)
            .arg("--file-keystore")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fdbase-edge");

        let mut stdin = child.stdin.take().unwrap();
        let handshake =
            format!(r#"{{"token":"{token}","app_version":"0.3.0","protocol_version":1}}"#);
        writeln!(stdin, "{handshake}").unwrap();
        stdin.flush().unwrap();

        let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
        let mut ready_line = String::new();
        stdout_reader.read_line(&mut ready_line).unwrap();
        let ready: serde_json::Value =
            serde_json::from_str(ready_line.trim()).expect("ready line must be JSON");
        assert_eq!(ready["ready"], true);
        assert_eq!(ready["protocol_version"], 1);
        assert_eq!(ready["app_version"], "0.3.0");
        assert_eq!(ready["ipc"], sock_path.to_string_lossy().as_ref());

        // Wait briefly for UDS bind
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // /health requires no token and reports protocol_version & ring provider
        let health = uds_request(
            &sock_path,
            "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(health.starts_with("HTTP/1.1 200 OK"), "got: {health}");
        assert!(health.contains(r#""status":"ok""#));
        assert!(health.contains(r#""tls_provider":"ring""#));

        // /v1/node/status rejected without token, allowed with Bearer
        let unauth = uds_request(
            &sock_path,
            "GET /v1/node/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"), "got: {unauth}");

        let audio_ok = uds_request(
            &sock_path,
            &format!(
                "GET /v1/audio/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(audio_ok.starts_with("HTTP/1.1 200 OK"), "got: {audio_ok}");
        assert!(audio_ok.contains(r#""active":false"#));

        // Graceful shutdown via /v1/shutdown
        let shut = uds_request(
            &sock_path,
            &format!(
                "POST /v1/shutdown HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(shut.starts_with("HTTP/1.1 200 OK"), "got: {shut}");

        let status = tokio::task::spawn_blocking(move || child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(
            status.success(),
            "fdbase-edge must exit cleanly after /v1/shutdown"
        );
    }

    #[test]
    fn sidecar_exits_promptly_on_stdin_eof_and_rejects_bad_handshake() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("eof.sock");
        let token = "8".repeat(64);

        // 1. Valid handshake then close stdin -> Defense Line 1 auto-exits promptly
        let mut child = Command::new(env!("CARGO_BIN_EXE_fdbase-edge"))
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--ipc-path")
            .arg(&sock_path)
            .arg("--file-keystore")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"token":"{token}","app_version":"0.3.0","protocol_version":1}}"#
        )
        .unwrap();
        stdin.flush().unwrap();

        let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout_reader.read_line(&mut line).unwrap();
        assert!(line.contains(r#""ready":true"#));

        // Drop stdin -> EOF triggers graceful exit
        let started = Instant::now();
        drop(stdin);
        let status = child.wait().unwrap();
        assert!(status.success());
        assert!(started.elapsed() < Duration::from_secs(3));

        // 2. Short token handshake rejected immediately with non-zero exit
        let mut bad = Command::new(env!("CARGO_BIN_EXE_fdbase-edge"))
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--file-keystore")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        writeln!(
            bad.stdin.as_mut().unwrap(),
            r#"{{"token":"too-short","app_version":"0.3.0","protocol_version":1}}"#
        )
        .unwrap();
        drop(bad.stdin.take());
        assert!(!bad.wait().unwrap().success());
    }

    #[tokio::test]
    async fn sidecar_no_stdin_handshake_mode_requires_env_token_and_serves_ipc() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("env.sock");

        // Missing FDBASE_IPC_TOKEN fails cleanly
        let missing = Command::new(env!("CARGO_BIN_EXE_fdbase-edge"))
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--no-stdin-handshake")
            .arg("--file-keystore")
            .env_remove("FDBASE_IPC_TOKEN")
            .output()
            .unwrap();
        assert!(!missing.status.success());

        // Valid FDBASE_IPC_TOKEN launches cleanly without stdin handshake
        let token = "c".repeat(64);
        let mut child = Command::new(env!("CARGO_BIN_EXE_fdbase-edge"))
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--ipc-path")
            .arg(&sock_path)
            .arg("--no-stdin-handshake")
            .arg("--file-keystore")
            .env("FDBASE_IPC_TOKEN", &token)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
        let mut ready_line = String::new();
        stdout_reader.read_line(&mut ready_line).unwrap();
        assert!(ready_line.contains(r#""ready":true"#));

        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let resp = uds_request(
            &sock_path,
            &format!(
                "POST /v1/shutdown HTTP/1.1\r\nHost: localhost\r\nX-FDBase-IPC-Token: {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        let status = tokio::task::spawn_blocking(move || child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
    }
}
