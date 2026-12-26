//! Harness & Task Executor process lifecycle security tests:
//! - FDBase secret & `*_SECRET` env scrubbing from spawned child environments
//! - Command timeout triggering full process-group termination with 0 leaked grandchildren
//! - Stdout (>8 MiB line) and stderr (>16 KiB) truncation/OOM caps under noisy output
//! - Non-zero exit code and Unix signal exit reporting across harness adapters
//! - `LocalTaskExecutor` timeout enforcement and slot recovery

use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use edge_core::discovery::{
    apply_sanitized_extra_env, build_sanitized_env, is_forbidden_env_key,
    is_scrubbed_secret_env_key,
};
use edge_core::error::EdgeError;
use edge_core::harness::claude_byok::ClaudeByokAdapter;
use edge_core::harness::pi_rpc::PiRpcAdapter;
use edge_core::harness::types::{
    AdapterStartContext, LocalHarnessEventPayload, LocalHarnessRunRequest, MAX_NDJSON_LINE_BYTES,
    MAX_STDERR_CAPTURE_BYTES, ManagedProcess, read_ndjson_lines_to_channel, spawn_stderr_collector,
};
use edge_core::task_executor::{
    LocalOllamaChatInput, LocalTaskExecutor, LocalTaskRequest, OllamaChatMessage,
};
use tempfile::tempdir;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::mpsc;

#[test]
fn env_scrubbing_removes_fdbase_tokens_and_secret_patterns_while_preserving_safe_vars() {
    for secret_key in [
        "FDBASE_API_TOKEN",
        "FDBASE_EDGE_TOKEN",
        "FDBASE_IPC_TOKEN",
        "FDBASE_NODE_TOKEN",
        "FDBASE_MASTER_KEY",
        "FDBASE_SECRET_KEY",
        "FDBASE_ENCRYPTION_KEY",
        "FDBASE_CUSTOM_TOKEN",
        "FDBASE_ADMIN_PASSWORD",
        "JWT_SECRET",
        "STRIPE_WEBHOOK_SECRET",
        "APP_SIGNING_SECRET_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_OAUTH_TOKEN",
        "DATABASE_URL",
    ] {
        assert!(
            is_scrubbed_secret_env_key(secret_key),
            "expected '{secret_key}' to be scrubbed"
        );
        assert!(
            is_forbidden_env_key(secret_key),
            "expected '{secret_key}' to be forbidden in extra_env"
        );
    }

    for safe_key in [
        "FDBASE_TRACE_ID",
        "FDBASE_SERVER_URL",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "RUST_LOG",
    ] {
        assert!(
            !is_scrubbed_secret_env_key(safe_key),
            "safe key '{safe_key}' must NOT be scrubbed"
        );
        assert!(
            !is_forbidden_env_key(safe_key),
            "safe key '{safe_key}' must NOT be forbidden"
        );
    }

    let mut base = HashMap::new();
    let mut extra = HashMap::new();
    extra.insert("FDBASE_API_TOKEN".into(), "tok-1".into());
    extra.insert("FDBASE_EDGE_TOKEN".into(), "tok-2".into());
    extra.insert("MY_APP_SECRET".into(), "sec-3".into());
    extra.insert("LD_PRELOAD".into(), "/tmp/evil.so".into());
    extra.insert("FDBASE_TRACE_ID".into(), "trace-42".into());
    extra.insert("SAFE_FLAG".into(), "ok".into());
    apply_sanitized_extra_env(&mut base, &extra, &[]);

    assert!(!base.contains_key("FDBASE_API_TOKEN"));
    assert!(!base.contains_key("FDBASE_EDGE_TOKEN"));
    assert!(!base.contains_key("MY_APP_SECRET"));
    assert!(!base.contains_key("LD_PRELOAD"));
    assert_eq!(
        base.get("FDBASE_TRACE_ID").map(String::as_str),
        Some("trace-42")
    );
    assert_eq!(base.get("SAFE_FLAG").map(String::as_str), Some("ok"));
}

#[cfg(unix)]
mod unix_lifecycle_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn base_req(
        run_id: &str,
        engine: &str,
        cwd: &Path,
        timeout_ms: Option<u64>,
    ) -> LocalHarnessRunRequest {
        LocalHarnessRunRequest {
            run_id: run_id.to_string(),
            server_id: Some("srv-life".to_string()),
            conversation_id: Some("conv-life".to_string()),
            lease_epoch: Some(1),
            external_message_id: None,
            engine: engine.to_string(),
            prompt: "test".to_string(),
            cwd: cwd.to_string_lossy().to_string(),
            model: None,
            external_session_id: None,
            args: vec![],
            env: HashMap::new(),
            mcp_servers: vec![],
            billing_mode: None,
            allow_personal_cli_opt_in: false,
            timeout_ms,
        }
    }

    #[tokio::test]
    async fn spawned_harness_child_scrubs_inherited_and_extra_fdbase_secrets() {
        let dir = tempdir().unwrap();
        let env_dump = dir.path().join("child_env.txt");
        let script = write_script(
            dir.path(),
            "dump-env.sh",
            &format!(
                "env > '{}'\nprintf '{{\"type\":\"agent_end\",\"stopReason\":\"end_turn\"}}\\n'\n",
                env_dump.to_string_lossy()
            ),
        );

        // Set parent process secrets in this isolated integration test binary, then restore.
        let test_secrets = [
            ("FDBASE_API_TOKEN", "leaked_api_tok_999"),
            ("FDBASE_EDGE_TOKEN", "leaked_edge_tok_888"),
            ("FDBASE_IPC_TOKEN", "leaked_ipc_tok_777"),
            ("CUSTOM_RUNTIME_SECRET", "leaked_custom_secret_666"),
        ];
        // SAFETY: Isolated integration test binary; restored before test returns.
        unsafe {
            for (k, v) in &test_secrets {
                std::env::set_var(k, v);
            }
        }

        // Verify build_sanitized_env scrubs all of them immediately
        let sanitized = build_sanitized_env(&[]);
        for (k, _) in &test_secrets {
            assert!(
                !sanitized.contains_key(*k),
                "build_sanitized_env leaked {k}"
            );
        }

        let mut extra_env = HashMap::new();
        extra_env.insert("FDBASE_API_TOKEN".into(), "extra_leaked_1".into());
        extra_env.insert("FDBASE_EDGE_TOKEN".into(), "extra_leaked_2".into());
        extra_env.insert("EXTRA_APP_SECRET".into(), "extra_leaked_3".into());
        extra_env.insert("FDBASE_TRACE_ID".into(), "trace-keep-me".into());

        let (tx, mut rx) = mpsc::channel(32);
        let sess = PiRpcAdapter::start(AdapterStartContext {
            request: base_req("run-env-scrub", "pi", dir.path(), Some(5_000)),
            resolved_cwd: dir.path().to_path_buf(),
            allowed_roots: vec![dir.path().to_path_buf()],
            binary_path: script,
            env: extra_env,
            home_dir: Some(dir.path().to_path_buf()),
            kill_grace: Duration::from_millis(80),
            event_tx: tx,
        })
        .await
        .unwrap();

        let _ = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await;
        sess.wait_for_exit().await;

        // Restore parent env before assertions so panics never leave env dirty
        unsafe {
            for (k, _) in &test_secrets {
                std::env::remove_var(k);
            }
        }

        let dumped = std::fs::read_to_string(&env_dump).unwrap();
        for (k, v) in &test_secrets {
            assert!(
                !dumped.contains(k),
                "spawned child inherited secret key {k}"
            );
            assert!(
                !dumped.contains(v),
                "spawned child inherited secret val {v}"
            );
        }
        assert!(!dumped.contains("EXTRA_APP_SECRET"));
        assert!(
            dumped.contains("FDBASE_TRACE_ID=trace-keep-me"),
            "safe non-secret var should pass through, got:\n{dumped}"
        );
    }

    #[tokio::test]
    async fn harness_timeout_kills_process_group_with_zero_leaked_grandchildren() {
        let dir = tempdir().unwrap();
        let gc1_file = dir.path().join("gc1.pid");
        let gc2_file = dir.path().join("gc2.pid");
        let script = write_script(
            dir.path(),
            "spawn-grandchildren.sh",
            &format!(
                "sleep 30 &\necho $! > '{}'\nsleep 30 &\necho $! > '{}'\nwait\n",
                gc1_file.to_string_lossy(),
                gc2_file.to_string_lossy()
            ),
        );

        let (tx, mut rx) = mpsc::channel(32);
        let sess = PiRpcAdapter::start(AdapterStartContext {
            request: base_req("run-timeout-pg", "pi", dir.path(), Some(350)),
            resolved_cwd: dir.path().to_path_buf(),
            allowed_roots: vec![dir.path().to_path_buf()],
            binary_path: script,
            env: HashMap::new(),
            home_dir: Some(dir.path().to_path_buf()),
            kill_grace: Duration::from_millis(80),
            event_tx: tx,
        })
        .await
        .unwrap();
        let child_pid = sess.pid.expect("child pid should be recorded") as i32;

        // Wait until both grandchildren have definitely started and written their PIDs
        let mut pids = (None::<i32>, None::<i32>);
        for _ in 0..40 {
            if pids.0.is_none()
                && let Ok(s) = std::fs::read_to_string(&gc1_file)
            {
                pids.0 = s.trim().parse::<i32>().ok();
            }
            if pids.1.is_none()
                && let Ok(s) = std::fs::read_to_string(&gc2_file)
            {
                pids.1 = s.trim().parse::<i32>().ok();
            }
            if pids.0.is_some() && pids.1.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let gc1 = pids.0.expect("grandchild 1 should start before timeout");
        let gc2 = pids.1.expect("grandchild 2 should start before timeout");

        // Timeout event MUST fire promptly
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("timeout event must arrive")
            .unwrap();
        match ev.payload {
            LocalHarnessEventPayload::Error { code, .. } => assert_eq!(code, "TIMEOUT"),
            other => panic!("expected TIMEOUT error, got {other:?}"),
        }
        sess.wait_for_exit().await;

        // Verify 0 leaked processes across the entire process group (child + both grandchildren)
        let mut all_dead = false;
        for _ in 0..30 {
            let alive_child = unsafe { libc::kill(child_pid, 0) } == 0;
            let alive_gc1 = unsafe { libc::kill(gc1, 0) } == 0;
            let alive_gc2 = unsafe { libc::kill(gc2, 0) } == 0;
            if !alive_child && !alive_gc1 && !alive_gc2 {
                all_dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            all_dead,
            "leaked process after timeout: child={child_pid}, gc1={gc1}, gc2={gc2}"
        );
    }

    #[tokio::test]
    async fn harness_enforces_stderr_16k_cap_and_stdout_8mib_ndjson_guard() {
        let dir = tempdir().unwrap();

        // 1. Noisy child emitting ~100 KiB on stderr -> strictly capped at MAX_STDERR_CAPTURE_BYTES (16 KiB)
        let noisy_script = write_script(
            dir.path(),
            "noisy-stderr.sh",
            "i=0; line='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; \
             while [ $i -lt 1600 ]; do printf '%s\\n' \"$line\" >&2; i=$((i + 1)); done",
        );
        let env: HashMap<String, String> = std::env::vars().collect();
        let spawned = ManagedProcess::spawn_async(&noisy_script, &[], dir.path(), &env)
            .await
            .unwrap();
        let stderr_buf = spawn_stderr_collector(spawned.stderr);
        let status = spawned.process.wait().await.unwrap();
        assert!(status.success());

        // Give collector a moment to observe EOF on stderr pipe
        for _ in 0..30 {
            if stderr_buf.lock().await.len() >= MAX_STDERR_CAPTURE_BYTES {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let captured_len = stderr_buf.lock().await.len();
        assert_eq!(
            captured_len, MAX_STDERR_CAPTURE_BYTES,
            "stderr capture must be strictly bounded at {MAX_STDERR_CAPTURE_BYTES} bytes"
        );

        // 2. Streaming stdout NDJSON with a 9 MiB oversized line sandwiched between valid lines
        struct OversizedLineReader {
            stage: u8,
            remaining_filler: usize,
        }
        impl AsyncRead for OversizedLineReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                match self.stage {
                    0 => {
                        let s = b"{\"line\":1}\n";
                        buf.put_slice(s);
                        self.stage = 1;
                    }
                    1 => {
                        let n = buf.remaining().min(self.remaining_filler);
                        if n > 0 {
                            let chunk = vec![b'X'; n];
                            buf.put_slice(&chunk);
                            self.remaining_filler -= n;
                        }
                        if self.remaining_filler == 0 {
                            self.stage = 2;
                        }
                    }
                    2 => {
                        let s = b"\n{\"line\":2}\n";
                        buf.put_slice(s);
                        self.stage = 3;
                    }
                    _ => {}
                }
                Poll::Ready(Ok(()))
            }
        }

        let reader = OversizedLineReader {
            stage: 0,
            remaining_filler: MAX_NDJSON_LINE_BYTES + 1024 * 1024, // 9 MiB
        };
        let (tx, mut rx) = mpsc::channel(16);
        read_ndjson_lines_to_channel(reader, tx).await;
        let mut lines = Vec::new();
        while let Some(l) = rx.recv().await {
            lines.push(l);
        }
        assert_eq!(lines, vec![r#"{"line":1}"#, r#"{"line":2}"#]);
    }

    #[tokio::test]
    async fn harness_reports_nonzero_exit_code_and_signal_termination() {
        let dir = tempdir().unwrap();

        // 1. Non-zero exit without stderr -> reports exact exit code
        let exit42 = write_script(dir.path(), "exit42.sh", "exit 42");
        let (tx1, mut rx1) = mpsc::channel(16);
        let s1 = PiRpcAdapter::start(AdapterStartContext {
            request: base_req("run-exit42", "pi", dir.path(), Some(5_000)),
            resolved_cwd: dir.path().to_path_buf(),
            allowed_roots: vec![dir.path().to_path_buf()],
            binary_path: exit42,
            env: HashMap::new(),
            home_dir: Some(dir.path().to_path_buf()),
            kill_grace: Duration::from_millis(80),
            event_tx: tx1,
        })
        .await
        .unwrap();
        let ev1 = tokio::time::timeout(Duration::from_secs(3), rx1.recv())
            .await
            .unwrap()
            .unwrap();
        s1.wait_for_exit().await;
        match ev1.payload {
            LocalHarnessEventPayload::Error { code, message, .. } => {
                assert_eq!(code, "PROCESS_EXIT");
                assert!(message.contains("exit code 42"), "got: {message}");
            }
            other => panic!("expected PROCESS_EXIT, got {other:?}"),
        }

        // 2. Non-zero exit with stderr on ClaudeByokAdapter -> reports exit code + stderr
        let exit17 = write_script(dir.path(), "exit17.sh", "echo 'auth failed' >&2; exit 17");
        let mut claude_env = HashMap::new();
        claude_env.insert("ANTHROPIC_API_KEY".into(), "sk-ant-test".into());
        let (tx2, mut rx2) = mpsc::channel(16);
        let s2 = ClaudeByokAdapter::start(AdapterStartContext {
            request: base_req("run-exit17", "claude", dir.path(), Some(5_000)),
            resolved_cwd: dir.path().to_path_buf(),
            allowed_roots: vec![dir.path().to_path_buf()],
            binary_path: exit17,
            env: claude_env,
            home_dir: Some(dir.path().to_path_buf()),
            kill_grace: Duration::from_millis(80),
            event_tx: tx2,
        })
        .await
        .unwrap();
        let ev2 = tokio::time::timeout(Duration::from_secs(3), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        s2.wait_for_exit().await;
        match ev2.payload {
            LocalHarnessEventPayload::Error { code, message, .. } => {
                assert_eq!(code, "PROCESS_EXIT");
                assert!(message.contains("exit code 17"), "got: {message}");
                assert!(message.contains("auth failed"), "got: {message}");
            }
            other => panic!("expected PROCESS_EXIT, got {other:?}"),
        }

        // 3. Signal termination (SIGKILL = 9) -> reports exact signal number
        let sigkill = write_script(dir.path(), "sigkill.sh", "kill -9 $$");
        let (tx3, mut rx3) = mpsc::channel(16);
        let s3 = PiRpcAdapter::start(AdapterStartContext {
            request: base_req("run-sigkill", "pi", dir.path(), Some(5_000)),
            resolved_cwd: dir.path().to_path_buf(),
            allowed_roots: vec![dir.path().to_path_buf()],
            binary_path: sigkill,
            env: HashMap::new(),
            home_dir: Some(dir.path().to_path_buf()),
            kill_grace: Duration::from_millis(80),
            event_tx: tx3,
        })
        .await
        .unwrap();
        let ev3 = tokio::time::timeout(Duration::from_secs(3), rx3.recv())
            .await
            .unwrap()
            .unwrap();
        s3.wait_for_exit().await;
        match ev3.payload {
            LocalHarnessEventPayload::Error { code, message, .. } => {
                assert_eq!(code, "PROCESS_EXIT");
                assert!(message.contains("signal 9"), "got: {message}");
            }
            other => panic!("expected PROCESS_EXIT with signal 9, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn task_executor_timeout_releases_slot_and_allows_subsequent_tasks() {
    use axum::Router;
    use axum::routing::post;

    let app = Router::new().route(
        "/api/chat",
        post(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            axum::Json(serde_json::json!({ "done": true }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let exec = LocalTaskExecutor::new(&[], 1, Some(&format!("http://{addr}"))).unwrap();
    let err = exec
        .execute(LocalTaskRequest::LocalOllamaChat {
            task_id: Some("slow-chat".into()),
            payload: LocalOllamaChatInput {
                model: "test".into(),
                messages: vec![OllamaChatMessage {
                    role: "user".into(),
                    content: "hi".into(),
                }],
                endpoint_url: None,
                options: None,
                keep_alive: None,
            },
            timeout_ms: Some(120),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            EdgeError::TaskExecutor {
                code: "TASK_TIMEOUT",
                ..
            }
        ),
        "expected TASK_TIMEOUT, got {err:?}"
    );
    assert_eq!(
        exec.active_slots(),
        0,
        "slot must be released after timeout"
    );

    // Subsequent system_probe succeeds using the recovered slot
    let probe = exec
        .execute(LocalTaskRequest::SystemProbe {
            task_id: Some("after-timeout".into()),
            payload: Default::default(),
            timeout_ms: Some(2_000),
        })
        .await
        .unwrap();
    assert!(probe.ok);
    assert_eq!(exec.active_slots(), 0);
    srv.abort();
}
