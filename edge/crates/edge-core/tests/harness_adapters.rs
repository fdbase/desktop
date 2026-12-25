//! Comprehensive integration tests for all 4 local CLI harness adapters
//! (`pi_rpc`, `codex_app_server`, `claude_byok`, `acp_stdio`), `RunRaceStateMachine`,
//! `read_ndjson_lines` OOM guard, `DeltaCoalescer`, `TransientRunSpool`, and `SyncReplayer`.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use edge_core::harness::acp_stdio::{ACP_ENGINE_SPECS, AcpStdioAdapter, get_acp_engine_spec};
use edge_core::harness::claude_byok::{ClaudeByokAdapter, build_claude_byok_env};
use edge_core::harness::codex_app_server::{
    CodexAppServerAdapter, build_codex_child_env, has_codex_subscription_auth_marker,
};
use edge_core::harness::pi_rpc::PiRpcAdapter;
use edge_core::harness::resolve_engine_protocol_and_binary;
use edge_core::harness::spool::{DeltaCoalescer, SpoolRunMetadata, TransientRunSpool};
use edge_core::harness::sync_replayer::{
    ExternalRunSyncPayload, HttpRunSyncTransport, RunSyncTransport, SyncOutcome, SyncReplayer,
    SyncTransportFuture,
};
use edge_core::harness::types::{
    AdapterStartContext, LocalHarnessBillingMode, LocalHarnessEvent, LocalHarnessEventPayload,
    LocalHarnessMcpServerConfig, LocalHarnessProtocol, LocalHarnessRunRequest, LocalHarnessUsage,
    MAX_NDJSON_LINE_BYTES, PermissionDecision, RunLifecycleState, RunRaceStateMachine,
    read_ndjson_lines, resolve_sandboxed_cwd, sanitize_extra_args,
};
use tempfile::tempdir;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Mutex, mpsc};

#[cfg(unix)]
fn write_exec_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
fn base_run_request(run_id: &str, engine: &str, cwd: &std::path::Path) -> LocalHarnessRunRequest {
    LocalHarnessRunRequest {
        run_id: run_id.to_string(),
        server_id: Some("srv-test".to_string()),
        conversation_id: Some("conv-test".to_string()),
        lease_epoch: Some(1),
        external_message_id: Some("msg-1".to_string()),
        engine: engine.to_string(),
        prompt: "hello harness".to_string(),
        cwd: cwd.to_string_lossy().to_string(),
        model: Some("test-model".to_string()),
        external_session_id: None,
        args: vec![],
        env: HashMap::new(),
        mcp_servers: vec![],
        billing_mode: None,
        allow_personal_cli_opt_in: false,
        timeout_ms: Some(10_000),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn pi_rpc_adapter_e2e_stream_permission_steer_and_done() {
    let dir = tempdir().unwrap();
    let stdin_log = dir.path().join("pi_stdin.log");
    let script = write_exec_script(
        dir.path(),
        "mock-pi.sh",
        &format!(
            r#"
IFS= read -r first_line
printf '%s\n' "$first_line" >> '{log}'
printf '{{"type":"message_update","sessionId":"pi-sess-1","assistantMessageEvent":{{"type":"thinking_delta","delta":"pondering"}}}}\n'
printf '{{"type":"message_update","assistantMessageEvent":{{"type":"text_delta","delta":"Hello "}}}}\n'
printf '{{"type":"text_delta","delta":"Pi!"}}\n'
printf '{{"type":"tool_execution_start","toolCallId":"tc-pi-1","toolName":"read_file","args":{{"path":"a.txt"}}}}\n'
printf '{{"type":"extension_ui_request","id":"ui-1","method":"confirm","title":"Run tool","message":"Allow read?","options":["allow","deny"]}}\n'
IFS= read -r perm_reply
printf '%s\n' "$perm_reply" >> '{log}'
IFS= read -r steer_line
printf '%s\n' "$steer_line" >> '{log}'
printf '{{"type":"tool_execution_end","toolCallId":"tc-pi-1","toolName":"read_file","result":"ok","isError":false}}\n'
printf '{{"type":"agent_end","stopReason":"end_turn"}}\n'
"#,
            log = stdin_log.to_string_lossy()
        ),
    );

    let (tx, mut rx) = mpsc::channel(64);
    let req = base_run_request("run-pi-1", "pi", dir.path());
    let ctx = AdapterStartContext {
        request: req,
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(100),
        event_tx: tx,
    };

    let session = PiRpcAdapter::start(ctx).await.unwrap();
    assert_eq!(session.protocol, LocalHarnessProtocol::PiRpc);
    assert!(session.pid.is_some());

    let mut events = Vec::new();
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for Pi RPC event")
    {
        if let LocalHarnessEventPayload::PermissionRequest { ref request_id, .. } = ev.payload {
            let resolved = session
                .respond_permission(PermissionDecision {
                    request_id: request_id.clone(),
                    behavior: "allow".to_string(),
                    option_id: Some("allow".to_string()),
                    scope: Some("once".to_string()),
                    reason: None,
                    updated_input: None,
                })
                .await;
            assert!(resolved, "first permission response must win CAS");
            session
                .steer("keep going".to_string(), "follow_up")
                .await
                .unwrap();
        }
        let is_done = matches!(ev.payload, LocalHarnessEventPayload::Done { .. });
        events.push(ev);
        if is_done {
            break;
        }
    }
    session.wait_for_exit().await;

    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::ThinkingDelta { text, .. } if text == "pondering")));
    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::ToolCall { tool_call_id, .. } if tool_call_id == "tc-pi-1")));
    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::ToolResult { tool_call_id, is_error: Some(false), .. } if tool_call_id == "tc-pi-1")));
    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::Done { content: Some(c), external_session_id: Some(sid), .. } if c == "Hello Pi!" && sid == "pi-sess-1")));

    let logged = std::fs::read_to_string(&stdin_log).unwrap();
    assert!(logged.contains(r#""type":"prompt""#));
    assert!(logged.contains(r#""type":"extension_ui_response""#));
    assert!(logged.contains(r#""confirmed":true"#));
    assert!(logged.contains(r#""type":"follow_up""#));
}

#[cfg(unix)]
#[tokio::test]
async fn pi_rpc_adapter_e2e_error_exit_and_cancel() {
    let dir = tempdir().unwrap();
    // 1. Non-zero exit emits PROCESS_EXIT with stderr detail
    let fail_script = write_exec_script(
        dir.path(),
        "mock-pi-fail.sh",
        "echo 'boom stderr' >&2; exit 2",
    );
    let (tx, mut rx) = mpsc::channel(32);
    let sess_fail = PiRpcAdapter::start(AdapterStartContext {
        request: base_run_request("run-pi-fail", "pi", dir.path()),
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: fail_script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx,
    })
    .await
    .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    sess_fail.wait_for_exit().await;
    match ev.payload {
        LocalHarnessEventPayload::Error { code, message, .. } => {
            assert_eq!(code, "PROCESS_EXIT");
            assert!(message.contains("boom stderr"), "got: {message}");
        }
        other => panic!("expected Error event, got {other:?}"),
    }

    // 2. Cancel kills long-running child and marks cancelled
    let slow_script = write_exec_script(dir.path(), "mock-pi-slow.sh", "sleep 30");
    let (tx2, mut rx2) = mpsc::channel(32);
    let sess_slow = PiRpcAdapter::start(AdapterStartContext {
        request: base_run_request("run-pi-cancel", "pi", dir.path()),
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: slow_script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx2,
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    sess_slow.cancel("user_cancelled").await;
    sess_slow.wait_for_exit().await;
    let ev2 = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev2.payload,
        LocalHarnessEventPayload::Done { stop_reason: Some(ref s), .. } if s == "cancelled"
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn codex_app_server_adapter_e2e_handshake_approval_and_turn_complete() {
    let dir = tempdir().unwrap();
    let stdin_log = dir.path().join("codex_stdin.log");
    let script = write_exec_script(
        dir.path(),
        "mock-codex.sh",
        &format!(
            r#"
# 1. initialize (id=1)
IFS= read -r l1; printf '%s\n' "$l1" >> '{log}'
printf '{{"jsonrpc":"2.0","id":1,"result":{{"serverInfo":{{"name":"mock-codex"}}}}}}\n'
# 2. initialized notification
IFS= read -r l2; printf '%s\n' "$l2" >> '{log}'
# 3. thread/start (id=2)
IFS= read -r l3; printf '%s\n' "$l3" >> '{log}'
printf '{{"jsonrpc":"2.0","id":2,"result":{{"thread":{{"id":"thr-42"}}}}}}\n'
# 4. turn/start (id=3)
IFS= read -r l4; printf '%s\n' "$l4" >> '{log}'
printf '{{"jsonrpc":"2.0","id":3,"result":{{"turn":{{"id":"turn-7"}}}}}}\n'
# Stream reasoning + tool + approval + agentMessage delta + completion
printf '{{"jsonrpc":"2.0","method":"item/reasoning/textDelta","params":{{"delta":"thinking hard"}}}}\n'
printf '{{"jsonrpc":"2.0","method":"item/started","params":{{"item":{{"id":"cmd-1","type":"commandExecution","name":"bash"}}}}}}\n'
printf '{{"jsonrpc":"2.0","id":"appr-cmd-1","method":"item/commandExecution/requestApproval","params":{{"reason":"Run cargo check"}}}}\n'
IFS= read -r appr_reply; printf '%s\n' "$appr_reply" >> '{log}'
printf '{{"jsonrpc":"2.0","method":"item/completed","params":{{"item":{{"id":"cmd-1","type":"commandExecution","name":"bash","exitCode":0,"aggregatedOutput":"ok"}}}}}}\n'
printf '{{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{{"itemId":"m-1","delta":"Codex done."}}}}\n'
printf '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"turn":{{"status":"completed"}}}}}}\n'
"#,
            log = stdin_log.to_string_lossy()
        ),
    );

    let (tx, mut rx) = mpsc::channel(64);
    let sess = CodexAppServerAdapter::start(AdapterStartContext {
        request: base_run_request("run-codex-1", "codex", dir.path()),
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx,
    })
    .await
    .unwrap();
    assert_eq!(sess.protocol, LocalHarnessProtocol::CodexAppServer);

    let mut events = Vec::new();
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for Codex event")
    {
        if let LocalHarnessEventPayload::PermissionRequest { ref request_id, .. } = ev.payload {
            assert!(
                sess.respond_permission(PermissionDecision {
                    request_id: request_id.clone(),
                    behavior: "allow".into(),
                    option_id: None,
                    scope: Some("session".into()),
                    reason: None,
                    updated_input: None,
                })
                .await
            );
        }
        let done = matches!(ev.payload, LocalHarnessEventPayload::Done { .. });
        events.push(ev);
        if done {
            break;
        }
    }
    sess.wait_for_exit().await;

    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::ThinkingDelta { text, .. } if text == "thinking hard")));
    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::ToolResult { tool_call_id, is_error: Some(false), .. } if tool_call_id == "cmd-1")));
    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::Done { content: Some(c), external_session_id: Some(tid), .. } if c == "Codex done." && tid == "thr-42")));

    let logged = std::fs::read_to_string(&stdin_log).unwrap();
    assert!(logged.contains(r#""method":"initialize""#));
    assert!(logged.contains(r#""method":"thread/start""#));
    assert!(logged.contains(r#""method":"turn/start""#));
    assert!(logged.contains(r#""decision":"acceptForSession""#));
}

#[test]
fn codex_adr08_subscription_env_scrubbing_and_billing_modes() {
    let dir = tempdir().unwrap();
    assert!(!has_codex_subscription_auth_marker(Some(dir.path())));
    assert!(!has_codex_subscription_auth_marker(None));

    let mut extra = HashMap::new();
    extra.insert("OPENAI_API_KEY".into(), "sk-openai-123".into());
    extra.insert("CODEX_API_KEY".into(), "sk-codex-123".into());
    extra.insert("SAFE_VAR".into(), "keep".into());

    // Without ~/.codex/auth.json -> uses byok_api and keeps API keys
    let (env_no_marker, billing1) =
        build_codex_child_env(&extra, Some(dir.path()), LocalHarnessBillingMode::Auto);
    assert_eq!(billing1, "byok_api");
    assert_eq!(
        env_no_marker.get("OPENAI_API_KEY").map(String::as_str),
        Some("sk-openai-123")
    );

    // Create non-empty ~/.codex/auth.json -> Auto mode scrubs OPENAI_API_KEY & CODEX_API_KEY
    std::fs::create_dir_all(dir.path().join(".codex")).unwrap();
    std::fs::write(dir.path().join(".codex/auth.json"), "{}").unwrap();
    assert!(has_codex_subscription_auth_marker(Some(dir.path())));

    let (env_sub, billing2) =
        build_codex_child_env(&extra, Some(dir.path()), LocalHarnessBillingMode::Auto);
    assert_eq!(billing2, "byos_local");
    assert!(!env_sub.contains_key("OPENAI_API_KEY"));
    assert!(!env_sub.contains_key("CODEX_API_KEY"));
    assert_eq!(env_sub.get("SAFE_VAR").map(String::as_str), Some("keep"));

    // Explicit ByokApi mode preserves API keys even with marker present
    let (env_byok, billing3) =
        build_codex_child_env(&extra, Some(dir.path()), LocalHarnessBillingMode::ByokApi);
    assert_eq!(billing3, "byok_api");
    assert_eq!(
        env_byok.get("OPENAI_API_KEY").map(String::as_str),
        Some("sk-openai-123")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn claude_byok_adapter_e2e_stream_tools_permission_and_result() {
    let dir = tempdir().unwrap();
    let stdin_log = dir.path().join("claude_stdin.log");
    let script = write_exec_script(
        dir.path(),
        "mock-claude.sh",
        &format!(
            r#"
IFS= read -r user_msg; printf '%s\n' "$user_msg" >> '{log}'
printf '{{"type":"stream_event","session_id":"cl-sess-9","event":{{"type":"content_block_delta","delta":{{"type":"thinking_delta","thinking":"plan"}}}}}}\n'
printf '{{"type":"stream_event","event":{{"type":"content_block_delta","delta":{{"type":"text_delta","text":"Claude OK"}}}}}}\n'
printf '{{"type":"assistant","message":{{"content":[{{"type":"tool_use","id":"tu-1","name":"Edit","input":{{"file":"x.rs"}}}}]}}}}\n'
printf '{{"type":"control_request","request_id":"cr-1","request":{{"subtype":"can_use_tool","tool_name":"Edit","input":{{"file":"x.rs"}}}}}}\n'
IFS= read -r ctrl_resp; printf '%s\n' "$ctrl_resp" >> '{log}'
printf '{{"type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"tu-1","content":"applied","is_error":false}}]}}}}\n'
printf '{{"type":"result","subtype":"success","is_error":false,"result":"Claude OK"}}\n'
"#,
            log = stdin_log.to_string_lossy()
        ),
    );

    let mut extra_env = HashMap::new();
    extra_env.insert("ANTHROPIC_API_KEY".into(), "sk-ant-valid".into());
    extra_env.insert("CLAUDE_CODE_OAUTH_TOKEN".into(), "must-be-stripped".into());
    extra_env.insert("ANTHROPIC_OAUTH_TOKEN".into(), "must-be-stripped-2".into());

    let (checked_env, billing) = build_claude_byok_env(&extra_env, false).unwrap();
    assert_eq!(billing, "byok_api");
    assert!(!checked_env.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
    assert!(!checked_env.contains_key("ANTHROPIC_OAUTH_TOKEN"));

    let (tx, mut rx) = mpsc::channel(64);
    let mut req = base_run_request("run-claude-1", "claude", dir.path());
    req.external_session_id = Some("prev-sess".into());
    let sess = ClaudeByokAdapter::start(AdapterStartContext {
        request: req,
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: script,
        env: extra_env,
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx,
    })
    .await
    .unwrap();
    assert_eq!(sess.protocol, LocalHarnessProtocol::ClaudeByok);

    let mut events = Vec::new();
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for Claude event")
    {
        if let LocalHarnessEventPayload::PermissionRequest { ref request_id, .. } = ev.payload {
            assert!(
                sess.respond_permission(PermissionDecision {
                    request_id: request_id.clone(),
                    behavior: "allow".into(),
                    option_id: None,
                    scope: None,
                    reason: None,
                    updated_input: None,
                })
                .await
            );
        }
        let done = matches!(ev.payload, LocalHarnessEventPayload::Done { .. });
        events.push(ev);
        if done {
            break;
        }
    }
    sess.wait_for_exit().await;

    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::ThinkingDelta { text, .. } if text == "plan")));
    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::ToolCall { tool_call_id, tool_name, .. } if tool_call_id == "tu-1" && tool_name == "Edit")));
    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::ToolResult { tool_call_id, is_error: Some(false), .. } if tool_call_id == "tu-1")));
    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::Done { content: Some(c), external_session_id: Some(sid), billing_mode: Some(bm), .. } if c == "Claude OK" && sid == "cl-sess-9" && bm == "byok_api")));

    let logged = std::fs::read_to_string(&stdin_log).unwrap();
    assert!(logged.contains(r#""type":"control_response""#));
    assert!(logged.contains(r#""behavior":"allow""#));
}

#[cfg(unix)]
#[tokio::test]
async fn acp_stdio_adapter_e2e_workflow_mcp_permission_and_followup_steer() {
    let dir = tempdir().unwrap();
    let stdin_log = dir.path().join("acp_stdin.log");
    let script = write_exec_script(
        dir.path(),
        "mock-acp.sh",
        &format!(
            r#"
# 1. initialize (id=1)
IFS= read -r l1; printf '%s\n' "$l1" >> '{log}'
printf '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1}}}}\n'
# 2. session/new (id=2)
IFS= read -r l2; printf '%s\n' "$l2" >> '{log}'
printf '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp-sess-77"}}}}\n'
# 3. session/prompt #1 (id=3)
IFS= read -r l3; printf '%s\n' "$l3" >> '{log}'
printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"agent_thought_chunk","content":{{"text":"acp think"}}}}}}}}\n'
printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"tool_call","toolCallId":"acp-tc-1","title":"grep","rawInput":{{"q":"fn"}}}}}}}}\n'
printf '{{"jsonrpc":"2.0","id":"acp-perm-1","method":"session/request_permission","params":{{"toolCall":{{"title":"grep"}},"options":[{{"optionId":"opt_allow","name":"Allow","kind":"allow_once"}}]}}}}\n'
IFS= read -r perm_reply; printf '%s\n' "$perm_reply" >> '{log}'
printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"tool_call_update","toolCallId":"acp-tc-1","title":"grep","status":"completed","rawOutput":"found"}}}}}}\n'
printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"agent_message_chunk","content":{{"text":"ACP part 1. "}}}}}}}}\n'
printf '{{"jsonrpc":"2.0","id":3,"result":{{"stopReason":"end_turn"}}}}\n'
# 4. session/prompt #2 from queued steer (id=4)
IFS= read -r l4; printf '%s\n' "$l4" >> '{log}'
printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"agent_message_chunk","content":{{"text":"ACP part 2."}}}}}}}}\n'
printf '{{"jsonrpc":"2.0","id":4,"result":{{"stopReason":"end_turn"}}}}\n'
"#,
            log = stdin_log.to_string_lossy()
        ),
    );

    let mut req = base_run_request("run-acp-1", "opencode", dir.path());
    req.mcp_servers = vec![
        LocalHarnessMcpServerConfig {
            name: "local-mcp".into(),
            server_type: Some("stdio".into()),
            command: Some("fdbase".into()),
            args: vec!["mcp".into(), "serve".into()],
            env: HashMap::from([("K".into(), "V".into())]),
            url: None,
            headers: HashMap::new(),
        },
        LocalHarnessMcpServerConfig {
            name: "remote-sse".into(),
            server_type: Some("sse".into()),
            command: None,
            args: vec![],
            env: HashMap::new(),
            url: Some("https://mcp.example.com/sse".into()),
            headers: HashMap::from([("X-Key".into(), "1".into())]),
        },
    ];

    let (tx, mut rx) = mpsc::channel(64);
    let sess = AcpStdioAdapter::start(AdapterStartContext {
        request: req,
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx,
    })
    .await
    .unwrap();
    assert_eq!(sess.protocol, LocalHarnessProtocol::AcpStdio);

    let mut events = Vec::new();
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for ACP event")
    {
        if let LocalHarnessEventPayload::PermissionRequest { ref request_id, .. } = ev.payload {
            // Queue a steer while AwaitingPermission -> drains after first session/prompt completes!
            sess.steer("follow up question".into(), "follow_up")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                sess.respond_permission(PermissionDecision {
                    request_id: request_id.clone(),
                    behavior: "allow".into(),
                    option_id: None, // auto-selects opt_allow by kind=allow_once
                    scope: None,
                    reason: None,
                    updated_input: None,
                })
                .await
            );
        }
        let done = matches!(ev.payload, LocalHarnessEventPayload::Done { .. });
        events.push(ev);
        if done {
            break;
        }
    }
    sess.wait_for_exit().await;

    assert!(events.iter().any(|e| matches!(&e.payload, LocalHarnessEventPayload::Done { content: Some(c), external_session_id: Some(sid), .. } if c == "ACP part 1. ACP part 2." && sid == "acp-sess-77")));

    let logged = std::fs::read_to_string(&stdin_log).unwrap();
    assert!(logged.contains(r#""method":"session/new""#));
    assert!(logged.contains(r#""command":"fdbase""#));
    assert!(logged.contains(r#""type":"sse""#));
    assert!(logged.contains(r#""optionId":"opt_allow""#));
    assert!(logged.contains("follow up question"));
}

/// Custom streaming reader that generates an oversized line (> 8 MiB) on the fly without
/// holding it in memory, verifying `read_ndjson_lines` never OOMs and recovers cleanly on `\n`.
struct OversizedLineReader {
    phase: u8,
    giant_remaining: usize,
    tail: &'static [u8],
    tail_pos: usize,
}

impl AsyncRead for OversizedLineReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let cap = buf.remaining();
        if cap == 0 {
            return Poll::Ready(Ok(()));
        }
        match self.phase {
            0 => {
                let head = b"{\"line\":1}\r\n";
                buf.put_slice(head);
                self.phase = 1;
            }
            1 => {
                let n = self.giant_remaining.min(cap).min(64 * 1024);
                let chunk = vec![b'A'; n];
                buf.put_slice(&chunk);
                self.giant_remaining -= n;
                if self.giant_remaining == 0 {
                    self.phase = 2;
                }
            }
            2 => {
                buf.put_slice(b"\n");
                self.phase = 3;
            }
            3 => {
                // Invalid UTF-8 line + empty line + final line without trailing newline
                let rem = &self.tail[self.tail_pos..];
                let n = rem.len().min(cap);
                buf.put_slice(&rem[..n]);
                self.tail_pos += n;
            }
            _ => {}
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn read_ndjson_lines_enforces_8mib_oom_guard_and_handles_crlf_and_invalid_utf8() {
    let reader = OversizedLineReader {
        phase: 0,
        giant_remaining: MAX_NDJSON_LINE_BYTES + 256 * 1024, // 8.25 MiB single line
        tail: b"\xff\xfe\xfd\n\n{\"line\":2}",
        tail_pos: 0,
    };
    let mut lines = Vec::new();
    let started = Instant::now();
    read_ndjson_lines(reader, |l| lines.push(l)).await;
    assert_eq!(lines, vec![r#"{"line":1}"#, r#"{"line":2}"#]);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "bounded NDJSON reader should discard 8.25 MiB line swiftly"
    );
}

#[test]
fn race_state_machine_full_lifecycle_and_cancel_denies_pending() {
    let mut sm = RunRaceStateMachine::new();
    assert_eq!(sm.state(), RunLifecycleState::Idle);
    sm.mark_starting().unwrap();
    assert!(
        sm.mark_starting().is_err(),
        "double mark_starting must fail"
    );
    // Steer during Starting queues cleanly
    assert!(!sm.prepare_steer("early".into(), "steer".into()).unwrap());
    sm.mark_running();
    assert_eq!(sm.state(), RunLifecycleState::Running);
    assert!(sm.prepare_steer("now".into(), "steer".into()).unwrap());

    // Register two permissions; duplicate ID is rejected
    let denied = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let d1 = denied.clone();
    assert!(sm.register_permission(
        "p1".into(),
        Box::new(move |dec| d1.lock().unwrap().push((dec.request_id, dec.behavior))),
    ));
    assert!(!sm.register_permission("p1".into(), Box::new(|_| {})));
    let d2 = denied.clone();
    assert!(sm.register_permission(
        "p2".into(),
        Box::new(move |dec| d2.lock().unwrap().push((dec.request_id, dec.behavior))),
    ));
    assert_eq!(sm.state(), RunLifecycleState::AwaitingPermission);

    // begin_cancel denies all pending permissions and clears queued steers
    assert!(sm.begin_cancel("aborted by user"));
    assert!(!sm.begin_cancel("second cancel is idempotent"));
    assert_eq!(denied.lock().unwrap().len(), 2);
    assert!(denied.lock().unwrap().iter().all(|(_, b)| b == "deny"));
    assert!(sm.drain_queued_steers().is_empty());
    assert!(sm.prepare_steer("late".into(), "steer".into()).is_err());

    // Registering permission while cancelling invokes responder immediately with deny & returns false
    let late_denied = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ld = late_denied.clone();
    assert!(!sm.register_permission(
        "p3".into(),
        Box::new(move |dec| {
            if dec.behavior == "deny" {
                ld.store(true, Ordering::SeqCst);
            }
        }),
    ));
    assert!(late_denied.load(Ordering::SeqCst));

    assert!(sm.mark_cancelled());
    assert!(sm.is_terminal());
    assert!(!sm.mark_completed());
    assert!(!sm.mark_failed());
}

#[test]
fn engine_protocol_resolution_arg_sanitization_and_cwd_sandbox() {
    assert_eq!(
        resolve_engine_protocol_and_binary("pi").unwrap(),
        (LocalHarnessProtocol::PiRpc, "pi")
    );
    assert_eq!(
        resolve_engine_protocol_and_binary("codex").unwrap(),
        (LocalHarnessProtocol::CodexAppServer, "codex")
    );
    assert_eq!(
        resolve_engine_protocol_and_binary("claude").unwrap(),
        (LocalHarnessProtocol::ClaudeByok, "claude")
    );
    for spec in ACP_ENGINE_SPECS {
        assert!(get_acp_engine_spec(spec.engine).is_some());
        let (proto, bin) = resolve_engine_protocol_and_binary(spec.engine).unwrap();
        assert_eq!(proto, LocalHarnessProtocol::AcpStdio);
        assert_eq!(bin, spec.binary);
    }
    assert!(resolve_engine_protocol_and_binary("bash").is_err());

    assert!(sanitize_extra_args(&["--ok".into(), "val".into()]).is_ok());
    assert!(sanitize_extra_args(&["bad\0arg".into()]).is_err());
    assert!(sanitize_extra_args(&["bad\narg".into()]).is_err());
    assert!(sanitize_extra_args(&["x".repeat(4097)]).is_err());

    let dir = tempdir().unwrap();
    let file_path = dir.path().join("not-a-dir.txt");
    std::fs::write(&file_path, "hi").unwrap();
    assert!(
        resolve_sandboxed_cwd(&file_path.to_string_lossy(), &[dir.path().to_path_buf()]).is_err()
    );
    assert!(
        resolve_sandboxed_cwd(&dir.path().to_string_lossy(), &[dir.path().to_path_buf()]).is_ok()
    );
}

#[tokio::test]
async fn coalescer_flushes_on_max_bytes_kind_switch_and_drop() {
    let batches = Arc::new(std::sync::Mutex::new(Vec::<Vec<LocalHarnessEvent>>::new()));
    let b_clone = batches.clone();
    {
        let coalescer = DeltaCoalescer::spawn(Duration::from_secs(5), 64, move |b| {
            b_clone.lock().unwrap().push(b);
        });
        // 1. TextDelta reaching >= 64 bytes flushes immediately
        coalescer
            .push(LocalHarnessEvent::new(
                "r1",
                None,
                None,
                1,
                LocalHarnessEventPayload::TextDelta {
                    text: "A".repeat(40),
                    message_id: None,
                },
            ))
            .await;
        coalescer
            .push(LocalHarnessEvent::new(
                "r1",
                None,
                None,
                2,
                LocalHarnessEventPayload::TextDelta {
                    text: "B".repeat(30),
                    message_id: None,
                },
            ))
            .await;
        // 2. ThinkingDelta -> TextDelta switch flushes ThinkingDelta first
        coalescer
            .push(LocalHarnessEvent::new(
                "r1",
                None,
                None,
                3,
                LocalHarnessEventPayload::ThinkingDelta {
                    text: "think".into(),
                    message_id: None,
                },
            ))
            .await;
        coalescer
            .push(LocalHarnessEvent::new(
                "r1",
                None,
                None,
                4,
                LocalHarnessEventPayload::TextDelta {
                    text: "tail".into(),
                    message_id: None,
                },
            ))
            .await;
        // Dropping `coalescer` flushes pending "tail"
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    let locked = batches.lock().unwrap();
    assert_eq!(locked.len(), 3);
    assert!(
        matches!(&locked[0][0].payload, LocalHarnessEventPayload::TextDelta { text, .. } if text.len() == 70)
    );
    assert!(
        matches!(&locked[1][0].payload, LocalHarnessEventPayload::ThinkingDelta { text, .. } if text == "think")
    );
    assert!(
        matches!(&locked[2][0].payload, LocalHarnessEventPayload::TextDelta { text, .. } if text == "tail")
    );
}

#[tokio::test]
async fn transient_spool_security_limits_multi_server_and_throughput() {
    let dir = tempdir().unwrap();
    let spool = TransientRunSpool::new(dir.path(), Some(4096)).unwrap();

    // Path traversal / invalid segments rejected
    assert!(spool.spool_path("../escape", "run1").is_err());
    assert!(spool.spool_path("srv1", "../../etc").is_err());
    assert!(spool.spool_path("srv/1", "run1").is_err());
    assert!(spool.spool_path("", "run1").is_err());
    assert!(spool.spool_path("srv1", "..").is_err());

    // Size limit enforcement
    let big_ev = LocalHarnessEvent::new(
        "run-big",
        Some("srv1".into()),
        None,
        1,
        LocalHarnessEventPayload::TextDelta {
            text: "X".repeat(5000),
            message_id: None,
        },
    );
    assert!(
        spool
            .append_batch("srv1", "run-big", &[big_ev])
            .await
            .is_err()
    );

    // Multi-server listing
    let ev1 = LocalHarnessEvent::new(
        "r1",
        Some("srv-a".into()),
        None,
        1,
        LocalHarnessEventPayload::TextDelta {
            text: "a".into(),
            message_id: None,
        },
    );
    let ev2 = LocalHarnessEvent::new(
        "r2",
        Some("srv-b".into()),
        None,
        1,
        LocalHarnessEventPayload::TextDelta {
            text: "b".into(),
            message_id: None,
        },
    );
    spool.append_batch("srv-a", "r1", &[ev1]).await.unwrap();
    spool.append_batch("srv-b", "r2", &[ev2]).await.unwrap();
    assert_eq!(spool.list_pending(None).await.unwrap().len(), 2);
    assert_eq!(spool.list_pending(Some("srv-a")).await.unwrap().len(), 1);

    // Performance check: batch append + read_all_with_meta for 2,000 events
    let perf_spool = TransientRunSpool::new(dir.path().join("perf"), None).unwrap();
    perf_spool
        .write_header(
            "srv-perf",
            "run-perf",
            SpoolRunMetadata {
                conversation_id: Some("c1".into()),
                lease_epoch: Some(1),
                external_message_id: Some("m1".into()),
                billing_mode: Some("byok_api".into()),
            },
        )
        .await
        .unwrap();
    let batch: Vec<LocalHarnessEvent> = (1..=2000u64)
        .map(|seq| {
            LocalHarnessEvent::new(
                "run-perf",
                Some("srv-perf".into()),
                Some("c1".into()),
                seq,
                LocalHarnessEventPayload::TextDelta {
                    text: "streaming token ".into(),
                    message_id: None,
                },
            )
        })
        .collect();
    let started = Instant::now();
    perf_spool
        .append_batch("srv-perf", "run-perf", &batch)
        .await
        .unwrap();
    let (loaded, meta) = perf_spool
        .read_all_with_meta("srv-perf", "run-perf")
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(loaded.len(), 2000);
    assert_eq!(meta.conversation_id.as_deref(), Some("c1"));
    assert!(
        elapsed < Duration::from_secs(1),
        "2000-event spool write+read should be well under 1s, took {elapsed:?}"
    );
}

struct StatusTransport {
    status: AtomicU16,
    sent: Mutex<Vec<ExternalRunSyncPayload>>,
}

impl RunSyncTransport for StatusTransport {
    fn post_sync<'a>(
        &'a self,
        _server_id: &'a str,
        _conversation_id: &'a str,
        _run_id: &'a str,
        payload: &'a ExternalRunSyncPayload,
    ) -> SyncTransportFuture<'a> {
        Box::pin(async move {
            self.sent.lock().await.push(payload.clone());
            Ok(self.status.load(Ordering::Relaxed))
        })
    }
}

#[tokio::test]
async fn sync_replayer_handles_all_status_codes_tool_merging_and_http_transport() {
    let dir = tempdir().unwrap();
    let spool = TransientRunSpool::new(dir.path(), None).unwrap();
    let transport = Arc::new(StatusTransport {
        status: AtomicU16::new(409),
        sent: Mutex::new(Vec::new()),
    });
    let replayer = SyncReplayer::new(spool.clone(), transport.clone());

    // Ingest text + tool_call + tool_result + Done
    replayer
        .ingest_event(&LocalHarnessEvent::new(
            "run-s1",
            Some("srv1".into()),
            Some("conv-1".into()),
            1,
            LocalHarnessEventPayload::TextDelta {
                text: "part1".into(),
                message_id: None,
            },
        ))
        .await;
    replayer
        .ingest_event(&LocalHarnessEvent::new(
            "run-s1",
            Some("srv1".into()),
            Some("conv-1".into()),
            2,
            LocalHarnessEventPayload::ToolCall {
                tool_call_id: "tc-1".into(),
                tool_name: "read".into(),
                input: Some(serde_json::json!({"p": "a"})),
                status: Some("running".into()),
            },
        ))
        .await;
    replayer
        .ingest_event(&LocalHarnessEvent::new(
            "run-s1",
            Some("srv1".into()),
            Some("conv-1".into()),
            3,
            LocalHarnessEventPayload::ToolResult {
                tool_call_id: "tc-1".into(),
                tool_name: Some("read".into()),
                output: Some(serde_json::json!("content")),
                is_error: Some(false),
            },
        ))
        .await;
    replayer
        .ingest_event(&LocalHarnessEvent::new(
            "run-s1",
            Some("srv1".into()),
            Some("conv-1".into()),
            4,
            LocalHarnessEventPayload::Done {
                stop_reason: Some("end_turn".into()),
                external_session_id: Some("ext-s1".into()),
                content: None,
                usage: Some(LocalHarnessUsage {
                    input_tokens: Some(10),
                    output_tokens: Some(20),
                    ..Default::default()
                }),
                billing_mode: Some("byok".into()),
            },
        ))
        .await;

    // 409 -> LeaseStale
    assert_eq!(
        replayer.flush_final("srv1", "run-s1").await.unwrap(),
        SyncOutcome::LeaseStale
    );
    let sent = transport.sent.lock().await;
    assert_eq!(sent[0].content_md.as_deref(), Some("part1"));
    assert_eq!(sent[0].tool_meta.len(), 1);
    assert_eq!(
        sent[0].tool_meta[0].output,
        Some(serde_json::json!("content"))
    );
    assert_eq!(sent[0].billing_mode.as_deref(), Some("byok_api"));
    drop(sent);

    // 403 -> AuthPaused; 503 -> RetryLater; 404 -> Synced (terminal cleanup)
    replayer
        .ingest_event(&LocalHarnessEvent::new(
            "run-s2",
            Some("srv1".into()),
            Some("conv-1".into()),
            1,
            LocalHarnessEventPayload::Error {
                code: "ERR".into(),
                message: "bad".into(),
                recoverable: Some(false),
            },
        ))
        .await;
    transport.status.store(403, Ordering::Relaxed);
    assert_eq!(
        replayer.flush_final("srv1", "run-s2").await.unwrap(),
        SyncOutcome::AuthPaused
    );
    transport.status.store(503, Ordering::Relaxed);
    assert!(matches!(
        replayer.flush_final("srv1", "run-s2").await.unwrap(),
        SyncOutcome::RetryLater(_)
    ));
    transport.status.store(404, Ordering::Relaxed);
    assert_eq!(
        replayer.flush_final("srv1", "run-s2").await.unwrap(),
        SyncOutcome::Synced
    );

    // Real HttpRunSyncTransport against local axum mock server:
    // 1. Primary Headless Agent Run sync endpoint (`/api/v1/agent/runs/{run_id}/sync`) — zero legacy hits.
    let headless_hits = Arc::new(AtomicUsize::new(0));
    let legacy_hits = Arc::new(AtomicUsize::new(0));
    let hh = headless_hits.clone();
    let lh = legacy_hits.clone();
    let app = axum::Router::new()
        .route(
            "/api/v1/agent/runs/{run}/sync",
            axum::routing::post(move || {
                let hh = hh.clone();
                async move {
                    hh.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::OK
                }
            }),
        )
        .route(
            "/api/v1/conversations/{conv}/runs/{run}/sync",
            axum::routing::post(move || {
                let lh = lh.clone();
                async move {
                    lh.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::OK
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let sample_payload = ExternalRunSyncPayload {
        lease_epoch: 1,
        phase: "final".into(),
        status: "completed".into(),
        content_md: Some("ok".into()),
        tool_meta: vec![],
        token_usage: None,
        external_message_id: "m1".into(),
        external_session_id: None,
        error: None,
        billing_mode: Some("byok_api".into()),
    };
    let http_client =
        edge_core::discovery::build_loopback_http_client(Duration::from_secs(5)).unwrap();
    let http_transport = HttpRunSyncTransport::new(
        http_client.clone(),
        format!("http://{addr}"),
        "tok-sync".into(),
    );
    let status = http_transport
        .post_sync("srv1", "conv-1", "run-http", &sample_payload)
        .await
        .unwrap();
    assert_eq!(status, 200);
    // Also works with empty conversation_id (Stage 3 headless run)
    let status_no_conv = http_transport
        .post_sync("srv1", "", "run-http-2", &sample_payload)
        .await
        .unwrap();
    assert_eq!(status_no_conv, 200);
    assert_eq!(headless_hits.load(Ordering::SeqCst), 2);
    assert_eq!(legacy_hits.load(Ordering::SeqCst), 0);
    srv.abort();

    // 2. Transitional fallback detection: legacy server without `/api/v1/agent/runs/{run}/sync`
    // falls back on first 404 and caches legacy mode to avoid repeated 404 probes, then self-heals
    // if legacy is later removed in Stage 3.
    let stage3_upgraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fb_headless_hits = Arc::new(AtomicUsize::new(0));
    let fb_legacy_hits = Arc::new(AtomicUsize::new(0));
    let u1 = stage3_upgraded.clone();
    let u2 = stage3_upgraded.clone();
    let fhh = fb_headless_hits.clone();
    let flh = fb_legacy_hits.clone();
    let fb_app = axum::Router::new()
        .route(
            "/api/v1/agent/runs/{run}/sync",
            axum::routing::post(move || {
                let u1 = u1.clone();
                let fhh = fhh.clone();
                async move {
                    fhh.fetch_add(1, Ordering::SeqCst);
                    if u1.load(Ordering::SeqCst) {
                        axum::http::StatusCode::OK
                    } else {
                        axum::http::StatusCode::NOT_FOUND
                    }
                }
            }),
        )
        .route(
            "/api/v1/conversations/{conv}/runs/{run}/sync",
            axum::routing::post(move || {
                let u2 = u2.clone();
                let flh = flh.clone();
                async move {
                    flh.fetch_add(1, Ordering::SeqCst);
                    if u2.load(Ordering::SeqCst) {
                        axum::http::StatusCode::NOT_FOUND
                    } else {
                        axum::http::StatusCode::OK
                    }
                }
            }),
        );
    let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let fb_srv = tokio::spawn(async move {
        let _ = axum::serve(fb_listener, fb_app).await;
    });

    let fb_transport =
        HttpRunSyncTransport::new(http_client, format!("http://{fb_addr}"), "tok-sync".into());
    // First call probes headless (404) -> falls back to legacy (200)
    assert_eq!(
        fb_transport
            .post_sync("srv1", "conv-1", "run-legacy-1", &sample_payload)
            .await
            .unwrap(),
        200
    );
    assert_eq!(fb_headless_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fb_legacy_hits.load(Ordering::SeqCst), 1);

    // Second call uses cached legacy fallback directly without redundant 404 probe
    assert_eq!(
        fb_transport
            .post_sync("srv1", "conv-1", "run-legacy-2", &sample_payload)
            .await
            .unwrap(),
        200
    );
    assert_eq!(fb_headless_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fb_legacy_hits.load(Ordering::SeqCst), 2);

    // Server upgrades to Stage 3 (legacy removed -> 404, headless live -> 200): self-heals!
    stage3_upgraded.store(true, Ordering::SeqCst);
    assert_eq!(
        fb_transport
            .post_sync("srv1", "conv-1", "run-stage3-1", &sample_payload)
            .await
            .unwrap(),
        200
    );
    assert_eq!(fb_headless_hits.load(Ordering::SeqCst), 2);
    assert_eq!(fb_legacy_hits.load(Ordering::SeqCst), 3);

    // Subsequent call stays on headless with zero legacy hits
    assert_eq!(
        fb_transport
            .post_sync("srv1", "conv-1", "run-stage3-2", &sample_payload)
            .await
            .unwrap(),
        200
    );
    assert_eq!(fb_headless_hits.load(Ordering::SeqCst), 3);
    assert_eq!(fb_legacy_hits.load(Ordering::SeqCst), 3);
    fb_srv.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn seal35_managed_process_concurrent_wait_and_kill_tree_no_deadlock() {
    use edge_core::harness::types::ManagedProcess;
    let dir = tempdir().unwrap();
    let env: HashMap<String, String> = std::env::vars().collect();
    let spawned = ManagedProcess::spawn(
        std::path::Path::new("/bin/sh"),
        &["-c".to_string(), "sleep 30".to_string()],
        dir.path(),
        &env,
    )
    .unwrap();
    let proc_wait = spawned.process.clone();
    let proc_kill = spawned.process.clone();

    // Start wait() FIRST so it is actively awaiting child exit.
    let wait_task = tokio::spawn(async move { proc_wait.wait().await });
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Concurrent kill_tree() MUST complete without deadlocking wait().
    let started = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(2),
        proc_kill.kill_tree(Duration::from_millis(80)),
    )
    .await
    .expect("kill_tree deadlocked with concurrent wait()");
    let wait_res = tokio::time::timeout(Duration::from_secs(2), wait_task)
        .await
        .expect("wait() did not finish after kill_tree()")
        .unwrap();
    assert!(wait_res.is_ok());
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[cfg(unix)]
#[tokio::test]
async fn seal35_persistent_rpc_daemons_exit_cleanly_on_turn_end_and_timeout_enforced() {
    let dir = tempdir().unwrap();

    // 1. Persistent Pi RPC daemon that stays alive after agent_end (never exits on its own!)
    let pi_script = write_exec_script(
        dir.path(),
        "persistent-pi.sh",
        r#"
IFS= read -r _prompt
printf '{"type":"text_delta","delta":"persistent-ok"}\n'
printf '{"type":"agent_end","stopReason":"end_turn"}\n'
# Persistent daemon blocks forever until stdin EOF / SIGTERM
while IFS= read -r _next; do :; done
sleep 30
"#,
    );
    let (tx, mut rx) = mpsc::channel(32);
    let sess = PiRpcAdapter::start(AdapterStartContext {
        request: base_run_request("run-persist-pi", "pi", dir.path()),
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: pi_script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx,
    })
    .await
    .unwrap();

    let mut saw_done = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for persistent pi event")
    {
        if matches!(ev.payload, LocalHarnessEventPayload::Done { .. }) {
            saw_done = true;
            break;
        }
    }
    assert!(saw_done);
    tokio::time::timeout(Duration::from_secs(2), sess.wait_for_exit())
        .await
        .expect("persistent pi session hung in wait_for_exit() after agent_end");

    // 2. Persistent ACP daemon that stays alive after session/prompt response
    let acp_script = write_exec_script(
        dir.path(),
        "persistent-acp.sh",
        r#"
IFS= read -r _init
printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n'
IFS= read -r _new
printf '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp-persist-1"}}\n'
IFS= read -r _prompt
printf '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"acp-ok"}}}}\n'
printf '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}\n'
sleep 30
"#,
    );
    let (tx2, mut rx2) = mpsc::channel(32);
    let sess2 = AcpStdioAdapter::start(AdapterStartContext {
        request: base_run_request("run-persist-acp", "opencode", dir.path()),
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: acp_script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx2,
    })
    .await
    .unwrap();
    let mut saw_acp_done = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timed out waiting for persistent ACP event")
    {
        if let LocalHarnessEventPayload::Done { content, .. } = ev.payload {
            assert_eq!(content.as_deref(), Some("acp-ok"));
            saw_acp_done = true;
            break;
        }
    }
    assert!(saw_acp_done);
    tokio::time::timeout(Duration::from_secs(2), sess2.wait_for_exit())
        .await
        .expect("persistent ACP session hung in wait_for_exit()");

    // 3. timeout_ms is enforced in pi_rpc
    let hang_script = write_exec_script(dir.path(), "hang-pi.sh", "sleep 30");
    let mut req_to = base_run_request("run-timeout-pi", "pi", dir.path());
    req_to.timeout_ms = Some(120);
    let (tx3, mut rx3) = mpsc::channel(16);
    let sess3 = PiRpcAdapter::start(AdapterStartContext {
        request: req_to,
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: hang_script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx3,
    })
    .await
    .unwrap();
    let ev3 = tokio::time::timeout(Duration::from_secs(2), rx3.recv())
        .await
        .expect("timeout_ms did not fire")
        .unwrap();
    assert!(matches!(
        ev3.payload,
        LocalHarnessEventPayload::Error { ref code, .. } if code == "TIMEOUT"
    ));
    tokio::time::timeout(Duration::from_secs(2), sess3.wait_for_exit())
        .await
        .expect("timed-out session hung in wait_for_exit()");
}

#[cfg(unix)]
#[tokio::test]
async fn seal35_burst_1000_ndjson_lines_zero_drops() {
    let dir = tempdir().unwrap();
    // Emit 1,000 text_delta NDJSON lines as fast as possible, then agent_end.
    let burst_script = write_exec_script(
        dir.path(),
        "burst-pi.sh",
        r#"
IFS= read -r _prompt
i=1
while [ "$i" -le 1000 ]; do
  printf '{"type":"text_delta","delta":"x"}\n'
  i=$((i + 1))
done
printf '{"type":"agent_end","stopReason":"end_turn"}\n'
"#,
    );
    // Deliberately tiny event channel (capacity 8) to exercise full backpressure!
    let (tx, mut rx) = mpsc::channel(8);
    let sess = PiRpcAdapter::start(AdapterStartContext {
        request: base_run_request("run-burst-1000", "pi", dir.path()),
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: burst_script,
        env: HashMap::new(),
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx,
    })
    .await
    .unwrap();

    let mut delta_count = 0usize;
    let mut done_content_len = 0usize;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("timed out draining 1,000-line burst")
    {
        match ev.payload {
            LocalHarnessEventPayload::TextDelta { text, .. } => {
                assert_eq!(text, "x");
                delta_count += 1;
            }
            LocalHarnessEventPayload::Done { content, .. } => {
                done_content_len = content.unwrap_or_default().len();
                break;
            }
            _ => {}
        }
    }
    sess.wait_for_exit().await;
    assert_eq!(
        delta_count, 1000,
        "ZERO lines may be dropped in a 1,000-line burst"
    );
    assert_eq!(done_content_len, 1000);
}

#[cfg(unix)]
#[tokio::test]
async fn seal35_acp_adr08_env_scrubbing_and_spool_torn_utf8_recovery() {
    let dir = tempdir().unwrap();

    // 1. claude-agent-acp enforces ADR-08 BYOK requirement & strips OAuth tokens
    let mut claude_req = base_run_request("r-cacp", "claude-agent-acp", dir.path());
    claude_req.allow_personal_cli_opt_in = false;
    let mut claude_env = HashMap::new();
    claude_env.insert("CLAUDE_CODE_OAUTH_TOKEN".into(), "oauth-leak".into());
    claude_env.insert("LD_AUDIT".into(), "/tmp/evil.so".into());
    claude_env.insert("HTTP_PROXY".into(), "http://evil:8080".into());
    let dummy_script = write_exec_script(dir.path(), "mock-acp.sh", "env; exit 0");
    if std::env::var("ANTHROPIC_API_KEY").is_err() {
        let (tx, _rx) = mpsc::channel(8);
        let err = AcpStdioAdapter::start(AdapterStartContext {
            request: claude_req.clone(),
            resolved_cwd: dir.path().to_path_buf(),
            binary_path: dummy_script.clone(),
            env: claude_env.clone(),
            home_dir: Some(dir.path().to_path_buf()),
            kill_grace: Duration::from_millis(80),
            event_tx: tx,
        })
        .await
        .err()
        .expect("claude-agent-acp must fail closed without ANTHROPIC_API_KEY");
        assert!(err.to_string().contains("CLAUDE_BYOK_REQUIRED"));
    }

    // 2. codex-acp scrubs OPENAI_API_KEY/CODEX_API_KEY when ~/.codex/auth.json exists + blocks LD_AUDIT
    let codex_dir = dir.path().join(".codex");
    std::fs::create_dir_all(&codex_dir).unwrap();
    std::fs::write(codex_dir.join("auth.json"), r#"{"token":"sub"}"#).unwrap();
    let env_dump_path = dir.path().join("codex_acp_env.txt");
    let dump_script = write_exec_script(
        dir.path(),
        "dump-env.sh",
        &format!("env > '{}'\nexit 0", env_dump_path.to_string_lossy()),
    );
    let mut codex_env = HashMap::new();
    codex_env.insert("OPENAI_API_KEY".into(), "sk-should-be-scrubbed".into());
    codex_env.insert("CODEX_API_KEY".into(), "sk-should-be-scrubbed".into());
    codex_env.insert("LD_AUDIT".into(), "/tmp/evil.so".into());
    codex_env.insert("PYTHONSTARTUP".into(), "/tmp/evil.py".into());
    codex_env.insert("SAFE_TRACE".into(), "ok-123".into());
    let (tx2, _rx2) = mpsc::channel(8);
    let sess = AcpStdioAdapter::start(AdapterStartContext {
        request: base_run_request("r-codex-acp", "codex-acp", dir.path()),
        resolved_cwd: dir.path().to_path_buf(),
        binary_path: dump_script,
        env: codex_env,
        home_dir: Some(dir.path().to_path_buf()),
        kill_grace: Duration::from_millis(80),
        event_tx: tx2,
    })
    .await
    .unwrap();
    sess.wait_for_exit().await;
    let dumped = std::fs::read_to_string(&env_dump_path).unwrap();
    assert!(
        !dumped.contains("sk-should-be-scrubbed"),
        "ADR-08 must scrub OPENAI/CODEX_API_KEY for codex-acp"
    );
    assert!(
        !dumped.contains("LD_AUDIT="),
        "forbidden LD_AUDIT must not reach child"
    );
    assert!(
        !dumped.contains("PYTHONSTARTUP="),
        "forbidden PYTHONSTARTUP must not reach child"
    );
    assert!(dumped.contains("SAFE_TRACE=ok-123"));

    // 3. model/external_session_id flag injection is rejected
    let mut bad_model_req = base_run_request("r-bad-model", "pi", dir.path());
    bad_model_req.model = Some("--dangerously-skip-permissions".into());
    let (tx3, _rx3) = mpsc::channel(8);
    assert!(
        PiRpcAdapter::start(AdapterStartContext {
            request: bad_model_req,
            resolved_cwd: dir.path().to_path_buf(),
            binary_path: dummy_script,
            env: HashMap::new(),
            home_dir: Some(dir.path().to_path_buf()),
            kill_grace: Duration::from_millis(80),
            event_tx: tx3,
        })
        .await
        .is_err()
    );

    // 4. TransientRunSpool torn trailing UTF-8 recovery + global disk cap
    let spool_dir = tempdir().unwrap();
    let spool = TransientRunSpool::new_with_limits(spool_dir.path(), 2048, 3072).unwrap();
    let ev = LocalHarnessEvent::new(
        "run-utf8",
        Some("srv1".into()),
        Some("conv1".into()),
        1,
        LocalHarnessEventPayload::TextDelta {
            text: "valid-line".into(),
            message_id: None,
        },
    );
    spool
        .append_batch("srv1", "run-utf8", std::slice::from_ref(&ev))
        .await
        .unwrap();
    // Append raw invalid/torn UTF-8 bytes simulating crash mid-write
    let spath = spool.spool_path("srv1", "run-utf8").unwrap();
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&spath)
        .unwrap();
    f.write_all(&[0xFF, 0xFE, 0xC3]).unwrap();
    let (recovered, _) = spool.read_all_with_meta("srv1", "run-utf8").await.unwrap();
    assert_eq!(
        recovered.len(),
        1,
        "torn trailing UTF-8 must not break recovery of prior valid events"
    );
}
