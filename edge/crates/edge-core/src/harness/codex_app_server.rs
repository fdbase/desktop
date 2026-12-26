//! Adapter for OpenAI Codex CLI (`codex app-server --listen stdio://`)
//! speaking bidirectional JSON-RPC 2.0 with ADR-08 subscription quota protection
//! (scrubs `OPENAI_API_KEY`/`CODEX_API_KEY` when `~/.codex/auth.json` exists and
//! billing mode is not explicitly `byok_api`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::discovery::{apply_sanitized_extra_env, build_sanitized_env};
use crate::error::{EdgeError, EdgeResult};
use crate::harness::types::{
    AdapterStartContext, LocalHarnessBillingMode, LocalHarnessEvent, LocalHarnessEventPayload,
    LocalHarnessProtocol, LocalHarnessSession, MAX_ACCUMULATED_OUTPUT_BYTES, ManagedProcess,
    POST_EOF_EXIT_WAIT, PermissionDecision, PermissionOption, RunLifecycleState,
    RunRaceStateMachine, append_bounded_text, read_ndjson_lines_to_channel,
    sanitize_cli_option_value, sanitize_extra_args, spawn_stderr_collector,
    spawn_stdin_json_writer_with_shutdown,
};

/// Non-secret existence check for `~/.codex/auth.json` (NEVER reads file contents).
pub fn has_codex_subscription_auth_marker(home_dir: Option<&Path>) -> bool {
    let Some(home) = home_dir else { return false };
    std::fs::metadata(home.join(".codex").join("auth.json"))
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

/// Builds sanitized child env for Codex CLI per ADR-08.
pub fn build_codex_child_env(
    extra_env: &HashMap<String, String>,
    home_dir: Option<&Path>,
    billing_mode: LocalHarnessBillingMode,
) -> (HashMap<String, String>, &'static str) {
    let use_subscription = has_codex_subscription_auth_marker(home_dir)
        && billing_mode != LocalHarnessBillingMode::ByokApi;
    let scrub: &[&str] = if use_subscription {
        &["OPENAI_API_KEY", "CODEX_API_KEY"]
    } else {
        &[]
    };
    let mut env = build_sanitized_env(scrub);
    apply_sanitized_extra_env(&mut env, extra_env, scrub);
    (
        env,
        if use_subscription {
            "byos_local"
        } else {
            "byok_api"
        },
    )
}

/// Async non-blocking check for `~/.codex/auth.json` (NEVER reads file contents).
pub async fn has_codex_subscription_auth_marker_async(home_dir: Option<&Path>) -> bool {
    let Some(home) = home_dir else { return false };
    tokio::fs::metadata(home.join(".codex").join("auth.json"))
        .await
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

/// Async variant of `build_codex_child_env` avoiding blocking `std::fs::metadata` on Tokio workers.
pub async fn build_codex_child_env_async(
    extra_env: &HashMap<String, String>,
    home_dir: Option<&Path>,
    billing_mode: LocalHarnessBillingMode,
) -> (HashMap<String, String>, &'static str) {
    let use_subscription = has_codex_subscription_auth_marker_async(home_dir).await
        && billing_mode != LocalHarnessBillingMode::ByokApi;
    let scrub: &[&str] = if use_subscription {
        &["OPENAI_API_KEY", "CODEX_API_KEY"]
    } else {
        &[]
    };
    let mut env = build_sanitized_env(scrub);
    apply_sanitized_extra_env(&mut env, extra_env, scrub);
    (
        env,
        if use_subscription {
            "byos_local"
        } else {
            "byok_api"
        },
    )
}

pub struct CodexAppServerAdapter;

impl CodexAppServerAdapter {
    pub const PROTOCOL: LocalHarnessProtocol = LocalHarnessProtocol::CodexAppServer;

    pub async fn start(ctx: AdapterStartContext) -> EdgeResult<LocalHarnessSession> {
        let (child_env, effective_billing) = build_codex_child_env_async(
            &ctx.env,
            ctx.home_dir.as_deref(),
            ctx.request
                .billing_mode
                .unwrap_or(LocalHarnessBillingMode::Auto),
        )
        .await;

        let model = match ctx.request.model {
            Some(ref m) => Some(sanitize_cli_option_value("model", m)?),
            None => None,
        };
        let initial_ext_sid = match ctx.request.external_session_id {
            Some(ref sid) => Some(sanitize_cli_option_value("external_session_id", sid)?),
            None => None,
        };

        let mut args = vec![
            "app-server".to_string(),
            "--listen".to_string(),
            "stdio://".to_string(),
        ];
        args.extend(sanitize_extra_args(&ctx.request.args)?);

        let state_machine = Arc::new(Mutex::new(RunRaceStateMachine::new()));
        state_machine.lock().await.mark_starting()?;

        let sandbox = ctx.sandbox_config();
        let spawned = ManagedProcess::spawn_async_sandboxed(
            &ctx.binary_path,
            &args,
            &ctx.resolved_cwd,
            &child_env,
            &sandbox,
        )
        .await?;
        let pid = spawned.process.pid();
        let done_token = CancellationToken::new();
        let stdin_tx = spawn_stdin_json_writer_with_shutdown(spawned.stdin, done_token.clone());
        let stderr_buf = spawn_stderr_collector(spawned.stderr);

        let rpc_seq = Arc::new(AtomicU64::new(0));
        let pending_rpc: Arc<Mutex<HashMap<u64, oneshot::Sender<EdgeResult<serde_json::Value>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let thread_id_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(initial_ext_sid));
        let turn_id_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let (steer_tx, mut steer_rx) = mpsc::channel::<(String, String)>(16);
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<String>(4);

        // Steer task
        {
            let sm = state_machine.clone();
            let stdin = stdin_tx.clone();
            let seq = rpc_seq.clone();
            let tid = thread_id_slot.clone();
            let turn = turn_id_slot.clone();
            let done = done_token.clone();
            tokio::spawn(async move {
                loop {
                    let maybe_item = tokio::select! {
                        _ = done.cancelled() => None,
                        item = steer_rx.recv() => item,
                    };
                    let Some((prompt, mode)) = maybe_item else {
                        break;
                    };
                    let dispatch_now = sm
                        .lock()
                        .await
                        .prepare_steer(prompt.clone(), mode)
                        .unwrap_or(false);
                    if dispatch_now
                        && let (Some(t), Some(tu)) =
                            (tid.lock().await.clone(), turn.lock().await.clone())
                    {
                        let id = seq.fetch_add(1, Ordering::Relaxed) + 1;
                        let _ = stdin
                            .send(serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "method": "turn/steer",
                                "params": {
                                    "threadId": t,
                                    "turnId": tu,
                                    "expectedTurnId": tu,
                                    "input": [{ "type": "text", "text": prompt }],
                                }
                            }))
                            .await;
                    }
                }
            });
        }

        // Cancel task
        {
            let sm = state_machine.clone();
            let stdin = stdin_tx.clone();
            let seq = rpc_seq.clone();
            let tid = thread_id_slot.clone();
            let turn = turn_id_slot.clone();
            let done = done_token.clone();
            tokio::spawn(async move {
                let maybe_reason = tokio::select! {
                    _ = done.cancelled() => None,
                    r = cancel_rx.recv() => r,
                };
                if let Some(reason) = maybe_reason {
                    let first = sm.lock().await.begin_cancel(&reason);
                    if first
                        && let (Some(t), Some(tu)) =
                            (tid.lock().await.clone(), turn.lock().await.clone())
                    {
                        let id = seq.fetch_add(1, Ordering::Relaxed) + 1;
                        let _ = stdin
                            .send(serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "method": "turn/interrupt",
                                "params": { "threadId": t, "turnId": tu }
                            }))
                            .await;
                    }
                }
            });
        }

        let run_id = ctx.request.run_id.clone();
        let server_id = ctx.request.server_id.clone();
        let conversation_id = ctx.request.conversation_id.clone();
        let resolved_cwd = ctx.resolved_cwd.to_string_lossy().to_string();
        let prompt = ctx.request.prompt.clone();
        let timeout_ms = ctx.request.timeout_ms;

        let sm_loop = state_machine.clone();
        let proc_loop = spawned.process.clone();
        let event_tx = ctx.event_tx.clone();
        let pending_reader = pending_rpc.clone();
        let stdin_reader = stdin_tx.clone();
        let tid_reader = thread_id_slot.clone();
        let turn_reader = turn_id_slot.clone();
        let seq_reader = rpc_seq.clone();

        // Handshake task
        let pending_hs = pending_rpc.clone();
        let stdin_hs = stdin_tx.clone();
        let seq_hs = rpc_seq.clone();
        let sm_hs = state_machine.clone();
        let tid_hs = thread_id_slot.clone();
        let turn_hs = turn_id_slot.clone();
        let run_id_hs = run_id.clone();
        let proc_hs = spawned.process.clone();
        let kill_grace = ctx.kill_grace;

        let send_rpc = move |method: String, params: serde_json::Value| {
            let pending = pending_hs.clone();
            let stdin = stdin_hs.clone();
            let seq = seq_hs.clone();
            async move {
                let id = seq.fetch_add(1, Ordering::Relaxed) + 1;
                let (tx, rx) = oneshot::channel();
                pending.lock().await.insert(id, tx);
                if stdin
                    .send(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": method,
                        "params": params,
                    }))
                    .await
                    .is_err()
                {
                    pending.lock().await.remove(&id);
                    return Err(EdgeError::Harness {
                        code: "PROTOCOL_ERROR",
                        message: format!("failed writing Codex RPC '{method}'"),
                    });
                }
                match tokio::time::timeout(Duration::from_secs(15), rx).await {
                    Ok(Ok(res)) => res,
                    Ok(Err(_)) => {
                        pending.lock().await.remove(&id);
                        Err(EdgeError::Harness {
                            code: "PROTOCOL_ERROR",
                            message: format!("Codex RPC '{method}' channel dropped"),
                        })
                    }
                    Err(_) => {
                        pending.lock().await.remove(&id);
                        Err(EdgeError::Harness {
                            code: "PROTOCOL_ERROR",
                            message: format!("Codex RPC '{method}' timed out"),
                        })
                    }
                }
            }
        };

        let stdin_notif = stdin_tx.clone();
        let handshake_task = tokio::spawn(async move {
            let step = async {
                let _ = send_rpc(
                    "initialize".into(),
                    serde_json::json!({
                        "clientInfo": { "name": "fdbase-edge", "version": env!("CARGO_PKG_VERSION") },
                        "capabilities": { "experimentalApi": true },
                    }),
                )
                .await?;
                let _ = stdin_notif
                    .send(serde_json::json!({ "jsonrpc": "2.0", "method": "initialized" }))
                    .await;

                let existing_tid = tid_hs.lock().await.clone();
                let thread_method = if existing_tid.is_some() {
                    "thread/resume"
                } else {
                    "thread/start"
                };
                let mut tparams = serde_json::json!({ "cwd": resolved_cwd });
                if let Some(ref m) = model {
                    tparams["model"] = serde_json::Value::String(m.clone());
                }
                if let Some(ref et) = existing_tid {
                    tparams["threadId"] = serde_json::Value::String(et.clone());
                }
                let tres = send_rpc(thread_method.into(), tparams).await?;
                let resolved_tid = tres
                    .pointer("/thread/id")
                    .or_else(|| tres.get("threadId"))
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .or(existing_tid)
                    .unwrap_or_else(|| format!("thread-{run_id_hs}"));
                *tid_hs.lock().await = Some(resolved_tid.clone());

                let turn_res = send_rpc(
                    "turn/start".into(),
                    serde_json::json!({
                        "threadId": resolved_tid,
                        "cwd": resolved_cwd,
                        "input": [{ "type": "text", "text": prompt }],
                    }),
                )
                .await?;
                let resolved_turn = turn_res
                    .pointer("/turn/id")
                    .or_else(|| turn_res.get("turnId"))
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("turn-{run_id_hs}"));
                *turn_hs.lock().await = Some(resolved_turn);
                sm_hs.lock().await.mark_running();
                Ok::<(), EdgeError>(())
            }
            .await;

            if step.is_err() && !sm_hs.lock().await.is_cancelling_or_terminal() {
                proc_hs.kill_tree(kill_grace).await;
            }
        });

        let done_for_loop = done_token;
        let exit_handle = tokio::spawn(async move {
            let mut accumulated_text = String::new();
            let mut saw_delta = false;
            let stdout = spawned.stdout;
            let mut broke_on_turn_end = false;

            let (line_tx, mut line_rx) = mpsc::channel::<String>(256);
            let reader_task = tokio::spawn(async move {
                read_ndjson_lines_to_channel(stdout, line_tx).await;
            });

            let timeout_sleep = tokio::time::sleep(
                timeout_ms
                    .map(|ms| Duration::from_millis(ms.max(50)))
                    .unwrap_or_else(|| Duration::from_secs(86_400 * 365)),
            );
            tokio::pin!(timeout_sleep);
            let has_timeout = timeout_ms.is_some();

            loop {
                let maybe_line = tokio::select! {
                    line = line_rx.recv() => line,
                    _ = &mut timeout_sleep, if has_timeout => {
                        let ms = timeout_ms.unwrap_or(0);
                        let maybe_ev = {
                            let mut sm = sm_loop.lock().await;
                            if sm.mark_failed() {
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::Error {
                                        code: "TIMEOUT".into(),
                                        message: format!("codex harness run timed out after {ms}ms"),
                                        recoverable: Some(false),
                                    },
                                ))
                            } else {
                                None
                            }
                        };
                        if let Some(ev) = maybe_ev {
                            let _ = event_tx.send(ev).await;
                        }
                        broke_on_turn_end = true;
                        break;
                    }
                };
                let Some(line) = maybe_line else { break };
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) else {
                    continue;
                };
                let Some(obj) = val.as_object() else { continue };
                let method = obj.get("method").and_then(|v| v.as_str());
                let id_val = obj.get("id").filter(|v| !v.is_null());

                // Response to our outgoing JSON-RPC call
                if method.is_none() {
                    if let Some(id_num) = id_val.and_then(|v| v.as_u64())
                        && let Some(tx) = pending_reader.lock().await.remove(&id_num)
                    {
                        if let Some(err) = obj.get("error") {
                            let msg = err
                                .get("message")
                                .and_then(|v| v.as_str())
                                .unwrap_or("Codex RPC error")
                                .to_string();
                            let _ = tx.send(Err(EdgeError::Harness {
                                code: "PROTOCOL_ERROR",
                                message: msg,
                            }));
                        } else {
                            let _ = tx.send(Ok(obj
                                .get("result")
                                .cloned()
                                .unwrap_or(serde_json::Value::Null)));
                        }
                    }
                    continue;
                }

                let method = method.unwrap_or_default();
                let params = obj
                    .get("params")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();

                // Server-initiated permission approval request
                if let Some(rpc_id) = id_val {
                    if matches!(
                        method,
                        "item/commandExecution/requestApproval"
                            | "item/fileChange/requestApproval"
                            | "execCommandApproval"
                            | "applyPatchApproval"
                    ) {
                        let req_id_str = rpc_id
                            .as_str()
                            .map(ToString::to_string)
                            .unwrap_or_else(|| rpc_id.to_string());
                        let tool_name =
                            if method.contains("fileChange") || method.contains("Patch") {
                                "file_change"
                            } else {
                                "command_execution"
                            }
                            .to_string();
                        let reply_id = rpc_id.clone();
                        let reply_tx = stdin_reader.clone();
                        let maybe_ev = {
                            let mut sm = sm_loop.lock().await;
                            let registered = sm.register_permission(
                                req_id_str.clone(),
                                Box::new(move |dec: PermissionDecision| {
                                    let codex_dec = if dec.behavior == "allow" {
                                        if dec.scope.as_deref() == Some("session") {
                                            "acceptForSession"
                                        } else {
                                            "accept"
                                        }
                                    } else {
                                        "decline"
                                    };
                                    let payload = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": reply_id,
                                        "result": { "decision": codex_dec },
                                    });
                                    tokio::spawn(async move {
                                        let _ = reply_tx.send(payload).await;
                                    });
                                }),
                            );
                            if registered {
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::PermissionRequest {
                                        request_id: req_id_str,
                                        tool_name: tool_name.clone(),
                                        title: Some(tool_name),
                                        description: params
                                            .get("reason")
                                            .and_then(|v| v.as_str())
                                            .map(ToString::to_string),
                                        input: Some(serde_json::Value::Object(params)),
                                        options: vec![
                                            PermissionOption {
                                                option_id: "accept".into(),
                                                label: "Allow once".into(),
                                                kind: Some("allow_once".into()),
                                            },
                                            PermissionOption {
                                                option_id: "acceptForSession".into(),
                                                label: "Allow for session".into(),
                                                kind: Some("allow_always".into()),
                                            },
                                            PermissionOption {
                                                option_id: "decline".into(),
                                                label: "Deny".into(),
                                                kind: Some("reject_once".into()),
                                            },
                                        ],
                                        raw_kind: Some(method.to_string()),
                                    },
                                ))
                            } else {
                                None
                            }
                        };
                        if let Some(ev) = maybe_ev {
                            let _ = event_tx.send(ev).await;
                        }
                    } else {
                        let _ = stdin_reader
                            .send(serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": rpc_id,
                                "error": { "code": -32601, "message": format!("Unsupported method: {method}") }
                            }))
                            .await;
                    }
                    continue;
                }

                // Notifications
                match method {
                    "item/agentMessage/delta" | "agentMessage/delta" => {
                        if let Some(delta) = params
                            .get("delta")
                            .or_else(|| params.get("text"))
                            .and_then(|v| v.as_str())
                        {
                            saw_delta = true;
                            append_bounded_text(
                                &mut accumulated_text,
                                delta,
                                MAX_ACCUMULATED_OUTPUT_BYTES,
                            );
                            let seq = sm_loop.lock().await.next_seq();
                            let _ = event_tx
                                .send(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::TextDelta {
                                        text: delta.to_string(),
                                        message_id: params
                                            .get("itemId")
                                            .and_then(|v| v.as_str())
                                            .map(ToString::to_string),
                                    },
                                ))
                                .await;
                        }
                    }
                    "item/reasoning/textDelta"
                    | "item/reasoning/summaryTextDelta"
                    | "reasoning/delta" => {
                        if let Some(delta) = params
                            .get("delta")
                            .or_else(|| params.get("text"))
                            .and_then(|v| v.as_str())
                        {
                            let seq = sm_loop.lock().await.next_seq();
                            let _ = event_tx
                                .send(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::ThinkingDelta {
                                        text: delta.to_string(),
                                        message_id: None,
                                    },
                                ))
                                .await;
                        }
                    }
                    "item/started" => {
                        if let Some(item) = params.get("item").and_then(|v| v.as_object()) {
                            let item_type = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            if matches!(
                                item_type,
                                "commandExecution" | "fileChange" | "mcpToolCall" | "toolCall"
                            ) {
                                let tool_call_id = item
                                    .get("id")
                                    .and_then(|v| v.as_str())
                                    .map(ToString::to_string)
                                    .unwrap_or_else(|| {
                                        format!(
                                            "codex-item-{}",
                                            seq_reader.fetch_add(1, Ordering::Relaxed)
                                        )
                                    });
                                let tool_name = item
                                    .get("tool")
                                    .or_else(|| item.get("name"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or(item_type)
                                    .to_string();
                                let seq = sm_loop.lock().await.next_seq();
                                let _ = event_tx
                                    .send(LocalHarnessEvent::new(
                                        run_id.clone(),
                                        server_id.clone(),
                                        conversation_id.clone(),
                                        seq,
                                        LocalHarnessEventPayload::ToolCall {
                                            tool_call_id,
                                            tool_name,
                                            input: Some(serde_json::Value::Object(item.clone())),
                                            status: Some("running".to_string()),
                                        },
                                    ))
                                    .await;
                            }
                        }
                    }
                    "item/completed" => {
                        if let Some(item) = params.get("item").and_then(|v| v.as_object()) {
                            let item_type = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            if item_type == "agentMessage" {
                                if !saw_delta
                                    && let Some(text) = item.get("text").and_then(|v| v.as_str())
                                {
                                    append_bounded_text(
                                        &mut accumulated_text,
                                        text,
                                        MAX_ACCUMULATED_OUTPUT_BYTES,
                                    );
                                    let seq = sm_loop.lock().await.next_seq();
                                    let _ = event_tx
                                        .send(LocalHarnessEvent::new(
                                            run_id.clone(),
                                            server_id.clone(),
                                            conversation_id.clone(),
                                            seq,
                                            LocalHarnessEventPayload::TextDelta {
                                                text: text.to_string(),
                                                message_id: None,
                                            },
                                        ))
                                        .await;
                                }
                            } else if matches!(
                                item_type,
                                "commandExecution" | "fileChange" | "mcpToolCall" | "toolCall"
                            ) {
                                let tool_call_id = item
                                    .get("id")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("codex-item")
                                    .to_string();
                                let tool_name = item
                                    .get("tool")
                                    .or_else(|| item.get("name"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or(item_type)
                                    .to_string();
                                let exit_code =
                                    item.get("exitCode").and_then(|v| v.as_i64()).unwrap_or(0);
                                let status = item.get("status").and_then(|v| v.as_str());
                                let is_error =
                                    matches!(status, Some("failed" | "declined")) || exit_code != 0;
                                let seq = sm_loop.lock().await.next_seq();
                                let _ = event_tx
                                    .send(LocalHarnessEvent::new(
                                        run_id.clone(),
                                        server_id.clone(),
                                        conversation_id.clone(),
                                        seq,
                                        LocalHarnessEventPayload::ToolResult {
                                            tool_call_id,
                                            tool_name: Some(tool_name),
                                            output: item
                                                .get("aggregatedOutput")
                                                .or_else(|| item.get("result"))
                                                .or_else(|| item.get("output"))
                                                .cloned(),
                                            is_error: Some(is_error),
                                        },
                                    ))
                                    .await;
                            }
                        }
                    }
                    "turn/started" => {
                        if let Some(id) = params
                            .get("turn")
                            .and_then(|t| t.get("id"))
                            .or_else(|| params.get("turnId"))
                            .and_then(|v| v.as_str())
                        {
                            *turn_reader.lock().await = Some(id.to_string());
                        }
                    }
                    "turn/completed" => {
                        let status = params
                            .get("turn")
                            .and_then(|t| t.get("status"))
                            .or_else(|| params.get("status"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("completed");
                        let tid = tid_reader.lock().await.clone();
                        let maybe_ev = {
                            let mut sm = sm_loop.lock().await;
                            if status == "failed" {
                                if sm.mark_failed() {
                                    let seq = sm.next_seq();
                                    Some(LocalHarnessEvent::new(
                                        run_id.clone(),
                                        server_id.clone(),
                                        conversation_id.clone(),
                                        seq,
                                        LocalHarnessEventPayload::Error {
                                            code: "CODEX_TURN_FAILED".into(),
                                            message: "Codex turn failed".into(),
                                            recoverable: Some(false),
                                        },
                                    ))
                                } else {
                                    None
                                }
                            } else if sm.mark_completed() {
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::Done {
                                        stop_reason: Some(status.to_string()),
                                        external_session_id: tid,
                                        content: if accumulated_text.is_empty() {
                                            None
                                        } else {
                                            Some(accumulated_text.clone())
                                        },
                                        usage: None,
                                        billing_mode: Some(effective_billing.to_string()),
                                    },
                                ))
                            } else {
                                None
                            }
                        };
                        if let Some(ev) = maybe_ev {
                            let _ = event_tx.send(ev).await;
                        }
                        broke_on_turn_end = true;
                        break;
                    }
                    "turn/failed" | "error" => {
                        let msg = params
                            .get("error")
                            .and_then(|e| e.get("message"))
                            .or_else(|| params.get("message"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("Codex app-server error")
                            .to_string();
                        let maybe_ev = {
                            let mut sm = sm_loop.lock().await;
                            if sm.mark_failed() {
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::Error {
                                        code: "CODEX_ERROR".into(),
                                        message: msg,
                                        recoverable: Some(false),
                                    },
                                ))
                            } else {
                                None
                            }
                        };
                        if let Some(ev) = maybe_ev {
                            let _ = event_tx.send(ev).await;
                        }
                    }
                    _ => {}
                }
            }

            done_for_loop.cancel();
            drop(stdin_reader);
            drop(line_rx);
            handshake_task.abort();
            let _ = handshake_task.await;

            let status = if broke_on_turn_end {
                proc_loop
                    .wait_or_kill(
                        kill_grace.clamp(Duration::from_millis(50), Duration::from_millis(300)),
                        kill_grace,
                    )
                    .await
            } else {
                proc_loop.wait_or_kill(POST_EOF_EXIT_WAIT, kill_grace).await
            };
            reader_task.abort();
            let _ = reader_task.await;

            let detail = stderr_buf.lock().await.trim().to_string();
            let tid = tid_reader.lock().await.clone();
            let final_ev = {
                let mut sm = sm_loop.lock().await;
                if !sm.is_terminal() {
                    if sm.state() == RunLifecycleState::Cancelling {
                        sm.mark_cancelled();
                        let seq = sm.next_seq();
                        Some(LocalHarnessEvent::new(
                            run_id.clone(),
                            server_id.clone(),
                            conversation_id.clone(),
                            seq,
                            LocalHarnessEventPayload::Done {
                                stop_reason: Some("cancelled".into()),
                                external_session_id: tid,
                                content: None,
                                usage: None,
                                billing_mode: Some(effective_billing.to_string()),
                            },
                        ))
                    } else if status.as_ref().is_ok_and(|s| s.success()) {
                        sm.mark_completed();
                        let seq = sm.next_seq();
                        Some(LocalHarnessEvent::new(
                            run_id.clone(),
                            server_id.clone(),
                            conversation_id.clone(),
                            seq,
                            LocalHarnessEventPayload::Done {
                                stop_reason: Some("completed".into()),
                                external_session_id: tid,
                                content: if accumulated_text.is_empty() {
                                    None
                                } else {
                                    Some(accumulated_text)
                                },
                                usage: None,
                                billing_mode: Some(effective_billing.to_string()),
                            },
                        ))
                    } else {
                        sm.mark_failed();
                        let seq = sm.next_seq();
                        Some(LocalHarnessEvent::new(
                            run_id.clone(),
                            server_id.clone(),
                            conversation_id.clone(),
                            seq,
                            LocalHarnessEventPayload::Error {
                                code: "PROCESS_EXIT".into(),
                                message: crate::harness::types::format_unexpected_exit(
                                    "codex", &status, &detail,
                                ),
                                recoverable: Some(false),
                            },
                        ))
                    }
                } else {
                    None
                }
            };
            if let Some(ev) = final_ev {
                let _ = event_tx.send(ev).await;
            }
        });

        Ok(LocalHarnessSession {
            run_id: ctx.request.run_id,
            engine: ctx.request.engine,
            protocol: Self::PROTOCOL,
            pid,
            state_machine,
            process: spawned.process,
            steer_tx,
            cancel_tx,
            exit_handle: Mutex::new(Some(exit_handle)),
        })
    }
}
