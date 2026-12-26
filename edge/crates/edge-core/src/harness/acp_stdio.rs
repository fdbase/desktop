//! Pure-Rust ACP (Agent Client Protocol) JSON-RPC 2.0 over stdio adapter supporting
//! `agy`, `omp`, `opencode`, `goose`, `dsh`, `cline`, `gemini`, `qwen`, `codex-acp`,
//! and `claude-agent-acp`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::discovery::{apply_sanitized_extra_env, build_sanitized_env};
use crate::error::{EdgeError, EdgeResult};
use crate::harness::claude_byok::build_claude_byok_env;
use crate::harness::codex_app_server::build_codex_child_env_async;
use crate::harness::types::{
    AdapterStartContext, LocalHarnessBillingMode, LocalHarnessEvent, LocalHarnessEventPayload,
    LocalHarnessMcpServerConfig, LocalHarnessProtocol, LocalHarnessSession,
    MAX_ACCUMULATED_OUTPUT_BYTES, ManagedProcess, POST_EOF_EXIT_WAIT, PermissionDecision,
    PermissionOption, RunLifecycleState, RunRaceStateMachine, append_bounded_text,
    read_ndjson_lines_to_channel, sanitize_cli_option_value, sanitize_extra_args,
    spawn_stderr_collector, spawn_stdin_json_writer_with_shutdown,
};

#[derive(Debug, Clone, Copy)]
pub struct AcpEngineSpec {
    pub engine: &'static str,
    pub binary: &'static str,
    pub args: &'static [&'static str],
}

pub const ACP_ENGINE_SPECS: &[AcpEngineSpec] = &[
    AcpEngineSpec {
        engine: "agy",
        binary: "agy",
        args: &["acp"],
    },
    AcpEngineSpec {
        engine: "omp",
        binary: "omp",
        args: &["acp"],
    },
    AcpEngineSpec {
        engine: "opencode",
        binary: "opencode",
        args: &["acp"],
    },
    AcpEngineSpec {
        engine: "goose",
        binary: "goose",
        args: &["acp"],
    },
    AcpEngineSpec {
        engine: "dsh",
        binary: "dsh",
        args: &["--profile", "acp"],
    },
    AcpEngineSpec {
        engine: "cline",
        binary: "cline",
        args: &["--acp"],
    },
    AcpEngineSpec {
        engine: "gemini",
        binary: "gemini",
        args: &["--acp"],
    },
    AcpEngineSpec {
        engine: "qwen",
        binary: "qwen",
        args: &["--acp"],
    },
    AcpEngineSpec {
        engine: "codex-acp",
        binary: "codex-acp",
        args: &[],
    },
    AcpEngineSpec {
        engine: "claude-agent-acp",
        binary: "claude-agent-acp",
        args: &[],
    },
];

pub fn get_acp_engine_spec(engine: &str) -> Option<&'static AcpEngineSpec> {
    ACP_ENGINE_SPECS.iter().find(|s| s.engine == engine)
}

fn format_acp_mcp_servers(servers: &[LocalHarnessMcpServerConfig]) -> Vec<serde_json::Value> {
    servers
        .iter()
        .map(|srv| {
            let is_remote = matches!(srv.server_type.as_deref(), Some("http" | "sse"))
                || (srv.command.is_none() && srv.url.is_some());
            if is_remote {
                let headers: Vec<serde_json::Value> = srv
                    .headers
                    .iter()
                    .map(|(k, v)| serde_json::json!({ "name": k, "value": v }))
                    .collect();
                serde_json::json!({
                    "type": if srv.server_type.as_deref() == Some("sse") { "sse" } else { "http" },
                    "name": srv.name,
                    "url": srv.url.as_deref().unwrap_or(""),
                    "headers": headers,
                })
            } else {
                let env: Vec<serde_json::Value> = srv
                    .env
                    .iter()
                    .map(|(k, v)| serde_json::json!({ "name": k, "value": v }))
                    .collect();
                serde_json::json!({
                    "name": srv.name,
                    "command": srv.command.as_deref().unwrap_or(""),
                    "args": srv.args,
                    "env": env,
                })
            }
        })
        .collect()
}

pub struct AcpStdioAdapter;

impl AcpStdioAdapter {
    pub const PROTOCOL: LocalHarnessProtocol = LocalHarnessProtocol::AcpStdio;

    pub async fn start(ctx: AdapterStartContext) -> EdgeResult<LocalHarnessSession> {
        let spec = get_acp_engine_spec(&ctx.request.engine).ok_or_else(|| EdgeError::Harness {
            code: "UNSUPPORTED_ENGINE",
            message: format!(
                "engine '{}' is not registered for ACP stdio adapter",
                ctx.request.engine
            ),
        })?;

        let mut args: Vec<String> = spec.args.iter().map(|s| (*s).to_string()).collect();
        args.extend(sanitize_extra_args(&ctx.request.args)?);
        let initial_ext_sid = match ctx.request.external_session_id {
            Some(ref sid) => Some(sanitize_cli_option_value("external_session_id", sid)?),
            None => None,
        };

        // Enforce ADR-08 env scrubbing for codex-acp and claude-agent-acp, and block dangerous
        // env keys across ALL ACP engines.
        let (env, effective_billing) = match spec.engine {
            "codex-acp" => {
                build_codex_child_env_async(
                    &ctx.env,
                    ctx.home_dir.as_deref(),
                    ctx.request
                        .billing_mode
                        .unwrap_or(LocalHarnessBillingMode::Auto),
                )
                .await
            }
            "claude-agent-acp" => {
                build_claude_byok_env(&ctx.env, ctx.request.allow_personal_cli_opt_in)?
            }
            _ => {
                let mut e = build_sanitized_env(&[]);
                apply_sanitized_extra_env(&mut e, &ctx.env, &[]);
                (e, "byos_local")
            }
        };

        let state_machine = Arc::new(Mutex::new(RunRaceStateMachine::new()));
        state_machine.lock().await.mark_starting()?;

        let sandbox = ctx.sandbox_config();
        let spawned = ManagedProcess::spawn_async_sandboxed(
            &ctx.binary_path,
            &args,
            &ctx.resolved_cwd,
            &env,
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
        let session_id_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(initial_ext_sid));
        let queued_follow_ups: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let (steer_tx, mut steer_rx) = mpsc::channel::<(String, String)>(16);
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<String>(4);

        {
            let sm = state_machine.clone();
            let q = queued_follow_ups.clone();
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
                    if let Ok(true) = sm.lock().await.prepare_steer(prompt.clone(), mode) {
                        q.lock().await.push(prompt);
                    }
                }
            });
        }

        {
            let sm = state_machine.clone();
            let stdin = stdin_tx.clone();
            let sid_slot = session_id_slot.clone();
            let q = queued_follow_ups.clone();
            let done = done_token.clone();
            tokio::spawn(async move {
                let maybe_reason = tokio::select! {
                    _ = done.cancelled() => None,
                    r = cancel_rx.recv() => r,
                };
                if let Some(reason) = maybe_reason {
                    let first = sm.lock().await.begin_cancel(&reason);
                    q.lock().await.clear();
                    if first && let Some(sid) = sid_slot.lock().await.clone() {
                        let _ = stdin
                            .send(serde_json::json!({
                                "jsonrpc": "2.0",
                                "method": "session/cancel",
                                "params": { "sessionId": sid }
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
        let mcp_servers = format_acp_mcp_servers(&ctx.request.mcp_servers);
        let initial_prompt = ctx.request.prompt.clone();
        let timeout_ms = ctx.request.timeout_ms;
        let prompt_timeout = Duration::from_millis(timeout_ms.unwrap_or(300_000).max(50));

        // Workflow task: initialize -> session/new -> session/prompt loop
        let pending_wf = pending_rpc.clone();
        let stdin_wf = stdin_tx.clone();
        let seq_wf = rpc_seq.clone();
        let sm_wf = state_machine.clone();
        let sid_wf = session_id_slot.clone();
        let q_wf = queued_follow_ups.clone();
        let run_id_wf = run_id.clone();
        let proc_wf = spawned.process.clone();
        let kill_grace = ctx.kill_grace;
        let (wf_done_tx, mut wf_done_rx) = oneshot::channel::<EdgeResult<()>>();

        let send_rpc = move |method: String, params: serde_json::Value, timeout: Duration| {
            let pending = pending_wf.clone();
            let stdin = stdin_wf.clone();
            let seq = seq_wf.clone();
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
                        message: format!("failed writing ACP RPC '{method}'"),
                    });
                }
                match tokio::time::timeout(timeout, rx).await {
                    Ok(Ok(res)) => res,
                    Ok(Err(_)) => {
                        pending.lock().await.remove(&id);
                        Err(EdgeError::Harness {
                            code: "PROTOCOL_ERROR",
                            message: format!("ACP RPC '{method}' channel dropped"),
                        })
                    }
                    Err(_) => {
                        pending.lock().await.remove(&id);
                        Err(EdgeError::Harness {
                            code: "PROTOCOL_ERROR",
                            message: format!("ACP RPC '{method}' timed out"),
                        })
                    }
                }
            }
        };

        let workflow_task = tokio::spawn(async move {
            let res = async {
                let _ = send_rpc(
                    "initialize".into(),
                    serde_json::json!({
                        "protocolVersion": 1,
                        "clientCapabilities": {
                            "fs": { "readTextFile": false, "writeTextFile": false },
                            "terminal": false,
                        },
                        "clientInfo": { "name": "fdbase-edge", "version": env!("CARGO_PKG_VERSION") },
                    }),
                    Duration::from_secs(15),
                )
                .await?;

                let session_res = send_rpc(
                    "session/new".into(),
                    serde_json::json!({
                        "cwd": resolved_cwd,
                        "mcpServers": mcp_servers,
                    }),
                    Duration::from_secs(15),
                )
                .await?;
                let sid = session_res
                    .get("sessionId")
                    .or_else(|| session_res.get("session_id"))
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("acp-{run_id_wf}"));
                *sid_wf.lock().await = Some(sid.clone());
                sm_wf.lock().await.mark_running();

                let mut next_prompt = Some(initial_prompt);
                while let Some(cur) = next_prompt {
                    if sm_wf.lock().await.is_cancelling_or_terminal() {
                        break;
                    }
                    let _ = send_rpc(
                        "session/prompt".into(),
                        serde_json::json!({
                            "sessionId": sid,
                            "prompt": [{ "type": "text", "text": cur }],
                        }),
                        prompt_timeout,
                    )
                    .await?;
                    let drained = sm_wf.lock().await.drain_queued_steers();
                    let mut q = q_wf.lock().await;
                    for d in drained {
                        q.push(d.prompt);
                    }
                    next_prompt = if q.is_empty() { None } else { Some(q.remove(0)) };
                }
                Ok::<(), EdgeError>(())
            }
            .await;

            if res.is_err() && !sm_wf.lock().await.is_cancelling_or_terminal() {
                proc_wf.kill_tree(kill_grace).await;
            }
            let _ = wf_done_tx.send(res);
        });

        let sm_loop = state_machine.clone();
        let proc_loop = spawned.process.clone();
        let event_tx = ctx.event_tx.clone();
        let pending_reader = pending_rpc.clone();
        let stdin_reader = stdin_tx.clone();
        let sid_reader = session_id_slot.clone();
        let seq_reader = rpc_seq.clone();
        let done_for_loop = done_token;

        let exit_handle = tokio::spawn(async move {
            let mut accumulated_text = String::new();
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
                    biased;
                    line = line_rx.recv() => line,
                    wf_res = &mut wf_done_rx => {
                        let sid = sid_reader.lock().await.clone();
                        let maybe_ev = match wf_res {
                            Ok(Ok(())) => {
                                let mut sm = sm_loop.lock().await;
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
                                            external_session_id: sid,
                                            content: None,
                                            usage: None,
                                            billing_mode: Some(effective_billing.to_string()),
                                        },
                                    ))
                                } else if sm.mark_completed() {
                                    let seq = sm.next_seq();
                                    Some(LocalHarnessEvent::new(
                                        run_id.clone(),
                                        server_id.clone(),
                                        conversation_id.clone(),
                                        seq,
                                        LocalHarnessEventPayload::Done {
                                            stop_reason: Some("end_turn".into()),
                                            external_session_id: sid,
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
                            }
                            Ok(Err(err)) => {
                                let mut sm = sm_loop.lock().await;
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
                                            external_session_id: sid,
                                            content: None,
                                            usage: None,
                                            billing_mode: Some(effective_billing.to_string()),
                                        },
                                    ))
                                } else if sm.mark_failed() {
                                    let seq = sm.next_seq();
                                    Some(LocalHarnessEvent::new(
                                        run_id.clone(),
                                        server_id.clone(),
                                        conversation_id.clone(),
                                        seq,
                                        LocalHarnessEventPayload::Error {
                                            code: "ACP_WORKFLOW_ERROR".into(),
                                            message: err.to_string(),
                                            recoverable: Some(false),
                                        },
                                    ))
                                } else {
                                    None
                                }
                            }
                            Err(_) => None,
                        };
                        if let Some(ev) = maybe_ev {
                            let _ = event_tx.send(ev).await;
                        }
                        broke_on_turn_end = true;
                        break;
                    }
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
                                        message: format!("ACP harness run timed out after {ms}ms"),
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

                if method.is_none() {
                    if let Some(id_num) = id_val.and_then(|v| v.as_u64())
                        && let Some(tx) = pending_reader.lock().await.remove(&id_num)
                    {
                        if let Some(err) = obj.get("error") {
                            let msg = err
                                .get("message")
                                .and_then(|v| v.as_str())
                                .unwrap_or("ACP RPC error")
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

                if method == "session/update" {
                    let update = params
                        .get("update")
                        .and_then(|v| v.as_object())
                        .unwrap_or(&params);
                    let utype = update
                        .get("sessionUpdate")
                        .or_else(|| update.get("type"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    match utype {
                        "agent_message_chunk" => {
                            if let Some(text) = update
                                .get("content")
                                .and_then(|c| c.get("text"))
                                .or_else(|| update.get("text"))
                                .and_then(|v| v.as_str())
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
                        }
                        "agent_thought_chunk" => {
                            if let Some(text) = update
                                .get("content")
                                .and_then(|c| c.get("text"))
                                .or_else(|| update.get("text"))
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
                                            text: text.to_string(),
                                            message_id: None,
                                        },
                                    ))
                                    .await;
                            }
                        }
                        "tool_call" => {
                            let tool_call_id = update
                                .get("toolCallId")
                                .and_then(|v| v.as_str())
                                .map(ToString::to_string)
                                .unwrap_or_else(|| {
                                    format!(
                                        "acp-tool-{}",
                                        seq_reader.fetch_add(1, Ordering::Relaxed)
                                    )
                                });
                            let tool_name = update
                                .get("title")
                                .or_else(|| update.get("name"))
                                .or_else(|| update.get("kind"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("tool")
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
                                        input: update
                                            .get("rawInput")
                                            .or_else(|| update.get("input"))
                                            .cloned(),
                                        status: Some("running".to_string()),
                                    },
                                ))
                                .await;
                        }
                        "tool_call_update" => {
                            let status = update.get("status").and_then(|v| v.as_str());
                            let tool_call_id = update
                                .get("toolCallId")
                                .and_then(|v| v.as_str())
                                .unwrap_or("acp-tool")
                                .to_string();
                            let tool_name = update
                                .get("title")
                                .or_else(|| update.get("name"))
                                .and_then(|v| v.as_str())
                                .map(ToString::to_string);
                            if matches!(status, Some("completed" | "failed" | "error")) {
                                let seq = sm_loop.lock().await.next_seq();
                                let _ = event_tx
                                    .send(LocalHarnessEvent::new(
                                        run_id.clone(),
                                        server_id.clone(),
                                        conversation_id.clone(),
                                        seq,
                                        LocalHarnessEventPayload::ToolResult {
                                            tool_call_id,
                                            tool_name,
                                            output: update
                                                .get("rawOutput")
                                                .or_else(|| update.get("content"))
                                                .or_else(|| update.get("output"))
                                                .cloned(),
                                            is_error: Some(matches!(
                                                status,
                                                Some("failed" | "error")
                                            )),
                                        },
                                    ))
                                    .await;
                            }
                        }
                        _ => {}
                    }
                } else if method == "session/request_permission"
                    && let Some(rpc_id) = id_val
                {
                    let req_id_str = rpc_id
                        .as_str()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| rpc_id.to_string());
                    let tool_call = params.get("toolCall").and_then(|v| v.as_object());
                    let tool_name = tool_call
                        .and_then(|t| t.get("title").or_else(|| t.get("kind")))
                        .or_else(|| params.get("toolName"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("tool_permission")
                        .to_string();
                    let options: Vec<PermissionOption> = params
                        .get("options")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|o| {
                                    let opt_id = o
                                        .get("optionId")
                                        .or_else(|| o.get("id"))
                                        .and_then(|v| v.as_str())?;
                                    let label = o
                                        .get("name")
                                        .or_else(|| o.get("label"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or(opt_id);
                                    Some(PermissionOption {
                                        option_id: opt_id.to_string(),
                                        label: label.to_string(),
                                        kind: o
                                            .get("kind")
                                            .and_then(|v| v.as_str())
                                            .map(ToString::to_string),
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();

                    let reply_id = rpc_id.clone();
                    let reply_tx = stdin_reader.clone();
                    let opts_clone = options.clone();
                    let maybe_ev = {
                        let mut sm = sm_loop.lock().await;
                        let registered = sm.register_permission(
                            req_id_str.clone(),
                            Box::new(move |dec: PermissionDecision| {
                                let outcome = if dec.behavior == "allow" {
                                    let selected = dec
                                        .option_id
                                        .or_else(|| {
                                            opts_clone
                                                .iter()
                                                .find(|o| {
                                                    o.kind
                                                        .as_deref()
                                                        .is_some_and(|k| k.starts_with("allow"))
                                                })
                                                .map(|o| o.option_id.clone())
                                        })
                                        .unwrap_or_else(|| "allow_once".to_string());
                                    serde_json::json!({ "outcome": "selected", "optionId": selected })
                                } else {
                                    serde_json::json!({ "outcome": "cancelled" })
                                };
                                let payload = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": reply_id,
                                    "result": { "outcome": outcome },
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
                                    description: None,
                                    input: params.get("toolCall").cloned(),
                                    options,
                                    raw_kind: Some("session/request_permission".into()),
                                },
                            ))
                        } else {
                            None
                        }
                    };
                    if let Some(ev) = maybe_ev {
                        let _ = event_tx.send(ev).await;
                    }
                } else if let Some(rpc_id) = id_val {
                    let _ = stdin_reader
                        .send(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": { "code": -32601, "message": format!("Unsupported ACP method: {method}") }
                        }))
                        .await;
                }
            }

            done_for_loop.cancel();
            drop(stdin_reader);
            drop(line_rx);
            workflow_task.abort();
            let _ = workflow_task.await;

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
            let sid = sid_reader.lock().await.clone();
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
                                external_session_id: sid,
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
                                stop_reason: Some("end_turn".into()),
                                external_session_id: sid,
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
                                    "ACP process",
                                    &status,
                                    &detail,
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
