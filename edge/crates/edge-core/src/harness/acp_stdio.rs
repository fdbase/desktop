//! Pure-Rust ACP (Agent Client Protocol) JSON-RPC 2.0 over stdio adapter supporting
//! `agy`, `omp`, `opencode`, `goose`, `dsh`, `cline`, `gemini`, `qwen`, `codex-acp`,
//! and `claude-agent-acp`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc, oneshot};

use crate::discovery::build_sanitized_env;
use crate::error::{EdgeError, EdgeResult};
use crate::harness::types::{
    AdapterStartContext, LocalHarnessEvent, LocalHarnessEventPayload, LocalHarnessMcpServerConfig,
    LocalHarnessProtocol, LocalHarnessSession, ManagedProcess, PermissionDecision,
    PermissionOption, RunLifecycleState, RunRaceStateMachine, read_ndjson_lines,
    sanitize_extra_args, spawn_stderr_collector, spawn_stdin_json_writer,
};

#[derive(Debug, Clone, Copy)]
pub struct AcpEngineSpec {
    pub engine: &'static str,
    pub binary: &'static str,
    pub args: &'static [&'static str],
}

pub const ACP_ENGINE_SPECS: &[AcpEngineSpec] = &[
    AcpEngineSpec { engine: "agy", binary: "agy", args: &["acp"] },
    AcpEngineSpec { engine: "omp", binary: "omp", args: &["acp"] },
    AcpEngineSpec { engine: "opencode", binary: "opencode", args: &["acp"] },
    AcpEngineSpec { engine: "goose", binary: "goose", args: &["acp"] },
    AcpEngineSpec { engine: "dsh", binary: "dsh", args: &["--profile", "acp"] },
    AcpEngineSpec { engine: "cline", binary: "cline", args: &["--acp"] },
    AcpEngineSpec { engine: "gemini", binary: "gemini", args: &["--acp"] },
    AcpEngineSpec { engine: "qwen", binary: "qwen", args: &["--acp"] },
    AcpEngineSpec { engine: "codex-acp", binary: "codex-acp", args: &[] },
    AcpEngineSpec { engine: "claude-agent-acp", binary: "claude-agent-acp", args: &[] },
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

        let mut env = build_sanitized_env(&[]);
        for (k, v) in &ctx.env {
            env.insert(k.clone(), v.clone());
        }

        let state_machine = Arc::new(Mutex::new(RunRaceStateMachine::new()));
        state_machine.lock().await.mark_starting()?;

        let spawned = ManagedProcess::spawn(&ctx.binary_path, &args, &ctx.resolved_cwd, &env)?;
        let pid = spawned.process.pid();
        let stdin_tx = spawn_stdin_json_writer(spawned.stdin);
        let stderr_buf = spawn_stderr_collector(spawned.stderr);

        let rpc_seq = Arc::new(AtomicU64::new(0));
        let pending_rpc: Arc<Mutex<HashMap<u64, oneshot::Sender<EdgeResult<serde_json::Value>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let session_id_slot: Arc<Mutex<Option<String>>> =
            Arc::new(Mutex::new(ctx.request.external_session_id.clone()));
        let queued_follow_ups: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let (steer_tx, mut steer_rx) = mpsc::channel::<(String, String)>(16);
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<String>(4);

        {
            let sm = state_machine.clone();
            let q = queued_follow_ups.clone();
            tokio::spawn(async move {
                while let Some((prompt, mode)) = steer_rx.recv().await {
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
            tokio::spawn(async move {
                if let Some(reason) = cancel_rx.recv().await {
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
        let prompt_timeout = Duration::from_millis(ctx.request.timeout_ms.unwrap_or(300_000));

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

        let send_rpc = move |method: String, params: serde_json::Value, timeout: Duration| {
            let pending = pending_wf.clone();
            let stdin = stdin_wf.clone();
            let seq = seq_wf.clone();
            async move {
                let id = seq.fetch_add(1, Ordering::Relaxed) + 1;
                let (tx, rx) = oneshot::channel();
                pending.lock().await.insert(id, tx);
                stdin
                    .send(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": method,
                        "params": params,
                    }))
                    .await
                    .map_err(|_| EdgeError::Harness {
                        code: "PROTOCOL_ERROR",
                        message: format!("failed writing ACP RPC '{method}'"),
                    })?;
                tokio::time::timeout(timeout, rx)
                    .await
                    .map_err(|_| EdgeError::Harness {
                        code: "PROTOCOL_ERROR",
                        message: format!("ACP RPC '{method}' timed out"),
                    })?
                    .map_err(|_| EdgeError::Harness {
                        code: "PROTOCOL_ERROR",
                        message: format!("ACP RPC '{method}' channel dropped"),
                    })?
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
        });

        let sm_loop = state_machine.clone();
        let proc_loop = spawned.process.clone();
        let event_tx = ctx.event_tx.clone();
        let pending_reader = pending_rpc.clone();
        let stdin_reader = stdin_tx.clone();
        let sid_reader = session_id_slot.clone();
        let seq_reader = rpc_seq.clone();

        let exit_handle = tokio::spawn(async move {
            let mut accumulated_text = String::new();
            let stdout = spawned.stdout;

            let emit = |sm: &mut RunRaceStateMachine,
                        payload: LocalHarnessEventPayload,
                        tx: &mpsc::Sender<LocalHarnessEvent>| {
                let seq = sm.next_seq();
                let _ = tx.try_send(LocalHarnessEvent::new(
                    run_id.clone(),
                    server_id.clone(),
                    conversation_id.clone(),
                    seq,
                    payload,
                ));
            };

            let (line_tx, mut line_rx) = mpsc::channel::<String>(256);
            let reader_task = tokio::spawn(async move {
                read_ndjson_lines(stdout, |line| {
                    let _ = line_tx.try_send(line);
                })
                .await;
            });

            while let Some(line) = line_rx.recv().await {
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
                                accumulated_text.push_str(text);
                                let mut sm = sm_loop.lock().await;
                                emit(
                                    &mut sm,
                                    LocalHarnessEventPayload::TextDelta {
                                        text: text.to_string(),
                                        message_id: None,
                                    },
                                    &event_tx,
                                );
                            }
                        }
                        "agent_thought_chunk" => {
                            if let Some(text) = update
                                .get("content")
                                .and_then(|c| c.get("text"))
                                .or_else(|| update.get("text"))
                                .and_then(|v| v.as_str())
                            {
                                let mut sm = sm_loop.lock().await;
                                emit(
                                    &mut sm,
                                    LocalHarnessEventPayload::ThinkingDelta {
                                        text: text.to_string(),
                                        message_id: None,
                                    },
                                    &event_tx,
                                );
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
                            let mut sm = sm_loop.lock().await;
                            emit(
                                &mut sm,
                                LocalHarnessEventPayload::ToolCall {
                                    tool_call_id,
                                    tool_name,
                                    input: update
                                        .get("rawInput")
                                        .or_else(|| update.get("input"))
                                        .cloned(),
                                    status: Some("running".to_string()),
                                },
                                &event_tx,
                            );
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
                                let mut sm = sm_loop.lock().await;
                                emit(
                                    &mut sm,
                                    LocalHarnessEventPayload::ToolResult {
                                        tool_call_id,
                                        tool_name,
                                        output: update
                                            .get("rawOutput")
                                            .or_else(|| update.get("content"))
                                            .or_else(|| update.get("output"))
                                            .cloned(),
                                        is_error: Some(matches!(status, Some("failed" | "error"))),
                                    },
                                    &event_tx,
                                );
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
                            let _ = reply_tx.try_send(serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": reply_id,
                                "result": { "outcome": outcome },
                            }));
                        }),
                    );
                    if registered {
                        emit(
                            &mut sm,
                            LocalHarnessEventPayload::PermissionRequest {
                                request_id: req_id_str,
                                tool_name: tool_name.clone(),
                                title: Some(tool_name),
                                description: None,
                                input: params.get("toolCall").cloned(),
                                options,
                                raw_kind: Some("session/request_permission".into()),
                            },
                            &event_tx,
                        );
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

            let _ = reader_task.await;
            let _ = workflow_task.await;
            let status = proc_loop.wait().await;
            let mut sm = sm_loop.lock().await;
            if !sm.is_terminal() {
                let sid = sid_reader.lock().await.clone();
                if sm.state() == RunLifecycleState::Cancelling {
                    sm.mark_cancelled();
                    emit(
                        &mut sm,
                        LocalHarnessEventPayload::Done {
                            stop_reason: Some("cancelled".into()),
                            external_session_id: sid,
                            content: None,
                            usage: None,
                            billing_mode: Some("byos_local".into()),
                        },
                        &event_tx,
                    );
                } else if status.as_ref().is_ok_and(|s| s.success()) {
                    sm.mark_completed();
                    emit(
                        &mut sm,
                        LocalHarnessEventPayload::Done {
                            stop_reason: Some("end_turn".into()),
                            external_session_id: sid,
                            content: if accumulated_text.is_empty() {
                                None
                            } else {
                                Some(accumulated_text)
                            },
                            usage: None,
                            billing_mode: Some("byos_local".into()),
                        },
                        &event_tx,
                    );
                } else {
                    sm.mark_failed();
                    let detail = stderr_buf.lock().await.trim().to_string();
                    emit(
                        &mut sm,
                        LocalHarnessEventPayload::Error {
                            code: "PROCESS_EXIT".into(),
                            message: format!("ACP process exited unexpectedly: {detail}"),
                            recoverable: Some(false),
                        },
                        &event_tx,
                    );
                }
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
