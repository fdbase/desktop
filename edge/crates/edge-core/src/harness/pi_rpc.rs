//! Adapter for Pi (`pi --mode rpc`) bidirectional NDJSON over stdio.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::discovery::{apply_sanitized_extra_env, build_sanitized_env};
use crate::error::EdgeResult;
use crate::harness::types::{
    AdapterStartContext, LocalHarnessEvent, LocalHarnessEventPayload, LocalHarnessProtocol,
    LocalHarnessSession, MAX_ACCUMULATED_OUTPUT_BYTES, ManagedProcess, POST_EOF_EXIT_WAIT,
    PermissionDecision, PermissionOption, RunRaceStateMachine, append_bounded_text,
    format_unexpected_exit, read_ndjson_lines_to_channel, sanitize_cli_option_value,
    sanitize_extra_args, spawn_stderr_collector, spawn_stdin_json_writer_with_shutdown,
};

pub struct PiRpcAdapter;

impl PiRpcAdapter {
    pub const PROTOCOL: LocalHarnessProtocol = LocalHarnessProtocol::PiRpc;

    pub async fn start(ctx: AdapterStartContext) -> EdgeResult<LocalHarnessSession> {
        let mut args = vec!["--mode".to_string(), "rpc".to_string()];
        if let Some(ref model) = ctx.request.model {
            args.push("--model".to_string());
            args.push(sanitize_cli_option_value("model", model)?);
        }
        args.extend(sanitize_extra_args(&ctx.request.args)?);

        let mut env = build_sanitized_env(&[]);
        apply_sanitized_extra_env(&mut env, &ctx.env, &[]);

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

        let cmd_seq = Arc::new(AtomicU64::new(0));
        let next_id = {
            let seq = cmd_seq.clone();
            move |prefix: &str| format!("{prefix}-{}", seq.fetch_add(1, Ordering::Relaxed) + 1)
        };

        let (steer_tx, mut steer_rx) = mpsc::channel::<(String, String)>(16);
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<String>(4);

        let sm_for_steer = state_machine.clone();
        let stdin_for_steer = stdin_tx.clone();
        let seq_for_steer = cmd_seq.clone();
        let done_for_steer = done_token.clone();
        tokio::spawn(async move {
            loop {
                let maybe_item = tokio::select! {
                    _ = done_for_steer.cancelled() => None,
                    item = steer_rx.recv() => item,
                };
                let Some((prompt, mode)) = maybe_item else {
                    break;
                };
                let dispatch_now = sm_for_steer
                    .lock()
                    .await
                    .prepare_steer(prompt.clone(), mode.clone())
                    .unwrap_or(false);
                if dispatch_now {
                    let id = format!(
                        "{mode}-{}",
                        seq_for_steer.fetch_add(1, Ordering::Relaxed) + 1
                    );
                    let typ = if mode == "follow_up" {
                        "follow_up"
                    } else {
                        "steer"
                    };
                    let _ = stdin_for_steer
                        .send(serde_json::json!({ "id": id, "type": typ, "message": prompt }))
                        .await;
                }
            }
        });

        let sm_for_cancel = state_machine.clone();
        let stdin_for_cancel = stdin_tx.clone();
        let seq_for_cancel = cmd_seq.clone();
        let done_for_cancel = done_token.clone();
        tokio::spawn(async move {
            let maybe_reason = tokio::select! {
                _ = done_for_cancel.cancelled() => None,
                r = cancel_rx.recv() => r,
            };
            if let Some(reason) = maybe_reason {
                let first = sm_for_cancel.lock().await.begin_cancel(&reason);
                if first {
                    let id = format!(
                        "abort-{}",
                        seq_for_cancel.fetch_add(1, Ordering::Relaxed) + 1
                    );
                    let _ = stdin_for_cancel
                        .send(serde_json::json!({ "id": id, "type": "abort" }))
                        .await;
                }
            }
        });

        // Send initial prompt
        state_machine.lock().await.mark_running();
        let _ = stdin_tx
            .send(serde_json::json!({
                "id": next_id("prompt"),
                "type": "prompt",
                "message": ctx.request.prompt,
            }))
            .await;

        let run_id = ctx.request.run_id.clone();
        let server_id = ctx.request.server_id.clone();
        let conversation_id = ctx.request.conversation_id.clone();
        let initial_session_id = ctx.request.external_session_id.clone();
        let sm_reader = state_machine.clone();
        let proc_reader = spawned.process.clone();
        let event_tx = ctx.event_tx.clone();
        let stdin_for_reader = stdin_tx.clone();
        let seq_for_reader = cmd_seq.clone();
        let timeout_ms = ctx.request.timeout_ms;
        let kill_grace = ctx.kill_grace;
        let done_for_loop = done_token;

        let exit_handle = tokio::spawn(async move {
            let mut accumulated_text = String::new();
            let mut external_session_id = initial_session_id;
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
                        let ev_to_send = {
                            let mut sm = sm_reader.lock().await;
                            if sm.mark_failed() {
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::Error {
                                        code: "TIMEOUT".to_string(),
                                        message: format!("pi harness run timed out after {ms}ms"),
                                        recoverable: Some(false),
                                    },
                                ))
                            } else {
                                None
                            }
                        };
                        if let Some(ev) = ev_to_send {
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
                let Some(msg_type) = obj.get("type").and_then(|v| v.as_str()) else {
                    continue;
                };
                if let Some(sid) = obj
                    .get("sessionId")
                    .or_else(|| obj.get("session_id"))
                    .and_then(|v| v.as_str())
                {
                    external_session_id = Some(sid.to_string());
                }

                match msg_type {
                    "message_update" => {
                        let inner = obj
                            .get("assistantMessageEvent")
                            .or_else(|| obj.get("event"))
                            .and_then(|v| v.as_object());
                        let inner_type = inner.and_then(|m| m.get("type")).and_then(|v| v.as_str());
                        if inner_type == Some("text_delta") {
                            if let Some(delta) = inner
                                .and_then(|m| m.get("delta").or_else(|| m.get("text")))
                                .and_then(|v| v.as_str())
                            {
                                append_bounded_text(
                                    &mut accumulated_text,
                                    delta,
                                    MAX_ACCUMULATED_OUTPUT_BYTES,
                                );
                                let seq = sm_reader.lock().await.next_seq();
                                let _ = event_tx
                                    .send(LocalHarnessEvent::new(
                                        run_id.clone(),
                                        server_id.clone(),
                                        conversation_id.clone(),
                                        seq,
                                        LocalHarnessEventPayload::TextDelta {
                                            text: delta.to_string(),
                                            message_id: None,
                                        },
                                    ))
                                    .await;
                            }
                        } else if inner_type == Some("thinking_delta") {
                            if let Some(delta) = inner
                                .and_then(|m| m.get("delta").or_else(|| m.get("text")))
                                .and_then(|v| v.as_str())
                            {
                                let seq = sm_reader.lock().await.next_seq();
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
                        } else if let Some(delta) = obj.get("delta").and_then(|v| v.as_str()) {
                            append_bounded_text(
                                &mut accumulated_text,
                                delta,
                                MAX_ACCUMULATED_OUTPUT_BYTES,
                            );
                            let seq = sm_reader.lock().await.next_seq();
                            let _ = event_tx
                                .send(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::TextDelta {
                                        text: delta.to_string(),
                                        message_id: None,
                                    },
                                ))
                                .await;
                        }
                    }
                    "text_delta" => {
                        if let Some(text) = obj
                            .get("delta")
                            .or_else(|| obj.get("text"))
                            .and_then(|v| v.as_str())
                        {
                            append_bounded_text(
                                &mut accumulated_text,
                                text,
                                MAX_ACCUMULATED_OUTPUT_BYTES,
                            );
                            let seq = sm_reader.lock().await.next_seq();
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
                    "thinking_delta" => {
                        if let Some(text) = obj
                            .get("delta")
                            .or_else(|| obj.get("text"))
                            .and_then(|v| v.as_str())
                        {
                            let seq = sm_reader.lock().await.next_seq();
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
                    "tool_execution_start" | "tool_call" => {
                        let tool_call_id = obj
                            .get("toolCallId")
                            .or_else(|| obj.get("tool_call_id"))
                            .or_else(|| obj.get("id"))
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .unwrap_or_else(|| {
                                format!(
                                    "pi-tool-{}",
                                    seq_for_reader.fetch_add(1, Ordering::Relaxed)
                                )
                            });
                        let tool_name = obj
                            .get("toolName")
                            .or_else(|| obj.get("tool_name"))
                            .or_else(|| obj.get("name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("tool")
                            .to_string();
                        let input = obj.get("args").or_else(|| obj.get("input")).cloned();
                        let seq = sm_reader.lock().await.next_seq();
                        let _ = event_tx
                            .send(LocalHarnessEvent::new(
                                run_id.clone(),
                                server_id.clone(),
                                conversation_id.clone(),
                                seq,
                                LocalHarnessEventPayload::ToolCall {
                                    tool_call_id,
                                    tool_name,
                                    input,
                                    status: Some("running".to_string()),
                                },
                            ))
                            .await;
                    }
                    "tool_execution_end" | "tool_result" => {
                        let tool_call_id = obj
                            .get("toolCallId")
                            .or_else(|| obj.get("tool_call_id"))
                            .or_else(|| obj.get("id"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("pi-tool")
                            .to_string();
                        let tool_name = obj
                            .get("toolName")
                            .or_else(|| obj.get("tool_name"))
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string);
                        let output = obj.get("result").or_else(|| obj.get("output")).cloned();
                        let is_error = obj
                            .get("isError")
                            .or_else(|| obj.get("is_error"))
                            .and_then(|v| v.as_bool());
                        let seq = sm_reader.lock().await.next_seq();
                        let _ = event_tx
                            .send(LocalHarnessEvent::new(
                                run_id.clone(),
                                server_id.clone(),
                                conversation_id.clone(),
                                seq,
                                LocalHarnessEventPayload::ToolResult {
                                    tool_call_id,
                                    tool_name,
                                    output,
                                    is_error,
                                },
                            ))
                            .await;
                    }
                    "extension_ui_request" => {
                        let request_id = obj
                            .get("id")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .unwrap_or_else(|| {
                                format!("ui-{}", seq_for_reader.fetch_add(1, Ordering::Relaxed))
                            });
                        let method = obj
                            .get("method")
                            .and_then(|v| v.as_str())
                            .unwrap_or("confirm")
                            .to_string();
                        let title = obj
                            .get("title")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&method)
                            .to_string();
                        let description = obj
                            .get("message")
                            .or_else(|| obj.get("description"))
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string);
                        let options: Vec<PermissionOption> = obj
                            .get("options")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|o| {
                                        if let Some(s) = o.as_str() {
                                            Some(PermissionOption {
                                                option_id: s.to_string(),
                                                label: s.to_string(),
                                                kind: None,
                                            })
                                        } else {
                                            let id = o
                                                .get("id")
                                                .or_else(|| o.get("value"))
                                                .and_then(|v| v.as_str())?;
                                            let label = o
                                                .get("label")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or(id);
                                            Some(PermissionOption {
                                                option_id: id.to_string(),
                                                label: label.to_string(),
                                                kind: None,
                                            })
                                        }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();

                        let req_id_clone = request_id.clone();
                        let reply_tx = stdin_for_reader.clone();
                        let maybe_ev = {
                            let mut sm = sm_reader.lock().await;
                            let registered = sm.register_permission(
                                request_id.clone(),
                                Box::new(move |dec: PermissionDecision| {
                                    let allowed = dec.behavior == "allow";
                                    let value = dec.option_id.unwrap_or_else(|| {
                                        if allowed { "allow" } else { "deny" }.into()
                                    });
                                    let payload = serde_json::json!({
                                        "type": "extension_ui_response",
                                        "id": req_id_clone,
                                        "confirmed": allowed,
                                        "cancelled": !allowed,
                                        "value": value,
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
                                        request_id,
                                        tool_name: method,
                                        title: Some(title),
                                        description,
                                        input: obj
                                            .get("params")
                                            .or_else(|| obj.get("input"))
                                            .cloned(),
                                        options,
                                        raw_kind: Some("extension_ui_request".to_string()),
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
                    "agent_end" | "done" => {
                        let stop_reason = obj
                            .get("stopReason")
                            .and_then(|v| v.as_str())
                            .unwrap_or("end_turn")
                            .to_string();
                        let maybe_ev = {
                            let mut sm = sm_reader.lock().await;
                            if sm.mark_completed() {
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::Done {
                                        stop_reason: Some(stop_reason),
                                        external_session_id: external_session_id.clone(),
                                        content: if accumulated_text.is_empty() {
                                            None
                                        } else {
                                            Some(accumulated_text.clone())
                                        },
                                        usage: None,
                                        billing_mode: Some("byos_local".to_string()),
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
                    "response" if obj.get("success").and_then(|v| v.as_bool()) == Some(false) => {
                        let msg = obj
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Pi RPC command failed")
                            .to_string();
                        let maybe_ev = {
                            let mut sm = sm_reader.lock().await;
                            if sm.mark_failed() {
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::Error {
                                        code: "PI_RPC_ERROR".to_string(),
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
                    "error" => {
                        let msg = obj
                            .get("message")
                            .or_else(|| obj.get("error"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("Pi RPC error")
                            .to_string();
                        let maybe_ev = {
                            let mut sm = sm_reader.lock().await;
                            if sm.mark_failed() {
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::Error {
                                        code: "PI_RPC_ERROR".to_string(),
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

            // Close stdin writer & steer/cancel tasks so persistent RPC daemons receive EOF
            // instead of hanging forever waiting for another turn.
            done_for_loop.cancel();
            drop(stdin_for_reader);
            drop(line_rx);

            let status = if broke_on_turn_end {
                proc_reader
                    .wait_or_kill(
                        kill_grace.clamp(Duration::from_millis(50), Duration::from_millis(300)),
                        kill_grace,
                    )
                    .await
            } else {
                proc_reader
                    .wait_or_kill(POST_EOF_EXIT_WAIT, kill_grace)
                    .await
            };
            reader_task.abort();
            let _ = reader_task.await;

            let detail = stderr_buf.lock().await.trim().to_string();
            let final_ev = {
                let mut sm = sm_reader.lock().await;
                if !sm.is_terminal() {
                    if sm.state() == crate::harness::types::RunLifecycleState::Cancelling {
                        sm.mark_cancelled();
                        let seq = sm.next_seq();
                        Some(LocalHarnessEvent::new(
                            run_id.clone(),
                            server_id.clone(),
                            conversation_id.clone(),
                            seq,
                            LocalHarnessEventPayload::Done {
                                stop_reason: Some("cancelled".to_string()),
                                external_session_id,
                                content: None,
                                usage: None,
                                billing_mode: Some("byos_local".to_string()),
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
                                stop_reason: Some("end_turn".to_string()),
                                external_session_id,
                                content: if accumulated_text.is_empty() {
                                    None
                                } else {
                                    Some(accumulated_text)
                                },
                                usage: None,
                                billing_mode: Some("byos_local".to_string()),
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
                                code: "PROCESS_EXIT".to_string(),
                                message: format_unexpected_exit("pi", &status, &detail),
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
