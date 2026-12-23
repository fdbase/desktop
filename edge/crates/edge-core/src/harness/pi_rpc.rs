//! Adapter for Pi (`pi --mode rpc`) bidirectional NDJSON over stdio.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{Mutex, mpsc};

use crate::discovery::build_sanitized_env;
use crate::error::EdgeResult;
use crate::harness::types::{
    AdapterStartContext, LocalHarnessEvent, LocalHarnessEventPayload, LocalHarnessProtocol,
    LocalHarnessSession, ManagedProcess, PermissionDecision, PermissionOption,
    RunRaceStateMachine, read_ndjson_lines, sanitize_extra_args, spawn_stderr_collector,
    spawn_stdin_json_writer,
};

pub struct PiRpcAdapter;

impl PiRpcAdapter {
    pub const PROTOCOL: LocalHarnessProtocol = LocalHarnessProtocol::PiRpc;

    pub async fn start(ctx: AdapterStartContext) -> EdgeResult<LocalHarnessSession> {
        let mut args = vec!["--mode".to_string(), "rpc".to_string()];
        if let Some(ref model) = ctx.request.model {
            args.push("--model".to_string());
            args.push(model.clone());
        }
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
        tokio::spawn(async move {
            while let Some((prompt, mode)) = steer_rx.recv().await {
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
        tokio::spawn(async move {
            if let Some(reason) = cancel_rx.recv().await {
                let first = sm_for_cancel.lock().await.begin_cancel(&reason);
                if first {
                    let id = format!("abort-{}", seq_for_cancel.fetch_add(1, Ordering::Relaxed) + 1);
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

        let exit_handle = tokio::spawn(async move {
            let mut accumulated_text = String::new();
            let mut external_session_id = initial_session_id;
            let stdout = spawned.stdout;

            let emit = |sm: &mut RunRaceStateMachine,
                        payload: LocalHarnessEventPayload,
                        tx: &mpsc::Sender<LocalHarnessEvent>| {
                let seq = sm.next_seq();
                let ev = LocalHarnessEvent::new(
                    run_id.clone(),
                    server_id.clone(),
                    conversation_id.clone(),
                    seq,
                    payload,
                );
                let _ = tx.try_send(ev);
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
                        let inner_type = inner
                            .and_then(|m| m.get("type"))
                            .and_then(|v| v.as_str());
                        if inner_type == Some("text_delta") {
                            if let Some(delta) = inner
                                .and_then(|m| m.get("delta").or_else(|| m.get("text")))
                                .and_then(|v| v.as_str())
                            {
                                accumulated_text.push_str(delta);
                                let mut sm = sm_reader.lock().await;
                                emit(
                                    &mut sm,
                                    LocalHarnessEventPayload::TextDelta {
                                        text: delta.to_string(),
                                        message_id: None,
                                    },
                                    &event_tx,
                                );
                            }
                        } else if inner_type == Some("thinking_delta") {
                            if let Some(delta) = inner
                                .and_then(|m| m.get("delta").or_else(|| m.get("text")))
                                .and_then(|v| v.as_str())
                            {
                                let mut sm = sm_reader.lock().await;
                                emit(
                                    &mut sm,
                                    LocalHarnessEventPayload::ThinkingDelta {
                                        text: delta.to_string(),
                                        message_id: None,
                                    },
                                    &event_tx,
                                );
                            }
                        } else if let Some(delta) = obj.get("delta").and_then(|v| v.as_str()) {
                            accumulated_text.push_str(delta);
                            let mut sm = sm_reader.lock().await;
                            emit(
                                &mut sm,
                                LocalHarnessEventPayload::TextDelta {
                                    text: delta.to_string(),
                                    message_id: None,
                                },
                                &event_tx,
                            );
                        }
                    }
                    "text_delta" => {
                        if let Some(text) = obj
                            .get("delta")
                            .or_else(|| obj.get("text"))
                            .and_then(|v| v.as_str())
                        {
                            accumulated_text.push_str(text);
                            let mut sm = sm_reader.lock().await;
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
                    "thinking_delta" => {
                        if let Some(text) = obj
                            .get("delta")
                            .or_else(|| obj.get("text"))
                            .and_then(|v| v.as_str())
                        {
                            let mut sm = sm_reader.lock().await;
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
                    "tool_execution_start" | "tool_call" => {
                        let tool_call_id = obj
                            .get("toolCallId")
                            .or_else(|| obj.get("tool_call_id"))
                            .or_else(|| obj.get("id"))
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                            .unwrap_or_else(|| {
                                format!("pi-tool-{}", seq_for_reader.fetch_add(1, Ordering::Relaxed))
                            });
                        let tool_name = obj
                            .get("toolName")
                            .or_else(|| obj.get("tool_name"))
                            .or_else(|| obj.get("name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("tool")
                            .to_string();
                        let input = obj.get("args").or_else(|| obj.get("input")).cloned();
                        let mut sm = sm_reader.lock().await;
                        emit(
                            &mut sm,
                            LocalHarnessEventPayload::ToolCall {
                                tool_call_id,
                                tool_name,
                                input,
                                status: Some("running".to_string()),
                            },
                            &event_tx,
                        );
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
                        let mut sm = sm_reader.lock().await;
                        emit(
                            &mut sm,
                            LocalHarnessEventPayload::ToolResult {
                                tool_call_id,
                                tool_name,
                                output,
                                is_error,
                            },
                            &event_tx,
                        );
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
                        let mut sm = sm_reader.lock().await;
                        let registered = sm.register_permission(
                            request_id.clone(),
                            Box::new(move |dec: PermissionDecision| {
                                let allowed = dec.behavior == "allow";
                                let value = dec
                                    .option_id
                                    .unwrap_or_else(|| if allowed { "allow" } else { "deny" }.into());
                                let _ = reply_tx.try_send(serde_json::json!({
                                    "type": "extension_ui_response",
                                    "id": req_id_clone,
                                    "confirmed": allowed,
                                    "cancelled": !allowed,
                                    "value": value,
                                }));
                            }),
                        );
                        if registered {
                            emit(
                                &mut sm,
                                LocalHarnessEventPayload::PermissionRequest {
                                    request_id,
                                    tool_name: method,
                                    title: Some(title),
                                    description,
                                    input: obj.get("params").or_else(|| obj.get("input")).cloned(),
                                    options,
                                    raw_kind: Some("extension_ui_request".to_string()),
                                },
                                &event_tx,
                            );
                        }
                    }
                    "agent_end" | "done" => {
                        let stop_reason = obj
                            .get("stopReason")
                            .and_then(|v| v.as_str())
                            .unwrap_or("end_turn")
                            .to_string();
                        let mut sm = sm_reader.lock().await;
                        if sm.mark_completed() {
                            emit(
                                &mut sm,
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
                                &event_tx,
                            );
                        }
                        break;
                    }
                    "response" if obj.get("success").and_then(|v| v.as_bool()) == Some(false) => {
                        let msg = obj
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Pi RPC command failed")
                            .to_string();
                        let mut sm = sm_reader.lock().await;
                        if sm.mark_failed() {
                            emit(
                                &mut sm,
                                LocalHarnessEventPayload::Error {
                                    code: "PI_RPC_ERROR".to_string(),
                                    message: msg,
                                    recoverable: Some(false),
                                },
                                &event_tx,
                            );
                        }
                    }
                    "error" => {
                        let msg = obj
                            .get("message")
                            .or_else(|| obj.get("error"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("Pi RPC error")
                            .to_string();
                        let mut sm = sm_reader.lock().await;
                        if sm.mark_failed() {
                            emit(
                                &mut sm,
                                LocalHarnessEventPayload::Error {
                                    code: "PI_RPC_ERROR".to_string(),
                                    message: msg,
                                    recoverable: Some(false),
                                },
                                &event_tx,
                            );
                        }
                    }
                    _ => {}
                }
            }

            let _ = reader_task.await;
            let status = proc_reader.wait().await;
            let mut sm = sm_reader.lock().await;
            if !sm.is_terminal() {
                if sm.state() == crate::harness::types::RunLifecycleState::Cancelling {
                    sm.mark_cancelled();
                    emit(
                        &mut sm,
                        LocalHarnessEventPayload::Done {
                            stop_reason: Some("cancelled".to_string()),
                            external_session_id,
                            content: None,
                            usage: None,
                            billing_mode: Some("byos_local".to_string()),
                        },
                        &event_tx,
                    );
                } else if status.as_ref().is_ok_and(|s| s.success()) {
                    sm.mark_completed();
                    emit(
                        &mut sm,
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
                        &event_tx,
                    );
                } else {
                    sm.mark_failed();
                    let detail = stderr_buf.lock().await.trim().to_string();
                    emit(
                        &mut sm,
                        LocalHarnessEventPayload::Error {
                            code: "PROCESS_EXIT".to_string(),
                            message: format!("pi exited unexpectedly: {detail}"),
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
