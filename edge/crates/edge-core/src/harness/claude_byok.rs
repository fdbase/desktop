//! Adapter for Claude Code CLI (`claude -p --input-format stream-json --output-format stream-json
//! --verbose --permission-prompt-tool stdio`) enforcing ADR-08 compliance:
//! - ALWAYS strips `CLAUDE_CODE_OAUTH_TOKEN` and `ANTHROPIC_OAUTH_TOKEN`
//! - Requires `ANTHROPIC_API_KEY` unless `allow_personal_cli_opt_in == true`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::discovery::{apply_sanitized_extra_env, build_sanitized_env};
use crate::error::{EdgeError, EdgeResult};
use crate::harness::types::{
    AdapterStartContext, LocalHarnessEvent, LocalHarnessEventPayload, LocalHarnessProtocol,
    LocalHarnessSession, MAX_ACCUMULATED_OUTPUT_BYTES, ManagedProcess, POST_EOF_EXIT_WAIT,
    PermissionDecision, PermissionOption, RunLifecycleState, RunRaceStateMachine,
    append_bounded_text, format_unexpected_exit, read_ndjson_lines_to_channel,
    sanitize_cli_option_value, sanitize_extra_args, spawn_stderr_collector,
    spawn_stdin_json_writer_with_shutdown,
};

/// Enforces ADR-08 Claude Code compliance rules before spawning any child process.
pub fn build_claude_byok_env(
    extra_env: &HashMap<String, String>,
    allow_personal_cli_opt_in: bool,
) -> EdgeResult<(HashMap<String, String>, &'static str)> {
    let mut env = build_sanitized_env(&["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_OAUTH_TOKEN"]);
    apply_sanitized_extra_env(
        &mut env,
        extra_env,
        &["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_OAUTH_TOKEN"],
    );
    let has_api_key = env
        .get("ANTHROPIC_API_KEY")
        .is_some_and(|v| !v.trim().is_empty());
    if !has_api_key && !allow_personal_cli_opt_in {
        return Err(EdgeError::Harness {
            code: "CLAUDE_BYOK_REQUIRED",
            message: "Claude adapter requires ANTHROPIC_API_KEY by default (set allow_personal_cli_opt_in=true for personal local CLI opt-in; CLAUDE_CODE_OAUTH_TOKEN is always stripped)".to_string(),
        });
    }
    Ok((
        env,
        if has_api_key {
            "byok_api"
        } else {
            "byos_local"
        },
    ))
}

pub struct ClaudeByokAdapter;

impl ClaudeByokAdapter {
    pub const PROTOCOL: LocalHarnessProtocol = LocalHarnessProtocol::ClaudeByok;

    pub async fn start(ctx: AdapterStartContext) -> EdgeResult<LocalHarnessSession> {
        let (child_env, effective_billing) =
            build_claude_byok_env(&ctx.env, ctx.request.allow_personal_cli_opt_in)?;

        let mut args = vec![
            "-p".to_string(),
            "--input-format".to_string(),
            "stream-json".to_string(),
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--verbose".to_string(),
            "--permission-prompt-tool".to_string(),
            "stdio".to_string(),
        ];
        if let Some(ref model) = ctx.request.model {
            args.push("--model".to_string());
            args.push(sanitize_cli_option_value("model", model)?);
        }
        let initial_sid = match ctx.request.external_session_id {
            Some(ref sid) => {
                let clean = sanitize_cli_option_value("external_session_id", sid)?;
                args.push("--resume".to_string());
                args.push(clean.clone());
                Some(clean)
            }
            None => None,
        };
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
        let ctrl_seq = Arc::new(AtomicU64::new(0));

        let (steer_tx, mut steer_rx) = mpsc::channel::<(String, String)>(16);
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<String>(4);

        {
            let sm = state_machine.clone();
            let stdin = stdin_tx.clone();
            let seq = ctrl_seq.clone();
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
                        .prepare_steer(prompt.clone(), mode.clone())
                        .unwrap_or(false);
                    if dispatch_now {
                        if mode == "steer" {
                            let id = format!("ctrl-{}", seq.fetch_add(1, Ordering::Relaxed) + 1);
                            let _ = stdin
                                .send(serde_json::json!({
                                    "type": "control_request",
                                    "request_id": id,
                                    "request": { "subtype": "interrupt" }
                                }))
                                .await;
                        }
                        let _ = stdin
                            .send(serde_json::json!({
                                "type": "user",
                                "message": { "role": "user", "content": prompt }
                            }))
                            .await;
                    }
                }
            });
        }

        {
            let sm = state_machine.clone();
            let stdin = stdin_tx.clone();
            let seq = ctrl_seq.clone();
            let done = done_token.clone();
            tokio::spawn(async move {
                let maybe_reason = tokio::select! {
                    _ = done.cancelled() => None,
                    r = cancel_rx.recv() => r,
                };
                if let Some(reason) = maybe_reason
                    && sm.lock().await.begin_cancel(&reason)
                {
                    let id = format!("ctrl-{}", seq.fetch_add(1, Ordering::Relaxed) + 1);
                    let _ = stdin
                        .send(serde_json::json!({
                            "type": "control_request",
                            "request_id": id,
                            "request": { "subtype": "interrupt" }
                        }))
                        .await;
                }
            });
        }

        state_machine.lock().await.mark_running();
        let _ = stdin_tx
            .send(serde_json::json!({
                "type": "user",
                "message": { "role": "user", "content": ctx.request.prompt }
            }))
            .await;

        let run_id = ctx.request.run_id.clone();
        let server_id = ctx.request.server_id.clone();
        let conversation_id = ctx.request.conversation_id.clone();
        let sm_loop = state_machine.clone();
        let proc_loop = spawned.process.clone();
        let event_tx = ctx.event_tx.clone();
        let stdin_reader = stdin_tx.clone();
        let seq_reader = ctrl_seq.clone();
        let timeout_ms = ctx.request.timeout_ms;
        let kill_grace = ctx.kill_grace;
        let done_for_loop = done_token;

        let exit_handle = tokio::spawn(async move {
            let mut session_id = initial_sid;
            let mut accumulated_text = String::new();
            let mut saw_stream_delta = false;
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
                                        message: format!("claude harness run timed out after {ms}ms"),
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
                if let Some(sid) = obj.get("session_id").and_then(|v| v.as_str()) {
                    session_id = Some(sid.to_string());
                }
                let msg_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
                match msg_type {
                    "stream_event" => {
                        if let Some(ev) = obj.get("event").and_then(|v| v.as_object())
                            && ev.get("type").and_then(|v| v.as_str())
                                == Some("content_block_delta")
                            && let Some(delta) = ev.get("delta").and_then(|v| v.as_object())
                        {
                            match delta.get("type").and_then(|v| v.as_str()) {
                                Some("text_delta") => {
                                    if let Some(text) = delta.get("text").and_then(|v| v.as_str()) {
                                        saw_stream_delta = true;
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
                                Some("thinking_delta") => {
                                    if let Some(thinking) = delta
                                        .get("thinking")
                                        .or_else(|| delta.get("text"))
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
                                                    text: thinking.to_string(),
                                                    message_id: None,
                                                },
                                            ))
                                            .await;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    "assistant" => {
                        if let Some(blocks) =
                            val.pointer("/message/content").and_then(|v| v.as_array())
                        {
                            for b in blocks {
                                let btype = b.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                if btype == "text" && !saw_stream_delta {
                                    if let Some(t) = b.get("text").and_then(|v| v.as_str()) {
                                        append_bounded_text(
                                            &mut accumulated_text,
                                            t,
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
                                                    text: t.to_string(),
                                                    message_id: None,
                                                },
                                            ))
                                            .await;
                                    }
                                } else if btype == "tool_use" {
                                    let tool_call_id = b
                                        .get("id")
                                        .and_then(|v| v.as_str())
                                        .map(ToString::to_string)
                                        .unwrap_or_else(|| {
                                            format!(
                                                "claude-tool-{}",
                                                seq_reader.fetch_add(1, Ordering::Relaxed)
                                            )
                                        });
                                    let tool_name = b
                                        .get("name")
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
                                                input: b.get("input").cloned(),
                                                status: Some("running".to_string()),
                                            },
                                        ))
                                        .await;
                                }
                            }
                        }
                    }
                    "user" => {
                        if let Some(blocks) =
                            val.pointer("/message/content").and_then(|v| v.as_array())
                        {
                            for b in blocks {
                                if b.get("type").and_then(|v| v.as_str()) == Some("tool_result") {
                                    let tool_call_id = b
                                        .get("tool_use_id")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("claude-tool")
                                        .to_string();
                                    let seq = sm_loop.lock().await.next_seq();
                                    let _ = event_tx
                                        .send(LocalHarnessEvent::new(
                                            run_id.clone(),
                                            server_id.clone(),
                                            conversation_id.clone(),
                                            seq,
                                            LocalHarnessEventPayload::ToolResult {
                                                tool_call_id,
                                                tool_name: None,
                                                output: b.get("content").cloned(),
                                                is_error: b
                                                    .get("is_error")
                                                    .and_then(|v| v.as_bool()),
                                            },
                                        ))
                                        .await;
                                }
                            }
                        }
                    }
                    "control_request" => {
                        let req_obj = obj.get("request").and_then(|v| v.as_object());
                        if req_obj
                            .and_then(|r| r.get("subtype"))
                            .and_then(|v| v.as_str())
                            == Some("can_use_tool")
                        {
                            let request_id = obj
                                .get("request_id")
                                .and_then(|v| v.as_str())
                                .map(ToString::to_string)
                                .unwrap_or_else(|| {
                                    format!("perm-{}", seq_reader.fetch_add(1, Ordering::Relaxed))
                                });
                            let tool_name = req_obj
                                .and_then(|r| r.get("tool_name"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("tool")
                                .to_string();
                            let original_input = req_obj
                                .and_then(|r| r.get("input"))
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!({}));

                            let rid_clone = request_id.clone();
                            let orig_clone = original_input.clone();
                            let reply_tx = stdin_reader.clone();
                            let maybe_ev = {
                                let mut sm = sm_loop.lock().await;
                                let registered = sm.register_permission(
                                    request_id.clone(),
                                    Box::new(move |dec: PermissionDecision| {
                                        let inner = if dec.behavior == "allow" {
                                            serde_json::json!({
                                                "behavior": "allow",
                                                "updatedInput": dec.updated_input.unwrap_or(orig_clone),
                                            })
                                        } else {
                                            serde_json::json!({
                                                "behavior": "deny",
                                                "message": dec.reason.unwrap_or_else(|| "Denied by user".into()),
                                            })
                                        };
                                        let payload = serde_json::json!({
                                            "type": "control_response",
                                            "response": {
                                                "subtype": "success",
                                                "request_id": rid_clone,
                                                "response": inner,
                                            }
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
                                            tool_name: tool_name.clone(),
                                            title: Some(tool_name),
                                            description: None,
                                            input: Some(original_input),
                                            options: vec![
                                                PermissionOption {
                                                    option_id: "allow".into(),
                                                    label: "Allow".into(),
                                                    kind: Some("allow_once".into()),
                                                },
                                                PermissionOption {
                                                    option_id: "deny".into(),
                                                    label: "Deny".into(),
                                                    kind: Some("reject_once".into()),
                                                },
                                            ],
                                            raw_kind: Some("can_use_tool".into()),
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
                    }
                    "result" => {
                        let is_error = obj
                            .get("is_error")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let maybe_ev = {
                            let mut sm = sm_loop.lock().await;
                            if is_error {
                                if sm.mark_failed() {
                                    let msg = obj
                                        .get("result")
                                        .or_else(|| obj.get("error"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("Claude run failed")
                                        .to_string();
                                    let seq = sm.next_seq();
                                    Some(LocalHarnessEvent::new(
                                        run_id.clone(),
                                        server_id.clone(),
                                        conversation_id.clone(),
                                        seq,
                                        LocalHarnessEventPayload::Error {
                                            code: "CLAUDE_RESULT_ERROR".into(),
                                            message: msg,
                                            recoverable: Some(false),
                                        },
                                    ))
                                } else {
                                    None
                                }
                            } else if sm.mark_completed() {
                                if accumulated_text.is_empty()
                                    && let Some(res_text) =
                                        obj.get("result").and_then(|v| v.as_str())
                                {
                                    accumulated_text = res_text.to_string();
                                }
                                let seq = sm.next_seq();
                                Some(LocalHarnessEvent::new(
                                    run_id.clone(),
                                    server_id.clone(),
                                    conversation_id.clone(),
                                    seq,
                                    LocalHarnessEventPayload::Done {
                                        stop_reason: obj
                                            .get("subtype")
                                            .and_then(|v| v.as_str())
                                            .map(ToString::to_string)
                                            .or_else(|| Some("success".into())),
                                        external_session_id: session_id.clone(),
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
                    "error" => {
                        let msg = obj
                            .get("message")
                            .or_else(|| obj.get("error"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("Claude CLI error")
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
                                        code: "CLAUDE_ERROR".into(),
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
                                external_session_id: session_id,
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
                                external_session_id: session_id,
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
                                message: format_unexpected_exit("claude", &status, &detail),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_byok_strips_oauth_token_and_requires_api_key_by_default() {
        let mut extra = HashMap::new();
        extra.insert("CLAUDE_CODE_OAUTH_TOKEN".into(), "oauth-secret".into());
        // Unless ANTHROPIC_API_KEY is in process env, strict BYOK fails closed
        if std::env::var("ANTHROPIC_API_KEY").is_err() {
            assert!(build_claude_byok_env(&extra, false).is_err());
        }
        let (env, billing) = build_claude_byok_env(&extra, true).unwrap();
        assert!(!env.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
        assert!(billing == "byos_local" || billing == "byok_api");

        extra.insert("ANTHROPIC_API_KEY".into(), "sk-ant-test".into());
        let (env2, billing2) = build_claude_byok_env(&extra, false).unwrap();
        assert_eq!(billing2, "byok_api");
        assert!(!env2.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
        assert_eq!(
            env2.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("sk-ant-test")
        );
    }
}
