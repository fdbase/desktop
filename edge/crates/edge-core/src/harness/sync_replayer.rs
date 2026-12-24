//! Durable run synchronizer & transient NDJSON spool replayer aligned with
//! `desktop/src/harness/sync-replayer.ts`.
//!
//! Accumulates local harness events, posts idempotent `phase: "checkpoint"` and `phase: "final"`
//! updates to `POST /api/v1/conversations/{conversation_id}/runs/{run_id}/sync`, deletes the
//! transient spool ONLY upon `200 OK` (or terminal `409`/`404`/`400`/`422`), pauses cleanly on
//! `401`/`403`, and replays unsynced spools on startup/reconnect.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::error::EdgeResult;
use crate::harness::spool::{SpoolRunMetadata, TransientRunSpool};
use crate::harness::types::{LocalHarnessEvent, LocalHarnessEventPayload, LocalHarnessUsage};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncToolCallRecord {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalRunSyncPayload {
    pub lease_epoch: u64,
    pub phase: String,  // "checkpoint" | "final"
    pub status: String, // "running" | "completed" | "failed" | "aborted"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_md: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub tool_meta: Vec<SyncToolCallRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_usage: Option<LocalHarnessUsage>,
    pub external_message_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    Synced,
    LeaseStale,
    AuthPaused,
    RetryLater(String),
}

pub type SyncTransportFuture<'a> = Pin<Box<dyn Future<Output = EdgeResult<u16>> + Send + 'a>>;

/// Transport abstraction posting `ExternalRunSyncPayload` to the target FDBase server.
pub trait RunSyncTransport: Send + Sync {
    fn post_sync<'a>(
        &'a self,
        server_id: &'a str,
        conversation_id: &'a str,
        run_id: &'a str,
        payload: &'a ExternalRunSyncPayload,
    ) -> SyncTransportFuture<'a>;
}

/// Default HTTP transport using pooled `reqwest::Client` + Scoped Bearer Token.
pub struct HttpRunSyncTransport {
    client: reqwest::Client,
    server_origin: String,
    bearer_token: String,
}

impl HttpRunSyncTransport {
    pub fn new(client: reqwest::Client, server_origin: String, bearer_token: String) -> Self {
        Self {
            client,
            server_origin: server_origin.trim_end_matches('/').to_string(),
            bearer_token,
        }
    }
}

impl RunSyncTransport for HttpRunSyncTransport {
    fn post_sync<'a>(
        &'a self,
        _server_id: &'a str,
        conversation_id: &'a str,
        run_id: &'a str,
        payload: &'a ExternalRunSyncPayload,
    ) -> SyncTransportFuture<'a> {
        Box::pin(async move {
            let url = format!(
                "{}/api/v1/conversations/{conversation_id}/runs/{run_id}/sync",
                self.server_origin
            );
            let resp = self
                .client
                .post(&url)
                .bearer_auth(&self.bearer_token)
                .json(payload)
                .send()
                .await
                .map_err(|e| crate::error::EdgeError::Io(std::io::Error::other(e.to_string())))?;
            Ok(resp.status().as_u16())
        })
    }
}

#[derive(Default)]
struct RunAccumulator {
    conversation_id: Option<String>,
    lease_epoch: u64,
    external_message_id: String,
    billing_mode: Option<String>,
    external_session_id: Option<String>,
    text_chunks: Vec<String>,
    final_content_override: Option<String>,
    tool_calls: Vec<SyncToolCallRecord>,
    usage: Option<LocalHarnessUsage>,
    error: Option<String>,
    status: String,
}

impl RunAccumulator {
    fn apply(&mut self, ev: &LocalHarnessEvent) {
        if self.conversation_id.is_none() && ev.conversation_id.is_some() {
            self.conversation_id = ev.conversation_id.clone();
        }
        match &ev.payload {
            LocalHarnessEventPayload::TextDelta { text, .. } => {
                self.text_chunks.push(text.clone());
            }
            LocalHarnessEventPayload::ToolCall {
                tool_call_id,
                tool_name,
                input,
                ..
            } => {
                if let Some(existing) = self.tool_calls.iter_mut().find(|t| t.id == *tool_call_id) {
                    if input.is_some() {
                        existing.input = input.clone();
                    }
                } else {
                    self.tool_calls.push(SyncToolCallRecord {
                        id: tool_call_id.clone(),
                        name: tool_name.clone(),
                        input: input.clone(),
                        output: None,
                        is_error: None,
                    });
                }
            }
            LocalHarnessEventPayload::ToolResult {
                tool_call_id,
                tool_name,
                output,
                is_error,
            } => {
                if let Some(existing) = self.tool_calls.iter_mut().find(|t| t.id == *tool_call_id) {
                    existing.output = output.clone();
                    existing.is_error = *is_error;
                } else {
                    self.tool_calls.push(SyncToolCallRecord {
                        id: tool_call_id.clone(),
                        name: tool_name.clone().unwrap_or_else(|| "tool".to_string()),
                        input: None,
                        output: output.clone(),
                        is_error: *is_error,
                    });
                }
            }
            LocalHarnessEventPayload::Done {
                content,
                usage,
                external_session_id,
                billing_mode,
                ..
            } => {
                if content.is_some() {
                    self.final_content_override = content.clone();
                }
                if usage.is_some() {
                    self.usage = usage.clone();
                }
                if external_session_id.is_some() {
                    self.external_session_id = external_session_id.clone();
                }
                if let Some(bm) = billing_mode {
                    self.billing_mode = map_billing_mode(bm);
                }
                if self.status == "running" {
                    self.status = "completed".to_string();
                }
            }
            LocalHarnessEventPayload::Error { message, .. } => {
                self.error = Some(message.clone());
                self.status = "failed".to_string();
            }
            _ => {}
        }
    }

    fn build_payload(&self, phase: &str) -> ExternalRunSyncPayload {
        let content_md = self.final_content_override.clone().or_else(|| {
            let joined = self.text_chunks.concat();
            if joined.is_empty() {
                None
            } else {
                Some(joined)
            }
        });
        ExternalRunSyncPayload {
            lease_epoch: self.lease_epoch.max(1),
            phase: phase.to_string(),
            status: if phase == "checkpoint" {
                "running".to_string()
            } else {
                self.status.clone()
            },
            content_md,
            tool_meta: self.tool_calls.clone(),
            token_usage: self.usage.clone(),
            external_message_id: self.external_message_id.clone(),
            external_session_id: self.external_session_id.clone(),
            error: self.error.clone(),
            billing_mode: self.billing_mode.clone(),
        }
    }
}

fn map_billing_mode(raw: &str) -> Option<String> {
    match raw {
        "byos_local" | "byos_subscription" => Some("byos_subscription".to_string()),
        "byok" | "api" | "byok_api" => Some("byok_api".to_string()),
        "local_free" => Some("local_free".to_string()),
        _ => None,
    }
}

/// Durable run sync replayer backed by `TransientRunSpool`.
pub struct SyncReplayer {
    spool: Arc<TransientRunSpool>,
    transport: Arc<dyn RunSyncTransport>,
    runs: Mutex<HashMap<String, RunAccumulator>>,
}

impl SyncReplayer {
    pub fn new(spool: Arc<TransientRunSpool>, transport: Arc<dyn RunSyncTransport>) -> Arc<Self> {
        Arc::new(Self {
            spool,
            transport,
            runs: Mutex::new(HashMap::new()),
        })
    }

    fn key(server_id: &str, run_id: &str) -> String {
        format!("{server_id}::{run_id}")
    }

    pub async fn ingest_event(&self, ev: &LocalHarnessEvent) {
        let Some(ref server_id) = ev.server_id else {
            return;
        };
        let key = Self::key(server_id, &ev.run_id);
        let mut guard = self.runs.lock().await;
        let acc = guard.entry(key).or_insert_with(|| RunAccumulator {
            conversation_id: ev.conversation_id.clone(),
            lease_epoch: 1,
            external_message_id: format!("local-run-{}", ev.run_id),
            status: "running".to_string(),
            ..Default::default()
        });
        acc.apply(ev);
    }

    pub async fn flush_final(&self, server_id: &str, run_id: &str) -> EdgeResult<SyncOutcome> {
        let acc = {
            let guard = self.runs.lock().await;
            let Some(acc) = guard.get(&Self::key(server_id, run_id)) else {
                return Ok(SyncOutcome::Synced);
            };
            (acc.conversation_id.clone(), acc.build_payload("final"))
        };
        let (Some(conv_id), payload) = acc else {
            let _ = self.spool.acknowledge(server_id, run_id).await;
            self.runs.lock().await.remove(&Self::key(server_id, run_id));
            return Ok(SyncOutcome::Synced);
        };

        let status = self
            .transport
            .post_sync(server_id, &conv_id, run_id, &payload)
            .await?;
        match status {
            200..=299 => {
                self.spool.acknowledge(server_id, run_id).await?;
                self.runs.lock().await.remove(&Self::key(server_id, run_id));
                Ok(SyncOutcome::Synced)
            }
            409 => {
                self.spool.acknowledge(server_id, run_id).await?;
                self.runs.lock().await.remove(&Self::key(server_id, run_id));
                Ok(SyncOutcome::LeaseStale)
            }
            400 | 404 | 422 => {
                self.spool.acknowledge(server_id, run_id).await?;
                self.runs.lock().await.remove(&Self::key(server_id, run_id));
                Ok(SyncOutcome::Synced)
            }
            401 | 403 => Ok(SyncOutcome::AuthPaused),
            other => Ok(SyncOutcome::RetryLater(format!("HTTP {other}"))),
        }
    }

    /// Scans `TransientRunSpool` for unsynced NDJSON files and replays them idempotently.
    pub async fn replay_pending(&self, server_id: Option<&str>) -> EdgeResult<usize> {
        let pending = self.spool.list_pending(server_id).await?;
        let mut synced_count = 0usize;

        for entry in pending {
            let (events, meta) = self
                .spool
                .read_all_with_meta(&entry.server_id, &entry.run_id)
                .await?;
            if events.is_empty() {
                let _ = self
                    .spool
                    .acknowledge(&entry.server_id, &entry.run_id)
                    .await;
                continue;
            }
            let acc = reconstruct_accumulator(&entry.run_id, &events, &meta);
            let key = Self::key(&entry.server_id, &entry.run_id);
            self.runs.lock().await.insert(key, acc);
            if matches!(
                self.flush_final(&entry.server_id, &entry.run_id).await?,
                SyncOutcome::Synced | SyncOutcome::LeaseStale
            ) {
                synced_count += 1;
            }
        }
        Ok(synced_count)
    }
}

fn reconstruct_accumulator(
    run_id: &str,
    events: &[LocalHarnessEvent],
    meta: &SpoolRunMetadata,
) -> RunAccumulator {
    let mut acc = RunAccumulator {
        conversation_id: meta.conversation_id.clone(),
        lease_epoch: meta.lease_epoch.unwrap_or(1).max(1),
        external_message_id: meta
            .external_message_id
            .clone()
            .unwrap_or_else(|| format!("local-run-{run_id}")),
        billing_mode: meta.billing_mode.as_deref().and_then(map_billing_mode),
        status: "running".to_string(),
        ..Default::default()
    };
    let mut saw_terminal = false;
    for ev in events {
        acc.apply(ev);
        if matches!(
            ev.payload,
            LocalHarnessEventPayload::Done { .. } | LocalHarnessEventPayload::Error { .. }
        ) {
            saw_terminal = true;
        }
    }
    if !saw_terminal {
        acc.status = "aborted".to_string();
        acc.error = Some("Edge process restarted unexpectedly".to_string());
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU16, Ordering};
    use tempfile::tempdir;

    struct MockTransport {
        status: AtomicU16,
        sent: Mutex<Vec<ExternalRunSyncPayload>>,
    }

    impl RunSyncTransport for MockTransport {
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
    async fn replays_spooled_run_and_deletes_only_after_200_ack() {
        let dir = tempdir().unwrap();
        let spool = TransientRunSpool::new(dir.path(), None).unwrap();
        spool
            .write_header(
                "srv1",
                "run-crash-1",
                SpoolRunMetadata {
                    conversation_id: Some("conv-42".into()),
                    lease_epoch: Some(3),
                    external_message_id: Some("msg-99".into()),
                    billing_mode: Some("byos_local".into()),
                },
            )
            .await
            .unwrap();
        spool
            .append_batch(
                "srv1",
                "run-crash-1",
                &[LocalHarnessEvent::new(
                    "run-crash-1",
                    Some("srv1".into()),
                    Some("conv-42".into()),
                    1,
                    LocalHarnessEventPayload::TextDelta {
                        text: "partial output".into(),
                        message_id: None,
                    },
                )],
            )
            .await
            .unwrap();

        let transport = Arc::new(MockTransport {
            status: AtomicU16::new(401),
            sent: Mutex::new(Vec::new()),
        });
        let replayer = SyncReplayer::new(spool.clone(), transport.clone());

        // On 401: preserves spool
        assert_eq!(replayer.replay_pending(Some("srv1")).await.unwrap(), 0);
        assert_eq!(spool.list_pending(Some("srv1")).await.unwrap().len(), 1);

        // On 200: syncs & deletes spool
        transport.status.store(200, Ordering::Relaxed);
        assert_eq!(replayer.replay_pending(Some("srv1")).await.unwrap(), 1);
        assert!(spool.list_pending(Some("srv1")).await.unwrap().is_empty());
        let sent = transport.sent.lock().await;
        assert_eq!(sent.last().unwrap().status, "aborted");
        assert_eq!(sent.last().unwrap().lease_epoch, 3);
    }
}
