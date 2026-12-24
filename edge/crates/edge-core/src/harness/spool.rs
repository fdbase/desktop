//! `DeltaCoalescer` (300ms / 8 KiB batching for `text_delta` / `thinking_delta`, 0ms flush
//! for structural/terminal events) and 32 MiB append-only `TransientRunSpool` NDJSON persistence
//! (aligned with `desktop/src/harness/spool.ts`).

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, mpsc};

use crate::credentials::ensure_private_dir;
use crate::error::{EdgeError, EdgeResult};
use crate::harness::types::{LocalHarnessEvent, LocalHarnessEventPayload};

pub const DEFAULT_COALESCE_INTERVAL_MS: u64 = 300;
pub const DEFAULT_COALESCE_MAX_BYTES: usize = 8 * 1024; // 8 KiB
pub const DEFAULT_SPOOL_MAX_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB per run
pub const DEFAULT_SPOOL_GLOBAL_MAX_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB global cap
pub const MAX_ACK_TOMBSTONES: usize = 4096;

struct PendingDelta {
    is_thinking: bool,
    run_id: String,
    server_id: Option<String>,
    conversation_id: Option<String>,
    message_id: Option<String>,
    seq: u64,
    timestamp: String,
    text: String,
}

impl PendingDelta {
    fn into_event(self) -> LocalHarnessEvent {
        let payload = if self.is_thinking {
            LocalHarnessEventPayload::ThinkingDelta {
                text: self.text,
                message_id: self.message_id,
            }
        } else {
            LocalHarnessEventPayload::TextDelta {
                text: self.text,
                message_id: self.message_id,
            }
        };
        LocalHarnessEvent {
            run_id: self.run_id,
            server_id: self.server_id,
            conversation_id: self.conversation_id,
            seq: self.seq,
            timestamp: self.timestamp,
            payload,
        }
    }
}

/// Async DeltaCoalescer task batching high-frequency text/thinking deltas by 300ms or 8 KiB
/// while immediately flushing structural events (`tool_call`, `tool_result`, `permission_request`,
/// `artifact`, `done`, `error`) in strict causal order.
pub struct DeltaCoalescer {
    in_tx: mpsc::Sender<LocalHarnessEvent>,
}

impl DeltaCoalescer {
    pub fn spawn<F>(flush_interval: Duration, max_buffer_bytes: usize, mut on_flush: F) -> Self
    where
        F: FnMut(Vec<LocalHarnessEvent>) + Send + 'static,
    {
        let (in_tx, mut in_rx) = mpsc::channel::<LocalHarnessEvent>(256);
        let interval = flush_interval.max(Duration::from_millis(10));
        let max_bytes = max_buffer_bytes.max(64);

        tokio::spawn(async move {
            let mut pending: Option<PendingDelta> = None;
            let sleep = tokio::time::sleep(interval);
            tokio::pin!(sleep);
            let mut timer_active = false;

            loop {
                tokio::select! {
                    maybe_ev = in_rx.recv() => {
                        let Some(ev) = maybe_ev else {
                            if let Some(p) = pending.take() {
                                on_flush(vec![p.into_event()]);
                            }
                            break;
                        };
                        let LocalHarnessEvent {
                            run_id,
                            server_id,
                            conversation_id,
                            seq,
                            timestamp,
                            payload,
                        } = ev;
                        match payload {
                            LocalHarnessEventPayload::TextDelta { text, message_id } => {
                                let can_merge = pending.as_ref().is_some_and(|p| {
                                    !p.is_thinking
                                        && p.run_id == run_id
                                        && p.message_id == message_id
                                });
                                if !can_merge
                                    && let Some(p) = pending.take()
                                {
                                    timer_active = false;
                                    on_flush(vec![p.into_event()]);
                                }
                                if let Some(ref mut p) = pending {
                                    p.text.push_str(&text);
                                    p.seq = seq;
                                    p.timestamp = timestamp;
                                } else {
                                    pending = Some(PendingDelta {
                                        is_thinking: false,
                                        run_id,
                                        server_id,
                                        conversation_id,
                                        message_id,
                                        seq,
                                        timestamp,
                                        text,
                                    });
                                }
                                if pending.as_ref().is_some_and(|p| p.text.len() >= max_bytes) {
                                    if let Some(p) = pending.take() {
                                        timer_active = false;
                                        on_flush(vec![p.into_event()]);
                                    }
                                } else if !timer_active {
                                    sleep.as_mut().reset(tokio::time::Instant::now() + interval);
                                    timer_active = true;
                                }
                            }
                            LocalHarnessEventPayload::ThinkingDelta { text, message_id } => {
                                let can_merge = pending.as_ref().is_some_and(|p| {
                                    p.is_thinking
                                        && p.run_id == run_id
                                        && p.message_id == message_id
                                });
                                if !can_merge
                                    && let Some(p) = pending.take()
                                {
                                    timer_active = false;
                                    on_flush(vec![p.into_event()]);
                                }
                                if let Some(ref mut p) = pending {
                                    p.text.push_str(&text);
                                    p.seq = seq;
                                    p.timestamp = timestamp;
                                } else {
                                    pending = Some(PendingDelta {
                                        is_thinking: true,
                                        run_id,
                                        server_id,
                                        conversation_id,
                                        message_id,
                                        seq,
                                        timestamp,
                                        text,
                                    });
                                }
                                if pending.as_ref().is_some_and(|p| p.text.len() >= max_bytes) {
                                    if let Some(p) = pending.take() {
                                        timer_active = false;
                                        on_flush(vec![p.into_event()]);
                                    }
                                } else if !timer_active {
                                    sleep.as_mut().reset(tokio::time::Instant::now() + interval);
                                    timer_active = true;
                                }
                            }
                            other => {
                                // Immediate 0ms flush preserving causal order.
                                let mut batch = Vec::with_capacity(2);
                                if let Some(p) = pending.take() {
                                    timer_active = false;
                                    batch.push(p.into_event());
                                }
                                batch.push(LocalHarnessEvent {
                                    run_id,
                                    server_id,
                                    conversation_id,
                                    seq,
                                    timestamp,
                                    payload: other,
                                });
                                on_flush(batch);
                            }
                        }
                    }
                    _ = &mut sleep, if timer_active => {
                        timer_active = false;
                        if let Some(p) = pending.take() {
                            on_flush(vec![p.into_event()]);
                        }
                    }
                }
            }
        });

        Self { in_tx }
    }

    pub async fn push(&self, event: LocalHarnessEvent) {
        let _ = self.in_tx.send(event).await;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpoolRunMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpoolMetaHeader {
    __fdbase_spool_meta: bool,
    #[serde(flatten)]
    meta: SpoolRunMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingSpoolEntry {
    pub server_id: String,
    pub run_id: String,
    pub file_path: PathBuf,
    pub size_bytes: u64,
}

struct BoundedTombstones {
    set: HashSet<Arc<str>>,
    order: VecDeque<Arc<str>>,
    cap: usize,
}

impl BoundedTombstones {
    fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }

    fn insert(&mut self, key: String) {
        if self.set.contains(key.as_str()) {
            return;
        }
        if self.order.len() >= self.cap
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        let shared: Arc<str> = Arc::from(key);
        self.order.push_back(Arc::clone(&shared));
        self.set.insert(shared);
    }

    fn remove(&mut self, key: &str) {
        if self.set.remove(key)
            && let Some(pos) = self.order.iter().position(|k| k.as_ref() == key)
        {
            self.order.remove(pos);
        }
    }
}

/// 32 MiB per-run / 128 MiB global append-only transient NDJSON run spool
/// (`<spool_dir>/<server_id>/<run_id>.ndjson`).
/// Zero embedded DB; bounded tombstone protection against delayed appends after server ACK.
pub struct TransientRunSpool {
    spool_dir: PathBuf,
    max_bytes: u64,
    global_max_bytes: u64,
    cached_global_bytes: AtomicU64,
    lock: Mutex<()>,
    acknowledged: Mutex<BoundedTombstones>,
}

impl TransientRunSpool {
    pub fn new(spool_dir: impl AsRef<Path>, max_bytes: Option<u64>) -> EdgeResult<Arc<Self>> {
        let per_run = max_bytes.unwrap_or(DEFAULT_SPOOL_MAX_BYTES).max(1024);
        let global = match max_bytes {
            Some(v) => v.max(1024).saturating_mul(4),
            None => DEFAULT_SPOOL_GLOBAL_MAX_BYTES,
        };
        Self::new_with_limits(spool_dir, per_run, global)
    }

    pub fn new_with_limits(
        spool_dir: impl AsRef<Path>,
        max_bytes: u64,
        global_max_bytes: u64,
    ) -> EdgeResult<Arc<Self>> {
        let dir = spool_dir.as_ref().to_path_buf();
        ensure_private_dir(&dir)?;
        let per_run = max_bytes.max(1024);
        let global = global_max_bytes.max(per_run);
        let spool = Arc::new(Self {
            spool_dir: dir,
            max_bytes: per_run,
            global_max_bytes: global,
            cached_global_bytes: AtomicU64::new(0),
            lock: Mutex::new(()),
            acknowledged: Mutex::new(BoundedTombstones::new(MAX_ACK_TOMBSTONES)),
        });
        let initial_bytes = spool.total_spool_bytes_sync();
        spool
            .cached_global_bytes
            .store(initial_bytes, Ordering::Relaxed);
        Ok(spool)
    }

    async fn total_spool_bytes_async(&self) -> u64 {
        let dir = self.spool_dir.clone();
        tokio::task::spawn_blocking(move || scan_spool_bytes_sync(&dir))
            .await
            .unwrap_or(0)
    }

    fn total_spool_bytes_sync(&self) -> u64 {
        scan_spool_bytes_sync(&self.spool_dir)
    }

    pub fn spool_path(&self, server_id: &str, run_id: &str) -> EdgeResult<PathBuf> {
        let s = validate_safe_segment("serverId", server_id)?;
        let r = validate_safe_segment("runId", run_id)?;
        Ok(self.spool_dir.join(s).join(format!("{r}.ndjson")))
    }

    fn key(server_id: &str, run_id: &str) -> String {
        format!("{server_id}::{run_id}")
    }

    async fn check_quotas(&self, path: &Path, run_id: &str, added_bytes: u64) -> EdgeResult<u64> {
        let current_size = match tokio::fs::symlink_metadata(path).await {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(EdgeError::Harness {
                        code: "SPOOL_SYMLINK_REJECTED",
                        message: format!(
                            "refusing to write to symlink or non-regular spool file '{}'",
                            path.display()
                        ),
                    });
                }
                meta.len()
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(EdgeError::Io(e)),
        };
        let next_size = current_size.saturating_add(added_bytes);
        if next_size > self.max_bytes {
            return Err(EdgeError::Harness {
                code: "SPOOL_LIMIT_EXCEEDED",
                message: format!(
                    "transient spool for run '{run_id}' exceeded {} byte limit",
                    self.max_bytes
                ),
            });
        }
        let cached_global = self.cached_global_bytes.load(Ordering::Relaxed);
        if cached_global.saturating_add(added_bytes) > self.global_max_bytes {
            // Reconcile against disk before failing in case external cleanup removed files.
            let actual_global = self.total_spool_bytes_async().await;
            self.cached_global_bytes
                .store(actual_global, Ordering::Relaxed);
            if actual_global.saturating_add(added_bytes) > self.global_max_bytes {
                return Err(EdgeError::Harness {
                    code: "SPOOL_LIMIT_EXCEEDED",
                    message: format!(
                        "global transient spool exceeded {} byte disk ceiling",
                        self.global_max_bytes
                    ),
                });
            }
        }
        Ok(next_size)
    }

    pub async fn write_header(
        &self,
        server_id: &str,
        run_id: &str,
        meta: SpoolRunMetadata,
    ) -> EdgeResult<()> {
        let path = self.spool_path(server_id, run_id)?;
        let key = Self::key(server_id, run_id);
        let _guard = self.lock.lock().await;
        self.acknowledged.lock().await.remove(&key);
        if let Some(parent) = path.parent().map(Path::to_path_buf) {
            tokio::task::spawn_blocking(move || ensure_private_dir(&parent))
                .await
                .map_err(|e| EdgeError::Harness {
                    code: "SPOOL_ERROR",
                    message: format!("spool dir creation task failed: {e}"),
                })??;
        }
        let header = SpoolMetaHeader {
            __fdbase_spool_meta: true,
            meta,
        };
        let mut line = serde_json::to_string(&header)?;
        line.push('\n');
        let added = line.len() as u64;
        self.check_quotas(&path, run_id, added).await?;
        append_private_bytes(&path, line.as_bytes()).await?;
        self.cached_global_bytes.fetch_add(added, Ordering::Relaxed);
        Ok(())
    }

    pub async fn append_batch(
        &self,
        server_id: &str,
        run_id: &str,
        events: &[LocalHarnessEvent],
    ) -> EdgeResult<u64> {
        if events.is_empty() {
            return Ok(0);
        }
        let path = self.spool_path(server_id, run_id)?;
        let key = Self::key(server_id, run_id);
        let _guard = self.lock.lock().await;
        if self.acknowledged.lock().await.contains(&key) {
            return Ok(0);
        }
        if let Some(parent) = path.parent().map(Path::to_path_buf) {
            tokio::task::spawn_blocking(move || ensure_private_dir(&parent))
                .await
                .map_err(|e| EdgeError::Harness {
                    code: "SPOOL_ERROR",
                    message: format!("spool dir creation task failed: {e}"),
                })??;
        }
        let mut payload = Vec::with_capacity(events.len().saturating_mul(160));
        for ev in events {
            serde_json::to_writer(&mut payload, ev)?;
            payload.push(b'\n');
        }
        let added_bytes = payload.len() as u64;
        let next_size = self.check_quotas(&path, run_id, added_bytes).await?;
        append_private_bytes(&path, &payload).await?;
        self.cached_global_bytes
            .fetch_add(added_bytes, Ordering::Relaxed);
        Ok(next_size)
    }

    pub async fn read_all_with_meta(
        &self,
        server_id: &str,
        run_id: &str,
    ) -> EdgeResult<(Vec<LocalHarnessEvent>, SpoolRunMetadata)> {
        use tokio::io::AsyncReadExt;

        let path = self.spool_path(server_id, run_id)?;
        let mut open_opts = tokio::fs::OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        open_opts.custom_flags(libc::O_NOFOLLOW);
        let file = match open_opts.open(&path).await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), SpoolRunMetadata::default()));
            }
            Err(e) => return Err(EdgeError::Io(e)),
        };
        // Read raw bytes with a hard ceiling so a tampered/corrupted file cannot OOM the daemon
        // and a torn trailing UTF-8 sequence never breaks recovery of preceding valid NDJSON lines.
        let read_cap = self.max_bytes.saturating_add(64 * 1024);
        let mut raw_bytes = Vec::new();
        file.take(read_cap).read_to_end(&mut raw_bytes).await?;
        let mut events = Vec::new();
        let mut meta = SpoolRunMetadata::default();
        for line_bytes in raw_bytes.split(|&b| b == b'\n') {
            let Ok(line) = std::str::from_utf8(line_bytes) else {
                continue;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("\"__fdbase_spool_meta\"")
                && let Ok(hdr) = serde_json::from_str::<SpoolMetaHeader>(trimmed)
                && hdr.__fdbase_spool_meta
            {
                meta = hdr.meta;
                continue;
            }
            if let Ok(ev) = serde_json::from_str::<LocalHarnessEvent>(trimmed) {
                events.push(ev);
            }
        }
        Ok((events, meta))
    }

    /// Marks the run acknowledged (tombstone blocks late appends) and deletes the NDJSON file.
    pub async fn acknowledge(&self, server_id: &str, run_id: &str) -> EdgeResult<bool> {
        let path = self.spool_path(server_id, run_id)?;
        let key = Self::key(server_id, run_id);
        let _guard = self.lock.lock().await;
        self.acknowledged.lock().await.insert(key);
        let file_len = tokio::fs::symlink_metadata(&path)
            .await
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.is_file())
            .map(|m| m.len())
            .unwrap_or(0);
        let removed = match tokio::fs::remove_file(&path).await {
            Ok(()) => {
                let cur = self.cached_global_bytes.load(Ordering::Relaxed);
                self.cached_global_bytes
                    .store(cur.saturating_sub(file_len), Ordering::Relaxed);
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(EdgeError::Io(e)),
        };
        if let Some(parent) = path.parent()
            && let Ok(mut rd) = tokio::fs::read_dir(parent).await
            && rd.next_entry().await.ok().flatten().is_none()
        {
            let _ = tokio::fs::remove_dir(parent).await;
        }
        Ok(removed)
    }

    pub async fn list_pending(
        &self,
        server_id: Option<&str>,
    ) -> EdgeResult<Vec<PendingSpoolEntry>> {
        let mut entries = Vec::new();
        let server_dirs: Vec<String> = if let Some(s) = server_id {
            vec![validate_safe_segment("serverId", s)?.to_string()]
        } else {
            let Ok(mut rd) = tokio::fs::read_dir(&self.spool_dir).await else {
                return Ok(Vec::new());
            };
            let mut dirs = Vec::new();
            while let Ok(Some(dent)) = rd.next_entry().await {
                if dent.file_type().await.is_ok_and(|t| t.is_dir()) {
                    dirs.push(dent.file_name().to_string_lossy().to_string());
                }
            }
            dirs
        };

        for srv in server_dirs {
            let srv_path = self.spool_dir.join(&srv);
            if tokio::fs::symlink_metadata(&srv_path)
                .await
                .is_ok_and(|m| m.file_type().is_symlink() || !m.is_dir())
            {
                continue;
            }
            let Ok(mut files) = tokio::fs::read_dir(&srv_path).await else {
                continue;
            };
            while let Ok(Some(f)) = files.next_entry().await {
                let name = f.file_name().to_string_lossy().to_string();
                if let Some(run_id) = name.strip_suffix(".ndjson")
                    && f.file_type().await.is_ok_and(|t| t.is_file())
                    && let Ok(meta) = tokio::fs::symlink_metadata(f.path()).await
                    && !meta.file_type().is_symlink()
                    && meta.is_file()
                {
                    entries.push(PendingSpoolEntry {
                        server_id: srv.clone(),
                        run_id: run_id.to_string(),
                        file_path: f.path(),
                        size_bytes: meta.len(),
                    });
                }
            }
        }
        Ok(entries)
    }
}

fn scan_spool_bytes_sync(spool_dir: &Path) -> u64 {
    let Ok(servers) = fs::read_dir(spool_dir) else {
        return 0;
    };
    let mut total = 0u64;
    for srv in servers.flatten() {
        if !srv.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        if let Ok(files) = fs::read_dir(srv.path()) {
            for f in files.flatten() {
                if f.file_name().to_string_lossy().ends_with(".ndjson")
                    && f.file_type().is_ok_and(|t| t.is_file())
                    && let Ok(meta) = fs::symlink_metadata(f.path())
                    && !meta.file_type().is_symlink()
                    && meta.is_file()
                {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

fn validate_safe_segment<'a>(label: &str, value: &'a str) -> EdgeResult<&'a str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(EdgeError::Harness {
            code: "INVALID_REQUEST",
            message: format!("invalid spool {label} '{value}'"),
        });
    }
    Ok(trimmed)
}

async fn append_private_bytes(path: &Path, bytes: &[u8]) -> EdgeResult<()> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::PermissionsExt;
        let f = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .await?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .await?;
        f
    };
    #[cfg(not(unix))]
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await?;
    file.write_all(bytes).await?;
    file.flush().await?;
    file.sync_data().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn coalescer_merges_text_deltas_and_flushes_immediately_on_tool_call() {
        let batches = Arc::new(std::sync::Mutex::new(Vec::<Vec<LocalHarnessEvent>>::new()));
        let b_clone = batches.clone();
        let coalescer = DeltaCoalescer::spawn(Duration::from_millis(200), 8 * 1024, move |b| {
            b_clone.lock().unwrap().push(b);
        });

        coalescer
            .push(LocalHarnessEvent::new(
                "r1",
                None,
                None,
                1,
                LocalHarnessEventPayload::TextDelta {
                    text: "hello ".into(),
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
                    text: "world".into(),
                    message_id: None,
                },
            ))
            .await;
        coalescer
            .push(LocalHarnessEvent::new(
                "r1",
                None,
                None,
                3,
                LocalHarnessEventPayload::ToolCall {
                    tool_call_id: "tc-1".into(),
                    tool_name: "read".into(),
                    input: None,
                    status: Some("running".into()),
                },
            ))
            .await;

        tokio::time::sleep(Duration::from_millis(40)).await;
        let locked = batches.lock().unwrap();
        assert_eq!(locked.len(), 1);
        assert_eq!(locked[0].len(), 2);
        match &locked[0][0].payload {
            LocalHarnessEventPayload::TextDelta { text, .. } => assert_eq!(text, "hello world"),
            other => panic!("expected merged TextDelta, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn transient_spool_enforces_limit_and_tombstone_on_ack() {
        let dir = tempdir().unwrap();
        let spool = TransientRunSpool::new(dir.path(), Some(2048)).unwrap();
        spool
            .write_header(
                "srv1",
                "run1",
                SpoolRunMetadata {
                    conversation_id: Some("conv1".into()),
                    lease_epoch: Some(2),
                    external_message_id: Some("msg1".into()),
                    billing_mode: Some("byos_local".into()),
                },
            )
            .await
            .unwrap();

        let ev = LocalHarnessEvent::new(
            "run1",
            Some("srv1".into()),
            Some("conv1".into()),
            1,
            LocalHarnessEventPayload::TextDelta {
                text: "chunk".into(),
                message_id: None,
            },
        );
        spool
            .append_batch("srv1", "run1", std::slice::from_ref(&ev))
            .await
            .unwrap();
        let (read_events, meta) = spool.read_all_with_meta("srv1", "run1").await.unwrap();
        assert_eq!(read_events.len(), 1);
        assert_eq!(meta.lease_epoch, Some(2));

        // Acknowledge removes file and blocks subsequent late appends
        assert!(spool.acknowledge("srv1", "run1").await.unwrap());
        assert_eq!(spool.append_batch("srv1", "run1", &[ev]).await.unwrap(), 0);
        assert!(spool.list_pending(Some("srv1")).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn transient_spool_global_cap_reconciles_after_ack_and_recovers_torn_utf8() {
        let dir = tempdir().unwrap();
        let spool = TransientRunSpool::new_with_limits(dir.path(), 2048, 2500).unwrap();
        let big_ev = LocalHarnessEvent::new(
            "runA",
            Some("srv1".into()),
            None,
            1,
            LocalHarnessEventPayload::TextDelta {
                text: "x".repeat(1400),
                message_id: None,
            },
        );
        spool
            .append_batch("srv1", "runA", std::slice::from_ref(&big_ev))
            .await
            .unwrap();
        // Second run would exceed 2500-byte global ceiling -> rejected cleanly.
        let err = spool
            .append_batch("srv1", "runB", std::slice::from_ref(&big_ev))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("global transient spool"));

        // Acknowledging runA releases cached global bytes so runB succeeds immediately.
        assert!(spool.acknowledge("srv1", "runA").await.unwrap());
        spool
            .append_batch("srv1", "runB", std::slice::from_ref(&big_ev))
            .await
            .unwrap();

        // Append torn trailing invalid UTF-8 bytes directly to runB -> valid prefix still recovers!
        let p = spool.spool_path("srv1", "runB").unwrap();
        append_private_bytes(&p, &[0xff, 0xfe, 0x80]).await.unwrap();
        let (events, _) = spool.read_all_with_meta("srv1", "runB").await.unwrap();
        assert_eq!(events.len(), 1);

        // Path traversal segments (including embedded `..`) are rejected
        assert!(spool.spool_path("srv..bad", "run1").is_err());
        assert!(spool.spool_path("srv1", "../escape").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
