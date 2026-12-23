//! Core types, race-condition state machine, `allowed_roots` sandbox, and cross-platform
//! `process-wrap` (`tokio1`) process tree management for local CLI harnesses.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{Mutex, mpsc};

use crate::error::{EdgeError, EdgeResult};
use crate::task_executor::validate_path_in_allowed_roots;

pub const DEFAULT_KILL_GRACE_MS: u64 = 300;
pub const MAX_NDJSON_LINE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalHarnessProtocol {
    PiRpc,
    CodexAppServer,
    ClaudeByok,
    AcpStdio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalHarnessBillingMode {
    ByosLocal,
    ByokApi,
    Auto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalHarnessMcpServerConfig {
    pub name: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub server_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalHarnessRunRequest {
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_message_id: Option<String>,
    pub engine: String,
    pub prompt: String,
    pub cwd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_session_id: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub mcp_servers: Vec<LocalHarnessMcpServerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing_mode: Option<LocalHarnessBillingMode>,
    #[serde(default)]
    pub allow_personal_cli_opt_in: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionOption {
    pub option_id: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionDecision {
    pub request_id: String,
    pub behavior: String, // "allow" | "deny"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub option_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>, // "once" | "session"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_input: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalHarnessUsage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LocalHarnessEventPayload {
    TextDelta {
        text: String,
        #[serde(rename = "messageId", skip_serializing_if = "Option::is_none")]
        message_id: Option<String>,
    },
    ThinkingDelta {
        text: String,
        #[serde(rename = "messageId", skip_serializing_if = "Option::is_none")]
        message_id: Option<String>,
    },
    ToolCall {
        #[serde(rename = "toolCallId")]
        tool_call_id: String,
        #[serde(rename = "toolName")]
        tool_name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        input: Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<String>,
    },
    ToolResult {
        #[serde(rename = "toolCallId")]
        tool_call_id: String,
        #[serde(rename = "toolName", skip_serializing_if = "Option::is_none")]
        tool_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output: Option<serde_json::Value>,
        #[serde(rename = "isError", skip_serializing_if = "Option::is_none")]
        is_error: Option<bool>,
    },
    PermissionRequest {
        #[serde(rename = "requestId")]
        request_id: String,
        #[serde(rename = "toolName")]
        tool_name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        options: Vec<PermissionOption>,
        #[serde(rename = "rawKind", skip_serializing_if = "Option::is_none")]
        raw_kind: Option<String>,
    },
    Artifact {
        name: String,
        #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        content: Option<String>,
    },
    Done {
        #[serde(rename = "stopReason", skip_serializing_if = "Option::is_none")]
        stop_reason: Option<String>,
        #[serde(rename = "externalSessionId", skip_serializing_if = "Option::is_none")]
        external_session_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        content: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        usage: Option<LocalHarnessUsage>,
        #[serde(rename = "billingMode", skip_serializing_if = "Option::is_none")]
        billing_mode: Option<String>,
    },
    Error {
        code: String,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        recoverable: Option<bool>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalHarnessEvent {
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    pub seq: u64,
    pub timestamp: String,
    #[serde(flatten)]
    pub payload: LocalHarnessEventPayload,
}

impl LocalHarnessEvent {
    pub fn new(
        run_id: impl Into<String>,
        server_id: Option<String>,
        conversation_id: Option<String>,
        seq: u64,
        payload: LocalHarnessEventPayload,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            server_id,
            conversation_id,
            seq,
            timestamp: Utc::now().to_rfc3339(),
            payload,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunLifecycleState {
    Idle,
    Starting,
    Running,
    AwaitingPermission,
    Cancelling,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone)]
pub struct QueuedSteerEntry {
    pub prompt: String,
    pub mode: String, // "steer" | "follow_up"
}

pub type PermissionResponder = Box<dyn FnOnce(PermissionDecision) + Send>;

/// Deterministic CAS race-condition guard for concurrent permission approvals,
/// queued steers, and idempotent cancellation transitions.
pub struct RunRaceStateMachine {
    state: RunLifecycleState,
    pending_permissions: HashMap<String, PermissionResponder>,
    resolved_permissions: HashSet<String>,
    queued_steers: Vec<QueuedSteerEntry>,
    seq: u64,
}

impl Default for RunRaceStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl RunRaceStateMachine {
    pub fn new() -> Self {
        Self {
            state: RunLifecycleState::Idle,
            pending_permissions: HashMap::new(),
            resolved_permissions: HashSet::new(),
            queued_steers: Vec::new(),
            seq: 0,
        }
    }

    pub fn state(&self) -> RunLifecycleState {
        self.state
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self.state,
            RunLifecycleState::Completed
                | RunLifecycleState::Cancelled
                | RunLifecycleState::Failed
        )
    }

    pub fn is_cancelling_or_terminal(&self) -> bool {
        self.state == RunLifecycleState::Cancelling || self.is_terminal()
    }

    pub fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    pub fn mark_starting(&mut self) -> EdgeResult<()> {
        if self.state != RunLifecycleState::Idle {
            return Err(EdgeError::Harness {
                code: "INVALID_STATE",
                message: format!("cannot transition to starting from {:?}", self.state),
            });
        }
        self.state = RunLifecycleState::Starting;
        Ok(())
    }

    pub fn mark_running(&mut self) {
        if self.is_cancelling_or_terminal() {
            return;
        }
        self.state = if self.pending_permissions.is_empty() {
            RunLifecycleState::Running
        } else {
            RunLifecycleState::AwaitingPermission
        };
    }

    pub fn register_permission(
        &mut self,
        request_id: String,
        respond: PermissionResponder,
    ) -> bool {
        if self.is_cancelling_or_terminal() {
            respond(PermissionDecision {
                request_id,
                behavior: "deny".to_string(),
                option_id: None,
                scope: None,
                reason: Some("Run is cancelling or terminated".to_string()),
                updated_input: None,
            });
            return false;
        }
        if self.pending_permissions.contains_key(&request_id)
            || self.resolved_permissions.contains(&request_id)
        {
            return false;
        }
        self.pending_permissions.insert(request_id, respond);
        self.state = RunLifecycleState::AwaitingPermission;
        true
    }

    /// Atomically resolves a pending permission request (first writer wins CAS).
    pub fn resolve_permission(&mut self, decision: PermissionDecision) -> bool {
        if self.is_cancelling_or_terminal() || self.resolved_permissions.contains(&decision.request_id)
        {
            return false;
        }
        let Some(responder) = self.pending_permissions.remove(&decision.request_id) else {
            return false;
        };
        self.resolved_permissions.insert(decision.request_id.clone());
        if self.pending_permissions.is_empty() && !self.is_cancelling_or_terminal() {
            self.state = RunLifecycleState::Running;
        }
        responder(decision);
        true
    }

    pub fn prepare_steer(&mut self, prompt: String, mode: String) -> EdgeResult<bool> {
        if self.is_cancelling_or_terminal() {
            return Err(EdgeError::Harness {
                code: "INVALID_STATE",
                message: format!("cannot steer run in state {:?}", self.state),
            });
        }
        if matches!(
            self.state,
            RunLifecycleState::AwaitingPermission | RunLifecycleState::Starting
        ) {
            self.queued_steers.push(QueuedSteerEntry { prompt, mode });
            return Ok(false);
        }
        Ok(true)
    }

    pub fn drain_queued_steers(&mut self) -> Vec<QueuedSteerEntry> {
        if !self.pending_permissions.is_empty() || self.is_cancelling_or_terminal() {
            return Vec::new();
        }
        std::mem::take(&mut self.queued_steers)
    }

    pub fn begin_cancel(&mut self, reason: &str) -> bool {
        if self.is_terminal() {
            return false;
        }
        let first = self.state != RunLifecycleState::Cancelling;
        self.state = RunLifecycleState::Cancelling;
        self.queued_steers.clear();
        for (req_id, responder) in self.pending_permissions.drain() {
            self.resolved_permissions.insert(req_id.clone());
            responder(PermissionDecision {
                request_id: req_id,
                behavior: "deny".to_string(),
                option_id: None,
                scope: None,
                reason: Some(reason.to_string()),
                updated_input: None,
            });
        }
        first
    }

    pub fn mark_completed(&mut self) -> bool {
        if self.is_terminal() {
            return false;
        }
        self.pending_permissions.clear();
        self.queued_steers.clear();
        self.state = RunLifecycleState::Completed;
        true
    }

    pub fn mark_cancelled(&mut self) -> bool {
        if self.is_terminal() {
            return false;
        }
        self.pending_permissions.clear();
        self.queued_steers.clear();
        self.state = RunLifecycleState::Cancelled;
        true
    }

    pub fn mark_failed(&mut self) -> bool {
        if self.is_terminal() {
            return false;
        }
        self.pending_permissions.clear();
        self.queued_steers.clear();
        self.state = RunLifecycleState::Failed;
        true
    }
}

/// Validates CLI extra arguments against control/NUL characters and oversized payloads.
pub fn sanitize_extra_args(args: &[String]) -> EdgeResult<Vec<String>> {
    let mut clean = Vec::with_capacity(args.len());
    for arg in args {
        if arg.len() > 4096 || arg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(EdgeError::Harness {
                code: "INVALID_REQUEST",
                message: "harness CLI arguments must not contain control characters".to_string(),
            });
        }
        clean.push(arg.clone());
    }
    Ok(clean)
}

/// Enforces `allowed_roots` `canonicalize` sandbox for harness `cwd`.
pub fn resolve_sandboxed_cwd(raw_cwd: &str, allowed_roots: &[PathBuf]) -> EdgeResult<PathBuf> {
    let canonical = validate_path_in_allowed_roots(raw_cwd, allowed_roots, true)?;
    if !canonical.is_dir() {
        return Err(EdgeError::Harness {
            code: "INVALID_CWD",
            message: format!("cwd is not a directory: {}", canonical.display()),
        });
    }
    Ok(canonical)
}

/// Cross-platform child process handle backed by `process-wrap` (`tokio1`):
/// - Unix: `ProcessGroup::leader()` + `KillOnDrop` (signals entire `-pgid` process group)
/// - Windows: `JobObject` + `CreationFlags(CREATE_NO_WINDOW)` + `KillOnDrop`
pub struct ManagedProcess {
    child: Mutex<Box<dyn ChildWrapper>>,
    pid: Option<u32>,
}

pub struct SpawnedManagedProcess {
    pub process: Arc<ManagedProcess>,
    pub stdin: ChildStdin,
    pub stdout: ChildStdout,
    pub stderr: ChildStderr,
}

impl ManagedProcess {
    pub fn spawn(
        binary: &Path,
        args: &[String],
        cwd: &Path,
        env: &HashMap<String, String>,
    ) -> EdgeResult<SpawnedManagedProcess> {
        let mut wrap = CommandWrap::with_new(binary, |cmd| {
            cmd.args(args)
                .current_dir(cwd)
                .env_clear()
                .envs(env)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
        });

        #[cfg(unix)]
        {
            use process_wrap::tokio::ProcessGroup;
            wrap.wrap(ProcessGroup::leader());
        }

        #[cfg(windows)]
        {
            use process_wrap::tokio::{CreationFlags, JobObject};
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            wrap.wrap(CreationFlags(CREATE_NO_WINDOW));
            wrap.wrap(JobObject);
        }

        wrap.wrap(KillOnDrop);

        let mut child = wrap.spawn().map_err(|e| EdgeError::Harness {
            code: "SPAWN_ERROR",
            message: format!("failed to spawn '{}': {e}", binary.display()),
        })?;

        let pid = child.id();
        let stdin = child.stdin().take().ok_or_else(|| EdgeError::Harness {
            code: "SPAWN_ERROR",
            message: "failed to capture child stdin".to_string(),
        })?;
        let stdout = child.stdout().take().ok_or_else(|| EdgeError::Harness {
            code: "SPAWN_ERROR",
            message: "failed to capture child stdout".to_string(),
        })?;
        let stderr = child.stderr().take().ok_or_else(|| EdgeError::Harness {
            code: "SPAWN_ERROR",
            message: "failed to capture child stderr".to_string(),
        })?;

        Ok(SpawnedManagedProcess {
            process: Arc::new(Self {
                child: Mutex::new(child),
                pid,
            }),
            stdin,
            stdout,
            stderr,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Gracefully terminates the entire process tree (Unix PGID `SIGTERM` -> `SIGKILL`,
    /// Windows `JobObject` termination) within `<= 1s`.
    pub async fn kill_tree(&self, grace: Duration) {
        let mut guard = self.child.lock().await;
        #[cfg(unix)]
        {
            let _ = guard.signal(libc::SIGTERM);
            let bounded = grace.clamp(Duration::from_millis(50), Duration::from_millis(500));
            if tokio::time::timeout(bounded, guard.wait()).await.is_ok() {
                return;
            }
        }
        #[cfg(not(unix))]
        let _ = grace;

        let _ = std::pin::Pin::from(guard.kill()).await;
        let _ = tokio::time::timeout(Duration::from_millis(400), guard.wait()).await;
    }

    pub async fn wait(&self) -> std::io::Result<std::process::ExitStatus> {
        let mut guard = self.child.lock().await;
        guard.wait().await
    }
}

/// Spawns an NDJSON writer task owning `ChildStdin`.
pub fn spawn_stdin_json_writer(mut stdin: ChildStdin) -> mpsc::Sender<serde_json::Value> {
    let (tx, mut rx) = mpsc::channel::<serde_json::Value>(64);
    tokio::spawn(async move {
        while let Some(val) = rx.recv().await {
            if let Ok(mut line) = serde_json::to_string(&val) {
                line.push('\n');
                if stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                let _ = stdin.flush().await;
            }
        }
        let _ = stdin.shutdown().await;
    });
    tx
}

/// Reads NDJSON lines from any `AsyncRead` stream with a strict 8 MiB single-line OOM guard.
/// Unlike `read_until(b'\n', ...)`, oversized lines are discarded incrementally without ever
/// buffering more than `MAX_NDJSON_LINE_BYTES` bytes in memory.
pub async fn read_ndjson_lines<R, F>(stdout: R, mut on_line: F)
where
    R: tokio::io::AsyncRead + Unpin,
    F: FnMut(String),
{
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::with_capacity(4096);
    let mut discarding = false;
    loop {
        let avail = match reader.fill_buf().await {
            Ok([]) => break,
            Ok(chunk) => chunk,
            Err(_) => break,
        };
        let mut consumed = 0usize;
        while consumed < avail.len() {
            let rem = &avail[consumed..];
            if let Some(nl) = rem.iter().position(|&b| b == b'\n') {
                if !discarding {
                    let seg = &rem[..nl];
                    if buf.len() + seg.len() <= MAX_NDJSON_LINE_BYTES {
                        buf.extend_from_slice(seg);
                        emit_trimmed_utf8_line(&buf, &mut on_line);
                    }
                    buf.clear();
                } else {
                    discarding = false;
                }
                consumed += nl + 1;
            } else {
                if !discarding {
                    if buf.len() + rem.len() > MAX_NDJSON_LINE_BYTES {
                        buf.clear();
                        discarding = true;
                    } else {
                        buf.extend_from_slice(rem);
                    }
                }
                consumed = avail.len();
            }
        }
        reader.consume(consumed);
    }
    if !discarding && !buf.is_empty() {
        emit_trimmed_utf8_line(&buf, &mut on_line);
    }
}

#[inline]
fn emit_trimmed_utf8_line<F>(buf: &[u8], on_line: &mut F)
where
    F: FnMut(String),
{
    if let Ok(text) = std::str::from_utf8(buf) {
        let trimmed = text.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            on_line(trimmed.to_owned());
        }
    }
}

/// Captures bounded stderr output (up to 16 KiB) in the background.
pub fn spawn_stderr_collector(mut stderr: ChildStderr) -> Arc<Mutex<String>> {
    let buf = Arc::new(Mutex::new(String::new()));
    let target = buf.clone();
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut chunk = [0u8; 2048];
        loop {
            match stderr.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut guard = target.lock().await;
                    if guard.len() < 16_384 {
                        guard.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    }
                }
            }
        }
    });
    buf
}

/// Context passed into each harness adapter's `start()` implementation.
pub struct AdapterStartContext {
    pub request: LocalHarnessRunRequest,
    pub resolved_cwd: PathBuf,
    pub binary_path: PathBuf,
    pub env: HashMap<String, String>,
    pub home_dir: Option<PathBuf>,
    pub kill_grace: Duration,
    pub event_tx: mpsc::Sender<LocalHarnessEvent>,
}

/// Running local harness session handle returned by adapters.
pub struct LocalHarnessSession {
    pub run_id: String,
    pub engine: String,
    pub protocol: LocalHarnessProtocol,
    pub pid: Option<u32>,
    pub state_machine: Arc<Mutex<RunRaceStateMachine>>,
    pub process: Arc<ManagedProcess>,
    pub steer_tx: mpsc::Sender<(String, String)>,
    pub cancel_tx: mpsc::Sender<String>,
    pub exit_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl LocalHarnessSession {
    pub async fn steer(&self, prompt: String, mode: &str) -> EdgeResult<()> {
        self.steer_tx
            .send((prompt, mode.to_string()))
            .await
            .map_err(|_| EdgeError::Harness {
                code: "INVALID_STATE",
                message: "session steer channel closed".to_string(),
            })
    }

    pub async fn respond_permission(&self, decision: PermissionDecision) -> bool {
        let mut sm = self.state_machine.lock().await;
        sm.resolve_permission(decision)
    }

    pub async fn cancel(&self, reason: &str) {
        let _ = self.cancel_tx.send(reason.to_string()).await;
        self.process
            .kill_tree(Duration::from_millis(DEFAULT_KILL_GRACE_MS))
            .await;
    }

    pub async fn wait_for_exit(&self) {
        if let Some(handle) = self.exit_handle.lock().await.take() {
            let _ = handle.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn race_state_machine_enforces_cas_permission_and_steer_queue() {
        let mut sm = RunRaceStateMachine::new();
        sm.mark_starting().unwrap();
        sm.mark_running();

        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap_clone = captured.clone();
        assert!(sm.register_permission(
            "perm-1".to_string(),
            Box::new(move |dec| {
                cap_clone.lock().unwrap().push(dec.behavior);
            }),
        ));
        assert_eq!(sm.state(), RunLifecycleState::AwaitingPermission);

        // Steer while awaiting permission is queued, not dispatched immediately
        assert!(!sm.prepare_steer("continue".into(), "steer".into()).unwrap());

        // First approval wins CAS; second approval is rejected
        assert!(sm.resolve_permission(PermissionDecision {
            request_id: "perm-1".into(),
            behavior: "allow".into(),
            option_id: None,
            scope: None,
            reason: None,
            updated_input: None,
        }));
        assert!(!sm.resolve_permission(PermissionDecision {
            request_id: "perm-1".into(),
            behavior: "deny".into(),
            option_id: None,
            scope: None,
            reason: None,
            updated_input: None,
        }));
        assert_eq!(captured.lock().unwrap().as_slice(), &["allow"]);
        assert_eq!(sm.drain_queued_steers().len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_wrap_kills_entire_process_tree_including_grandchild() {
        let dir = tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let script = format!(
            "sleep 30 & echo $! > '{}' ; wait",
            pid_file.to_string_lossy()
        );
        let env: HashMap<String, String> = std::env::vars().collect();
        let spawned = ManagedProcess::spawn(
            Path::new("/bin/sh"),
            &["-c".to_string(), script],
            dir.path(),
            &env,
        )
        .unwrap();

        // Wait for grandchild PID to be written
        let mut grandchild_pid: Option<i32> = None;
        for _ in 0..50 {
            if let Ok(txt) = std::fs::read_to_string(&pid_file)
                && let Ok(p) = txt.trim().parse::<i32>()
            {
                grandchild_pid = Some(p);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let gpid = grandchild_pid.expect("grandchild sleep should have started");

        // Kill entire process group via process-wrap
        spawned.process.kill_tree(Duration::from_millis(100)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Verify grandchild is dead (`kill(gpid, 0)` returns -1 with ESRCH)
        let alive = unsafe { libc::kill(gpid, 0) } == 0;
        assert!(!alive, "grandchild process {gpid} should have been killed with process group");
    }
}
