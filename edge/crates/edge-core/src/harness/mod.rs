//! Local CLI Harness subsystem with 4 protocol adapters (`pi_rpc`, `codex_app_server`,
//! `claude_byok`, `acp_stdio`), `process-wrap` tree supervision, `allowed_roots` sandbox,
//! `DeltaCoalescer` (300ms / 8 KiB), 32 MiB `TransientRunSpool`, and `SyncReplayer`.

pub mod acp_stdio;
pub mod claude_byok;
pub mod codex_app_server;
pub mod pi_rpc;
pub mod sandbox;
pub mod spool;
pub mod sync_replayer;
pub mod types;

use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::discovery::{home_dir_fallback, resolve_binary_in_path};
use crate::error::{EdgeError, EdgeResult};
use crate::harness::acp_stdio::{AcpStdioAdapter, get_acp_engine_spec};
use crate::harness::claude_byok::ClaudeByokAdapter;
use crate::harness::codex_app_server::CodexAppServerAdapter;
use crate::harness::pi_rpc::PiRpcAdapter;
use crate::harness::types::{
    AdapterStartContext, DEFAULT_KILL_GRACE_MS, LocalHarnessEvent, LocalHarnessProtocol,
    LocalHarnessRunRequest, LocalHarnessSession, resolve_sandboxed_cwd,
};

/// Resolves the canonical protocol and binary name for any supported local harness engine ID.
pub fn resolve_engine_protocol_and_binary(
    engine: &str,
) -> EdgeResult<(LocalHarnessProtocol, &'static str)> {
    match engine {
        "pi" => Ok((LocalHarnessProtocol::PiRpc, "pi")),
        "codex" => Ok((LocalHarnessProtocol::CodexAppServer, "codex")),
        "claude" => Ok((LocalHarnessProtocol::ClaudeByok, "claude")),
        other => {
            if let Some(spec) = get_acp_engine_spec(other) {
                Ok((LocalHarnessProtocol::AcpStdio, spec.binary))
            } else {
                Err(EdgeError::Harness {
                    code: "UNSUPPORTED_ENGINE",
                    message: format!("unsupported local harness engine '{other}'"),
                })
            }
        }
    }
}

/// Starts a sandboxed local harness session routed to the appropriate protocol adapter.
pub async fn start_harness_session(
    request: LocalHarnessRunRequest,
    allowed_roots: &[PathBuf],
    event_tx: mpsc::Sender<LocalHarnessEvent>,
) -> EdgeResult<LocalHarnessSession> {
    let (protocol, binary_name) = resolve_engine_protocol_and_binary(&request.engine)?;
    let raw_cwd = request.cwd.clone();
    let roots_owned = allowed_roots.to_vec();
    let (resolved_cwd, binary_path) = tokio::task::spawn_blocking(move || -> EdgeResult<_> {
        let cwd = resolve_sandboxed_cwd(&raw_cwd, &roots_owned)?;
        let bin = resolve_binary_in_path(binary_name).ok_or_else(|| EdgeError::Harness {
            code: "BINARY_NOT_FOUND",
            message: format!("allowlisted binary '{binary_name}' is not installed on PATH"),
        })?;
        Ok((cwd, bin))
    })
    .await
    .map_err(|e| EdgeError::Harness {
        code: "SPAWN_ERROR",
        message: format!("harness preflight task failed: {e}"),
    })??;

    let ctx = AdapterStartContext {
        env: request.env.clone(),
        request,
        resolved_cwd,
        allowed_roots: allowed_roots.to_vec(),
        binary_path,
        home_dir: home_dir_fallback(),
        kill_grace: Duration::from_millis(DEFAULT_KILL_GRACE_MS),
        event_tx,
    };

    match protocol {
        LocalHarnessProtocol::PiRpc => PiRpcAdapter::start(ctx).await,
        LocalHarnessProtocol::CodexAppServer => CodexAppServerAdapter::start(ctx).await,
        LocalHarnessProtocol::ClaudeByok => ClaudeByokAdapter::start(ctx).await,
        LocalHarnessProtocol::AcpStdio => AcpStdioAdapter::start(ctx).await,
    }
}
