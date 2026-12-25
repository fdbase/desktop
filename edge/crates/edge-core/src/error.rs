//! Unified error types for `edge-core`.

use thiserror::Error;

/// Top-level error enum returned across `edge-core` subsystems.
#[derive(Debug, Error)]
pub enum EdgeError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("TLS SPKI fingerprint mismatch: expected {expected}, got {actual}")]
    TlsPinMismatch { expected: String, actual: String },

    #[error("credential store error: {0}")]
    Credentials(String),

    #[error("IPC error: {0}")]
    Ipc(String),

    #[error("sandbox violation ({code}): {message}")]
    Sandbox { code: &'static str, message: String },

    #[error("SSRF blocked: {0}")]
    SsrfBlocked(String),

    #[error("compute node protocol error ({rpc_code} / {error_code}): {message}")]
    ComputeNodeRpc {
        rpc_code: i32,
        error_code: &'static str,
        message: String,
    },

    #[error("harness error ({code}): {message}")]
    Harness { code: &'static str, message: String },

    #[error("watch folder error: {0}")]
    WatchFolder(String),

    #[error("task executor error ({code}): {message}")]
    TaskExecutor { code: &'static str, message: String },

    #[error("discovery error: {0}")]
    Discovery(String),

    #[error("diagnostics error ({code}): {message}")]
    Diagnostics { code: &'static str, message: String },

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type EdgeResult<T> = Result<T, EdgeError>;
