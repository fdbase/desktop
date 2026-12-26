//! `edge-core`: Shared headless runtime core for both `fdbase-node` (standalone edge daemon)
//! and `fdbase-edge` (desktop native sidecar).
//!
//! **Strict architectural invariant**: This crate MUST NEVER depend on `edge-audio` or any
//! desktop/audio OS FFI crates so `fdbase-node` stays cleanly cross-compilable for headless servers.

pub mod compute_node;
pub mod credentials;
pub mod desktop_ops;
pub mod diagnostics;
pub mod discovery;
pub mod error;
pub mod harness;
pub mod ipc;
pub mod lifecycle;
pub mod task_executor;
pub mod tls;
pub mod watch_folder;

pub use error::{EdgeError, EdgeResult};
