//! Local LAN mDNS discovery (`_fdbase._tcp.local.`) plus read-only local CLI agent
//! and loopback LLM inference server probing (aligned with `desktop/src/local-discovery.ts`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use chrono::Utc;
use futures_util::future::join_all;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::RwLock;

use crate::error::{EdgeError, EdgeResult};
use crate::task_executor::assert_loopback_url;
use crate::tls::ensure_ring_crypto_provider;

pub const MDNS_FDBASE_SERVICE_TYPE: &str = "_fdbase._tcp.local.";
pub const DEFAULT_CLI_PROBE_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_LOCAL_MODEL_PROBE_TIMEOUT_MS: u64 = 1_500;
pub const DEFAULT_DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(60);
pub const LOCAL_ASR_ENGINE_ID: &str = "ext-local-asr";
pub const DEFAULT_LOCAL_ASR_BASE_URL: &str = "http://127.0.0.1:18095";
pub const LOCAL_ASR_CLI_BINARY: &str = "local-asr";

static LOOPBACK_HTTP_CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
static DISCOVERY_CACHE: OnceLock<RwLock<Option<(Instant, LocalIntelligenceDiscoveryResult)>>> =
    OnceLock::new();

fn discovery_cache() -> &'static RwLock<Option<(Instant, LocalIntelligenceDiscoveryResult)>> {
    DISCOVERY_CACHE.get_or_init(|| RwLock::new(None))
}

/// Builds a lightweight loopback-only `reqwest::Client` without loading the OS TLS root store.
pub fn build_loopback_http_client(timeout: Duration) -> EdgeResult<reqwest::Client> {
    let provider = ensure_ring_crypto_provider();
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EdgeError::Tls(format!("failed to build loopback rustls config: {e}")))?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .pool_max_idle_per_host(4)
        .user_agent(concat!("FDBase-Edge/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| EdgeError::Discovery(format!("failed to build loopback HTTP client: {e}")))
}

fn shared_loopback_http_client() -> Option<reqwest::Client> {
    LOOPBACK_HTTP_CLIENT
        .get_or_init(|| {
            build_loopback_http_client(Duration::from_millis(DEFAULT_LOCAL_MODEL_PROBE_TIMEOUT_MS))
                .ok()
        })
        .clone()
}

const SCRUBBED_PROBE_ENV_KEYS: &[&str] = &[
    "DATABASE_URL",
    "FDBASE_DATABASE_URL",
    "FDBASE_DATABASE_DIRECT_URL",
    "FDBASE_MASTER_KEY",
    "FDBASE_IPC_TOKEN",
    "FDBASE_EDGE_TOKEN",
    "FDBASE_NODE_TOKEN",
    "FDBASE_API_TOKEN",
    "FDBASE_TOKEN",
    "FDBASE_PAT",
    "FDBASE_SERVER_TOKEN",
    "FDBASE_REFRESH_TOKEN",
    "FDBASE_SESSION_TOKEN",
    "FDBASE_SECRET",
    "FDBASE_SECRET_KEY",
    "FDBASE_ENCRYPTION_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_OAUTH_TOKEN",
];

/// Returns true if `key` matches an FDBase credential or generic secret env pattern that
/// must never be inherited by or injected into spawned child processes.
/// Intentionally preserves non-secret FDBase config vars (e.g. `FDBASE_TRACE_ID`,
/// `FDBASE_SERVER_URL`) and third-party model API keys (`*_API_KEY`).
pub fn is_scrubbed_secret_env_key(key: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    if SCRUBBED_PROBE_ENV_KEYS.contains(&up.as_str()) {
        return true;
    }
    if up.starts_with("FDBASE_")
        && (up.ends_with("_TOKEN")
            || up.ends_with("_SECRET")
            || up.ends_with("_KEY")
            || up.ends_with("_PASSWORD")
            || up.ends_with("_PAT"))
    {
        return true;
    }
    up.ends_with("_SECRET") || up.ends_with("_SECRET_KEY")
}

const MAX_CLI_PROBE_OUTPUT_BYTES: u64 = 64 * 1024;
const MAX_LOCAL_MODEL_PROBE_RESPONSE_BYTES: usize = 1024 * 1024;

/// Canonical deny-list of dangerous environment variable keys that must never be injected into
/// spawned local CLI harness child processes (covers dynamic linker hijacking, interpreter
/// startup hooks, shell/git command injection, TLS/proxy hijacking, and ADR-08 / DB secrets).
pub const FORBIDDEN_HARNESS_ENV_KEYS: &[&str] = &[
    "PATH",
    "PATHEXT",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "ELECTRON_RUN_AS_NODE",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "RUBYOPT",
    "PERL5OPT",
    "BASH_ENV",
    "ZDOTDIR",
    "ENV",
    "IFS",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_OAUTH_TOKEN",
    "DATABASE_URL",
    "FDBASE_DATABASE_URL",
    "FDBASE_DATABASE_DIRECT_URL",
    "FDBASE_MASTER_KEY",
    "FDBASE_IPC_TOKEN",
    "FDBASE_EDGE_TOKEN",
    "FDBASE_NODE_TOKEN",
    "FDBASE_API_TOKEN",
    "FDBASE_TOKEN",
    "FDBASE_PAT",
    "FDBASE_SERVER_TOKEN",
    "FDBASE_REFRESH_TOKEN",
    "FDBASE_SESSION_TOKEN",
    "FDBASE_SECRET",
    "FDBASE_SECRET_KEY",
    "FDBASE_ENCRYPTION_KEY",
];

/// Returns true if `key` is forbidden for caller-supplied harness environment overrides.
pub fn is_forbidden_env_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'=')
    {
        return true;
    }
    let up = trimmed.to_ascii_uppercase();
    FORBIDDEN_HARNESS_ENV_KEYS.contains(&up.as_str())
        || is_scrubbed_secret_env_key(&up)
        || up.starts_with("BASH_FUNC_")
        || up.starts_with("LD_")
        || up.starts_with("DYLD_")
}

/// Safely overlays caller-provided `extra_env` onto a sanitized base environment, dropping any
/// forbidden keys, `extra_scrub` keys, or control-character/oversized values.
pub fn apply_sanitized_extra_env(
    base: &mut HashMap<String, String>,
    extra_env: &HashMap<String, String>,
    extra_scrub: &[&str],
) {
    let extra_upper: HashSet<String> = extra_scrub.iter().map(|k| k.to_ascii_uppercase()).collect();
    for (k, v) in extra_env {
        if is_forbidden_env_key(k) {
            continue;
        }
        let up = k.to_ascii_uppercase();
        if extra_upper.contains(&up) {
            continue;
        }
        if v.len() > 4096 || v.bytes().any(|b| b < 0x20 || b == 0x7f) {
            continue;
        }
        base.insert(k.clone(), v.clone());
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalCliAgentSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub binary: &'static str,
    pub protocol: &'static str,
    pub version_args: &'static [&'static str],
    pub auth_status_args: &'static [&'static str],
    pub auth_marker_rel_paths: &'static [&'static str],
    pub auth_env_presence_vars: &'static [&'static str],
    pub capabilities: &'static [&'static str],
    pub byok_only_compliance: bool,
}

pub const LOCAL_CLI_AGENT_SPECS: &[LocalCliAgentSpec] = &[
    LocalCliAgentSpec {
        id: "pi",
        display_name: "Pi Coding Agent",
        binary: "pi",
        protocol: "pi-rpc",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".pi/agent/auth.json", ".pi/settings.json"],
        auth_env_presence_vars: &[
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENROUTER_API_KEY",
        ],
        capabilities: &["streaming", "steer", "fork", "byok"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "codex",
        display_name: "OpenAI Codex CLI",
        binary: "codex",
        protocol: "codex-app-server",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".codex/auth.json"],
        auth_env_presence_vars: &["OPENAI_API_KEY", "CODEX_API_KEY"],
        capabilities: &["streaming", "app_server", "mcp", "byos_local"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "claude",
        display_name: "Claude Code CLI",
        binary: "claude",
        protocol: "cli",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[],
        auth_env_presence_vars: &["ANTHROPIC_API_KEY"],
        capabilities: &["streaming", "mcp", "byok_api_key_only"],
        byok_only_compliance: true,
    },
    LocalCliAgentSpec {
        id: "opencode",
        display_name: "OpenCode",
        binary: "opencode",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[
            ".local/share/opencode/auth.json",
            ".config/opencode/opencode.json",
        ],
        auth_env_presence_vars: &["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byok"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "dsh",
        display_name: "DeepSeek Harness",
        binary: "dsh",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".dsh/settings.json", ".config/dsh/settings.json"],
        auth_env_presence_vars: &["DEEPSEEK_API_KEY", "OPENAI_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byok"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "goose",
        display_name: "Goose",
        binary: "goose",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".config/goose/config.yaml", ".config/goose/profiles.yaml"],
        auth_env_presence_vars: &["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byok"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "gemini",
        display_name: "Gemini CLI",
        binary: "gemini",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".gemini/settings.json"],
        auth_env_presence_vars: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byok"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "qwen",
        display_name: "Qwen Code",
        binary: "qwen",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".qwen/settings.json"],
        auth_env_presence_vars: &["DASHSCOPE_API_KEY", "OPENAI_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byok"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "agy",
        display_name: "Google Antigravity CLI",
        binary: "agy",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &["login", "--status"],
        auth_marker_rel_paths: &[".gemini/antigravity-cli"],
        auth_env_presence_vars: &["GEMINI_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byos_local"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "omp",
        display_name: "Oh My Pi",
        binary: "omp",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".omp/auth.json", ".omp/settings.json"],
        auth_env_presence_vars: &["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byok"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "cline",
        display_name: "Cline CLI",
        binary: "cline",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".cline/config.json"],
        auth_env_presence_vars: &["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byok"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "codex-acp",
        display_name: "Codex ACP Bridge",
        binary: "codex-acp",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[".codex/auth.json"],
        auth_env_presence_vars: &["OPENAI_API_KEY", "CODEX_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byos_local"],
        byok_only_compliance: false,
    },
    LocalCliAgentSpec {
        id: "claude-agent-acp",
        display_name: "Claude Agent ACP",
        binary: "claude-agent-acp",
        protocol: "acp-stdio",
        version_args: &["--version"],
        auth_status_args: &[],
        auth_marker_rel_paths: &[],
        auth_env_presence_vars: &["ANTHROPIC_API_KEY"],
        capabilities: &["streaming", "acp", "mcp", "byok_api_key_only"],
        byok_only_compliance: true,
    },
];

pub fn get_cli_agent_spec(id: &str) -> Option<&'static LocalCliAgentSpec> {
    LOCAL_CLI_AGENT_SPECS.iter().find(|s| s.id == id)
}

#[derive(Debug, Clone, Copy)]
pub struct LocalModelServerSpec {
    pub engine: &'static str,
    pub display_name: &'static str,
    pub base_url: &'static str,
    pub probe_path: &'static str,
    pub protocol: &'static str,
}

pub const LOCAL_MODEL_SERVER_SPECS: &[LocalModelServerSpec] = &[
    LocalModelServerSpec {
        engine: "ollama",
        display_name: "Ollama",
        base_url: "http://127.0.0.1:11434",
        probe_path: "/api/tags",
        protocol: "ollama",
    },
    LocalModelServerSpec {
        engine: "lmstudio",
        display_name: "LM Studio",
        base_url: "http://127.0.0.1:1234",
        probe_path: "/v1/models",
        protocol: "openai",
    },
    LocalModelServerSpec {
        engine: "vllm",
        display_name: "vLLM",
        base_url: "http://127.0.0.1:8000",
        probe_path: "/v1/models",
        protocol: "openai",
    },
    LocalModelServerSpec {
        engine: "mlx",
        display_name: "MLX LM",
        base_url: "http://127.0.0.1:8080",
        probe_path: "/v1/models",
        protocol: "openai",
    },
    LocalModelServerSpec {
        engine: LOCAL_ASR_ENGINE_ID,
        display_name: "FDBase Local ASR (ext-local-asr)",
        base_url: DEFAULT_LOCAL_ASR_BASE_URL,
        probe_path: "/healthz",
        protocol: "local_asr",
    },
];

pub fn get_local_model_server_spec(engine: &str) -> Option<&'static LocalModelServerSpec> {
    LOCAL_MODEL_SERVER_SPECS.iter().find(|s| s.engine == engine)
}

/// Resolves the loopback base URL for an allowlisted local model/ASR server.
/// - For `ollama`, honors a loopback-validated `OLLAMA_HOST` override.
/// - For `ext-local-asr`, honors loopback-validated `FDBASE_LOCAL_ASR_URL` or `LOCAL_ASR_HOST`.
pub fn resolve_local_model_base_url(spec: &LocalModelServerSpec) -> String {
    let env_override = if spec.engine == "ollama" {
        std::env::var("OLLAMA_HOST").ok()
    } else if spec.engine == LOCAL_ASR_ENGINE_ID {
        std::env::var("FDBASE_LOCAL_ASR_URL")
            .ok()
            .or_else(|| std::env::var("LOCAL_ASR_HOST").ok())
    } else {
        None
    };
    if let Some(raw) = env_override {
        let trimmed = raw.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                trimmed.to_string()
            } else {
                format!("http://{trimmed}")
            };
            if assert_loopback_url(&candidate).is_ok() {
                return candidate;
            }
        }
    }
    spec.base_url.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredCliAgent {
    pub id: String,
    pub display_name: String,
    pub binary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub protocol: String,
    pub auth_ready: bool,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredLocalModelDetail {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredLocalModelServer {
    pub engine: String,
    pub base_url: String,
    pub probe_url: String,
    pub protocol: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub models: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_details: Option<Vec<DiscoveredLocalModelDetail>>,
}

/// Health & capability probe snapshot for a local zero-cost ASR runtime (`ext-local-asr`
/// loopback daemon and/or on-demand `local-asr` CLI binary).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredLocalAsr {
    pub engine: String,
    pub available: bool,
    pub http_online: bool,
    pub base_url: String,
    pub probe_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub cli_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_version: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalIntelligenceDiscoveryResult {
    pub discovered_at: String,
    pub installed_agents: Vec<DiscoveredCliAgent>,
    pub cli_agents: Vec<DiscoveredCliAgent>,
    pub local_models: Vec<DiscoveredLocalModelServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_asr: Option<DiscoveredLocalAsr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredMdnsService {
    pub fullname: String,
    pub hostname: String,
    pub port: u16,
    pub addresses: Vec<String>,
    pub url: String,
    pub properties: HashMap<String, String>,
}

/// Discovers FDBase servers advertising `_fdbase._tcp.local.` via mDNS-SD for `duration`.
pub async fn discover_lan_fdbase_services(
    duration: Duration,
) -> EdgeResult<Vec<DiscoveredMdnsService>> {
    let bounded = duration.clamp(Duration::from_millis(200), Duration::from_secs(10));
    tokio::task::spawn_blocking(move || discover_lan_fdbase_services_blocking(bounded))
        .await
        .map_err(|e| EdgeError::Discovery(format!("mDNS discovery task failed: {e}")))?
}

fn discover_lan_fdbase_services_blocking(
    duration: Duration,
) -> EdgeResult<Vec<DiscoveredMdnsService>> {
    let daemon = ServiceDaemon::new()
        .map_err(|e| EdgeError::Discovery(format!("mDNS daemon init failed: {e}")))?;
    let receiver = daemon
        .browse(MDNS_FDBASE_SERVICE_TYPE)
        .map_err(|e| EdgeError::Discovery(format!("mDNS browse failed: {e}")))?;

    let deadline = Instant::now() + duration;
    let mut found: HashMap<String, DiscoveredMdnsService> = HashMap::new();

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining.min(Duration::from_millis(200))) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let fullname = info.get_fullname().to_string();
                let hostname = info.get_hostname().trim_end_matches('.').to_string();
                let port = info.get_port();
                let mut addresses: Vec<String> = info
                    .get_addresses()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                addresses.sort();
                let mut properties = HashMap::new();
                for prop in info.get_properties().iter() {
                    properties.insert(prop.key().to_string(), prop.val_str().to_string());
                }
                let scheme = properties
                    .get("scheme")
                    .or_else(|| properties.get("proto"))
                    .map(|s| s.as_str())
                    .filter(|s| *s == "https" || *s == "http")
                    .unwrap_or("http");
                let host_for_url = addresses
                    .iter()
                    .find(|a| !a.contains(':'))
                    .cloned()
                    .unwrap_or_else(|| hostname.clone());
                let url = format!("{scheme}://{host_for_url}:{port}");
                found.insert(
                    fullname.clone(),
                    DiscoveredMdnsService {
                        fullname,
                        hostname,
                        port,
                        addresses,
                        url,
                        properties,
                    },
                );
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }

    let _ = daemon.stop_browse(MDNS_FDBASE_SERVICE_TYPE);
    let _ = daemon.shutdown();

    let mut list: Vec<DiscoveredMdnsService> = found.into_values().collect();
    list.sort_by(|a, b| a.fullname.cmp(&b.fullname));
    Ok(list)
}

fn collect_path_search_dirs(home_dir: Option<&Path>) -> Vec<PathBuf> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();

    #[cfg(unix)]
    {
        for extra in ["/opt/homebrew/bin", "/usr/local/bin"] {
            let p = PathBuf::from(extra);
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        if let Some(home) = home_dir {
            for rel in [".local/bin", ".cargo/bin", ".bun/bin", "go/bin"] {
                let p = home.join(rel);
                if !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = home_dir;

    dirs
}

fn resolve_binary_in_dirs(binary_name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    if binary_name.is_empty()
        || binary_name.contains('/')
        || binary_name.contains('\\')
        || binary_name.contains("..")
        || binary_name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }

    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_string())
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    #[cfg(not(windows))]
    let exts = vec![String::new()];

    for dir in dirs {
        for ext in &exts {
            let candidate = dir.join(format!("{binary_name}{ext}"));
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Resolves an allowlisted binary name directly on `PATH` using filesystem checks only
/// (zero shell execution, rejects separators and traversal).
pub fn resolve_binary_in_path(binary_name: &str) -> Option<PathBuf> {
    let home = home_dir_fallback();
    let dirs = collect_path_search_dirs(home.as_deref());
    resolve_binary_in_dirs(binary_name, &dirs)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Pure-std home directory resolution (zero `dirs`/`option-ext` MPL-2.0 dependency).
pub fn home_dir_fallback() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Pure-std platform config directory for FDBase Edge (zero `dirs`/`option-ext` MPL-2.0).
pub fn default_edge_data_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("FDBASE_EDGE_DIR") {
        let p = PathBuf::from(explicit);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = home_dir_fallback() {
        return home
            .join("Library")
            .join("Application Support")
            .join("fdbase-edge");
    }
    #[cfg(target_os = "windows")]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("fdbase-edge");
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("fdbase-edge");
    }
    if let Some(home) = home_dir_fallback() {
        return home.join(".config").join("fdbase-edge");
    }
    PathBuf::from(".fdbase-edge")
}

/// Returns a sanitized copy of the current process environment with sensitive keys scrubbed.
pub fn build_sanitized_env(extra_scrub: &[&str]) -> HashMap<String, String> {
    let extra_upper: HashSet<String> = extra_scrub.iter().map(|k| k.to_ascii_uppercase()).collect();
    std::env::vars()
        .filter(|(k, _)| {
            let up = k.to_ascii_uppercase();
            !is_scrubbed_secret_env_key(&up) && !extra_upper.contains(&up)
        })
        .collect()
}

/// Clears the 60s in-memory discovery cache so the next call probes fresh host state.
pub async fn invalidate_discovery_cache() {
    *discovery_cache().write().await = None;
}

/// Probes all allowlisted local CLI agents on `PATH` and loopback local LLM servers.
/// Uses a 60s in-memory TTL cache; call `discover_local_intelligence_with_options(true)` to bypass.
pub async fn discover_local_intelligence() -> LocalIntelligenceDiscoveryResult {
    discover_local_intelligence_with_options(false).await
}

/// Probes all allowlisted local CLI agents and loopback LLM servers concurrently via `join_all`,
/// backed by a 60s in-memory TTL cache (bypassable via `force_refresh = true`).
pub async fn discover_local_intelligence_with_options(
    force_refresh: bool,
) -> LocalIntelligenceDiscoveryResult {
    if !force_refresh {
        let guard = discovery_cache().read().await;
        if let Some((cached_at, ref cached_result)) = *guard
            && cached_at.elapsed() < DEFAULT_DISCOVERY_CACHE_TTL
        {
            return cached_result.clone();
        }
    }

    let home = home_dir_fallback();
    let search_dirs = collect_path_search_dirs(home.as_deref());
    let sanitized_env = build_sanitized_env(&[]);
    let loopback_client = shared_loopback_http_client();

    let cli_futs = LOCAL_CLI_AGENT_SPECS
        .iter()
        .map(|spec| probe_single_cli_agent(spec, &search_dirs, &sanitized_env, home.as_deref()));

    let model_futs = LOCAL_MODEL_SERVER_SPECS.iter().map(|spec| {
        let client = loopback_client.clone();
        async move {
            match client {
                Some(ref c) => probe_local_model_server(spec, c).await,
                None => {
                    let base_url = resolve_local_model_base_url(spec);
                    let probe_url = format!("{base_url}{}", spec.probe_path);
                    DiscoveredLocalModelServer {
                        engine: spec.engine.to_string(),
                        base_url,
                        probe_url,
                        protocol: spec.protocol.to_string(),
                        status: "unreachable".to_string(),
                        latency_ms: None,
                        models: Vec::new(),
                        model_details: None,
                    }
                }
            }
        }
    });

    let asr_cli_fut = probe_local_asr_cli(&search_dirs, &sanitized_env);

    let (cli_agents, local_models, (cli_available, cli_path, cli_version)) =
        tokio::join!(join_all(cli_futs), join_all(model_futs), asr_cli_fut);
    let installed_agents = cli_agents.iter().filter(|a| a.available).cloned().collect();

    let local_asr = local_models
        .iter()
        .find(|m| m.engine == LOCAL_ASR_ENGINE_ID)
        .map(|srv| {
            let http_online = srv.status == "online";
            let mut capabilities = Vec::new();
            if http_online || cli_available {
                capabilities.push("local_asr.transcribe".to_string());
                capabilities.push("asr.transcribe".to_string());
                capabilities.push("asr.reprocess".to_string());
            }
            DiscoveredLocalAsr {
                engine: LOCAL_ASR_ENGINE_ID.to_string(),
                available: http_online || cli_available,
                http_online,
                base_url: srv.base_url.clone(),
                probe_url: srv.probe_url.clone(),
                latency_ms: srv.latency_ms,
                cli_available,
                cli_path,
                cli_version,
                models: srv.models.clone(),
                capabilities,
            }
        });

    let result = LocalIntelligenceDiscoveryResult {
        discovered_at: Utc::now().to_rfc3339(),
        installed_agents,
        cli_agents,
        local_models,
        local_asr,
    };

    *discovery_cache().write().await = Some((Instant::now(), result.clone()));
    result
}

async fn resolve_binary_in_dirs_async(binary_name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    if binary_name.is_empty()
        || binary_name.contains('/')
        || binary_name.contains('\\')
        || binary_name.contains("..")
        || binary_name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }

    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_string())
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    #[cfg(not(windows))]
    let exts = vec![String::new()];

    for dir in dirs {
        for ext in &exts {
            let candidate = dir.join(format!("{binary_name}{ext}"));
            if is_executable_file_async(&candidate).await {
                return Some(candidate);
            }
        }
    }
    None
}

async fn is_executable_file_async(path: &Path) -> bool {
    let Ok(meta) = tokio::fs::metadata(path).await else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

async fn probe_single_cli_agent(
    spec: &LocalCliAgentSpec,
    search_dirs: &[PathBuf],
    sanitized_env: &HashMap<String, String>,
    home_dir: Option<&Path>,
) -> DiscoveredCliAgent {
    let Some(resolved) = resolve_binary_in_dirs_async(spec.binary, search_dirs).await else {
        return DiscoveredCliAgent {
            id: spec.id.to_string(),
            display_name: spec.display_name.to_string(),
            binary: spec.binary.to_string(),
            resolved_path: None,
            available: false,
            version: None,
            protocol: spec.protocol.to_string(),
            auth_ready: false,
            capabilities: spec.capabilities.iter().map(|s| (*s).to_string()).collect(),
        };
    };

    let version = probe_cli_version(&resolved, spec.version_args, sanitized_env).await;
    let auth_ready =
        detect_auth_ready(spec, &resolved, version.is_some(), sanitized_env, home_dir).await;

    DiscoveredCliAgent {
        id: spec.id.to_string(),
        display_name: spec.display_name.to_string(),
        binary: spec.binary.to_string(),
        resolved_path: Some(resolved.to_string_lossy().to_string()),
        available: true,
        version,
        protocol: spec.protocol.to_string(),
        auth_ready,
        capabilities: spec.capabilities.iter().map(|s| (*s).to_string()).collect(),
    }
}

async fn probe_cli_version(
    binary: &Path,
    args: &[&str],
    env: &HashMap<String, String>,
) -> Option<String> {
    use tokio::io::AsyncReadExt;

    let mut cmd = Command::new(binary);
    cmd.args(args)
        .env_clear()
        .envs(env)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let res = tokio::time::timeout(
        Duration::from_millis(DEFAULT_CLI_PROBE_TIMEOUT_MS),
        async move {
            let read_bounded = |stream: Option<tokio::process::ChildStdout>| async move {
                let mut buf = Vec::new();
                if let Some(s) = stream {
                    let _ = s
                        .take(MAX_CLI_PROBE_OUTPUT_BYTES)
                        .read_to_end(&mut buf)
                        .await;
                }
                buf
            };
            let read_err_bounded = |stream: Option<tokio::process::ChildStderr>| async move {
                let mut buf = Vec::new();
                if let Some(s) = stream {
                    let _ = s
                        .take(MAX_CLI_PROBE_OUTPUT_BYTES)
                        .read_to_end(&mut buf)
                        .await;
                }
                buf
            };
            let (out_bytes, err_bytes, _) =
                tokio::join!(read_bounded(stdout), read_err_bounded(stderr), child.wait());
            (out_bytes, err_bytes)
        },
    )
    .await
    .ok()?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&res.0),
        String::from_utf8_lossy(&res.1)
    );
    combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(64).collect())
}

async fn detect_auth_ready(
    spec: &LocalCliAgentSpec,
    binary: &Path,
    version_ok: bool,
    env: &HashMap<String, String>,
    home_dir: Option<&Path>,
) -> bool {
    if spec
        .auth_env_presence_vars
        .iter()
        .any(|k| env.get(*k).is_some_and(|v| !v.trim().is_empty()))
    {
        return true;
    }
    if spec.byok_only_compliance {
        return false;
    }
    if !spec.auth_status_args.is_empty() && version_ok {
        let mut cmd = Command::new(binary);
        cmd.args(spec.auth_status_args)
            .env_clear()
            .envs(env)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        if let Ok(Ok(status)) = tokio::time::timeout(
            Duration::from_millis(DEFAULT_CLI_PROBE_TIMEOUT_MS),
            cmd.status(),
        )
        .await
        {
            return status.success();
        }
        return false;
    }
    if let Some(home) = home_dir {
        for rel in spec.auth_marker_rel_paths {
            if let Ok(meta) = tokio::fs::metadata(home.join(rel)).await
                && (meta.is_dir() || (meta.is_file() && meta.len() > 0))
            {
                return true;
            }
        }
    }
    false
}

async fn probe_local_model_server(
    spec: &LocalModelServerSpec,
    client: &reqwest::Client,
) -> DiscoveredLocalModelServer {
    let base_url = resolve_local_model_base_url(spec);
    let probe_url = format!("{base_url}{}", spec.probe_path);
    if assert_loopback_url(&probe_url).is_err() {
        return DiscoveredLocalModelServer {
            engine: spec.engine.to_string(),
            base_url,
            probe_url,
            protocol: spec.protocol.to_string(),
            status: "unreachable".to_string(),
            latency_ms: None,
            models: Vec::new(),
            model_details: None,
        };
    }

    let started = Instant::now();
    let (probe_url, resp) = match client.get(&probe_url).send().await {
        Ok(r) if r.status().is_success() => (probe_url, r),
        _ if spec.protocol == "local_asr" => {
            let fallback_path = if spec.probe_path == "/healthz" {
                "/health"
            } else {
                "/healthz"
            };
            let fallback_url = format!("{base_url}{fallback_path}");
            match client.get(&fallback_url).send().await {
                Ok(r) if r.status().is_success() => (fallback_url, r),
                _ => {
                    return DiscoveredLocalModelServer {
                        engine: spec.engine.to_string(),
                        base_url,
                        probe_url,
                        protocol: spec.protocol.to_string(),
                        status: "unreachable".to_string(),
                        latency_ms: None,
                        models: Vec::new(),
                        model_details: None,
                    };
                }
            }
        }
        _ => {
            return DiscoveredLocalModelServer {
                engine: spec.engine.to_string(),
                base_url,
                probe_url,
                protocol: spec.protocol.to_string(),
                status: "unreachable".to_string(),
                latency_ms: None,
                models: Vec::new(),
                model_details: None,
            };
        }
    };

    let latency_ms = started.elapsed().as_millis() as u64;
    let Ok(raw_body) =
        crate::compute_node::read_reqwest_body_bounded(resp, MAX_LOCAL_MODEL_PROBE_RESPONSE_BYTES)
            .await
    else {
        return DiscoveredLocalModelServer {
            engine: spec.engine.to_string(),
            base_url,
            probe_url,
            protocol: spec.protocol.to_string(),
            status: "unreachable".to_string(),
            latency_ms: None,
            models: Vec::new(),
            model_details: None,
        };
    };
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&raw_body) else {
        return DiscoveredLocalModelServer {
            engine: spec.engine.to_string(),
            base_url,
            probe_url,
            protocol: spec.protocol.to_string(),
            status: "unreachable".to_string(),
            latency_ms: None,
            models: Vec::new(),
            model_details: None,
        };
    };

    if spec.protocol == "ollama" {
        if let Some(details) = parse_ollama_tags_details(&payload) {
            let models = details.iter().map(|d| d.name.clone()).collect();
            return DiscoveredLocalModelServer {
                engine: spec.engine.to_string(),
                base_url,
                probe_url,
                protocol: spec.protocol.to_string(),
                status: "online".to_string(),
                latency_ms: Some(latency_ms),
                models,
                model_details: Some(details),
            };
        }
    } else if spec.protocol == "local_asr" {
        if let Some(models) = parse_local_asr_health(&payload) {
            return DiscoveredLocalModelServer {
                engine: spec.engine.to_string(),
                base_url,
                probe_url,
                protocol: spec.protocol.to_string(),
                status: "online".to_string(),
                latency_ms: Some(latency_ms),
                models,
                model_details: None,
            };
        }
    } else if let Some(models) = parse_openai_models_list(&payload) {
        return DiscoveredLocalModelServer {
            engine: spec.engine.to_string(),
            base_url,
            probe_url,
            protocol: spec.protocol.to_string(),
            status: "online".to_string(),
            latency_ms: Some(latency_ms),
            models,
            model_details: None,
        };
    }

    DiscoveredLocalModelServer {
        engine: spec.engine.to_string(),
        base_url,
        probe_url,
        protocol: spec.protocol.to_string(),
        status: "unreachable".to_string(),
        latency_ms: None,
        models: Vec::new(),
        model_details: None,
    }
}

pub fn parse_ollama_tags_details(
    payload: &serde_json::Value,
) -> Option<Vec<DiscoveredLocalModelDetail>> {
    let arr = payload.get("models")?.as_array()?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in arr {
        let name = item
            .get("name")
            .or_else(|| item.get("model"))
            .and_then(|v| v.as_str())?
            .trim()
            .to_string();
        if name.is_empty() || !seen.insert(name.clone()) {
            continue;
        }
        let sub = item.get("details");
        out.push(DiscoveredLocalModelDetail {
            name,
            size_bytes: item.get("size").and_then(|v| v.as_u64()),
            parameter_size: sub
                .and_then(|d| d.get("parameter_size"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            quantization: sub
                .and_then(|d| d.get("quantization_level"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            family: sub
                .and_then(|d| d.get("family"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            modified_at: item
                .get("modified_at")
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
        });
    }
    Some(out)
}

pub fn parse_openai_models_list(payload: &serde_json::Value) -> Option<Vec<String>> {
    let arr = payload
        .get("data")
        .or_else(|| payload.get("models"))?
        .as_array()?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in arr {
        let name = if let Some(s) = item.as_str() {
            s.trim().to_string()
        } else {
            item.get("id")
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        if !name.is_empty() && seen.insert(name.clone()) {
            out.push(name);
        }
    }
    Some(out)
}

async fn probe_local_asr_cli(
    search_dirs: &[PathBuf],
    sanitized_env: &HashMap<String, String>,
) -> (bool, Option<String>, Option<String>) {
    let Some(resolved) = resolve_binary_in_dirs_async(LOCAL_ASR_CLI_BINARY, search_dirs).await
    else {
        return (false, None, None);
    };
    let version = probe_cli_version(&resolved, &["--version"], sanitized_env).await;
    (true, Some(resolved.to_string_lossy().to_string()), version)
}

/// Parses loopback `ext-local-asr` `/healthz`, `/health`, or `/v1/models` JSON responses.
/// Returns `Some(models)` when the endpoint reports healthy status (`healthy: true`, `ok: true`,
/// `status: "ok"|"healthy"|"ready"|"online"`, or `state: "ready"|"ok"|"healthy"|"online"`).
pub fn parse_local_asr_health(payload: &serde_json::Value) -> Option<Vec<String>> {
    let obj = payload.as_object()?;
    if let Some(ok_val) = obj.get("ok").filter(|v| !v.is_null())
        && ok_val.as_bool() != Some(true)
    {
        return None;
    }
    if let Some(healthy_val) = obj.get("healthy").filter(|v| !v.is_null())
        && healthy_val.as_bool() != Some(true)
    {
        return None;
    }
    if let Some(status_val) = obj.get("status").filter(|v| !v.is_null()) {
        let status = status_val.as_str()?;
        let low = status.trim().to_ascii_lowercase();
        if !matches!(low.as_str(), "ok" | "healthy" | "ready" | "online") {
            return None;
        }
    }
    if let Some(state_val) = obj.get("state").filter(|v| !v.is_null()) {
        let state = state_val.as_str()?;
        let low = state.trim().to_ascii_lowercase();
        if !matches!(low.as_str(), "ready" | "ok" | "healthy" | "online") {
            return None;
        }
    }
    if let Some(models) = parse_openai_models_list(payload)
        && !models.is_empty()
    {
        return Some(models);
    }
    if let Some(single) = obj
        .get("model")
        .or_else(|| obj.get("default_model"))
        .or_else(|| obj.get("asr_model"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(vec![single.to_string()]);
    }
    // Healthy minimal `/healthz` or `/health` payload
    // (e.g. `{"healthy":true,"state":"ready","plugin_slug":"ext-local-asr"}` or `{"status":"ok"}`)
    if obj.contains_key("healthy")
        || obj.contains_key("state")
        || obj.contains_key("status")
        || obj.contains_key("ok")
        || obj.contains_key("engine")
        || obj.contains_key("plugin_slug")
    {
        return Some(vec!["local-asr".to_string()]);
    }
    None
}

/// Directly probes a loopback `ext-local-asr` HTTP endpoint for health and advertised ASR models.
/// Tries `/healthz` first (aligned with `ext-local-asr` manifest) and falls back to `/health`.
/// Strictly enforces loopback-only SSRF validation before making any network request.
pub async fn probe_local_asr_endpoint(base_url: &str) -> EdgeResult<DiscoveredLocalModelServer> {
    let clean_base = base_url.trim().trim_end_matches('/');
    let probe_url = format!("{clean_base}/healthz");
    assert_loopback_url(&probe_url)?;
    let client = shared_loopback_http_client()
        .ok_or_else(|| EdgeError::Discovery("loopback HTTP client unavailable".to_string()))?;
    let started = Instant::now();
    let (effective_probe_url, resp) = match client.get(&probe_url).send().await {
        Ok(r) if r.status().is_success() => (probe_url.clone(), r),
        _ => {
            let fallback_url = format!("{clean_base}/health");
            match client.get(&fallback_url).send().await {
                Ok(r) if r.status().is_success() => (fallback_url, r),
                _ => {
                    return Ok(DiscoveredLocalModelServer {
                        engine: LOCAL_ASR_ENGINE_ID.to_string(),
                        base_url: clean_base.to_string(),
                        probe_url,
                        protocol: "local_asr".to_string(),
                        status: "unreachable".to_string(),
                        latency_ms: None,
                        models: Vec::new(),
                        model_details: None,
                    });
                }
            }
        }
    };
    let probe_url = effective_probe_url;
    let latency_ms = started.elapsed().as_millis() as u64;
    let Ok(raw_body) =
        crate::compute_node::read_reqwest_body_bounded(resp, MAX_LOCAL_MODEL_PROBE_RESPONSE_BYTES)
            .await
    else {
        return Ok(DiscoveredLocalModelServer {
            engine: LOCAL_ASR_ENGINE_ID.to_string(),
            base_url: clean_base.to_string(),
            probe_url,
            protocol: "local_asr".to_string(),
            status: "unreachable".to_string(),
            latency_ms: None,
            models: Vec::new(),
            model_details: None,
        });
    };
    let models = serde_json::from_slice::<serde_json::Value>(&raw_body)
        .ok()
        .and_then(|v| parse_local_asr_health(&v));
    match models {
        Some(models) => Ok(DiscoveredLocalModelServer {
            engine: LOCAL_ASR_ENGINE_ID.to_string(),
            base_url: clean_base.to_string(),
            probe_url,
            protocol: "local_asr".to_string(),
            status: "online".to_string(),
            latency_ms: Some(latency_ms),
            models,
            model_details: None,
        }),
        None => Ok(DiscoveredLocalModelServer {
            engine: LOCAL_ASR_ENGINE_ID.to_string(),
            base_url: clean_base.to_string(),
            probe_url,
            protocol: "local_asr".to_string(),
            status: "unreachable".to_string(),
            latency_ms: None,
            models: Vec::new(),
            model_details: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ollama_and_openai_model_lists() {
        let ollama = serde_json::json!({
            "models": [
                {
                    "name": "qwen2.5-coder:7b",
                    "size": 4500000000_u64,
                    "details": { "parameter_size": "7B", "quantization_level": "Q4_K_M", "family": "qwen2" }
                }
            ]
        });
        let details = parse_ollama_tags_details(&ollama).unwrap();
        assert_eq!(details.len(), 1);
        assert_eq!(details[0].name, "qwen2.5-coder:7b");
        assert_eq!(details[0].parameter_size.as_deref(), Some("7B"));

        let openai = serde_json::json!({
            "data": [{ "id": "mlx-community/Llama-3.3-70B" }, { "id": "mlx-community/Llama-3.3-70B" }]
        });
        let models = parse_openai_models_list(&openai).unwrap();
        assert_eq!(models, vec!["mlx-community/Llama-3.3-70B"]);
    }

    #[tokio::test]
    async fn discover_local_intelligence_runs_concurrently_and_uses_ttl_cache() {
        invalidate_discovery_cache().await;

        let t_cold = Instant::now();
        let cold = discover_local_intelligence_with_options(true).await;
        let cold_elapsed = t_cold.elapsed();
        assert_eq!(cold.cli_agents.len(), LOCAL_CLI_AGENT_SPECS.len());
        assert_eq!(cold.local_models.len(), LOCAL_MODEL_SERVER_SPECS.len());
        // Deterministic spec ordering preserved across concurrent join_all
        for (got, spec) in cold.cli_agents.iter().zip(LOCAL_CLI_AGENT_SPECS.iter()) {
            assert_eq!(got.id, spec.id);
        }
        for (got, spec) in cold
            .local_models
            .iter()
            .zip(LOCAL_MODEL_SERVER_SPECS.iter())
        {
            assert_eq!(got.engine, spec.engine);
        }
        // Even cold concurrent discovery should complete well below the old serial worst-case (33s)
        assert!(
            cold_elapsed < Duration::from_secs(5),
            "concurrent cold discovery took too long: {cold_elapsed:?}"
        );

        // Warm cached lookup must return in sub-10ms with identical cached snapshot
        let t_warm = Instant::now();
        let warm = discover_local_intelligence().await;
        let warm_elapsed = t_warm.elapsed();
        assert_eq!(warm.discovered_at, cold.discovered_at);
        assert!(
            warm_elapsed < Duration::from_millis(50),
            "cached discovery should be instant, took {warm_elapsed:?}"
        );

        // Lightweight loopback client builds rapidly without loading OS root CAs
        let t_client = Instant::now();
        let _client = build_loopback_http_client(Duration::from_millis(500)).unwrap();
        assert!(t_client.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn forbidden_env_keys_scrub_fdbase_and_linker_secrets() {
        for forbidden in [
            "FDBASE_IPC_TOKEN",
            "FDBASE_NODE_TOKEN",
            "FDBASE_API_TOKEN",
            "FDBASE_PAT",
            "FDBASE_MASTER_KEY",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ] {
            assert!(
                is_forbidden_env_key(forbidden),
                "expected {forbidden} to be forbidden"
            );
        }
        let mut base = HashMap::new();
        let mut extra = HashMap::new();
        extra.insert("FDBASE_IPC_TOKEN".to_string(), "secret".to_string());
        extra.insert("FDBASE_NODE_TOKEN".to_string(), "secret".to_string());
        extra.insert("SAFE_VAR".to_string(), "ok".to_string());
        apply_sanitized_extra_env(&mut base, &extra, &[]);
        assert!(!base.contains_key("FDBASE_IPC_TOKEN"));
        assert!(!base.contains_key("FDBASE_NODE_TOKEN"));
        assert_eq!(base.get("SAFE_VAR").map(String::as_str), Some("ok"));
    }

    #[tokio::test]
    async fn local_asr_health_probe_discovers_loopback_service_and_blocks_ssrf() {
        use axum::{Json, Router, routing::get};
        use tokio::net::TcpListener;

        // 0. Default spec aligns with ext-local-asr manifest (127.0.0.1:18095 + /healthz)
        assert_eq!(DEFAULT_LOCAL_ASR_BASE_URL, "http://127.0.0.1:18095");
        let spec = get_local_model_server_spec(LOCAL_ASR_ENGINE_ID).unwrap();
        assert_eq!(spec.base_url, "http://127.0.0.1:18095");
        assert_eq!(spec.probe_path, "/healthz");

        // 1. Non-loopback URL is strictly blocked by SSRF guard
        assert!(
            probe_local_asr_endpoint("http://169.254.169.254:18095")
                .await
                .is_err()
        );

        // 2. Unhealthy response JSON parses as None; native ext-local-asr & extended payloads parse cleanly
        assert!(
            parse_local_asr_health(&serde_json::json!({"status": "error", "ok": false})).is_none()
        );
        assert!(
            parse_local_asr_health(&serde_json::json!({
                "healthy": false,
                "state": "ready",
                "plugin_slug": "ext-local-asr"
            }))
            .is_none()
        );
        assert!(
            parse_local_asr_health(&serde_json::json!({
                "healthy": true,
                "state": "degraded",
                "plugin_slug": "ext-local-asr"
            }))
            .is_none()
        );
        assert_eq!(
            parse_local_asr_health(&serde_json::json!({
                "healthy": true,
                "state": "ready",
                "plugin_slug": "ext-local-asr"
            })),
            Some(vec!["local-asr".to_string()])
        );
        assert_eq!(
            parse_local_asr_health(&serde_json::json!({
                "status": "ok",
                "models": ["qwen3-asr-1.7b-8bit"]
            })),
            Some(vec!["qwen3-asr-1.7b-8bit".to_string()])
        );

        // 3. Live loopback mock ext-local-asr server serving native `/healthz` JSON succeeds
        let healthz_app = Router::new().route(
            "/healthz",
            get(|| async {
                Json(serde_json::json!({
                    "healthy": true,
                    "state": "ready",
                    "plugin_slug": "ext-local-asr"
                }))
            }),
        );
        let listener_hz = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_hz = listener_hz.local_addr().unwrap();
        let handle_hz = tokio::spawn(async move {
            let _ = axum::serve(listener_hz, healthz_app).await;
        });

        let probed_hz = probe_local_asr_endpoint(&format!("http://{addr_hz}"))
            .await
            .unwrap();
        assert_eq!(probed_hz.engine, LOCAL_ASR_ENGINE_ID);
        assert_eq!(probed_hz.status, "online");
        assert!(probed_hz.probe_url.ends_with("/healthz"));
        assert_eq!(probed_hz.models, vec!["local-asr"]);
        assert!(probed_hz.latency_ms.is_some());
        handle_hz.abort();

        // 4. Live loopback mock server serving `/health` fallback with explicit models succeeds
        let app = Router::new().route(
            "/health",
            get(|| async {
                Json(serde_json::json!({
                    "ok": true,
                    "status": "ok",
                    "engine": "ext-local-asr",
                    "models": ["qwen3-asr-1.7b-8bit", "senko-campp-192d"]
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let probed = probe_local_asr_endpoint(&format!("http://{addr}"))
            .await
            .unwrap();
        assert_eq!(probed.engine, LOCAL_ASR_ENGINE_ID);
        assert_eq!(probed.status, "online");
        assert!(probed.probe_url.ends_with("/health"));
        assert_eq!(
            probed.models,
            vec!["qwen3-asr-1.7b-8bit", "senko-campp-192d"]
        );
        assert!(probed.latency_ms.is_some());

        handle.abort();
    }
}
