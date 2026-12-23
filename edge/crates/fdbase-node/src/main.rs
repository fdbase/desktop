//! `fdbase-node`: Standalone headless FDBase compute node daemon & CLI.
//!
//! Strictly depends ONLY on `edge-core` (zero `edge-audio` or desktop/GUI FFI libraries)
//! so it compiles cleanly as a static headless binary for Linux servers, GPU rigs, and CI nodes.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use edge_core::compute_node::{ComputeNodeClient, ComputeNodeConfig, LocalCapabilities, normalize_node_slug};
use edge_core::credentials::{CredentialStore, HybridCredentialStore, read_secret_from_env_or_stdin};
use edge_core::discovery::{
    default_edge_data_dir, discover_lan_fdbase_services, discover_local_intelligence,
};
use edge_core::lifecycle::ShutdownController;
use edge_core::task_executor::{collect_host_hardware_info, normalize_and_validate_allowed_root};
use edge_core::tls::{ensure_ring_crypto_provider, inspect_server_tls_certificate};

const NODE_CONFIG_FILENAME: &str = "node-config.json";

#[derive(Debug, Parser)]
#[command(
    name = "fdbase-node",
    version,
    about = "Standalone headless FDBase edge compute node daemon"
)]
struct Cli {
    /// Override data/config directory (defaults to OS config dir or $FDBASE_EDGE_DIR)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Prefer AES-256-GCM 0600 file store instead of OS keyring (recommended for headless servers)
    #[arg(long, global = true, default_value_t = false)]
    file_keystore: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the headless compute node daemon (HTTP Heartbeat lease + Reverse WS tunnel)
    Run {
        /// FDBase server origin URL (e.g. https://fdbase.example.com)
        #[arg(long, env = "FDBASE_SERVER_URL")]
        server: Option<String>,
        /// Compute node slug
        #[arg(long, env = "FDBASE_NODE_SLUG")]
        slug: Option<String>,
        /// Display name for this compute node
        #[arg(long)]
        name: Option<String>,
        /// Allowed local directory roots (repeatable; empty = fail-closed)
        #[arg(long = "allowed-root")]
        allowed_roots: Vec<String>,
        /// Enable local CLI agent execution (fail-closed by default)
        #[arg(long, default_value_t = false)]
        enable_cli_agents: bool,
        /// Enable loopback local LLM proxy bridge (fail-closed by default)
        #[arg(long, default_value_t = false)]
        enable_local_models: bool,
        /// Enable sandboxed local_file_read (fail-closed by default)
        #[arg(long, default_value_t = false)]
        enable_local_files: bool,
        /// Pinned leaf TLS certificate SPKI SHA-256 fingerprint
        #[arg(long, env = "FDBASE_PINNED_SPKI")]
        pinned_spki: Option<String>,
        /// Allow plaintext ws:// to non-loopback servers (NOT recommended)
        #[arg(long, default_value_t = false)]
        allow_insecure_remote_ws: bool,
    },
    /// Pair this headless node with an FDBase server (reads token from $FDBASE_NODE_TOKEN or stdin, NEVER argv)
    Pair {
        /// Target FDBase server origin URL
        #[arg(long)]
        server: String,
        /// Optional node slug override
        #[arg(long)]
        slug: Option<String>,
        /// Inspect remote HTTPS certificate and pin its leaf SPKI SHA-256
        #[arg(long, default_value_t = false)]
        pin_tls: bool,
    },
    /// Display stored compute node configuration and hardware summary
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run diagnostics on TLS ring provider, credentials, local CLI agents, local LLMs, and LAN mDNS
    Doctor {
        /// Optional HTTPS server URL to inspect TLS certificate
        #[arg(long)]
        server: Option<String>,
        /// Browse LAN for `_fdbase._tcp.local.` servers via mDNS
        #[arg(long, default_value_t = false)]
        discover_lan: bool,
    },
    /// Print build, protocol, and TLS provider version metadata
    Version,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedNodeProfile {
    server_url: String,
    slug: String,
    name: String,
    pinned_cert_spki_sha256: Option<String>,
    allowed_roots: Vec<String>,
    local_capabilities: LocalCapabilities,
}

fn load_profile(data_dir: &Path) -> Option<PersistedNodeProfile> {
    let path = data_dir.join(NODE_CONFIG_FILENAME);
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_profile(data_dir: &Path, profile: &PersistedNodeProfile) -> Result<()> {
    std::fs::create_dir_all(data_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = data_dir.join(NODE_CONFIG_FILENAME);
    let mut text = serde_json::to_string_pretty(profile)?;
    text.push('\n');
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, text.as_bytes())?;
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn token_store_key(slug: &str) -> String {
    format!("node:{slug}:token")
}

#[tokio::main]
async fn main() -> Result<()> {
    ensure_ring_crypto_provider();
    // Route all diagnostic logs to stderr so stdout stays pure JSON for machine consumers.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_edge_data_dir);

    match cli.command {
        Commands::Version => {
            let info = serde_json::json!({
                "binary": "fdbase-node",
                "version": env!("CARGO_PKG_VERSION"),
                "protocol_version": "1.0",
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "tls_provider": "rustls/ring",
                "audio_linked": false,
            });
            println!("{}", serde_json::to_string_pretty(&info)?);
            Ok(())
        }
        Commands::Pair {
            server,
            slug,
            pin_tls,
        } => {
            let hw = collect_host_hardware_info();
            let resolved_slug = normalize_node_slug(
                slug.as_deref().unwrap_or(&format!("node-{}", hw.hostname)),
                "node",
            );
            let pinned = if pin_tls {
                let inspected =
                    inspect_server_tls_certificate(&server, Duration::from_secs(5)).await?;
                info!(
                    origin = %inspected.origin,
                    spki = %inspected.spki_sha256,
                    self_signed = inspected.self_signed,
                    "inspected and pinned remote TLS certificate SPKI SHA-256"
                );
                Some(inspected.spki_sha256)
            } else {
                None
            };

            // Read token securely from $FDBASE_NODE_TOKEN or stdin (never argv)
            let token = read_secret_from_env_or_stdin("FDBASE_NODE_TOKEN")
                .context("provide node token via FDBASE_NODE_TOKEN env or pipe to stdin")?;

            let creds = HybridCredentialStore::open(&data_dir, cli.file_keystore)?;
            creds.set_secret(&token_store_key(&resolved_slug), token.as_str())?;

            let profile = PersistedNodeProfile {
                server_url: server.trim().trim_end_matches('/').to_string(),
                slug: resolved_slug.clone(),
                name: format!("Node ({})", hw.hostname),
                pinned_cert_spki_sha256: pinned.clone(),
                allowed_roots: Vec::new(),
                local_capabilities: LocalCapabilities::default(),
            };
            save_profile(&data_dir, &profile)?;

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "paired": true,
                    "slug": resolved_slug,
                    "server": profile.server_url,
                    "pinned_spki": pinned,
                    "credential_backend": creds.backend_name(),
                }))?
            );
            Ok(())
        }
        Commands::Status { json } => {
            let creds = HybridCredentialStore::open(&data_dir, cli.file_keystore)?;
            let profile = load_profile(&data_dir);
            let has_token = profile
                .as_ref()
                .and_then(|p| creds.get_secret(&token_store_key(&p.slug)).ok().flatten())
                .is_some();
            let hw = collect_host_hardware_info();
            let report = serde_json::json!({
                "data_dir": data_dir,
                "credential_backend": creds.backend_name(),
                "paired": profile.is_some() && has_token,
                "profile": profile,
                "hardware": hw,
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("FDBase Headless Node v{}", env!("CARGO_PKG_VERSION"));
                println!("  Data dir:    {}", data_dir.display());
                println!("  Credentials: {}", creds.backend_name());
                println!("  Host:        {} ({}/{}, {} CPUs, {} MiB RAM)", hw.hostname, hw.platform, hw.arch, hw.cpu_count, hw.total_mem_mb);
                if let Some(p) = &profile {
                    println!("  Server:      {}", p.server_url);
                    println!("  Slug:        {} (token stored: {})", p.slug, has_token);
                } else {
                    println!("  Status:      unpaired (run `fdbase-node pair --server <URL>`)");
                }
            }
            Ok(())
        }
        Commands::Doctor {
            server,
            discover_lan,
        } => {
            let creds = HybridCredentialStore::open(&data_dir, cli.file_keystore)?;
            let discovery = discover_local_intelligence().await;
            let tls_check = if let Some(ref srv) = server {
                match inspect_server_tls_certificate(srv, Duration::from_secs(5)).await {
                    Ok(cert) => Some(serde_json::to_value(cert)?),
                    Err(e) => Some(serde_json::json!({ "error": e.to_string() })),
                }
            } else {
                None
            };
            let lan_services = if discover_lan {
                discover_lan_fdbase_services(Duration::from_secs(2))
                    .await
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            let out = serde_json::json!({
                "ok": true,
                "tls_provider": "rustls/ring",
                "credential_backend": creds.backend_name(),
                "hardware": collect_host_hardware_info(),
                "installed_cli_agents": discovery.installed_agents,
                "local_models": discovery.local_models,
                "tls_inspection": tls_check,
                "lan_mdns_services": lan_services,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Commands::Run {
            server,
            slug,
            name,
            allowed_roots,
            enable_cli_agents,
            enable_local_models,
            enable_local_files,
            pinned_spki,
            allow_insecure_remote_ws,
        } => {
            let saved = load_profile(&data_dir);
            let server_url = server
                .or_else(|| saved.as_ref().map(|p| p.server_url.clone()))
                .context("missing --server URL (or run `fdbase-node pair` first)")?;

            let mut cfg = ComputeNodeConfig::default_for_server(&server_url, "server");
            if let Some(s) = slug.or_else(|| saved.as_ref().map(|p| p.slug.clone())) {
                cfg.slug = normalize_node_slug(&s, "node");
            }
            if let Some(n) = name.or_else(|| saved.as_ref().map(|p| p.name.clone())) {
                cfg.name = n;
            }
            cfg.pinned_cert_spki_sha256 = pinned_spki
                .or_else(|| saved.as_ref().and_then(|p| p.pinned_cert_spki_sha256.clone()));
            cfg.allow_insecure_remote_ws = allow_insecure_remote_ws;

            let creds = Arc::new(HybridCredentialStore::open(&data_dir, cli.file_keystore)?);
            let token = if let Ok(env_tok) = std::env::var("FDBASE_NODE_TOKEN")
                && !env_tok.trim().is_empty()
            {
                env_tok.trim().to_string()
            } else if let Some(stored) = creds.get_secret(&token_store_key(&cfg.slug))? {
                stored.as_str().to_string()
            } else {
                anyhow::bail!(
                    "no node token found for slug '{}'; set FDBASE_NODE_TOKEN or run `fdbase-node pair`",
                    cfg.slug
                );
            };

            let mut validated_roots = Vec::new();
            let raw_roots = if allowed_roots.is_empty() {
                saved.map(|p| p.allowed_roots).unwrap_or_default()
            } else {
                allowed_roots
            };
            for r in &raw_roots {
                validated_roots.push(normalize_and_validate_allowed_root(r)?);
            }

            let caps = LocalCapabilities {
                local_files: enable_local_files,
                browser_automation: false,
                local_cli_agents: enable_cli_agents,
                local_model_bridge: enable_local_models,
            };

            let client = ComputeNodeClient::new(cfg.clone(), token)?;
            client.set_local_capabilities(caps).await;
            client.set_allowed_roots(validated_roots).await;
            client.attach_default_harness_dispatcher().await;

            // Offboarding hook wipes stored credential from keystore on 4401/4403/4495
            let creds_wipe = creds.clone();
            let slug_wipe = cfg.slug.clone();
            let shutdown = ShutdownController::default();
            let shutdown_offboard = shutdown.clone();
            client
                .set_offboard_handler(Arc::new(move |code, reason| {
                    warn!(code, %reason, slug = %slug_wipe, "node offboarded; wiping local credential");
                    let _ = creds_wipe.delete_secret(&token_store_key(&slug_wipe));
                    shutdown_offboard.trigger(edge_core::lifecycle::ShutdownReason::AuthRevoked);
                }))
                .await;

            // Initial read-only local intelligence discovery
            let discovery = discover_local_intelligence().await;
            client.set_discovery_snapshot(discovery).await;

            shutdown.spawn_signal_handlers();
            info!(
                slug = %cfg.slug,
                server = %cfg.server_url,
                "starting fdbase-node headless daemon"
            );

            let hb_client = client.clone();
            let hb_tok = shutdown.token();
            let hb_task = tokio::spawn(async move {
                hb_client.run_heartbeat_loop(hb_tok).await;
            });

            let ws_client = client.clone();
            let ws_tok = shutdown.token();
            let ws_shutdown = shutdown.clone();
            let ws_err_slot: Arc<tokio::sync::Mutex<Option<String>>> =
                Arc::new(tokio::sync::Mutex::new(None));
            let ws_err_capture = ws_err_slot.clone();
            let ws_task = tokio::spawn(async move {
                match ws_client.run_ws_loop(ws_tok).await {
                    Ok(()) => {
                        if !ws_shutdown.token().is_cancelled() {
                            ws_shutdown.trigger(edge_core::lifecycle::ShutdownReason::Manual);
                        }
                    }
                    Err(err) => {
                        warn!(%err, "Reverse WS loop terminated with fatal error");
                        *ws_err_capture.lock().await = Some(err.to_string());
                        ws_shutdown.trigger(edge_core::lifecycle::ShutdownReason::Manual);
                    }
                }
            });

            let reason = shutdown.wait().await;
            info!(?reason, "fdbase-node shutting down gracefully");
            shutdown
                .run_bounded_flush(|| async move {
                    let _ = hb_task.await;
                    let _ = ws_task.await;
                })
                .await;
            if let Some(fatal_err) = ws_err_slot.lock().await.take() {
                anyhow::bail!("Reverse WS loop failed: {fatal_err}");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cli_parses_all_subcommands_and_global_flags() {
        let ver = Cli::try_parse_from(["fdbase-node", "version"]).unwrap();
        assert!(matches!(ver.command, Commands::Version));

        let st = Cli::try_parse_from([
            "fdbase-node",
            "--data-dir",
            "/tmp/node-data",
            "--file-keystore",
            "status",
            "--json",
        ])
        .unwrap();
        assert_eq!(st.data_dir, Some(PathBuf::from("/tmp/node-data")));
        assert!(st.file_keystore);
        assert!(matches!(st.command, Commands::Status { json: true }));

        let pair = Cli::try_parse_from([
            "fdbase-node",
            "pair",
            "--server",
            "https://fdbase.example.com",
            "--slug",
            "gpu-rig-1",
            "--pin-tls",
        ])
        .unwrap();
        match pair.command {
            Commands::Pair {
                server,
                slug,
                pin_tls,
            } => {
                assert_eq!(server, "https://fdbase.example.com");
                assert_eq!(slug.as_deref(), Some("gpu-rig-1"));
                assert!(pin_tls);
            }
            other => panic!("expected Pair, got {other:?}"),
        }

        let doc = Cli::try_parse_from([
            "fdbase-node",
            "doctor",
            "--server",
            "https://fdbase.example.com",
            "--discover-lan",
        ])
        .unwrap();
        assert!(matches!(
            doc.command,
            Commands::Doctor {
                server: Some(_),
                discover_lan: true
            }
        ));

        let run = Cli::try_parse_from([
            "fdbase-node",
            "run",
            "--server",
            "https://fdbase.example.com",
            "--slug",
            "worker-1",
            "--name",
            "Worker One",
            "--allowed-root",
            "/tmp/a",
            "--allowed-root",
            "/tmp/b",
            "--enable-cli-agents",
            "--enable-local-models",
            "--enable-local-files",
            "--allow-insecure-remote-ws",
        ])
        .unwrap();
        match run.command {
            Commands::Run {
                allowed_roots,
                enable_cli_agents,
                enable_local_models,
                enable_local_files,
                allow_insecure_remote_ws,
                ..
            } => {
                assert_eq!(allowed_roots, vec!["/tmp/a", "/tmp/b"]);
                assert!(enable_cli_agents);
                assert!(enable_local_models);
                assert!(enable_local_files);
                assert!(allow_insecure_remote_ws);
            }
            other => panic!("expected Run, got {other:?}"),
        }

        // Pair requires --server; run rejects plaintext --token CLI arg (never allowed in argv!)
        assert!(Cli::try_parse_from(["fdbase-node", "pair"]).is_err());
        assert!(
            Cli::try_parse_from([
                "fdbase-node",
                "pair",
                "--server",
                "https://example.com",
                "--token",
                "leak"
            ])
            .is_err()
        );
    }

    #[test]
    fn profile_atomic_save_load_0600_permissions_and_corrupt_fallback() {
        let dir = tempdir().unwrap();
        assert!(load_profile(dir.path()).is_none());

        let profile = PersistedNodeProfile {
            server_url: "https://fdbase.example.com".into(),
            slug: "gpu-box-1".into(),
            name: "GPU Box".into(),
            pinned_cert_spki_sha256: Some("aa".repeat(32)),
            allowed_roots: vec!["/workspace".into()],
            local_capabilities: LocalCapabilities {
                local_files: true,
                browser_automation: false,
                local_cli_agents: true,
                local_model_bridge: true,
            },
        };
        save_profile(dir.path(), &profile).unwrap();

        // Verify no leftover .tmp files
        let entries: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec![NODE_CONFIG_FILENAME]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let fmode = std::fs::metadata(dir.path().join(NODE_CONFIG_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(fmode, 0o600);
        }

        let loaded = load_profile(dir.path()).unwrap();
        assert_eq!(loaded.slug, "gpu-box-1");
        assert_eq!(loaded.server_url, "https://fdbase.example.com");
        assert_eq!(loaded.local_capabilities, profile.local_capabilities);
        assert_eq!(token_store_key(&loaded.slug), "node:gpu-box-1:token");

        // Corrupt JSON gracefully returns None
        std::fs::write(dir.path().join(NODE_CONFIG_FILENAME), "{corrupt").unwrap();
        assert!(load_profile(dir.path()).is_none());
    }
}
