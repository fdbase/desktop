//! Desktop native I/O & server interaction subsystem sunk from Electron main process into `edge-core`:
//! - Streaming SHA-256 verified local file cache (`stats`, `clear`, `download`) with `0700` `realpath`
//!   containment, `O_NOFOLLOW` symlink rejection, Content-Length & mid-stream byte caps, and LRU budget eviction.
//! - Dynamic `/api/v1/extensions/ui-manifest` capability & route resolution (`meetings`, `agent`, `task`).
//! - Quick Capture `PUT /api/v1/spaces/{slug}/file` note upload & route fallback resolution.
//!
//! Zero OS audio or GUI dependencies so `edge-core` stays headless-compatible.

use std::error::Error as StdError;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, ORIGIN, REFERER,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::credentials::{CredentialStore, ensure_private_dir};
use crate::error::{EdgeError, EdgeResult};
use crate::ipc::ServerProfile;
use crate::tls::build_rustls_client_config;

pub const DEFAULT_MAX_CACHE_FILE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB
pub const DEFAULT_MAX_FILE_CACHE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
const UI_MANIFEST_TIMEOUT: Duration = Duration::from_secs(4);
const QUICK_CAPTURE_TIMEOUT: Duration = Duration::from_secs(15);
const FILE_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub struct OriginMismatchRedirectError {
    pub expected_origin: String,
    pub target_url: String,
}

impl fmt::Display for OriginMismatchRedirectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ORIGIN_MISMATCH: cross-origin redirect from '{}' to '{}'",
            self.expected_origin, self.target_url
        )
    }
}

impl StdError for OriginMismatchRedirectError {}

/// Inspects a `reqwest::Error` causal chain to check if our same-origin redirect guard blocked a cross-origin redirect.
pub fn is_origin_mismatch_error(err: &reqwest::Error) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.downcast_ref::<OriginMismatchRedirectError>().is_some() {
            return true;
        }
        cur = e.source();
    }
    err.to_string().contains("ORIGIN_MISMATCH")
}

/// Strictly validates that `raw_url` is a clean `http:`/`https:` URL without credentials or control
/// characters and shares the exact ASCII origin (`scheme://host[:port]`) of `server_origin`.
pub fn is_same_server_origin(raw_url: &str, server_origin: &str) -> bool {
    if raw_url.is_empty()
        || raw_url.len() > 4096
        || raw_url != raw_url.trim()
        || raw_url.bytes().any(|b| b < 0x20 || b == 0x7f)
        || server_origin.is_empty()
        || server_origin.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let (Ok(target), Ok(base)) = (Url::parse(raw_url), Url::parse(server_origin.trim())) else {
        return false;
    };
    if !matches!(target.scheme(), "http" | "https")
        || !matches!(base.scheme(), "http" | "https")
        || !target.username().is_empty()
        || target.password().is_some()
        || !base.username().is_empty()
        || base.password().is_some()
        || target.host_str().is_none()
        || base.host_str().is_none()
    {
        return false;
    }
    target.origin() == base.origin()
}

/// Resolves a relative or absolute path/URL against `server_origin`, returning `Err("ORIGIN_MISMATCH")`
/// if the resulting URL escapes `server_origin`.
pub fn resolve_same_origin_url(
    raw_path_or_url: &str,
    server_origin: &str,
) -> Result<Url, &'static str> {
    let trimmed = raw_path_or_url.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("INVALID_URL");
    }
    let base = Url::parse(server_origin.trim()).map_err(|_| "INVALID_URL")?;
    let base_with_slash = if server_origin.ends_with('/') {
        base.clone()
    } else {
        Url::parse(&format!("{}/", server_origin.trim_end_matches('/')))
            .map_err(|_| "INVALID_URL")?
    };
    let resolved = base_with_slash.join(trimmed).map_err(|_| "INVALID_URL")?;
    if !matches!(resolved.scheme(), "http" | "https")
        || !resolved.username().is_empty()
        || resolved.password().is_some()
        || resolved.origin() != base.origin()
    {
        return Err("ORIGIN_MISMATCH");
    }
    Ok(resolved)
}

/// Builds a `reqwest::Client` using `rustls` (`ring`), optional SPKI pinning, and a strict
/// same-origin redirect policy that aborts before following any cross-origin 3xx redirect.
pub fn build_same_origin_http_client(
    server_origin: &str,
    pinned_spki_sha256: Option<&str>,
    timeout: Duration,
) -> EdgeResult<reqwest::Client> {
    let base = Url::parse(server_origin.trim()).map_err(|e| {
        EdgeError::InvalidConfig(format!("invalid server origin '{server_origin}': {e}"))
    })?;
    let expected_origin = base.origin();
    let expected_origin_label = expected_origin.ascii_serialization();
    let tls_config = build_rustls_client_config(pinned_spki_sha256)?;

    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many HTTP redirects");
        }
        let next = attempt.url();
        if !matches!(next.scheme(), "http" | "https")
            || !next.username().is_empty()
            || next.password().is_some()
            || next.origin() != expected_origin
        {
            let target_url = next.to_string();
            return attempt.error(OriginMismatchRedirectError {
                expected_origin: expected_origin_label.clone(),
                target_url,
            });
        }
        attempt.follow()
    });

    reqwest::Client::builder()
        .tls_backend_preconfigured((*tls_config).clone())
        .timeout(timeout)
        .redirect(policy)
        .pool_max_idle_per_host(4)
        .user_agent(concat!("FDBase-Edge/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| EdgeError::Tls(format!("failed to build same-origin HTTP client: {e}")))
}

/// Attaches server origin, referer, and either stored Bearer token (`CredentialStore`) or transient
/// Electron partition `Cookie` header to an outgoing `reqwest::RequestBuilder`.
pub fn attach_server_auth_and_origin(
    mut builder: reqwest::RequestBuilder,
    server_origin: &str,
    bearer_token: Option<&str>,
    cookie_header: Option<&str>,
    include_referer: bool,
) -> reqwest::RequestBuilder {
    let clean_origin = server_origin.trim().trim_end_matches('/');
    builder = builder.header(ORIGIN, clean_origin);
    if include_referer {
        builder = builder.header(REFERER, format!("{clean_origin}/"));
    }
    if let Some(tok) = bearer_token
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
    {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    } else if let Some(cookie) = cookie_header
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
    {
        builder = builder.header(COOKIE, cookie);
    }
    builder
}

pub fn lookup_server_bearer(credentials: &dyn CredentialStore, server_id: &str) -> Option<String> {
    credentials
        .get_secret(&format!("server:{server_id}:token"))
        .ok()
        .flatten()
        .map(|z| z.as_str().to_string())
}

// --- UI Manifest Capability & Route Resolution ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UiTargetKind {
    Meetings,
    Agent,
    Task,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedUiTarget {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub provider: String, // "plugin" | "builtin" | "none"
    pub missing_plugin_slug: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveUiRouteRequest {
    pub kind: UiTargetKind,
    pub cookie_header: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveUiRouteResponse {
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub provider: String,
    pub missing_plugin_slug: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

fn safe_relative_route(raw: Option<&str>) -> Option<String> {
    let s = raw?;
    if s.starts_with('/') && !s.starts_with("//") && !s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        Some(s.to_string())
    } else {
        None
    }
}

pub fn append_route_query(route: &str, key: &str, value: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
    let sep = if route.contains('?') { '&' } else { '?' };
    format!("{route}{sep}{key}={encoded}")
}

/// Pure function resolving dynamic Stage 3A/3B `workspace-*` plugin routes vs legacy builtin routes
/// from `/api/v1/extensions/ui-manifest`.
pub fn resolve_ui_manifest_target(
    manifest: Option<&serde_json::Value>,
    kind: UiTargetKind,
) -> ResolvedUiTarget {
    let missing_slug = match kind {
        UiTargetKind::Meetings => "workspace-meetings",
        UiTargetKind::Agent => "workspace-hub-chat",
        UiTargetKind::Task => "workspace-projects",
    };
    let Some(m) = manifest.and_then(|v| v.as_object()) else {
        return ResolvedUiTarget {
            route: None,
            provider: "none".to_string(),
            missing_plugin_slug: missing_slug.to_string(),
        };
    };

    let caps = m.get("capabilities").and_then(|v| v.as_object());
    let exts = m.get("extensions").and_then(|v| v.as_array());
    let slots = m.get("slots").and_then(|v| v.as_array());

    let has = |slugs: &[&str], cap_tokens: &[&str]| -> bool {
        if let Some(c) = caps
            && (slugs
                .iter()
                .any(|s| c.get(*s).and_then(|v| v.as_bool()) == Some(true))
                || cap_tokens
                    .iter()
                    .any(|ct| c.get(*ct).and_then(|v| v.as_bool()) == Some(true)))
        {
            return true;
        }
        if let Some(list) = exts {
            for ext in list {
                let Some(obj) = ext.as_object() else { continue };
                if obj.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
                    continue;
                }
                if let Some(slug) = obj.get("slug").and_then(|v| v.as_str())
                    && slugs.contains(&slug)
                {
                    return true;
                }
                if let Some(ecaps) = obj.get("capabilities").and_then(|v| v.as_array())
                    && ecaps
                        .iter()
                        .filter_map(|v| v.as_str())
                        .any(|c| cap_tokens.contains(&c))
                {
                    return true;
                }
            }
        }
        false
    };

    let slot_path =
        |slugs: &[&str], cap_tokens: &[&str], fallback_path: Option<&str>| -> Option<String> {
            let list = slots?;
            for slot_val in list {
                let Some(s) = slot_val.as_object() else {
                    continue;
                };
                if let Some(slot_kind) = s.get("slot").and_then(|v| v.as_str())
                    && slot_kind != "view.route"
                    && slot_kind != "nav.workspace"
                {
                    continue;
                }
                let Some(p) = safe_relative_route(s.get("path").and_then(|v| v.as_str())) else {
                    continue;
                };
                let ext_match = s
                    .get("extension")
                    .and_then(|v| v.as_str())
                    .is_some_and(|e| slugs.contains(&e));
                let nav_match = s
                    .get("nav_key")
                    .and_then(|v| v.as_str())
                    .is_some_and(|n| slugs.contains(&n));
                let cap_match = s
                    .get("capability")
                    .and_then(|v| v.as_str())
                    .is_some_and(|c| cap_tokens.contains(&c));
                let fb_match = fallback_path.is_some_and(|fb| p == fb);
                if ext_match || nav_match || cap_match || fb_match {
                    return Some(p);
                }
            }
            None
        };

    match kind {
        UiTargetKind::Meetings => {
            let p = slot_path(
                &["workspace-meetings"],
                &["cap.workspace.meetings/v1"],
                None,
            );
            if p.is_some() || has(&["workspace-meetings"], &["cap.workspace.meetings/v1"]) {
                return ResolvedUiTarget {
                    route: Some(p.unwrap_or_else(|| "/workspace/meetings".to_string())),
                    provider: "plugin".to_string(),
                    missing_plugin_slug: missing_slug.to_string(),
                };
            }
            let b = slot_path(&["ext-meetings", "meetings"], &[], Some("/meetings"));
            if b.is_some() || has(&["ext-meetings", "meetings"], &[]) {
                return ResolvedUiTarget {
                    route: Some(b.unwrap_or_else(|| "/meetings".to_string())),
                    provider: "builtin".to_string(),
                    missing_plugin_slug: missing_slug.to_string(),
                };
            }
        }
        UiTargetKind::Agent => {
            let p = slot_path(
                &["workspace-hub-chat"],
                &["cap.workspace.hub-chat/v1"],
                None,
            );
            if p.is_some() || has(&["workspace-hub-chat"], &["cap.workspace.hub-chat/v1"]) {
                return ResolvedUiTarget {
                    route: Some(p.unwrap_or_else(|| "/workspace/hub-chat".to_string())),
                    provider: "plugin".to_string(),
                    missing_plugin_slug: missing_slug.to_string(),
                };
            }
            let b = slot_path(&["ext-conversations", "conversations"], &[], Some("/hub"));
            if b.is_some() || has(&["ext-conversations", "conversations"], &[]) {
                return ResolvedUiTarget {
                    route: Some(b.unwrap_or_else(|| "/hub".to_string())),
                    provider: "builtin".to_string(),
                    missing_plugin_slug: missing_slug.to_string(),
                };
            }
        }
        UiTargetKind::Task => {
            let p = slot_path(
                &["workspace-projects", "ext-pm"],
                &["cap.workspace.projects/v1"],
                None,
            );
            if p.is_some()
                || has(
                    &["workspace-projects", "ext-pm"],
                    &["cap.workspace.projects/v1"],
                )
            {
                let default_route = if has(&["workspace-projects"], &["cap.workspace.projects/v1"])
                {
                    "/workspace/projects"
                } else {
                    "/spaces"
                };
                return ResolvedUiTarget {
                    route: Some(p.unwrap_or_else(|| default_route.to_string())),
                    provider: "plugin".to_string(),
                    missing_plugin_slug: missing_slug.to_string(),
                };
            }
            let b = slot_path(&["ext-projects", "projects"], &[], Some("/projects"));
            if b.is_some() || has(&["ext-projects", "projects"], &[]) {
                return ResolvedUiTarget {
                    route: Some(b.unwrap_or_else(|| "/projects".to_string())),
                    provider: "builtin".to_string(),
                    missing_plugin_slug: missing_slug.to_string(),
                };
            }
        }
    }

    ResolvedUiTarget {
        route: None,
        provider: "none".to_string(),
        missing_plugin_slug: missing_slug.to_string(),
    }
}

pub struct FetchedUiManifest {
    pub status: u16,
    pub manifest: Option<serde_json::Value>,
    pub origin_mismatch: bool,
}

pub async fn fetch_ui_manifest(
    server: &ServerProfile,
    bearer_token: Option<&str>,
    cookie_header: Option<&str>,
) -> FetchedUiManifest {
    let Ok(client) = build_same_origin_http_client(
        &server.url,
        server.pinned_cert_spki_sha256.as_deref(),
        UI_MANIFEST_TIMEOUT,
    ) else {
        return FetchedUiManifest {
            status: 0,
            manifest: None,
            origin_mismatch: false,
        };
    };
    let endpoint = format!(
        "{}/api/v1/extensions/ui-manifest",
        server.url.trim_end_matches('/')
    );
    let req = attach_server_auth_and_origin(
        client.get(&endpoint).header(ACCEPT, "application/json"),
        &server.url,
        bearer_token,
        cookie_header,
        false,
    );
    match req.send().await {
        Ok(resp) => {
            if !is_same_server_origin(resp.url().as_str(), &server.url) {
                return FetchedUiManifest {
                    status: 0,
                    manifest: None,
                    origin_mismatch: true,
                };
            }
            let status = resp.status().as_u16();
            if !resp.status().is_success() {
                return FetchedUiManifest {
                    status,
                    manifest: None,
                    origin_mismatch: false,
                };
            }
            let manifest = resp
                .json::<serde_json::Value>()
                .await
                .ok()
                .filter(|v| v.is_object());
            FetchedUiManifest {
                status,
                manifest,
                origin_mismatch: false,
            }
        }
        Err(err) => FetchedUiManifest {
            status: 0,
            manifest: None,
            origin_mismatch: is_origin_mismatch_error(&err),
        },
    }
}

pub async fn resolve_server_ui_route(
    server: &ServerProfile,
    bearer_token: Option<&str>,
    cookie_header: Option<&str>,
    kind: UiTargetKind,
) -> ResolveUiRouteResponse {
    let fetched = fetch_ui_manifest(server, bearer_token, cookie_header).await;
    if fetched.origin_mismatch {
        let fallback = resolve_ui_manifest_target(None, kind);
        return ResolveUiRouteResponse {
            status: 0,
            route: None,
            provider: "none".to_string(),
            missing_plugin_slug: fallback.missing_plugin_slug,
            error_code: Some("ORIGIN_MISMATCH".to_string()),
        };
    }
    let resolved = resolve_ui_manifest_target(fetched.manifest.as_ref(), kind);
    ResolveUiRouteResponse {
        status: fetched.status,
        route: resolved.route,
        provider: resolved.provider,
        missing_plugin_slug: resolved.missing_plugin_slug,
        error_code: None,
    }
}

// --- Quick Capture Note Upload & Route Resolution ---

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickCaptureSubmitRequest {
    pub server_id: String,
    pub mode: String, // "note" | "agent" | "task"
    pub text: String,
    pub title: Option<String>,
    pub space_slug: Option<String>,
    pub cookie_header: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickCaptureSubmitResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>, // "SAVED" | "OPENED"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_plugin_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_detail: Option<String>,
}

pub fn sanitize_quick_note_stem(title: Option<&str>, text: &str) -> String {
    let base = title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            text.trim()
                .lines()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");
    let truncated: String = base.chars().take(48).collect();
    let mut out = String::with_capacity(truncated.len());
    let mut prev_dash = false;
    for ch in truncated.chars() {
        let replace = matches!(
            ch,
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '.'
        ) || ch.is_control()
            || ch.is_whitespace();
        if replace {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch);
            prev_dash = ch == '-';
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "quick-note".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_space_slug_segment(raw: Option<&str>) -> String {
    let candidate = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("personal");
    let cleaned: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "personal".to_string()
    } else {
        cleaned
    }
}

pub async fn submit_quick_capture(
    server: &ServerProfile,
    bearer_token: Option<&str>,
    req: QuickCaptureSubmitRequest,
) -> QuickCaptureSubmitResponse {
    let mode = req.mode.trim();
    if !matches!(mode, "note" | "agent" | "task") {
        return QuickCaptureSubmitResponse {
            ok: false,
            code: None,
            route: None,
            note_path: None,
            missing_plugin_slug: None,
            error_code: Some("INVALID_INPUT".to_string()),
            raw_detail: Some("invalid_mode".to_string()),
        };
    }

    if mode == "note" {
        let slug = sanitize_space_slug_segment(req.space_slug.as_deref());
        let title_trimmed = req
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let stem = sanitize_quick_note_stem(title_trimmed, &req.text);
        let ts = Utc::now().format("%Y-%m-%dT%H-%M-%S").to_string();
        let note_path = format!("notes/{ts}-{stem}.md");
        let content = match title_trimmed {
            Some(t) => format!("# {t}\n\n{}", req.text),
            None => req.text.clone(),
        };

        if let Ok(client) = build_same_origin_http_client(
            &server.url,
            server.pinned_cert_spki_sha256.as_deref(),
            QUICK_CAPTURE_TIMEOUT,
        ) {
            let encoded_slug: String =
                url::form_urlencoded::byte_serialize(slug.as_bytes()).collect();
            let endpoint = format!(
                "{}/api/v1/spaces/{encoded_slug}/file",
                server.url.trim_end_matches('/')
            );
            let put_req = attach_server_auth_and_origin(
                client
                    .put(&endpoint)
                    .header(CONTENT_TYPE, "application/json")
                    .json(&serde_json::json!({
                        "path": note_path,
                        "content": content,
                    })),
                &server.url,
                bearer_token,
                req.cookie_header.as_deref(),
                true,
            );
            if let Ok(resp) = put_req.send().await
                && is_same_server_origin(resp.url().as_str(), &server.url)
                && resp.status().is_success()
            {
                return QuickCaptureSubmitResponse {
                    ok: true,
                    code: Some("SAVED".to_string()),
                    route: None,
                    note_path: Some(note_path),
                    missing_plugin_slug: None,
                    error_code: None,
                    raw_detail: None,
                };
            }
        }
    }

    let mut route = "/spaces".to_string();
    let mut missing_plugin_slug = None;
    if mode == "agent" || mode == "task" {
        let kind = if mode == "agent" {
            UiTargetKind::Agent
        } else {
            UiTargetKind::Task
        };
        let fetched = fetch_ui_manifest(server, bearer_token, req.cookie_header.as_deref()).await;
        let target = resolve_ui_manifest_target(fetched.manifest.as_ref(), kind);
        if let Some(target_route) = target.route {
            let qkey = if mode == "agent" {
                "prompt"
            } else {
                "quickTask"
            };
            route = append_route_query(&target_route, qkey, &req.text);
        } else {
            missing_plugin_slug = Some(target.missing_plugin_slug);
        }
    }

    QuickCaptureSubmitResponse {
        ok: true,
        code: Some("OPENED".to_string()),
        route: Some(route),
        note_path: None,
        missing_plugin_slug,
        error_code: None,
        raw_detail: None,
    }
}

// --- Streaming SHA-256 Verified Local File Cache ---

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCacheStatsQuery {
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCacheStatsResponse {
    pub file_count: usize,
    pub total_bytes: u64,
    pub max_bytes: u64,
    pub cache_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCacheClearResponse {
    pub ok: bool,
    pub cleared_files: usize,
    pub freed_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCacheDownloadRequest {
    pub server_id: String,
    pub url: String,
    pub filename: String,
    pub sha256: Option<String>,
    pub max_file_bytes: Option<u64>,
    pub max_total_bytes: Option<u64>,
    pub cookie_header: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCacheDownloadResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safe_filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_cache: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_detail: Option<String>,
}

impl FileCacheDownloadResponse {
    pub fn fail(code: &str, detail: Option<&str>) -> Self {
        Self {
            ok: false,
            local_path: None,
            safe_filename: None,
            from_cache: None,
            size_bytes: None,
            error_code: Some(code.to_string()),
            raw_detail: detail.map(ToString::to_string),
        }
    }
}

struct CachedFileEntry {
    path: PathBuf,
    size: u64,
    mtime: SystemTime,
}

fn list_regular_cache_entries(cache_dir: &Path) -> Vec<CachedFileEntry> {
    let Ok(rd) = fs::read_dir(cache_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains(".tmp-") {
            continue;
        }
        out.push(CachedFileEntry {
            path: p,
            size: meta.len(),
            mtime: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        });
    }
    out
}

pub fn get_file_cache_stats(cache_dir: &Path, max_bytes: Option<u64>) -> FileCacheStatsResponse {
    let entries = list_regular_cache_entries(cache_dir);
    let total_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size));
    FileCacheStatsResponse {
        file_count: entries.len(),
        total_bytes,
        max_bytes: max_bytes.unwrap_or(DEFAULT_MAX_FILE_CACHE_BYTES).max(1),
        cache_dir: cache_dir.to_string_lossy().to_string(),
    }
}

pub fn clear_file_cache(cache_dir: &Path) -> FileCacheClearResponse {
    let entries = list_regular_cache_entries(cache_dir);
    let mut cleared_files = 0usize;
    let mut freed_bytes = 0u64;
    for e in entries {
        if fs::remove_file(&e.path).is_ok() {
            cleared_files += 1;
            freed_bytes = freed_bytes.saturating_add(e.size);
        }
    }
    FileCacheClearResponse {
        ok: true,
        cleared_files,
        freed_bytes,
    }
}

fn evict_file_cache_budget(cache_dir: &Path, keep_path: &Path, max_total_bytes: u64) {
    let mut entries = list_regular_cache_entries(cache_dir);
    let mut total = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size));
    if total <= max_total_bytes {
        return;
    }
    entries.sort_by_key(|e| e.mtime);
    for e in entries {
        if total <= max_total_bytes {
            break;
        }
        if e.path != keep_path && fs::remove_file(&e.path).is_ok() {
            total = total.saturating_sub(e.size);
        }
    }
}

fn sanitize_cache_filename(raw: &str) -> String {
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let replaced: String = basename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = replaced.trim_start_matches('.');
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.chars().take(180).collect()
    }
}

fn compute_regular_file_sha256_nofollow(path: &Path) -> std::io::Result<(String, u64)> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size = size.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), size))
}

fn create_private_temp_file(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

pub async fn download_and_cache_file(
    cache_root: &Path,
    server: &ServerProfile,
    bearer_token: Option<&str>,
    req: FileCacheDownloadRequest,
) -> FileCacheDownloadResponse {
    if req.url.trim().is_empty() || req.filename.trim().is_empty() {
        return FileCacheDownloadResponse::fail("INVALID_INPUT", None);
    }
    if !is_same_server_origin(&req.url, &server.url) {
        return FileCacheDownloadResponse::fail("ORIGIN_MISMATCH", None);
    }
    let expected_sha = match req.sha256.as_deref() {
        Some(raw) => {
            if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
                return FileCacheDownloadResponse::fail("INVALID_INPUT", Some("invalid_sha256"));
            }
            Some(raw.to_ascii_lowercase())
        }
        None => None,
    };

    let max_file_bytes = req
        .max_file_bytes
        .unwrap_or(DEFAULT_MAX_CACHE_FILE_BYTES)
        .max(1);
    let max_total_bytes = req
        .max_total_bytes
        .unwrap_or(DEFAULT_MAX_FILE_CACHE_BYTES)
        .max(max_file_bytes);

    if ensure_private_dir(cache_root).is_err() {
        return FileCacheDownloadResponse::fail("INVALID_INPUT", Some("invalid_cache_dir"));
    }
    let Ok(canon_cache_dir) = fs::canonicalize(cache_root) else {
        return FileCacheDownloadResponse::fail("INVALID_INPUT", Some("invalid_cache_dir"));
    };

    let safe_name = sanitize_cache_filename(&req.filename);
    let hash_prefix = match expected_sha.as_deref() {
        Some(sha) => sha[..16].to_string(),
        None => {
            let url_hash = hex::encode(Sha256::digest(req.url.as_bytes()));
            url_hash[..16].to_string()
        }
    };
    let entry_name = format!("{hash_prefix}-{safe_name}");
    let local_path = canon_cache_dir.join(&entry_name);
    if local_path.parent() != Some(canon_cache_dir.as_path()) {
        return FileCacheDownloadResponse::fail("INVALID_INPUT", Some("path_traversal"));
    }

    // Inspect existing path without following symlinks
    if let Ok(lmeta) = fs::symlink_metadata(&local_path) {
        if lmeta.file_type().is_symlink() {
            // Distinguish symlink escaping cache_dir ("path_traversal") vs symlink inside cache_dir ("symlink_forbidden")
            let escapes_root = fs::canonicalize(&local_path)
                .map(|target| !target.starts_with(&canon_cache_dir))
                .unwrap_or(true);
            let detail = if escapes_root {
                "path_traversal"
            } else {
                "symlink_forbidden"
            };
            return FileCacheDownloadResponse::fail("INVALID_INPUT", Some(detail));
        }
        if !lmeta.is_file() {
            return FileCacheDownloadResponse::fail("INVALID_INPUT", Some("not_regular_file"));
        }
        match expected_sha.as_deref() {
            Some(exp) => match compute_regular_file_sha256_nofollow(&local_path) {
                Ok((actual_sha, size)) if actual_sha == exp => {
                    return FileCacheDownloadResponse {
                        ok: true,
                        local_path: Some(local_path.to_string_lossy().to_string()),
                        safe_filename: Some(safe_name),
                        from_cache: Some(true),
                        size_bytes: Some(size),
                        error_code: None,
                        raw_detail: None,
                    };
                }
                _ => {
                    let _ = fs::remove_file(&local_path);
                }
            },
            None => {
                return FileCacheDownloadResponse {
                    ok: true,
                    local_path: Some(local_path.to_string_lossy().to_string()),
                    safe_filename: Some(safe_name),
                    from_cache: Some(true),
                    size_bytes: Some(lmeta.len()),
                    error_code: None,
                    raw_detail: None,
                };
            }
        }
    }

    let client = match build_same_origin_http_client(
        &server.url,
        server.pinned_cert_spki_sha256.as_deref(),
        FILE_DOWNLOAD_TIMEOUT,
    ) {
        Ok(c) => c,
        Err(err) => {
            return FileCacheDownloadResponse::fail("DOWNLOAD_FAILED", Some(&err.to_string()));
        }
    };

    let get_req = attach_server_auth_and_origin(
        client.get(&req.url),
        &server.url,
        bearer_token,
        req.cookie_header.as_deref(),
        false,
    );

    let mut resp = match get_req.send().await {
        Ok(r) => r,
        Err(err) => {
            if is_origin_mismatch_error(&err) {
                return FileCacheDownloadResponse::fail("ORIGIN_MISMATCH", None);
            }
            return FileCacheDownloadResponse::fail("DOWNLOAD_FAILED", Some(&err.to_string()));
        }
    };

    if !is_same_server_origin(resp.url().as_str(), &server.url) {
        return FileCacheDownloadResponse::fail("ORIGIN_MISMATCH", None);
    }
    if !resp.status().is_success() {
        return FileCacheDownloadResponse::fail(
            "DOWNLOAD_FAILED",
            Some(&format!("HTTP_{}", resp.status().as_u16())),
        );
    }

    if let Some(cl) = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && cl > max_file_bytes
    {
        return FileCacheDownloadResponse::fail("DOWNLOAD_FAILED", Some("file_too_large"));
    }

    let tmp_path = canon_cache_dir.join(format!(
        "{entry_name}.tmp-{}-{}",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    let mut tmp_file = match create_private_temp_file(&tmp_path) {
        Ok(f) => f,
        Err(err) => {
            return FileCacheDownloadResponse::fail("DOWNLOAD_FAILED", Some(&err.to_string()));
        }
    };

    let mut hasher = expected_sha.as_ref().map(|_| Sha256::new());
    let mut written: u64 = 0;

    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                written = written.saturating_add(chunk.len() as u64);
                if written > max_file_bytes {
                    drop(tmp_file);
                    let _ = fs::remove_file(&tmp_path);
                    return FileCacheDownloadResponse::fail(
                        "DOWNLOAD_FAILED",
                        Some("file_too_large"),
                    );
                }
                if let Some(ref mut h) = hasher {
                    h.update(&chunk);
                }
                if let Err(err) = tmp_file.write_all(&chunk) {
                    drop(tmp_file);
                    let _ = fs::remove_file(&tmp_path);
                    return FileCacheDownloadResponse::fail(
                        "DOWNLOAD_FAILED",
                        Some(&err.to_string()),
                    );
                }
            }
            Ok(None) => break,
            Err(err) => {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                return FileCacheDownloadResponse::fail("DOWNLOAD_FAILED", Some(&err.to_string()));
            }
        }
    }

    let _ = tmp_file.sync_all();
    drop(tmp_file);

    if let (Some(exp), Some(h)) = (expected_sha.as_deref(), hasher) {
        let actual = hex::encode(h.finalize());
        if actual != exp {
            let _ = fs::remove_file(&tmp_path);
            return FileCacheDownloadResponse::fail("DOWNLOAD_FAILED", Some("sha256_mismatch"));
        }
    }

    if let Err(err) = fs::rename(&tmp_path, &local_path) {
        let _ = fs::remove_file(&tmp_path);
        return FileCacheDownloadResponse::fail("DOWNLOAD_FAILED", Some(&err.to_string()));
    }

    let cache_dir_evict = canon_cache_dir.clone();
    let keep_path_evict = local_path.clone();
    let _ = tokio::task::spawn_blocking(move || {
        evict_file_cache_budget(&cache_dir_evict, &keep_path_evict, max_total_bytes);
    })
    .await;

    FileCacheDownloadResponse {
        ok: true,
        local_path: Some(local_path.to_string_lossy().to_string()),
        safe_filename: Some(safe_name),
        from_cache: Some(false),
        size_bytes: Some(written),
        error_code: None,
        raw_detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Path as AxumPath;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::{get, put};
    use axum::{Json, Router};
    use tempfile::tempdir;

    fn sample_server(url: &str) -> ServerProfile {
        ServerProfile {
            id: "local".to_string(),
            name: "Local".to_string(),
            url: url.to_string(),
            pinned_cert_spki_sha256: None,
            has_token: false,
            created_at: Utc::now().to_rfc3339(),
        }
    }

    #[test]
    fn ui_manifest_resolves_plugin_builtin_and_none_for_all_kinds() {
        let none_m = serde_json::json!({ "capabilities": {}, "extensions": [], "slots": [] });
        assert_eq!(
            resolve_ui_manifest_target(Some(&none_m), UiTargetKind::Meetings),
            ResolvedUiTarget {
                route: None,
                provider: "none".to_string(),
                missing_plugin_slug: "workspace-meetings".to_string(),
            }
        );

        let plugin_m = serde_json::json!({
            "extensions": [
                { "slug": "workspace-meetings", "enabled": true, "capabilities": ["cap.workspace.meetings/v1"] },
                { "slug": "workspace-hub-chat", "enabled": true },
                { "slug": "workspace-projects", "enabled": true },
            ],
            "slots": [
                { "slot": "view.route", "extension": "workspace-meetings", "path": "/apps/workspace-meetings/" }
            ]
        });
        assert_eq!(
            resolve_ui_manifest_target(Some(&plugin_m), UiTargetKind::Meetings)
                .route
                .as_deref(),
            Some("/apps/workspace-meetings/")
        );
        assert_eq!(
            resolve_ui_manifest_target(Some(&plugin_m), UiTargetKind::Agent)
                .route
                .as_deref(),
            Some("/workspace/hub-chat")
        );
        assert_eq!(
            resolve_ui_manifest_target(Some(&plugin_m), UiTargetKind::Task)
                .route
                .as_deref(),
            Some("/workspace/projects")
        );

        let builtin_m = serde_json::json!({
            "capabilities": { "ext-meetings": true, "conversations": true, "projects": true }
        });
        assert_eq!(
            resolve_ui_manifest_target(Some(&builtin_m), UiTargetKind::Meetings).provider,
            "builtin"
        );
        assert_eq!(
            resolve_ui_manifest_target(Some(&builtin_m), UiTargetKind::Agent)
                .route
                .as_deref(),
            Some("/hub")
        );
        assert_eq!(
            resolve_ui_manifest_target(Some(&builtin_m), UiTargetKind::Task)
                .route
                .as_deref(),
            Some("/projects")
        );
    }

    #[tokio::test]
    async fn file_cache_enforces_origin_sha256_streaming_cap_symlinks_and_lru_eviction() {
        let dir = tempdir().unwrap();
        let cache_dir = dir.path().join("file-cache");

        let app = Router::new().route(
            "/files/{name}",
            get(|AxumPath(name): AxumPath<String>| async move {
                match name.as_str() {
                    "oversize-cl.pdf" => (StatusCode::OK, vec![b'x'; 999]).into_response(),
                    "oversize-stream.pdf" => {
                        let body = axum::body::Body::from_stream(futures_util::stream::iter(vec![
                            Ok::<_, std::convert::Infallible>(bytes::Bytes::from(vec![b'a'; 45])),
                            Ok(bytes::Bytes::from(vec![b'b'; 45])),
                        ]));
                        (StatusCode::OK, body).into_response()
                    }
                    "redirect-evil.pdf" => {
                        Redirect::temporary("https://evil.example/pwn.pdf").into_response()
                    }
                    "a.pdf" => (StatusCode::OK, vec![b'A'; 50]).into_response(),
                    "b.pdf" => (StatusCode::OK, vec![b'B'; 50]).into_response(),
                    _ => (StatusCode::NOT_FOUND, "missing").into_response(),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base_url = format!("http://{addr}");
        let srv = sample_server(&base_url);

        // 1. Cross-origin URL and cross-origin 307 redirect rejected with ORIGIN_MISMATCH
        let bad_origin = download_and_cache_file(
            &cache_dir,
            &srv,
            None,
            FileCacheDownloadRequest {
                server_id: "local".into(),
                url: "https://evil.example/a.pdf".into(),
                filename: "a.pdf".into(),
                sha256: None,
                max_file_bytes: Some(64),
                max_total_bytes: Some(96),
                cookie_header: None,
            },
        )
        .await;
        assert!(!bad_origin.ok);
        assert_eq!(bad_origin.error_code.as_deref(), Some("ORIGIN_MISMATCH"));

        let redir_origin = download_and_cache_file(
            &cache_dir,
            &srv,
            None,
            FileCacheDownloadRequest {
                server_id: "local".into(),
                url: format!("{base_url}/files/redirect-evil.pdf"),
                filename: "a.pdf".into(),
                sha256: None,
                max_file_bytes: Some(64),
                max_total_bytes: Some(96),
                cookie_header: None,
            },
        )
        .await;
        assert!(!redir_origin.ok);
        assert_eq!(redir_origin.error_code.as_deref(), Some("ORIGIN_MISMATCH"));

        // 2. Traversal sha256 & wrong sha256 rejected
        let bad_sha = download_and_cache_file(
            &cache_dir,
            &srv,
            None,
            FileCacheDownloadRequest {
                server_id: "local".into(),
                url: format!("{base_url}/files/a.pdf"),
                filename: "a.pdf".into(),
                sha256: Some("../../../../tmp/".into()),
                max_file_bytes: Some(64),
                max_total_bytes: Some(96),
                cookie_header: None,
            },
        )
        .await;
        assert_eq!(bad_sha.error_code.as_deref(), Some("INVALID_INPUT"));

        let mismatch = download_and_cache_file(
            &cache_dir,
            &srv,
            None,
            FileCacheDownloadRequest {
                server_id: "local".into(),
                url: format!("{base_url}/files/a.pdf"),
                filename: "a.pdf".into(),
                sha256: Some("0".repeat(64)),
                max_file_bytes: Some(64),
                max_total_bytes: Some(96),
                cookie_header: None,
            },
        )
        .await;
        assert_eq!(mismatch.error_code.as_deref(), Some("DOWNLOAD_FAILED"));
        assert_eq!(mismatch.raw_detail.as_deref(), Some("sha256_mismatch"));

        // 3. Content-Length & mid-stream byte caps enforced with zero leftover .tmp-* files
        for ep in ["oversize-cl.pdf", "oversize-stream.pdf"] {
            let over = download_and_cache_file(
                &cache_dir,
                &srv,
                None,
                FileCacheDownloadRequest {
                    server_id: "local".into(),
                    url: format!("{base_url}/files/{ep}"),
                    filename: ep.into(),
                    sha256: None,
                    max_file_bytes: Some(64),
                    max_total_bytes: Some(96),
                    cookie_header: None,
                },
            )
            .await;
            assert!(!over.ok);
            assert_eq!(over.raw_detail.as_deref(), Some("file_too_large"));
        }
        let leftover_tmps: Vec<_> = fs::read_dir(&cache_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftover_tmps.is_empty());

        // 4. Planted symlinks (outside vs inside cache_dir) rejected cleanly
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = dir.path().join("secret.txt");
            fs::write(&outside, "secret").unwrap();
            let sha_esc = "b".repeat(64);
            symlink(
                &outside,
                cache_dir.join(format!("{}-doc.pdf", &sha_esc[..16])),
            )
            .unwrap();
            let esc_res = download_and_cache_file(
                &cache_dir,
                &srv,
                None,
                FileCacheDownloadRequest {
                    server_id: "local".into(),
                    url: format!("{base_url}/files/a.pdf"),
                    filename: "doc.pdf".into(),
                    sha256: Some(sha_esc),
                    max_file_bytes: Some(64),
                    max_total_bytes: Some(96),
                    cookie_header: None,
                },
            )
            .await;
            assert_eq!(esc_res.raw_detail.as_deref(), Some("path_traversal"));

            let inside = cache_dir.join("real.pdf");
            fs::write(&inside, "inside").unwrap();
            let sha_in = "c".repeat(64);
            symlink(
                &inside,
                cache_dir.join(format!("{}-doc.pdf", &sha_in[..16])),
            )
            .unwrap();
            let in_res = download_and_cache_file(
                &cache_dir,
                &srv,
                None,
                FileCacheDownloadRequest {
                    server_id: "local".into(),
                    url: format!("{base_url}/files/a.pdf"),
                    filename: "doc.pdf".into(),
                    sha256: Some(sha_in),
                    max_file_bytes: Some(64),
                    max_total_bytes: Some(96),
                    cookie_header: None,
                },
            )
            .await;
            assert_eq!(in_res.raw_detail.as_deref(), Some("symlink_forbidden"));
            let _ = fs::remove_file(&inside);
        }

        // 5. Valid download, cache hit, and LRU eviction under 96-byte total budget
        let sha_a = hex::encode(Sha256::digest([b'A'; 50]));
        let f1 = download_and_cache_file(
            &cache_dir,
            &srv,
            None,
            FileCacheDownloadRequest {
                server_id: "local".into(),
                url: format!("{base_url}/files/a.pdf"),
                filename: "a.pdf".into(),
                sha256: Some(sha_a.clone()),
                max_file_bytes: Some(64),
                max_total_bytes: Some(96),
                cookie_header: None,
            },
        )
        .await;
        assert!(f1.ok);
        assert_eq!(f1.from_cache, Some(false));
        let f1_path = PathBuf::from(f1.local_path.unwrap());

        let f1_hit = download_and_cache_file(
            &cache_dir,
            &srv,
            None,
            FileCacheDownloadRequest {
                server_id: "local".into(),
                url: format!("{base_url}/files/a.pdf"),
                filename: "a.pdf".into(),
                sha256: Some(sha_a),
                max_file_bytes: Some(64),
                max_total_bytes: Some(96),
                cookie_header: None,
            },
        )
        .await;
        assert!(f1_hit.ok);
        assert_eq!(f1_hit.from_cache, Some(true));

        tokio::time::sleep(Duration::from_millis(20)).await;
        let f2 = download_and_cache_file(
            &cache_dir,
            &srv,
            None,
            FileCacheDownloadRequest {
                server_id: "local".into(),
                url: format!("{base_url}/files/b.pdf"),
                filename: "b.pdf".into(),
                sha256: None,
                max_file_bytes: Some(64),
                max_total_bytes: Some(96),
                cookie_header: None,
            },
        )
        .await;
        assert!(f2.ok);
        assert!(!f1_path.exists(), "oldest cached file must be evicted");
        assert_eq!(get_file_cache_stats(&cache_dir, Some(96)).file_count, 1);
        assert_eq!(clear_file_cache(&cache_dir).cleared_files, 1);

        srv_task.abort();
    }

    #[tokio::test]
    async fn quick_capture_uploads_note_with_auth_and_resolves_agent_task_routes() {
        let captured = std::sync::Arc::new(std::sync::Mutex::new(
            Vec::<(String, serde_json::Value)>::new(),
        ));
        let cap_put = captured.clone();
        let app = Router::new()
            .route(
                "/api/v1/spaces/{slug}/file",
                put(
                    move |AxumPath(slug): AxumPath<String>,
                          headers: HeaderMap,
                          Json(body): Json<serde_json::Value>| {
                        let cap = cap_put.clone();
                        async move {
                            let auth = headers
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            cap.lock().unwrap().push((format!("{slug}:{auth}"), body));
                            Json(serde_json::json!({ "ok": true }))
                        }
                    },
                ),
            )
            .route(
                "/api/v1/extensions/ui-manifest",
                get(|| async {
                    Json(serde_json::json!({
                        "extensions": [
                            { "slug": "workspace-hub-chat", "enabled": true }
                        ]
                    }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let srv = sample_server(&format!("http://{addr}"));

        let note_res = submit_quick_capture(
            &srv,
            Some("fdb_tok_123"),
            QuickCaptureSubmitRequest {
                server_id: "local".into(),
                mode: "note".into(),
                text: "Keep every detail verbatim.".into(),
                title: Some("Arch / Q4..".into()),
                space_slug: Some("eng-notes".into()),
                cookie_header: None,
            },
        )
        .await;
        assert!(note_res.ok);
        assert_eq!(note_res.code.as_deref(), Some("SAVED"));
        {
            let logs = captured.lock().unwrap();
            assert_eq!(logs.len(), 1);
            assert_eq!(logs[0].0, "eng-notes:Bearer fdb_tok_123");
            assert!(!logs[0].1["path"].as_str().unwrap().contains(".."));
            assert!(
                logs[0].1["content"]
                    .as_str()
                    .unwrap()
                    .contains("# Arch / Q4..")
            );
        }

        let agent_res = submit_quick_capture(
            &srv,
            None,
            QuickCaptureSubmitRequest {
                server_id: "local".into(),
                mode: "agent".into(),
                text: "Summarize sprint".into(),
                title: None,
                space_slug: None,
                cookie_header: None,
            },
        )
        .await;
        assert_eq!(agent_res.code.as_deref(), Some("OPENED"));
        assert_eq!(
            agent_res.route.as_deref(),
            Some("/workspace/hub-chat?prompt=Summarize+sprint")
        );

        let task_res = submit_quick_capture(
            &srv,
            None,
            QuickCaptureSubmitRequest {
                server_id: "local".into(),
                mode: "task".into(),
                text: "Ship PR".into(),
                title: None,
                space_slug: None,
                cookie_header: None,
            },
        )
        .await;
        assert_eq!(task_res.code.as_deref(), Some("OPENED"));
        assert_eq!(task_res.route.as_deref(), Some("/spaces"));
        assert_eq!(
            task_res.missing_plugin_slug.as_deref(),
            Some("workspace-projects")
        );

        srv_task.abort();
    }
}
