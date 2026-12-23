//! Hot-folder incremental sync engine powered by `notify` + `notify-debouncer-full`,
//! `ignore` (`.gitignore`-aware walking with a **hardcoded non-overridable sensitive blacklist**),
//! `blake3` content hashing, and `fastcdc` content-defined chunking with atomic `0600` manifests.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use fastcdc::v2020::FastCDC;
use ignore::WalkBuilder;
use notify::RecursiveMode;
use notify_debouncer_full::{DebounceEventResult, Debouncer, RecommendedCache, new_debouncer};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::{info, warn};
use uuid::Uuid;

use crate::credentials::{atomic_write_private_file, ensure_private_dir};
use crate::error::{EdgeError, EdgeResult};
use crate::task_executor::{assert_no_traversal_or_control_chars, is_path_within_root, is_sensitive_path_segment};

pub const DEFAULT_WATCH_DEBOUNCE_MS: u64 = 800;
pub const DEFAULT_MAX_WATCH_FILE_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB
pub const DEFAULT_UPLOAD_PART_BYTES: usize = 5 * 1024 * 1024; // 5 MiB

// FastCDC chunking parameters (16 KiB min / 64 KiB avg / 256 KiB max)
const CDC_MIN_SIZE: u32 = 16 * 1024;
const CDC_AVG_SIZE: u32 = 64 * 1024;
const CDC_MAX_SIZE: u32 = 256 * 1024;

const HARD_IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".gcloud",
    ".git-credentials",
    ".fdbase",
    "__pycache__",
    ".svn",
    ".hg",
    "target",
];

const HARD_IGNORED_EXACT_FILES: &[&str] = &[
    ".ds_store",
    "thumbs.db",
    "desktop.ini",
    ".gitignore",
    ".env",
    ".envrc",
    ".master.key",
    "master.key",
    "secret.key",
    "auth.json",
    "tokens.json",
    "oauth_creds.json",
    "authorized_keys",
    "known_hosts",
    "credentials.json",
    "application_default_credentials.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "kubeconfig",
    "shadow",
    "passwd",
    "htpasswd",
    ".htpasswd",
];

const HARD_IGNORED_PREFIXES: &[&str] = &[
    ".env",
    "~$",
    ".#",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
];

const HARD_IGNORED_SUFFIXES: &[&str] = &[
    ".tmp",
    ".swp",
    ".swo",
    ".swn",
    ".part",
    ".crdownload",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
    ".keystore",
    ".jks",
];

/// Hardcoded non-overridable security & noise filter.
/// Even if a user's `.gitignore` explicitly un-ignores `.env`, `.ssh`, `.master.key`, or
/// `.git/config`, this predicate ALWAYS rejects them.
pub fn should_hard_ignore_rel_path(rel_path: &Path) -> bool {
    let mut parts: Vec<String> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(s) => {
                let seg = s.to_string_lossy().to_string();
                if seg.is_empty() || seg.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return true;
                }
                parts.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
            Component::CurDir => {}
        }
    }
    if parts.is_empty() {
        return true;
    }

    // Explicit `.git/config` check in addition to hidden dot-directory block.
    let joined_lower = parts.join("/").to_ascii_lowercase();
    if joined_lower == ".git/config" || joined_lower.contains("/.git/config") {
        return true;
    }

    let last_idx = parts.len() - 1;
    for (idx, seg) in parts.iter().enumerate() {
        let lower = seg.to_ascii_lowercase();
        if idx < last_idx {
            if seg.starts_with('.')
                || HARD_IGNORED_DIRS.contains(&lower.as_str())
                || is_sensitive_path_segment(seg)
            {
                return true;
            }
        } else {
            if HARD_IGNORED_EXACT_FILES.contains(&lower.as_str())
                || is_sensitive_path_segment(seg)
                || seg.ends_with('~')
                || HARD_IGNORED_PREFIXES.iter().any(|p| lower.starts_with(p))
                || HARD_IGNORED_SUFFIXES.iter().any(|s| lower.ends_with(s))
            {
                return true;
            }
        }
    }
    false
}

/// Computes whole-file BLAKE3 hex hash + FastCDC content-defined chunk hashes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileContentFingerprint {
    pub blake3_hex: String,
    pub size_bytes: u64,
    pub chunk_hashes: Vec<String>,
}

pub fn fingerprint_bytes_blake3_fastcdc(bytes: &[u8]) -> FileContentFingerprint {
    let whole_hash = blake3::hash(bytes).to_hex().to_string();
    let chunk_hashes = if bytes.is_empty() {
        Vec::new()
    } else if bytes.len() <= CDC_MIN_SIZE as usize {
        vec![whole_hash.clone()]
    } else {
        let chunker = FastCDC::new(bytes, CDC_MIN_SIZE, CDC_AVG_SIZE, CDC_MAX_SIZE);
        chunker
            .map(|chunk| {
                let slice = &bytes[chunk.offset..chunk.offset + chunk.length];
                blake3::hash(slice).to_hex().to_string()
            })
            .collect()
    };
    FileContentFingerprint {
        blake3_hex: whole_hash,
        size_bytes: bytes.len() as u64,
        chunk_hashes,
    }
}

pub fn detect_mime_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("md" | "markdown") => "text/markdown; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("yaml" | "yml") => "application/yaml; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("rs") => "text/x-rust; charset=utf-8",
        Some("go") => "text/x-go; charset=utf-8",
        Some("ts" | "tsx") => "text/typescript; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("py") => "text/x-python; charset=utf-8",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("mp3") => "audio/mpeg",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchFolderConfig {
    pub id: String,
    pub server_id: String,
    pub local_dir: String,
    pub space_slug: String,
    #[serde(default)]
    pub remote_prefix: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<String>,
    #[serde(default)]
    pub synced_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub watching: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddWatchFolderInput {
    pub server_id: String,
    pub local_dir: String,
    pub space_slug: String,
    #[serde(default)]
    pub remote_prefix: String,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchFolderSyncResult {
    pub folder_id: String,
    pub ok: bool,
    pub uploaded: usize,
    pub skipped: usize,
    pub failed: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub blake3_hex: String,
    pub size_bytes: u64,
    pub chunk_hashes: Vec<String>,
    pub synced_at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SyncManifestFile {
    version: u32,
    files: BTreeMap<String, ManifestEntry>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct WatchFoldersFile {
    version: u32,
    folders: Vec<WatchFolderConfig>,
}

#[derive(Debug, Clone)]
pub struct UploadPayload {
    pub server_id: String,
    pub space_slug: String,
    pub rel_path: String,
    pub mime_type: String,
    pub fingerprint: FileContentFingerprint,
    pub bytes: Vec<u8>,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable async uploader abstraction (3-step Space VFS chunked upload or test sink).
pub trait WatchUploader: Send + Sync {
    fn upload<'a>(&'a self, payload: UploadPayload) -> BoxFuture<'a, EdgeResult<()>>;
}

/// 3-step resumable chunked uploader aligned with `server/internal/server/routes_spaces_kb.go`.
pub struct SpaceVfsUploader {
    client: reqwest::Client,
    server_origin: String,
    bearer_token: Option<String>,
}

impl SpaceVfsUploader {
    pub fn new(client: reqwest::Client, server_origin: String, bearer_token: Option<String>) -> Self {
        Self {
            client,
            server_origin: server_origin.trim_end_matches('/').to_string(),
            bearer_token,
        }
    }
}

impl WatchUploader for SpaceVfsUploader {
    fn upload<'a>(&'a self, payload: UploadPayload) -> BoxFuture<'a, EdgeResult<()>> {
        Box::pin(async move {
            let init_url = format!(
                "{}/api/v1/spaces/{}/uploads/init",
                self.server_origin, payload.space_slug
            );
            let mut req = self
                .client
                .post(&init_url)
                .header("X-FDBase-Blake3", &payload.fingerprint.blake3_hex)
                .json(&serde_json::json!({
                    "path": payload.rel_path,
                    "size_bytes": payload.bytes.len(),
                    "mime_type": payload.mime_type,
                }));
            if let Some(ref tok) = self.bearer_token {
                req = req.bearer_auth(tok);
            }
            let init_resp = req
                .send()
                .await
                .map_err(|e| EdgeError::WatchFolder(format!("upload init failed: {e}")))?;
            if !init_resp.status().is_success() {
                return Err(EdgeError::WatchFolder(format!(
                    "upload init HTTP {}",
                    init_resp.status()
                )));
            }
            let init_json: serde_json::Value = init_resp
                .json()
                .await
                .map_err(|e| EdgeError::WatchFolder(format!("invalid upload init JSON: {e}")))?;
            let upload_id = init_json
                .get("upload_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| EdgeError::WatchFolder("upload init missing upload_id".into()))?;
            let part_size = init_json
                .get("part_size_bytes")
                .or_else(|| init_json.get("part_size"))
                .and_then(|v| v.as_u64())
                .map(|v| v as usize)
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_UPLOAD_PART_BYTES);

            let total_parts = if payload.bytes.is_empty() {
                1
            } else {
                payload.bytes.len().div_ceil(part_size)
            };

            for part_idx in 0..total_parts {
                let start = part_idx * part_size;
                let end = (start + part_size).min(payload.bytes.len());
                // FDBase server `/api/v1/spaces/{slug}/uploads/{upload_id}/parts/{part}` is 1-indexed.
                let part_num = part_idx + 1;
                let part_url = format!(
                    "{}/api/v1/spaces/{}/uploads/{}/parts/{}",
                    self.server_origin, payload.space_slug, upload_id, part_num
                );
                let mut p_req = self
                    .client
                    .put(&part_url)
                    .header("Content-Type", "application/octet-stream")
                    .body(payload.bytes[start..end].to_vec());
                if let Some(ref tok) = self.bearer_token {
                    p_req = p_req.bearer_auth(tok);
                }
                let p_resp = p_req
                    .send()
                    .await
                    .map_err(|e| EdgeError::WatchFolder(format!("part {part_num} failed: {e}")))?;
                if !p_resp.status().is_success() {
                    return Err(EdgeError::WatchFolder(format!(
                        "upload part {part_num} HTTP {}",
                        p_resp.status()
                    )));
                }
            }

            let complete_url = format!(
                "{}/api/v1/spaces/{}/uploads/{}/complete",
                self.server_origin, payload.space_slug, upload_id
            );
            let mut c_req = self.client.post(&complete_url);
            if let Some(ref tok) = self.bearer_token {
                c_req = c_req.bearer_auth(tok);
            }
            let c_resp = c_req
                .send()
                .await
                .map_err(|e| EdgeError::WatchFolder(format!("upload complete failed: {e}")))?;
            if !c_resp.status().is_success() {
                return Err(EdgeError::WatchFolder(format!(
                    "upload complete HTTP {}",
                    c_resp.status()
                )));
            }
            Ok(())
        })
    }
}

struct ActiveWatcherHandle {
    _debouncer: Debouncer<notify::RecommendedWatcher, RecommendedCache>,
    task: tokio::task::JoinHandle<()>,
}

/// Manages configured hot folders, live `notify-debouncer-full` watchers, and incremental
/// BLAKE3 + FastCDC manifest sync.
pub struct WatchFolderManager {
    data_dir: PathBuf,
    config_path: PathBuf,
    uploader: Arc<dyn WatchUploader>,
    debounce: Duration,
    max_file_bytes: u64,
    configs: RwLock<Vec<WatchFolderConfig>>,
    watchers: Mutex<HashMap<String, ActiveWatcherHandle>>,
    sync_lock: Mutex<()>,
}

impl WatchFolderManager {
    pub fn open(
        data_dir: impl AsRef<Path>,
        uploader: Arc<dyn WatchUploader>,
    ) -> EdgeResult<Arc<Self>> {
        let data_dir = data_dir.as_ref().to_path_buf();
        ensure_private_dir(&data_dir)?;
        let config_path = data_dir.join("watch-folders.json");
        let loaded = if config_path.exists() {
            let raw = fs::read_to_string(&config_path)?;
            serde_json::from_str::<WatchFoldersFile>(&raw)
                .map(|f| f.folders)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Arc::new(Self {
            data_dir,
            config_path,
            uploader,
            debounce: Duration::from_millis(DEFAULT_WATCH_DEBOUNCE_MS),
            max_file_bytes: DEFAULT_MAX_WATCH_FILE_BYTES,
            configs: RwLock::new(loaded),
            watchers: Mutex::new(HashMap::new()),
            sync_lock: Mutex::new(()),
        }))
    }

    pub async fn list(&self) -> Vec<WatchFolderConfig> {
        let active_ids: HashMap<String, bool> = {
            let w = self.watchers.lock().await;
            w.keys().map(|k| (k.clone(), true)).collect()
        };
        let guard = self.configs.read().await;
        guard
            .iter()
            .cloned()
            .map(|mut c| {
                c.watching = active_ids.contains_key(&c.id);
                c
            })
            .collect()
    }

    pub async fn add(self: &Arc<Self>, input: AddWatchFolderInput) -> EdgeResult<WatchFolderConfig> {
        let server_id = input.server_id.trim().to_string();
        if server_id.is_empty() {
            return Err(EdgeError::WatchFolder("serverId is required".to_string()));
        }
        let space_slug = validate_space_slug(&input.space_slug)?;
        let remote_prefix = normalize_remote_prefix(&input.remote_prefix)?;
        let canonical_dir = validate_watch_local_dir(&input.local_dir)?;

        let cfg = WatchFolderConfig {
            id: Uuid::new_v4().to_string(),
            server_id,
            local_dir: canonical_dir.to_string_lossy().to_string(),
            space_slug,
            remote_prefix,
            enabled: input.enabled.unwrap_or(true),
            created_at: Utc::now().to_rfc3339(),
            last_synced_at: None,
            synced_count: 0,
            last_error: None,
            watching: false,
        };

        {
            let mut guard = self.configs.write().await;
            if guard.iter().any(|c| {
                c.server_id == cfg.server_id
                    && c.local_dir == cfg.local_dir
                    && c.space_slug == cfg.space_slug
                    && c.remote_prefix == cfg.remote_prefix
            }) {
                return Err(EdgeError::WatchFolder(format!(
                    "watch folder already configured for '{}' -> '{}'",
                    cfg.local_dir, cfg.space_slug
                )));
            }
            guard.push(cfg.clone());
            self.persist_configs(&guard)?;
        }

        if cfg.enabled {
            let _ = self.start_watching(&cfg.id).await;
        }
        let mut out = cfg;
        out.watching = self.watchers.lock().await.contains_key(&out.id);
        Ok(out)
    }

    pub async fn remove(&self, id: &str) -> EdgeResult<bool> {
        self.stop_watching(id).await;
        let mut guard = self.configs.write().await;
        let before = guard.len();
        guard.retain(|c| c.id != id);
        if guard.len() != before {
            self.persist_configs(&guard)?;
            let _ = fs::remove_file(self.manifest_path(id));
            return Ok(true);
        }
        Ok(false)
    }

    pub async fn toggle(
        self: &Arc<Self>,
        id: &str,
        enabled: bool,
    ) -> EdgeResult<Option<WatchFolderConfig>> {
        let updated = {
            let mut guard = self.configs.write().await;
            let Some(item) = guard.iter_mut().find(|c| c.id == id) else {
                return Ok(None);
            };
            item.enabled = enabled;
            let snap = item.clone();
            self.persist_configs(&guard)?;
            snap
        };
        if enabled {
            let _ = self.start_watching(id).await;
        } else {
            self.stop_watching(id).await;
        }
        let mut out = updated;
        out.watching = self.watchers.lock().await.contains_key(&out.id);
        Ok(Some(out))
    }

    pub async fn start_all_enabled(self: &Arc<Self>) {
        let enabled_ids: Vec<String> = {
            let guard = self.configs.read().await;
            guard
                .iter()
                .filter(|c| c.enabled)
                .map(|c| c.id.clone())
                .collect()
        };
        for id in enabled_ids {
            if let Err(err) = self.start_watching(&id).await {
                warn!(%id, %err, "failed to start persisted watch folder");
            }
        }
    }

    pub async fn start_watching(self: &Arc<Self>, id: &str) -> EdgeResult<()> {
        let cfg = {
            let guard = self.configs.read().await;
            guard
                .iter()
                .find(|c| c.id == id)
                .cloned()
                .ok_or_else(|| EdgeError::WatchFolder(format!("watch folder '{id}' not found")))?
        };
        let root = PathBuf::from(&cfg.local_dir);
        let (tx, mut rx) = mpsc::channel::<Vec<PathBuf>>(64);

        let mut debouncer = new_debouncer(
            self.debounce,
            None,
            move |result: DebounceEventResult| {
                if let Ok(events) = result {
                    let paths: Vec<PathBuf> = events
                        .into_iter()
                        .flat_map(|ev| ev.event.paths)
                        .collect();
                    if !paths.is_empty() {
                        let _ = tx.blocking_send(paths);
                    }
                }
            },
        )
        .map_err(|e| EdgeError::WatchFolder(format!("failed to create notify debouncer: {e}")))?;

        debouncer
            .watch(&root, RecursiveMode::Recursive)
            .map_err(|e| EdgeError::WatchFolder(format!("failed to watch '{}': {e}", root.display())))?;

        let mgr = Arc::clone(self);
        let folder_id = cfg.id.clone();
        let task = tokio::spawn(async move {
            while let Some(_changed_paths) = rx.recv().await {
                if let Err(err) = mgr.sync_folder(&folder_id).await {
                    warn!(%folder_id, %err, "watch folder incremental sync failed");
                }
            }
        });

        let mut watchers = self.watchers.lock().await;
        if let Some(old) = watchers.insert(
            cfg.id.clone(),
            ActiveWatcherHandle {
                _debouncer: debouncer,
                task,
            },
        ) {
            old.task.abort();
        }
        info!(folder_id = %cfg.id, dir = %cfg.local_dir, "started hot-folder watcher");
        Ok(())
    }

    pub async fn stop_watching(&self, id: &str) {
        let mut watchers = self.watchers.lock().await;
        if let Some(handle) = watchers.remove(id) {
            handle.task.abort();
        }
    }

    pub async fn stop_all(&self) {
        let mut watchers = self.watchers.lock().await;
        for (_, handle) in watchers.drain() {
            handle.task.abort();
        }
    }

    /// Scans `local_dir` using `ignore::WalkBuilder` (honoring `.gitignore`) + hardcoded
    /// security blacklist, hashes files with BLAKE3 + FastCDC, uploads changed files, and
    /// persists the updated `0600` manifest.
    pub async fn sync_folder(&self, id: &str) -> EdgeResult<WatchFolderSyncResult> {
        let _sync_guard = self.sync_lock.lock().await;
        let cfg = {
            let guard = self.configs.read().await;
            guard
                .iter()
                .find(|c| c.id == id)
                .cloned()
                .ok_or_else(|| EdgeError::WatchFolder(format!("watch folder '{id}' not found")))?
        };
        let real_root = fs::canonicalize(&cfg.local_dir)?;
        let mut manifest = self.load_manifest(&cfg.id)?;

        let mut uploaded = 0usize;
        let mut skipped = 0usize;
        let mut failed = 0usize;
        let mut errors = Vec::new();

        let walker = WalkBuilder::new(&real_root)
            .hidden(false) // Let our hardcoded security filter decide on dotfiles deterministically
            .require_git(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .parents(true)
            .follow_links(false)
            .build();

        for entry_res in walker {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            if entry.path() == real_root {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&real_root) else {
                continue;
            };
            if should_hard_ignore_rel_path(rel) {
                skipped += 1;
                continue;
            }
            let Ok(lmeta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if lmeta.file_type().is_symlink() || !lmeta.is_file() {
                skipped += 1;
                continue;
            }
            let Ok(real_file) = fs::canonicalize(entry.path()) else {
                skipped += 1;
                continue;
            };
            if !is_path_within_root(&real_file, &real_root, false) {
                skipped += 1;
                continue;
            }
            if lmeta.len() > self.max_file_bytes {
                skipped += 1;
                continue;
            }

            let rel_posix = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");

            let bytes = match tokio::fs::read(&real_file).await {
                Ok(b) => b,
                Err(err) => {
                    failed += 1;
                    errors.push(format!("{rel_posix}: {err}"));
                    continue;
                }
            };
            let fp = fingerprint_bytes_blake3_fastcdc(&bytes);

            // Incremental dedup against persisted BLAKE3 manifest
            if let Some(prev) = manifest.files.get(&rel_posix)
                && prev.blake3_hex == fp.blake3_hex
                && prev.size_bytes == fp.size_bytes
            {
                skipped += 1;
                continue;
            }

            let remote_rel = if cfg.remote_prefix.is_empty() {
                rel_posix.clone()
            } else {
                format!("{}/{rel_posix}", cfg.remote_prefix)
            };

            let payload = UploadPayload {
                server_id: cfg.server_id.clone(),
                space_slug: cfg.space_slug.clone(),
                rel_path: remote_rel,
                mime_type: detect_mime_type(&real_file).to_string(),
                fingerprint: fp.clone(),
                bytes,
            };

            match self.uploader.upload(payload).await {
                Ok(()) => {
                    uploaded += 1;
                    manifest.files.insert(
                        rel_posix,
                        ManifestEntry {
                            blake3_hex: fp.blake3_hex,
                            size_bytes: fp.size_bytes,
                            chunk_hashes: fp.chunk_hashes,
                            synced_at: Utc::now().to_rfc3339(),
                        },
                    );
                }
                Err(err) => {
                    failed += 1;
                    errors.push(format!("{rel_posix}: {err}"));
                }
            }
        }

        manifest.version = 1;
        self.save_manifest(&cfg.id, &manifest)?;

        {
            let mut guard = self.configs.write().await;
            if let Some(item) = guard.iter_mut().find(|c| c.id == cfg.id) {
                item.synced_count += uploaded as u64;
                item.last_synced_at = Some(Utc::now().to_rfc3339());
                item.last_error = errors.first().cloned();
            }
            self.persist_configs(&guard)?;
        }

        Ok(WatchFolderSyncResult {
            folder_id: cfg.id,
            ok: failed == 0,
            uploaded,
            skipped,
            failed,
            errors,
        })
    }

    fn manifest_path(&self, id: &str) -> PathBuf {
        self.data_dir.join(format!("watch-manifest-{id}.json"))
    }

    fn load_manifest(&self, id: &str) -> EdgeResult<SyncManifestFile> {
        let p = self.manifest_path(id);
        if !p.exists() {
            return Ok(SyncManifestFile {
                version: 1,
                files: BTreeMap::new(),
            });
        }
        let raw = fs::read_to_string(&p)?;
        Ok(serde_json::from_str(&raw).unwrap_or(SyncManifestFile {
            version: 1,
            files: BTreeMap::new(),
        }))
    }

    fn save_manifest(&self, id: &str, manifest: &SyncManifestFile) -> EdgeResult<()> {
        let mut s = serde_json::to_string_pretty(manifest)?;
        s.push('\n');
        atomic_write_private_file(&self.manifest_path(id), s.as_bytes())
    }

    fn persist_configs(&self, configs: &[WatchFolderConfig]) -> EdgeResult<()> {
        let file = WatchFoldersFile {
            version: 1,
            folders: configs.to_vec(),
        };
        let mut s = serde_json::to_string_pretty(&file)?;
        s.push('\n');
        atomic_write_private_file(&self.config_path, s.as_bytes())
    }
}

fn validate_space_slug(raw: &str) -> EdgeResult<String> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(EdgeError::WatchFolder(format!("invalid space slug '{raw}'")));
    }
    Ok(s.to_string())
}

fn normalize_remote_prefix(raw: &str) -> EdgeResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    assert_no_traversal_or_control_chars(trimmed)?;
    let normalized = trimmed
        .replace('\\', "/")
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/");
    Ok(normalized)
}

fn validate_watch_local_dir(raw_dir: &str) -> EdgeResult<PathBuf> {
    assert_no_traversal_or_control_chars(raw_dir)?;
    let resolved = fs::canonicalize(raw_dir.trim()).map_err(|e| {
        EdgeError::WatchFolder(format!("watch directory inaccessible '{raw_dir}': {e}"))
    })?;
    if resolved.parent().is_none() {
        return Err(EdgeError::WatchFolder(
            "refusing to watch filesystem root".to_string(),
        ));
    }
    if !resolved.is_dir() {
        return Err(EdgeError::WatchFolder(format!(
            "watch path is not a directory: '{raw_dir}'"
        )));
    }
    for comp in resolved.components() {
        if let Component::Normal(s) = comp {
            let seg = s.to_string_lossy();
            let lower = seg.to_ascii_lowercase();
            if is_sensitive_path_segment(&seg) || lower == ".git" || lower == "node_modules" {
                return Err(EdgeError::WatchFolder(format!(
                    "refusing to watch sensitive/noisy directory segment '{seg}'"
                )));
            }
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    struct RecordingUploader {
        uploads: Mutex<Vec<UploadPayload>>,
    }

    impl WatchUploader for RecordingUploader {
        fn upload<'a>(&'a self, payload: UploadPayload) -> BoxFuture<'a, EdgeResult<()>> {
            Box::pin(async move {
                self.uploads.lock().await.push(payload);
                Ok(())
            })
        }
    }

    #[test]
    fn hard_blacklist_blocks_sensitive_files_and_dirs() {
        assert!(should_hard_ignore_rel_path(Path::new(".env")));
        assert!(should_hard_ignore_rel_path(Path::new(".env.local")));
        assert!(should_hard_ignore_rel_path(Path::new(".ssh/id_ed25519")));
        assert!(should_hard_ignore_rel_path(Path::new(".master.key")));
        assert!(should_hard_ignore_rel_path(Path::new(".git/config")));
        assert!(should_hard_ignore_rel_path(Path::new("sub/certs/server.pem")));
        assert!(!should_hard_ignore_rel_path(Path::new("docs/architecture.md")));
    }

    #[tokio::test]
    async fn watch_folder_incremental_blake3_fastcdc_sync_and_non_overridable_blacklist() {
        let data_dir = tempdir().unwrap();
        let watch_dir = tempdir().unwrap();

        // Even if .gitignore explicitly negates .env and .master.key, they MUST be blocked!
        fs::write(watch_dir.path().join(".gitignore"), "!.env\n!.master.key\nignored.log\n").unwrap();
        fs::write(watch_dir.path().join(".env"), "SECRET_KEY=topsecret").unwrap();
        fs::write(watch_dir.path().join(".master.key"), "deadbeef").unwrap();
        fs::create_dir_all(watch_dir.path().join(".ssh")).unwrap();
        fs::write(watch_dir.path().join(".ssh/id_rsa"), "PRIVATE KEY").unwrap();
        fs::create_dir_all(watch_dir.path().join(".git")).unwrap();
        fs::write(watch_dir.path().join(".git/config"), "[core]\n").unwrap();
        fs::write(watch_dir.path().join("ignored.log"), "noise").unwrap();

        // Valid files (including a >64KiB buffer to exercise FastCDC chunking)
        fs::write(watch_dir.path().join("README.md"), "# FDBase Notes\n").unwrap();
        let big_doc = vec![b'A'; 128 * 1024];
        fs::write(watch_dir.path().join("large.txt"), &big_doc).unwrap();

        let uploader = Arc::new(RecordingUploader {
            uploads: Mutex::new(Vec::new()),
        });
        let mgr = WatchFolderManager::open(data_dir.path(), uploader.clone()).unwrap();
        let folder = mgr
            .add(AddWatchFolderInput {
                server_id: "srv-1".to_string(),
                local_dir: watch_dir.path().to_string_lossy().to_string(),
                space_slug: "team-kb".to_string(),
                remote_prefix: "synced".to_string(),
                enabled: Some(false),
            })
            .await
            .unwrap();

        // First sync: uploads README.md and large.txt; skips all blacklisted & gitignored files.
        let r1 = mgr.sync_folder(&folder.id).await.unwrap();
        assert!(r1.ok);
        assert_eq!(r1.uploaded, 2);
        {
            let ups = uploader.uploads.lock().await;
            let paths: Vec<&str> = ups.iter().map(|u| u.rel_path.as_str()).collect();
            assert!(paths.contains(&"synced/README.md"));
            assert!(paths.contains(&"synced/large.txt"));
            assert!(!paths.iter().any(|p| p.contains(".env") || p.contains(".ssh") || p.contains(".master.key") || p.contains(".git")));
            let large = ups.iter().find(|u| u.rel_path == "synced/large.txt").unwrap();
            assert!(!large.fingerprint.chunk_hashes.is_empty());
        }

        // Second sync with zero changes -> 0 uploaded (deduped via persisted BLAKE3 manifest)
        let r2 = mgr.sync_folder(&folder.id).await.unwrap();
        assert_eq!(r2.uploaded, 0);

        // Modify README.md -> exactly 1 file uploaded
        fs::write(watch_dir.path().join("README.md"), "# FDBase Notes v2\n").unwrap();
        let r3 = mgr.sync_folder(&folder.id).await.unwrap();
        assert_eq!(r3.uploaded, 1);
    }
}
