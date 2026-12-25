//! Crash-safe local disk spool for meeting audio recordings (`0700`/`0600`),
//! aligned with `desktop/src/audio-spool.ts`.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capture::{CaptureMode, ChannelLayout};
use crate::{AudioError, AudioResult, RecordingConsentMode};

pub const DEFAULT_AUDIO_SPOOL_MAX_BYTES: u64 = 150 * 1024 * 1024; // 150 MiB per recording
pub const DEFAULT_AUDIO_SPOOL_TOTAL_MAX_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB global cap

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpooledAudioEntry {
    pub id: String,
    pub server_id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_slug: Option<String>,
    pub mime_type: String,
    pub filename: String,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub capture_mode: CaptureMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_layout: Option<ChannelLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_mode: Option<RecordingConsentMode>,
    /// PIPL biometric redline: always hard-locked `false`.
    #[serde(default)]
    pub enable_cross_meeting_voiceprint: bool,
    pub created_at: String,
}

pub struct MeetingAudioSpool {
    base_dir: PathBuf,
    max_recording_bytes: u64,
    max_total_bytes: u64,
    lock: std::sync::Mutex<()>,
}

#[derive(Debug, Clone)]
pub struct SaveSpooledAudioParams<'a> {
    pub server_id: &'a str,
    pub title: &'a str,
    pub space_slug: Option<String>,
    pub mime_type: &'a str,
    pub bytes: &'a [u8],
    pub duration_ms: Option<u64>,
    pub capture_mode: CaptureMode,
}

impl MeetingAudioSpool {
    pub fn open(base_dir: impl AsRef<Path>, max_recording_bytes: Option<u64>) -> AudioResult<Self> {
        let per_rec = max_recording_bytes
            .unwrap_or(DEFAULT_AUDIO_SPOOL_MAX_BYTES)
            .max(1024);
        let total = match max_recording_bytes {
            Some(v) => v.max(1024).saturating_mul(4),
            None => DEFAULT_AUDIO_SPOOL_TOTAL_MAX_BYTES,
        };
        Self::open_with_limits(base_dir, per_rec, total)
    }

    pub fn open_with_limits(
        base_dir: impl AsRef<Path>,
        max_recording_bytes: u64,
        max_total_bytes: u64,
    ) -> AudioResult<Self> {
        let base_dir = base_dir.as_ref().to_path_buf();
        ensure_private_dir(&base_dir)?;
        let per_rec = max_recording_bytes.max(1024);
        Ok(Self {
            base_dir,
            max_recording_bytes: per_rec,
            max_total_bytes: max_total_bytes.max(per_rec),
            lock: std::sync::Mutex::new(()),
        })
    }

    pub fn total_spooled_bytes(&self) -> u64 {
        let Ok(servers) = fs::read_dir(&self.base_dir) else {
            return 0;
        };
        let mut total = 0u64;
        for srv in servers.flatten() {
            if !srv.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if let Ok(files) = fs::read_dir(srv.path()) {
                for f in files.flatten() {
                    if f.file_type().is_ok_and(|t| t.is_file())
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

    pub fn sanitize_server_id(raw: &str) -> AudioResult<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('.')
            || trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(AudioError::Spool(format!("invalid serverId '{raw}'")));
        }
        let cleaned: String = trimmed
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        if cleaned.is_empty() || cleaned.starts_with('.') {
            return Err(AudioError::Spool(format!("invalid serverId '{raw}'")));
        }
        Ok(cleaned)
    }

    pub fn save_bytes(&self, params: SaveSpooledAudioParams<'_>) -> AudioResult<SpooledAudioEntry> {
        let inferred_layout = match params.capture_mode {
            CaptureMode::Mic => ChannelLayout::Mono,
            CaptureMode::SystemAndMic => ChannelLayout::DualTrackLr,
        };
        self.save_bytes_with_layout(params, Some(inferred_layout))
    }

    pub fn save_bytes_with_layout(
        &self,
        params: SaveSpooledAudioParams<'_>,
        channel_layout: Option<ChannelLayout>,
    ) -> AudioResult<SpooledAudioEntry> {
        let SaveSpooledAudioParams {
            server_id,
            title,
            space_slug,
            mime_type,
            bytes,
            duration_ms,
            capture_mode,
        } = params;
        if bytes.is_empty() {
            return Err(AudioError::Spool("audio payload must not be empty".into()));
        }
        if bytes.len() as u64 > self.max_recording_bytes {
            return Err(AudioError::Spool(format!(
                "audio recording exceeds {} byte ceiling",
                self.max_recording_bytes
            )));
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| AudioError::Spool("audio spool mutex poisoned".into()))?;
        let current_total = self.total_spooled_bytes();
        if current_total.saturating_add(bytes.len() as u64) > self.max_total_bytes {
            return Err(AudioError::Spool(format!(
                "total audio spool size would exceed {} byte ceiling",
                self.max_total_bytes
            )));
        }
        let safe_server = Self::sanitize_server_id(server_id)?;
        let srv_dir = self.base_dir.join(&safe_server);
        ensure_private_dir(&srv_dir)?;

        let id = format!("rec-{}", Uuid::new_v4().simple());
        let ext = extension_for_mime(mime_type);
        let filename = format!("{id}{ext}");
        let audio_path = srv_dir.join(&filename);
        let meta_path = srv_dir.join(format!("{id}.json"));

        let entry = SpooledAudioEntry {
            id: id.clone(),
            server_id: safe_server,
            title: title.trim().chars().take(200).collect(),
            space_slug,
            mime_type: mime_type.to_string(),
            filename,
            size_bytes: bytes.len() as u64,
            duration_ms,
            capture_mode,
            channel_layout,
            consent_mode: Some(RecordingConsentMode::default()),
            enable_cross_meeting_voiceprint: false,
            created_at: Utc::now().to_rfc3339(),
        };

        write_private_atomic(&audio_path, bytes)?;
        let meta_json = serde_json::to_string_pretty(&entry)?;
        if let Err(err) = write_private_atomic(&meta_path, meta_json.as_bytes()) {
            let _ = fs::remove_file(&audio_path);
            return Err(err);
        }
        Ok(entry)
    }

    pub fn validate_recording_id(raw: &str) -> AudioResult<&str> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed == "."
            || trimmed == ".."
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(AudioError::Spool(format!("invalid recording id '{raw}'")));
        }
        Ok(trimmed)
    }

    fn is_safe_filename(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 160
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains("..")
            && name.bytes().all(|b| b >= 0x20 && b != 0x7f)
    }

    pub fn list(&self, server_id: &str) -> AudioResult<Vec<SpooledAudioEntry>> {
        let safe_server = Self::sanitize_server_id(server_id)?;
        let srv_dir = self.base_dir.join(&safe_server);
        match fs::symlink_metadata(&srv_dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(AudioError::Spool(format!(
                    "spool directory '{}' must be a real directory",
                    srv_dir.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(AudioError::Io(e)),
        }
        let mut out = Vec::new();
        for dent in fs::read_dir(&srv_dir)? {
            let Ok(dent) = dent else { continue };
            if !dent.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let name = dent.file_name().to_string_lossy().to_string();
            if !name.ends_with(".json") {
                continue;
            }
            if let Ok(raw) = read_regular_file_to_string_nofollow(&dent.path())
                && let Ok(entry) = serde_json::from_str::<SpooledAudioEntry>(&raw)
                && Self::is_safe_filename(&entry.filename)
                && fs::symlink_metadata(srv_dir.join(&entry.filename))
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            {
                out.push(entry);
            }
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(out)
    }

    /// Safely resolves a spooled recording's metadata and verified on-disk audio file path
    /// (rejecting path traversal and symlinks).
    pub fn resolve_audio_path(
        &self,
        server_id: &str,
        id: &str,
    ) -> AudioResult<(SpooledAudioEntry, PathBuf)> {
        let safe_server = Self::sanitize_server_id(server_id)?;
        let safe_id = Self::validate_recording_id(id)?;
        let srv_dir = self.base_dir.join(&safe_server);
        let dir_meta = fs::symlink_metadata(&srv_dir)
            .map_err(|_| AudioError::Spool(format!("spooled recording '{safe_id}' not found")))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(AudioError::Spool(format!(
                "spool directory '{}' must be a real directory",
                srv_dir.display()
            )));
        }
        let meta_path = srv_dir.join(format!("{safe_id}.json"));
        let raw = read_regular_file_to_string_nofollow(&meta_path)
            .map_err(|_| AudioError::Spool(format!("spooled recording '{safe_id}' not found")))?;
        let mut entry: SpooledAudioEntry = serde_json::from_str(&raw)?;
        entry.enable_cross_meeting_voiceprint = false;
        if !Self::is_safe_filename(&entry.filename) {
            return Err(AudioError::Spool(format!(
                "invalid spooled filename '{}'",
                entry.filename
            )));
        }
        let audio_path = srv_dir.join(&entry.filename);
        let audio_meta = fs::symlink_metadata(&audio_path).map_err(|_| {
            AudioError::Spool(format!("spooled audio file '{}' missing", entry.filename))
        })?;
        if audio_meta.file_type().is_symlink() || !audio_meta.is_file() {
            return Err(AudioError::Spool(format!(
                "spooled audio file '{}' must be a regular file",
                entry.filename
            )));
        }
        Ok((entry, audio_path))
    }

    pub fn delete(&self, server_id: &str, id: &str) -> AudioResult<bool> {
        let safe_server = Self::sanitize_server_id(server_id)?;
        let safe_id = Self::validate_recording_id(id)?;
        let srv_dir = self.base_dir.join(&safe_server);
        match fs::symlink_metadata(&srv_dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(AudioError::Spool(format!(
                    "spool directory '{}' must be a real directory",
                    srv_dir.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(AudioError::Io(e)),
        }
        let meta_path = srv_dir.join(format!("{safe_id}.json"));
        if let Ok(meta) = fs::symlink_metadata(&meta_path)
            && meta.file_type().is_symlink()
        {
            return Err(AudioError::Spool(format!(
                "refusing to delete symlink spool metadata '{}'",
                meta_path.display()
            )));
        }
        let mut removed = false;
        if let Ok(raw) = read_regular_file_to_string_nofollow(&meta_path)
            && let Ok(entry) = serde_json::from_str::<SpooledAudioEntry>(&raw)
            && Self::is_safe_filename(&entry.filename)
        {
            let audio_path = srv_dir.join(&entry.filename);
            if fs::symlink_metadata(&audio_path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                && fs::remove_file(&audio_path).is_ok()
            {
                removed = true;
            }
        }
        if fs::remove_file(&meta_path).is_ok() {
            removed = true;
        }
        Ok(removed)
    }
}

fn read_regular_file_to_string_nofollow(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts.open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut s = String::new();
    f.take(256 * 1024).read_to_string(&mut s)?;
    Ok(s)
}

fn extension_for_mime(mime: &str) -> &'static str {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "audio/wav" | "audio/wave" | "audio/x-wav" => ".wav",
        "audio/flac" | "audio/x-flac" => ".flac",
        "audio/mp4" | "audio/m4a" | "audio/x-m4a" => ".m4a",
        "audio/ogg" => ".ogg",
        "audio/mpeg" | "audio/mp3" => ".mp3",
        _ => ".wav",
    }
}

pub(crate) fn ensure_private_dir(dir: &Path) -> AudioResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(AudioError::Spool(format!(
                        "spool directory '{}' must be a real directory",
                        dir.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
                let meta = fs::symlink_metadata(dir)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(AudioError::Spool(format!(
                        "spool directory '{}' failed non-symlink verification",
                        dir.display()
                    )));
                }
            }
            Err(e) => return Err(AudioError::Io(e)),
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

fn write_private_atomic(target: &Path, bytes: &[u8]) -> AudioResult<()> {
    use std::io::Write;
    let tmp = target.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    let res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, target)?;
        #[cfg(unix)]
        if let Some(parent) = target.parent()
            && let Ok(dir_fd) = fs::File::open(parent)
        {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    })();
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp);
        return Err(AudioError::Io(err));
    }
    Ok(())
}
