//! Crash-safe local disk spool for meeting audio recordings (`0700`/`0600`),
//! aligned with `desktop/src/audio-spool.ts`.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capture::CaptureMode;
use crate::{AudioError, AudioResult};

pub const DEFAULT_AUDIO_SPOOL_MAX_BYTES: u64 = 150 * 1024 * 1024; // 150 MiB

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
    pub created_at: String,
}

pub struct MeetingAudioSpool {
    base_dir: PathBuf,
    max_recording_bytes: u64,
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
        let base_dir = base_dir.as_ref().to_path_buf();
        ensure_private_dir(&base_dir)?;
        Ok(Self {
            base_dir,
            max_recording_bytes: max_recording_bytes
                .unwrap_or(DEFAULT_AUDIO_SPOOL_MAX_BYTES)
                .max(1024),
        })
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
            created_at: Utc::now().to_rfc3339(),
        };

        write_private_atomic(&audio_path, bytes)?;
        let meta_json = serde_json::to_string_pretty(&entry)?;
        write_private_atomic(&meta_path, meta_json.as_bytes())?;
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
        if !srv_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for dent in fs::read_dir(&srv_dir)? {
            let Ok(dent) = dent else { continue };
            let name = dent.file_name().to_string_lossy().to_string();
            if !name.ends_with(".json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(dent.path())
                && let Ok(entry) = serde_json::from_str::<SpooledAudioEntry>(&raw)
                && Self::is_safe_filename(&entry.filename)
                && srv_dir.join(&entry.filename).is_file()
            {
                out.push(entry);
            }
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(out)
    }

    pub fn delete(&self, server_id: &str, id: &str) -> AudioResult<bool> {
        let safe_server = Self::sanitize_server_id(server_id)?;
        let safe_id = Self::validate_recording_id(id)?;
        let srv_dir = self.base_dir.join(&safe_server);
        let meta_path = srv_dir.join(format!("{safe_id}.json"));
        let mut removed = false;
        if let Ok(raw) = fs::read_to_string(&meta_path)
            && let Ok(entry) = serde_json::from_str::<SpooledAudioEntry>(&raw)
            && Self::is_safe_filename(&entry.filename)
            && fs::remove_file(srv_dir.join(&entry.filename)).is_ok()
        {
            removed = true;
        }
        if fs::remove_file(&meta_path).is_ok() {
            removed = true;
        }
        Ok(removed)
    }
}

fn extension_for_mime(mime: &str) -> &'static str {
    let base = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match base.as_str() {
        "audio/wav" | "audio/wave" | "audio/x-wav" => ".wav",
        "audio/flac" | "audio/x-flac" => ".flac",
        "audio/mp4" | "audio/m4a" | "audio/x-m4a" => ".m4a",
        "audio/ogg" => ".ogg",
        "audio/mpeg" | "audio/mp3" => ".mp3",
        _ => ".wav",
    }
}

fn ensure_private_dir(dir: &Path) -> AudioResult<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_private_atomic(target: &Path, bytes: &[u8]) -> AudioResult<()> {
    let tmp = target.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, target)?;
    Ok(())
}
