//! Active Tencent Meeting audio session detection (non-intrusive prompt ONLY).
//!
//! **PIPL / Compliance Redline**:
//! This module ONLY detects active Tencent Meeting audio sessions so the desktop client
//! can display a non-intrusive prompt asking the user whether they wish to open the
//! Meetings view and explicitly start recording. It MUST NEVER start audio capture
//! automatically without explicit user click confirmation.
//!
//! Platform backends:
//! - macOS: reuses `cidre::core_audio::Process::list()` (zero TCC permission required).
//! - Windows: WASAPI `IAudioSessionManager2` active render session enumeration.
//! - Other platforms: safe no-op returning an empty list.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::AudioResult;

pub const TENCENT_MEETING_APP_ID: &str = "tencent_meeting";
pub const TENCENT_MEETING_APP_NAME: &str = "Tencent Meeting";
pub const TENCENT_MEETING_MACOS_BUNDLE_ID: &str = "com.tencent.meeting";
pub const DEFAULT_MEETING_PROMPT_COOLDOWN_SECS: u64 = 300;

/// Snapshot of an active meeting application audio session.
/// `auto_record_started` is unconditionally `false` (PIPL non-silent-recording invariant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedMeetingSession {
    pub app_id: String,
    pub app_name: String,
    pub process_id: u32,
    pub bundle_or_exe: String,
    pub audio_active: bool,
    pub auto_record_started: bool,
}

/// Returns `true` iff a macOS bundle ID, executable path, or WASAPI session name
/// identifies Tencent Meeting (`com.tencent.meeting` / `TencentMeeting` / `wemeetapp.exe`).
pub fn is_tencent_meeting_identifier(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == TENCENT_MEETING_MACOS_BUNDLE_ID
        || lower.starts_with("com.tencent.meeting.")
        || lower == "tencentmeeting"
        || lower == "tencent meeting"
        || lower == "腾讯会议"
    {
        return true;
    }

    // Extract basename across both POSIX '/' and Windows '\' path separators.
    let basename = lower
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(lower.as_str())
        .trim();
    matches!(
        basename,
        "tencentmeeting"
            | "tencentmeeting.app"
            | "tencentmeeting.exe"
            | "wemeetapp.exe"
            | "wemeetapp"
            | "wemeet.exe"
            | "wemeet"
    )
}

/// Detects currently active Tencent Meeting audio sessions on this host.
/// Never starts recording; read-only inspection only.
pub fn detect_active_tencent_meeting_sessions() -> AudioResult<Vec<DetectedMeetingSession>> {
    #[cfg(target_os = "macos")]
    {
        detect_macos_coreaudio_sessions()
    }
    #[cfg(target_os = "windows")]
    {
        detect_windows_wasapi_sessions()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Ok(Vec::new())
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_coreaudio_sessions() -> AudioResult<Vec<DetectedMeetingSession>> {
    use cidre::core_audio::Process;

    let self_pid = std::process::id() as i32;
    let procs = match Process::list() {
        Ok(list) => list,
        Err(err) => {
            tracing::debug!(?err, "CoreAudio Process::list unavailable");
            return Ok(Vec::new());
        }
    };

    let mut seen_pids = HashSet::new();
    let mut detected = Vec::new();
    for proc_obj in procs {
        let Ok(pid) = proc_obj.pid() else {
            continue;
        };
        if pid <= 0 || pid == self_pid {
            continue;
        }
        let active = proc_obj.is_running().unwrap_or(false)
            || proc_obj.is_running_input().unwrap_or(false)
            || proc_obj.is_running_output().unwrap_or(false);
        if !active {
            continue;
        }
        let Ok(cf_bundle) = proc_obj.bundle_id() else {
            continue;
        };
        let bundle_id = cf_bundle.to_string();
        if !is_tencent_meeting_identifier(&bundle_id) {
            continue;
        }
        let pid_u32 = pid as u32;
        if seen_pids.insert(pid_u32) {
            detected.push(DetectedMeetingSession {
                app_id: TENCENT_MEETING_APP_ID.to_string(),
                app_name: TENCENT_MEETING_APP_NAME.to_string(),
                process_id: pid_u32,
                bundle_or_exe: bundle_id,
                audio_active: true,
                auto_record_started: false,
            });
        }
    }
    Ok(detected)
}

#[cfg(target_os = "windows")]
fn detect_windows_wasapi_sessions() -> AudioResult<Vec<DetectedMeetingSession>> {
    use windows::Win32::Foundation::{CloseHandle, RPC_E_CHANGED_MODE};
    use windows::Win32::Media::Audio::{
        AudioSessionStateActive, IAudioSessionControl2, IAudioSessionManager2, IMMDeviceEnumerator,
        MMDeviceEnumerator, eMultimedia, eRender,
    };
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::core::{Interface, PWSTR};

    fn query_process_image_name(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only; handle is
        // always closed before returning.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = vec![0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut size,
            )
            .is_ok();
            let _ = CloseHandle(handle);
            if ok && size > 0 {
                let len = (size as usize).min(buf.len());
                Some(String::from_utf16_lossy(&buf[..len]))
            } else {
                None
            }
        }
    }

    let self_pid = std::process::id();
    let mut seen_pids = HashSet::new();
    let mut detected = Vec::new();

    // SAFETY: Standard COM/WASAPI read-only enumeration of active audio sessions on the default
    // render endpoint; every COM pointer and PWSTR returned by `GetDisplayName` is released cleanly.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        if hr.is_err() && hr != RPC_E_CHANGED_MODE {
            return Ok(Vec::new());
        }
        let Ok(enumerator): windows::core::Result<IMMDeviceEnumerator> =
            CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
        else {
            return Ok(Vec::new());
        };
        let Ok(device) = enumerator.GetDefaultAudioEndpoint(eRender, eMultimedia) else {
            return Ok(Vec::new());
        };
        let Ok(manager) = device.Activate::<IAudioSessionManager2>(CLSCTX_ALL, None) else {
            return Ok(Vec::new());
        };
        let Ok(session_enum) = manager.GetSessionEnumerator() else {
            return Ok(Vec::new());
        };
        let Ok(count) = session_enum.GetCount() else {
            return Ok(Vec::new());
        };

        for idx in 0..count {
            let Ok(ctrl) = session_enum.GetSession(idx) else {
                continue;
            };
            if ctrl.GetState().ok() != Some(AudioSessionStateActive) {
                continue;
            }
            let Ok(ctrl2) = ctrl.cast::<IAudioSessionControl2>() else {
                continue;
            };
            let Ok(pid) = ctrl2.GetProcessId() else {
                continue;
            };
            if pid == 0 || pid == self_pid {
                continue;
            }
            let exe_path = query_process_image_name(pid).unwrap_or_default();
            let display_name = match ctrl.GetDisplayName() {
                Ok(pwstr) => {
                    let s = pwstr.to_string().unwrap_or_default();
                    CoTaskMemFree(Some(pwstr.0 as *const core::ffi::c_void));
                    s
                }
                Err(_) => String::new(),
            };

            let matched_id = if is_tencent_meeting_identifier(&exe_path) {
                Some(exe_path)
            } else if is_tencent_meeting_identifier(&display_name) {
                Some(display_name)
            } else {
                None
            };

            if let Some(bundle_or_exe) = matched_id
                && seen_pids.insert(pid)
            {
                detected.push(DetectedMeetingSession {
                    app_id: TENCENT_MEETING_APP_ID.to_string(),
                    app_name: TENCENT_MEETING_APP_NAME.to_string(),
                    process_id: pid,
                    bundle_or_exe,
                    audio_active: true,
                    auto_record_started: false,
                });
            }
        }
    }

    Ok(detected)
}

/// Stateful edge-triggered tracker that suppresses repeated prompts for the same active
/// meeting PID while a meeting is ongoing and re-arms after the session ends or cooldown elapses.
#[derive(Debug)]
pub struct MeetingPresenceTracker {
    cooldown: Duration,
    last_prompted: HashMap<u32, Instant>,
    active_pids: HashSet<u32>,
}

impl Default for MeetingPresenceTracker {
    fn default() -> Self {
        Self::new(Duration::from_secs(DEFAULT_MEETING_PROMPT_COOLDOWN_SECS))
    }
}

impl MeetingPresenceTracker {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            last_prompted: HashMap::new(),
            active_pids: HashSet::new(),
        }
    }

    /// Evaluates the latest detected sessions and returns only those that should emit a
    /// non-intrusive user notification prompt right now.
    pub fn observe(
        &mut self,
        sessions: &[DetectedMeetingSession],
        now: Instant,
    ) -> Vec<DetectedMeetingSession> {
        let current_pids: HashSet<u32> = sessions
            .iter()
            .filter(|s| s.audio_active)
            .map(|s| s.process_id)
            .collect();

        // Clear ended sessions so a subsequent meeting in a reused/new PID prompts cleanly.
        self.active_pids.retain(|pid| current_pids.contains(pid));
        self.last_prompted.retain(|pid, ts| {
            current_pids.contains(pid) || now.duration_since(*ts) < self.cooldown
        });

        let mut to_prompt = Vec::new();
        for s in sessions {
            if !s.audio_active {
                continue;
            }
            let newly_active = self.active_pids.insert(s.process_id);
            let cooldown_elapsed = self
                .last_prompted
                .get(&s.process_id)
                .is_none_or(|prev| now.saturating_duration_since(*prev) >= self.cooldown);
            if newly_active && cooldown_elapsed {
                self.last_prompted.insert(s.process_id, now);
                let mut safe = s.clone();
                // Enforce PIPL non-silent-recording invariant unconditionally.
                safe.auto_record_started = false;
                to_prompt.push(safe);
            }
        }
        to_prompt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tencent_meeting_identifier_matches_macos_and_windows_without_false_positives() {
        for ok in [
            "com.tencent.meeting",
            "COM.TENCENT.MEETING",
            "com.tencent.meeting.audiohelper",
            "TencentMeeting",
            "/Applications/TencentMeeting.app",
            r"C:\Program Files (x86)\Tencent\WeMeet\wemeetapp.exe",
            "wemeetapp.exe",
            "wemeet.exe",
            "腾讯会议",
        ] {
            assert!(
                is_tencent_meeting_identifier(ok),
                "expected '{ok}' to match Tencent Meeting"
            );
        }

        for bad in [
            "",
            "   ",
            "com.apple.Safari",
            "com.tencent.xinWeChat",
            "com.tencent.meetingevil",
            "zoom.us",
            "spotify.exe",
            "not-wemeet.exe",
        ] {
            assert!(
                !is_tencent_meeting_identifier(bad),
                "expected '{bad}' NOT to match Tencent Meeting"
            );
        }
    }

    #[test]
    fn presence_tracker_debounces_prompts_and_never_starts_silent_recording() {
        let mut tracker = MeetingPresenceTracker::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let sess = DetectedMeetingSession {
            app_id: TENCENT_MEETING_APP_ID.into(),
            app_name: TENCENT_MEETING_APP_NAME.into(),
            process_id: 4242,
            bundle_or_exe: "com.tencent.meeting".into(),
            audio_active: true,
            auto_record_started: true, // even if caller sets true, tracker enforces false!
        };

        // First observation emits exactly one prompt with auto_record_started=false.
        let p1 = tracker.observe(std::slice::from_ref(&sess), t0);
        assert_eq!(p1.len(), 1);
        assert!(!p1[0].auto_record_started);

        // Repeated observation while meeting is still active emits nothing.
        let p2 = tracker.observe(std::slice::from_ref(&sess), t0 + Duration::from_secs(10));
        assert!(p2.is_empty());

        // Brief flap within cooldown does not spam the user.
        let _ = tracker.observe(&[], t0 + Duration::from_secs(20));
        let p3 = tracker.observe(std::slice::from_ref(&sess), t0 + Duration::from_secs(30));
        assert!(p3.is_empty());

        // After meeting ends and cooldown elapses, a new meeting triggers a fresh prompt.
        let _ = tracker.observe(&[], t0 + Duration::from_secs(40));
        let p4 = tracker.observe(std::slice::from_ref(&sess), t0 + Duration::from_secs(65));
        assert_eq!(p4.len(), 1);
        assert!(!p4[0].auto_record_started);
    }
}
