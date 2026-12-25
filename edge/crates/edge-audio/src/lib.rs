//! `edge-audio`: Native desktop audio capture, macOS 14.2+ CoreAudio Process Tap (`cidre`),
//! Windows WASAPI Loopback (`wasapi`), resampling (`rubato`), pure-Rust VAD (`earshot`),
//! crash-recoverable WAV (`hound`) / lossless FLAC (`flacenc`), and real-time RMS level broadcast.
//!
//! **Strict isolation**: Only `fdbase-edge` depends on this crate. Headless `fdbase-node`
//! never pulls in `edge-audio` or any OS audio FFI libraries.

pub mod capture;
pub mod dsp;
pub mod recorder;
pub mod spool;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, broadcast};
use uuid::Uuid;

use crate::capture::{
    AudioDeviceInfo, CaptureMode, ChannelLayout, DEFAULT_PCM_RING_CAPACITY, MicCaptureStream,
    PcmRingBuffer, list_audio_devices,
};
use crate::dsp::{
    AudioLevelFrame, DEFAULT_LEVEL_EMIT_INTERVAL_MS, DualTrackMixPipeline, LevelAggregator,
    TARGET_ASR_SAMPLE_RATE,
};
use crate::recorder::{CrashSafeWavWriter, transcode_wav_to_flac_file};
use crate::spool::MeetingAudioSpool;

pub use crate::capture::ChannelLayout as AudioChannelLayout;

#[derive(Debug, Error)]
pub enum AudioError {
    #[error("audio device error: {0}")]
    Device(String),

    #[error("audio capture error: {0}")]
    Capture(String),

    #[error("audio permission denied: {0}")]
    PermissionDenied(String),

    #[error("audio DSP error: {0}")]
    Dsp(String),

    #[error("audio encode/record error: {0}")]
    Encode(String),

    #[error("audio spool error: {0}")]
    Spool(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type AudioResult<T> = Result<T, AudioError>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartCaptureRequest {
    #[serde(default = "default_server_id")]
    pub server_id: String,
    #[serde(default = "default_title")]
    pub title: String,
    pub space_slug: Option<String>,
    pub device_name: Option<String>,
    #[serde(default = "default_mode")]
    pub capture_mode: CaptureMode,
    #[serde(default)]
    pub encode_flac: bool,
}

fn default_server_id() -> String {
    "default".to_string()
}

fn default_title() -> String {
    "Meeting Recording".to_string()
}

fn default_mode() -> CaptureMode {
    CaptureMode::Mic
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStatusSnapshot {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_mode: Option<CaptureMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_layout: Option<ChannelLayout>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wav_path: Option<String>,
    pub tcc_permission_suspected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StopCaptureResult {
    pub session_id: String,
    pub wav_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flac_path: Option<String>,
    pub channel_layout: ChannelLayout,
    pub duration_ms: u64,
    pub size_bytes: u64,
    pub tcc_permission_suspected: bool,
}

/// Lifecycle state of an independent background audio sync / USB recorder import job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioSyncJobState {
    Queued,
    Syncing,
    Completed,
    Failed,
}

/// Status record for a background audio sync job (isolated from `live_capture` lock domain).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioSyncJobStatus {
    pub job_id: String,
    pub source_kind: String,
    pub source_path: String,
    pub server_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_slug: Option<String>,
    pub state: AudioSyncJobState,
    pub bytes_synced: u64,
    pub total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub updated_at: String,
}

struct ActiveCaptureSession {
    session_id: String,
    capture_mode: CaptureMode,
    channel_layout: ChannelLayout,
    wav_path: PathBuf,
    encode_flac: bool,
    tcc_suspected: Arc<AtomicBool>,
    mic_stream: MicCaptureStream,
    #[cfg(target_os = "macos")]
    macos_tap: Option<crate::capture::macos_process_tap::MacosSystemTapStream>,
    #[cfg(target_os = "windows")]
    wasapi_loopback: Option<crate::capture::windows_wasapi_loopback::WasapiLoopbackStream>,
    worker: tokio::task::JoinHandle<AudioResult<(PathBuf, u64, u64, bool)>>,
}

/// High-level desktop audio engine managing two independent concurrency domains:
/// 1. `live_capture`: real-time dual-track desktop meeting recording + RMS/VAD broadcast
/// 2. `sync_jobs` + `spool`: background recording upload & USB voice-recorder import jobs
///
/// The two locks are strictly decoupled so active meeting capture never blocks background
/// audio spooling or USB recorder sync jobs (and vice versa).
pub struct AudioEngine {
    recordings_dir: PathBuf,
    spool: MeetingAudioSpool,
    level_tx: broadcast::Sender<AudioLevelFrame>,
    live_capture: Mutex<Option<ActiveCaptureSession>>,
    sync_jobs: Mutex<HashMap<String, AudioSyncJobStatus>>,
}

impl AudioEngine {
    pub fn new(recordings_dir: impl Into<PathBuf>) -> AudioResult<Arc<Self>> {
        let recordings_dir = recordings_dir.into();
        crate::spool::ensure_private_dir(&recordings_dir)?;
        let spool = MeetingAudioSpool::open(recordings_dir.join("spool"), None)?;
        let (level_tx, _) = broadcast::channel(128);
        Ok(Arc::new(Self {
            recordings_dir,
            spool,
            level_tx,
            live_capture: Mutex::new(None),
            sync_jobs: Mutex::new(HashMap::new()),
        }))
    }

    pub fn subscribe_levels(&self) -> broadcast::Receiver<AudioLevelFrame> {
        self.level_tx.subscribe()
    }

    pub fn list_devices(&self) -> AudioResult<Vec<AudioDeviceInfo>> {
        list_audio_devices()
    }

    pub fn spool(&self) -> &MeetingAudioSpool {
        &self.spool
    }

    /// Registers a background audio sync job (e.g. spool flush or USB recorder import)
    /// without ever contending with `live_capture`.
    pub async fn start_sync_job(
        &self,
        source_kind: impl Into<String>,
        source_path: impl Into<String>,
        server_id: impl Into<String>,
        space_slug: Option<String>,
        total_bytes: u64,
    ) -> AudioSyncJobStatus {
        let job = AudioSyncJobStatus {
            job_id: format!("sync-{}", Uuid::new_v4().simple()),
            source_kind: source_kind.into(),
            source_path: source_path.into(),
            server_id: server_id.into(),
            space_slug,
            state: AudioSyncJobState::Queued,
            bytes_synced: 0,
            total_bytes,
            error: None,
            updated_at: Utc::now().to_rfc3339(),
        };
        self.sync_jobs
            .lock()
            .await
            .insert(job.job_id.clone(), job.clone());
        job
    }

    pub async fn update_sync_job(
        &self,
        job_id: &str,
        state: AudioSyncJobState,
        bytes_synced: u64,
        error: Option<String>,
    ) -> Option<AudioSyncJobStatus> {
        let mut jobs = self.sync_jobs.lock().await;
        let entry = jobs.get_mut(job_id)?;
        entry.state = state;
        entry.bytes_synced = bytes_synced.min(entry.total_bytes.max(bytes_synced));
        entry.error = error;
        entry.updated_at = Utc::now().to_rfc3339();
        Some(entry.clone())
    }

    pub async fn list_sync_jobs(&self) -> Vec<AudioSyncJobStatus> {
        let jobs = self.sync_jobs.lock().await;
        let mut out: Vec<AudioSyncJobStatus> = jobs.values().cloned().collect();
        out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        out
    }

    pub async fn status(&self) -> CaptureStatusSnapshot {
        let guard = self.live_capture.lock().await;
        match guard.as_ref() {
            Some(sess) => CaptureStatusSnapshot {
                active: true,
                session_id: Some(sess.session_id.clone()),
                capture_mode: Some(sess.capture_mode),
                channel_layout: Some(sess.channel_layout),
                wav_path: Some(sess.wav_path.to_string_lossy().to_string()),
                tcc_permission_suspected: sess.tcc_suspected.load(Ordering::Relaxed),
            },
            None => CaptureStatusSnapshot {
                active: false,
                session_id: None,
                capture_mode: None,
                channel_layout: None,
                wav_path: None,
                tcc_permission_suspected: false,
            },
        }
    }

    pub async fn start_capture(
        &self,
        req: StartCaptureRequest,
    ) -> AudioResult<CaptureStatusSnapshot> {
        let mut guard = self.live_capture.lock().await;
        if guard.is_some() {
            return Err(AudioError::Capture(
                "an audio capture session is already running".to_string(),
            ));
        }

        let session_id = format!("cap-{}", Uuid::new_v4().simple());
        let wav_path = self.recordings_dir.join(format!("{session_id}.wav"));

        let (mic_producer, mic_consumer) = PcmRingBuffer::split(DEFAULT_PCM_RING_CAPACITY);
        let mic_stream = MicCaptureStream::start_ringbuf(req.device_name.clone(), mic_producer)?;
        let src_rate = mic_stream.sample_rate;
        let src_channels = mic_stream.channels as usize;

        #[cfg(target_os = "macos")]
        let (macos_tap, system_consumer, sys_rate, sys_channels) = if req.capture_mode
            == CaptureMode::SystemAndMic
        {
            let (sys_prod, sys_cons) = PcmRingBuffer::split(DEFAULT_PCM_RING_CAPACITY);
            match crate::capture::macos_process_tap::MacosSystemTapStream::start_ringbuf(sys_prod) {
                Ok(tap) => {
                    let sr = tap.sample_rate;
                    let ch = tap.channels as usize;
                    (Some(tap), Some(sys_cons), Some(sr), ch)
                }
                Err(err) => {
                    tracing::warn!(%err, "macOS CoreAudio Process Tap unavailable; falling back to mono mic");
                    (None, None, None, 1)
                }
            }
        } else {
            (None, None, None, 1)
        };

        #[cfg(target_os = "windows")]
        let (wasapi_loopback, system_consumer, sys_rate, sys_channels) = if req.capture_mode
            == CaptureMode::SystemAndMic
        {
            let (lb_prod, lb_cons) = PcmRingBuffer::split(DEFAULT_PCM_RING_CAPACITY);
            match crate::capture::windows_wasapi_loopback::WasapiLoopbackStream::start_ringbuf(
                lb_prod,
            ) {
                Ok(s) => {
                    let sr = s.sample_rate;
                    let ch = s.channels as usize;
                    (Some(s), Some(lb_cons), Some(sr), ch)
                }
                Err(err) => {
                    tracing::warn!(%err, "Windows WASAPI Loopback unavailable; falling back to mono mic");
                    (None, None, None, 1)
                }
            }
        } else {
            (None, None, None, 1)
        };

        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let (system_consumer, sys_rate, sys_channels): (
            Option<crate::capture::PcmRingConsumer>,
            Option<u32>,
            usize,
        ) = (None, None, 1);

        let mut pipeline =
            DualTrackMixPipeline::new(src_rate, src_channels, sys_rate, sys_channels, 2_500)?;
        let channel_layout = pipeline.channel_layout();
        let mut wav_writer = CrashSafeWavWriter::create(
            &wav_path,
            TARGET_ASR_SAMPLE_RATE,
            channel_layout.channels(),
        )?;
        let mut level_agg =
            LevelAggregator::new(Duration::from_millis(DEFAULT_LEVEL_EMIT_INTERVAL_MS));
        let level_tx = self.level_tx.clone();
        let sid_worker = session_id.clone();
        let tcc_suspected = Arc::new(AtomicBool::new(false));
        let tcc_worker = tcc_suspected.clone();

        let worker = tokio::spawn(async move {
            let mut raw_buf = Vec::with_capacity(4096);
            let mut sys_buf = Vec::with_capacity(4096);

            while mic_consumer.wait_and_pop(&mut raw_buf, 4096).await {
                let sys_slice = if let Some(ref sys_cons) = system_consumer {
                    if sys_cons.pop_into(&mut sys_buf, 4096) > 0 {
                        Some(sys_buf.as_slice())
                    } else {
                        None
                    }
                } else {
                    None
                };

                let frame = pipeline.process_chunk(&raw_buf, sys_slice)?;
                tcc_worker.store(frame.tcc_permission_suspected, Ordering::Relaxed);
                if !frame.pcm_i16.is_empty() {
                    wav_writer.write_i16_samples(&frame.pcm_i16)?;
                }

                // Aggregate RMS/peak/VAD frames to ~20 Hz (50ms) before broadcasting over IPC SSE.
                if let Some(agg) = level_agg.observe(
                    &frame.meter_samples,
                    frame.speech_detected,
                    frame.consecutive_silent_ms,
                    frame.tcc_permission_suspected,
                    Instant::now(),
                ) {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let _ = level_tx.send(AudioLevelFrame {
                        session_id: sid_worker.clone(),
                        rms_linear: agg.rms_linear,
                        rms_dbfs: agg.rms_dbfs,
                        peak_linear: agg.peak_linear,
                        speech_detected: agg.speech_detected,
                        consecutive_silent_ms: agg.consecutive_silent_ms,
                        tcc_permission_suspected: agg.tcc_permission_suspected,
                        timestamp_ms: ts,
                    });
                }
            }

            let tcc_flag = pipeline.is_tcc_suspected();
            tcc_worker.store(tcc_flag, Ordering::Relaxed);
            let (final_path, dur_ms, size) = wav_writer.finalize()?;
            Ok((final_path, dur_ms, size, tcc_flag))
        });

        let snap = CaptureStatusSnapshot {
            active: true,
            session_id: Some(session_id.clone()),
            capture_mode: Some(req.capture_mode),
            channel_layout: Some(channel_layout),
            wav_path: Some(wav_path.to_string_lossy().to_string()),
            tcc_permission_suspected: false,
        };

        *guard = Some(ActiveCaptureSession {
            session_id,
            capture_mode: req.capture_mode,
            channel_layout,
            wav_path,
            encode_flac: req.encode_flac,
            tcc_suspected,
            mic_stream,
            #[cfg(target_os = "macos")]
            macos_tap,
            #[cfg(target_os = "windows")]
            wasapi_loopback,
            worker,
        });

        Ok(snap)
    }

    pub async fn stop_capture(&self) -> AudioResult<StopCaptureResult> {
        let mut session =
            self.live_capture.lock().await.take().ok_or_else(|| {
                AudioError::Capture("no active audio capture session".to_string())
            })?;

        session.mic_stream.stop();
        drop(session.mic_stream);
        #[cfg(target_os = "macos")]
        if let Some(mut tap) = session.macos_tap.take() {
            tap.stop();
        }
        #[cfg(target_os = "windows")]
        drop(session.wasapi_loopback);

        let (wav_path, duration_ms, size_bytes, tcc_permission_suspected) =
            session
                .worker
                .await
                .map_err(|e| AudioError::Capture(format!("audio worker join error: {e}")))??;

        let flac_path = if session.encode_flac && size_bytes > 44 {
            let fp = wav_path.with_extension("flac");
            let wav_src = wav_path.clone();
            let flac_dst = fp.clone();
            tokio::task::spawn_blocking(move || transcode_wav_to_flac_file(&wav_src, &flac_dst))
                .await
                .map_err(|e| AudioError::Encode(format!("FLAC transcode task panicked: {e}")))??;
            Some(fp.to_string_lossy().to_string())
        } else {
            None
        };

        Ok(StopCaptureResult {
            session_id: session.session_id,
            wav_path: wav_path.to_string_lossy().to_string(),
            flac_path,
            channel_layout: session.channel_layout,
            duration_ms,
            size_bytes,
            tcc_permission_suspected,
        })
    }
}
