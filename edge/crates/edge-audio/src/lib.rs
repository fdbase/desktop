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

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, broadcast};
use uuid::Uuid;

use crate::capture::{
    AudioDeviceInfo, CaptureMode, DEFAULT_PCM_RING_CAPACITY, MicCaptureStream, PcmRingBuffer,
    list_audio_devices,
};
use crate::dsp::{
    AudioLevelFrame, DEFAULT_LEVEL_EMIT_INTERVAL_MS, LevelAggregator, MonoResampler,
    SilenceDetector, TARGET_ASR_SAMPLE_RATE, VadProcessor, downmix_interleaved_to_mono_into,
    f32_to_i16_into,
};
use crate::recorder::{CrashSafeWavWriter, transcode_wav_to_flac_file};
use crate::spool::MeetingAudioSpool;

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
    pub duration_ms: u64,
    pub size_bytes: u64,
    pub tcc_permission_suspected: bool,
}

struct ActiveCaptureSession {
    session_id: String,
    capture_mode: CaptureMode,
    wav_path: PathBuf,
    encode_flac: bool,
    tcc_suspected: Arc<AtomicBool>,
    mic_stream: MicCaptureStream,
    #[cfg(target_os = "macos")]
    _macos_tap: Option<cidre::core_audio::TapGuard>,
    #[cfg(target_os = "windows")]
    _wasapi_loopback: Option<crate::capture::windows_wasapi_loopback::WasapiLoopbackStream>,
    worker: tokio::task::JoinHandle<AudioResult<(PathBuf, u64, u64, bool)>>,
}

/// High-level desktop audio engine managing recording sessions, real-time RMS/VAD level
/// streaming via `tokio::sync::broadcast`, crash-safe WAV recording, FLAC compression, and spooling.
pub struct AudioEngine {
    recordings_dir: PathBuf,
    spool: MeetingAudioSpool,
    level_tx: broadcast::Sender<AudioLevelFrame>,
    active: Mutex<Option<ActiveCaptureSession>>,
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
            active: Mutex::new(None),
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

    pub async fn status(&self) -> CaptureStatusSnapshot {
        let guard = self.active.lock().await;
        match guard.as_ref() {
            Some(sess) => CaptureStatusSnapshot {
                active: true,
                session_id: Some(sess.session_id.clone()),
                capture_mode: Some(sess.capture_mode),
                wav_path: Some(sess.wav_path.to_string_lossy().to_string()),
                tcc_permission_suspected: sess.tcc_suspected.load(Ordering::Relaxed),
            },
            None => CaptureStatusSnapshot {
                active: false,
                session_id: None,
                capture_mode: None,
                wav_path: None,
                tcc_permission_suspected: false,
            },
        }
    }

    pub async fn start_capture(
        &self,
        req: StartCaptureRequest,
    ) -> AudioResult<CaptureStatusSnapshot> {
        let mut guard = self.active.lock().await;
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
        let macos_tap = if req.capture_mode == CaptureMode::SystemAndMic {
            match crate::capture::macos_process_tap::create_self_excluding_system_tap(true) {
                Ok(tap) => Some(tap),
                Err(err) => {
                    tracing::warn!(%err, "macOS CoreAudio Process Tap unavailable; continuing with mic only");
                    None
                }
            }
        } else {
            None
        };

        #[cfg(target_os = "windows")]
        let (wasapi_loopback, loopback_consumer) = if req.capture_mode == CaptureMode::SystemAndMic
        {
            let (lb_prod, lb_cons) = PcmRingBuffer::split(DEFAULT_PCM_RING_CAPACITY);
            match crate::capture::windows_wasapi_loopback::WasapiLoopbackStream::start_ringbuf(
                lb_prod,
            ) {
                Ok(s) => (Some(s), Some(lb_cons)),
                Err(_) => (None, None),
            }
        } else {
            (None, None)
        };

        let mut wav_writer = CrashSafeWavWriter::create(&wav_path, TARGET_ASR_SAMPLE_RATE, 1)?;
        let mut resampler = MonoResampler::new(src_rate, TARGET_ASR_SAMPLE_RATE)?;
        let mut vad = VadProcessor::new();
        let mut silence_detector = SilenceDetector::new(2_500);
        let mut level_agg =
            LevelAggregator::new(Duration::from_millis(DEFAULT_LEVEL_EMIT_INTERVAL_MS));
        let level_tx = self.level_tx.clone();
        let sid_worker = session_id.clone();
        let tcc_suspected = Arc::new(AtomicBool::new(false));
        let tcc_worker = tcc_suspected.clone();

        let worker = tokio::spawn(async move {
            let mut raw_buf = Vec::with_capacity(4096);
            let mut mono_buf = Vec::with_capacity(4096);
            let mut pcm_i16_buf = Vec::with_capacity(2048);
            #[cfg(target_os = "windows")]
            let mut lb_buf = Vec::with_capacity(4096);
            #[cfg(target_os = "windows")]
            let mut lb_mono_buf = Vec::with_capacity(2048);

            while mic_consumer.wait_and_pop(&mut raw_buf, 4096).await {
                downmix_interleaved_to_mono_into(&raw_buf, src_channels, &mut mono_buf);

                #[cfg(target_os = "windows")]
                if let Some(ref lb) = loopback_consumer
                    && lb.pop_into(&mut lb_buf, 4096) > 0
                {
                    downmix_interleaved_to_mono_into(&lb_buf, 2, &mut lb_mono_buf);
                    let mix_len = mono_buf.len().min(lb_mono_buf.len());
                    for i in 0..mix_len {
                        mono_buf[i] = (mono_buf[i] + lb_mono_buf[i]).clamp(-1.0, 1.0);
                    }
                }

                let (consecutive_silent_ms, tcc_permission_suspected) =
                    silence_detector.observe(&mono_buf, src_rate);
                tcc_worker.store(tcc_permission_suspected, Ordering::Relaxed);

                let mono_16k = resampler.process(&mono_buf)?;
                f32_to_i16_into(&mono_16k, &mut pcm_i16_buf);
                let speech_detected = vad.process_16k_i16(&pcm_i16_buf);
                if !pcm_i16_buf.is_empty() {
                    wav_writer.write_i16_samples(&pcm_i16_buf)?;
                }

                // Aggregate RMS/peak/VAD frames to ~20 Hz (50ms) before broadcasting over IPC SSE.
                if let Some(agg) = level_agg.observe(
                    &mono_buf,
                    speech_detected,
                    consecutive_silent_ms,
                    tcc_permission_suspected,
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

            let tcc_flag = silence_detector.is_tcc_suspected();
            tcc_worker.store(tcc_flag, Ordering::Relaxed);
            let (final_path, dur_ms, size) = wav_writer.finalize()?;
            Ok((final_path, dur_ms, size, tcc_flag))
        });

        let snap = CaptureStatusSnapshot {
            active: true,
            session_id: Some(session_id.clone()),
            capture_mode: Some(req.capture_mode),
            wav_path: Some(wav_path.to_string_lossy().to_string()),
            tcc_permission_suspected: false,
        };

        *guard = Some(ActiveCaptureSession {
            session_id,
            capture_mode: req.capture_mode,
            wav_path,
            encode_flac: req.encode_flac,
            tcc_suspected,
            mic_stream,
            #[cfg(target_os = "macos")]
            _macos_tap: macos_tap,
            #[cfg(target_os = "windows")]
            _wasapi_loopback: wasapi_loopback,
            worker,
        });

        Ok(snap)
    }

    pub async fn stop_capture(&self) -> AudioResult<StopCaptureResult> {
        let mut session =
            self.active.lock().await.take().ok_or_else(|| {
                AudioError::Capture("no active audio capture session".to_string())
            })?;

        session.mic_stream.stop();
        drop(session.mic_stream);
        #[cfg(target_os = "macos")]
        drop(session._macos_tap);
        #[cfg(target_os = "windows")]
        drop(session._wasapi_loopback);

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
            duration_ms,
            size_bytes,
            tcc_permission_suspected,
        })
    }
}
