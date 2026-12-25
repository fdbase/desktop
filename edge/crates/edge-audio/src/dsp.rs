//! Audio DSP primitives:
//! - `AudioResampler` (`rubato::FastFixedIn` resampling arbitrary device rates to 16 kHz mono)
//! - `VadProcessor` (`earshot` pure-Rust VAD over 16 kHz 20ms PCM frames)
//! - `SilenceDetector` (all-zero PCM silence detection triggering macOS TCC permission warning)
//! - RMS linear / dBFS / peak metering

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use earshot::{VoiceActivityDetector, VoiceActivityProfile};
use rubato::{FastFixedIn, PolynomialDegree, Resampler};
use serde::{Deserialize, Serialize};

use crate::capture::ChannelLayout;
use crate::{AudioError, AudioResult};

/// Target sample rate for VAD & ASR pipelines (16 kHz mono).
pub const TARGET_ASR_SAMPLE_RATE: u32 = 16_000;
/// 20ms frame at 16 kHz = 320 samples (valid `earshot` 16 kHz frame size).
pub const VAD_FRAME_SAMPLES_16K: usize = 320;
/// Default real-time audio level broadcast interval (~20 Hz).
pub const DEFAULT_LEVEL_EMIT_INTERVAL_MS: u64 = 50;

/// Real-time audio level + VAD + TCC silence telemetry broadcast over IPC SSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioLevelFrame {
    pub session_id: String,
    pub rms_linear: f32,
    pub rms_dbfs: f32,
    pub peak_linear: f32,
    pub speech_detected: bool,
    pub consecutive_silent_ms: u64,
    pub tcc_permission_suspected: bool,
    pub timestamp_ms: u64,
}

/// Computes linear RMS, dBFS (clamped at -96.0 dB), and linear peak for `samples`.
pub fn compute_rms_dbfs_and_peak(samples: &[f32]) -> (f32, f32, f32) {
    if samples.is_empty() {
        return (0.0, -96.0, 0.0);
    }
    let mut sum_sq = 0.0_f64;
    let mut peak = 0.0_f32;
    for &s in samples {
        let a = s.abs();
        if a > peak {
            peak = a;
        }
        sum_sq += (s as f64) * (s as f64);
    }
    let rms = (sum_sq / samples.len() as f64).sqrt() as f32;
    let dbfs = if rms <= 1e-5 {
        -96.0
    } else {
        (20.0 * rms.log10()).clamp(-96.0, 0.0)
    };
    (rms, dbfs, peak)
}

/// Downmixes interleaved multi-channel f32 audio into mono, reusing caller-owned `dst`.
pub fn downmix_interleaved_to_mono_into(interleaved: &[f32], channels: usize, dst: &mut Vec<f32>) {
    dst.clear();
    if channels <= 1 {
        dst.extend_from_slice(interleaved);
        return;
    }
    let frames = interleaved.len() / channels;
    dst.reserve(frames);
    let inv = 1.0_f32 / channels as f32;
    for frame in interleaved.chunks_exact(channels) {
        let sum: f32 = frame.iter().copied().sum();
        dst.push(sum * inv);
    }
}

/// Downmixes interleaved multi-channel f32 audio into mono.
pub fn downmix_interleaved_to_mono(interleaved: &[f32], channels: usize) -> Vec<f32> {
    let mut mono = Vec::with_capacity(if channels <= 1 {
        interleaved.len()
    } else {
        interleaved.len() / channels
    });
    downmix_interleaved_to_mono_into(interleaved, channels, &mut mono);
    mono
}

/// Converts normalized `[-1.0, 1.0]` f32 PCM samples into `i16`, reusing caller-owned `dst`.
pub fn f32_to_i16_into(samples: &[f32], dst: &mut Vec<i16>) {
    dst.clear();
    dst.reserve(samples.len());
    for &s in samples {
        dst.push((s.clamp(-1.0, 1.0) * 32767.0).round() as i16);
    }
}

/// Converts normalized `[-1.0, 1.0]` f32 PCM samples into `i16`.
pub fn f32_to_i16(samples: &[f32]) -> Vec<i16> {
    let mut out = Vec::with_capacity(samples.len());
    f32_to_i16_into(samples, &mut out);
    out
}

/// Aggregated audio level window emitted at a bounded rate (default 20 Hz / 50 ms).
#[derive(Debug, Clone, Copy)]
pub struct AggregatedLevel {
    pub rms_linear: f32,
    pub rms_dbfs: f32,
    pub peak_linear: f32,
    pub speech_detected: bool,
    pub consecutive_silent_ms: u64,
    pub tcc_permission_suspected: bool,
}

/// Aggregates high-frequency audio callback chunks into fixed-rate (~20 Hz) RMS/peak/VAD windows.
#[derive(Debug, Clone)]
pub struct LevelAggregator {
    interval: Duration,
    last_emit: Option<Instant>,
    sum_sq: f64,
    sample_count: u64,
    peak: f32,
    speech_detected: bool,
    consecutive_silent_ms: u64,
    tcc_permission_suspected: bool,
}

impl LevelAggregator {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_emit: None,
            sum_sq: 0.0,
            sample_count: 0,
            peak: 0.0,
            speech_detected: false,
            consecutive_silent_ms: 0,
            tcc_permission_suspected: false,
        }
    }

    pub fn observe(
        &mut self,
        samples: &[f32],
        speech_detected: bool,
        consecutive_silent_ms: u64,
        tcc_permission_suspected: bool,
        now: Instant,
    ) -> Option<AggregatedLevel> {
        for &s in samples {
            let a = s.abs();
            if a > self.peak {
                self.peak = a;
            }
            self.sum_sq += (s as f64) * (s as f64);
        }
        self.sample_count = self.sample_count.saturating_add(samples.len() as u64);
        self.speech_detected |= speech_detected;
        self.consecutive_silent_ms = consecutive_silent_ms;
        self.tcc_permission_suspected = tcc_permission_suspected;

        let should_emit = match self.last_emit {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.interval,
        };
        if !should_emit {
            return None;
        }
        self.last_emit = Some(now);
        let rms = if self.sample_count == 0 {
            0.0
        } else {
            (self.sum_sq / self.sample_count as f64).sqrt() as f32
        };
        let dbfs = if rms <= 1e-5 {
            -96.0
        } else {
            (20.0 * rms.log10()).clamp(-96.0, 0.0)
        };
        let out = AggregatedLevel {
            rms_linear: rms,
            rms_dbfs: dbfs,
            peak_linear: self.peak,
            speech_detected: self.speech_detected,
            consecutive_silent_ms: self.consecutive_silent_ms,
            tcc_permission_suspected: self.tcc_permission_suspected,
        };
        self.sum_sq = 0.0;
        self.sample_count = 0;
        self.peak = 0.0;
        self.speech_detected = false;
        Some(out)
    }
}

/// Detects sustained all-zero PCM buffers (the classic symptom on macOS when Screen & System
/// Audio Recording or Microphone TCC permission was denied, because CoreAudio still delivers
/// zero-filled buffers rather than an OS error).
#[derive(Debug, Clone)]
pub struct SilenceDetector {
    zero_epsilon: f32,
    tcc_warning_threshold_ms: u64,
    consecutive_silent_ms: u64,
    saw_non_zero_ever: bool,
}

impl SilenceDetector {
    pub fn new(tcc_warning_threshold_ms: u64) -> Self {
        Self {
            zero_epsilon: 1e-7,
            tcc_warning_threshold_ms: tcc_warning_threshold_ms.max(200),
            consecutive_silent_ms: 0,
            saw_non_zero_ever: false,
        }
    }

    /// Feeds a chunk of f32 samples and returns `(consecutive_silent_ms, tcc_permission_suspected)`.
    pub fn observe(&mut self, samples: &[f32], sample_rate: u32) -> (u64, bool) {
        if samples.is_empty() || sample_rate == 0 {
            return (self.consecutive_silent_ms, self.is_tcc_suspected());
        }
        let duration_ms = ((samples.len() as u64) * 1000) / sample_rate as u64;
        let all_zero = samples.iter().all(|s| s.abs() <= self.zero_epsilon);
        if all_zero {
            self.consecutive_silent_ms = self
                .consecutive_silent_ms
                .saturating_add(duration_ms.max(1));
        } else {
            self.saw_non_zero_ever = true;
            self.consecutive_silent_ms = 0;
        }
        (self.consecutive_silent_ms, self.is_tcc_suspected())
    }

    pub fn is_tcc_suspected(&self) -> bool {
        !self.saw_non_zero_ever && self.consecutive_silent_ms >= self.tcc_warning_threshold_ms
    }

    pub fn reset(&mut self) {
        self.consecutive_silent_ms = 0;
        self.saw_non_zero_ever = false;
    }
}

/// Mono audio resampler converting arbitrary device sample rates (e.g. 48 kHz / 44.1 kHz)
/// to 16 kHz mono using `rubato::FastFixedIn` with reusable preallocated scratch buffers.
pub struct MonoResampler {
    source_rate: u32,
    target_rate: u32,
    chunk_size: usize,
    resampler: Option<FastFixedIn<f32>>,
    pending_in: Vec<f32>,
    in_buf: Vec<Vec<f32>>,
    out_buf: Vec<Vec<f32>>,
}

impl MonoResampler {
    pub fn new(source_rate: u32, target_rate: u32) -> AudioResult<Self> {
        if source_rate == 0 || target_rate == 0 {
            return Err(AudioError::Dsp("sample rate must be non-zero".to_string()));
        }
        let chunk_size = 1024;
        let (resampler, in_buf, out_buf) = if source_rate == target_rate {
            (None, Vec::new(), Vec::new())
        } else {
            let ratio = target_rate as f64 / source_rate as f64;
            let r = FastFixedIn::<f32>::new(ratio, 1.1, PolynomialDegree::Cubic, chunk_size, 1)
                .map_err(|e| AudioError::Dsp(format!("rubato resampler init failed: {e}")))?;
            let in_b = r.input_buffer_allocate(true);
            let out_b = r.output_buffer_allocate(true);
            (Some(r), in_b, out_b)
        };
        Ok(Self {
            source_rate,
            target_rate,
            chunk_size,
            resampler,
            pending_in: Vec::with_capacity(chunk_size * 2),
            in_buf,
            out_buf,
        })
    }

    pub fn source_rate(&self) -> u32 {
        self.source_rate
    }

    pub fn target_rate(&self) -> u32 {
        self.target_rate
    }

    /// Feeds mono f32 samples at `source_rate` and returns resampled mono samples at `target_rate`.
    pub fn process(&mut self, mono_in: &[f32]) -> AudioResult<Vec<f32>> {
        let Some(ref mut resampler) = self.resampler else {
            return Ok(mono_in.to_vec());
        };
        self.pending_in.extend_from_slice(mono_in);
        let chunks = self.pending_in.len() / self.chunk_size;
        if chunks == 0 {
            return Ok(Vec::new());
        }
        let est_out = ((chunks * self.chunk_size) as f64
            * (self.target_rate as f64 / self.source_rate as f64))
            .ceil() as usize
            + 16;
        let mut out = Vec::with_capacity(est_out);
        let mut offset = 0usize;
        while self.pending_in.len() - offset >= self.chunk_size {
            self.in_buf[0].clear();
            self.in_buf[0].extend_from_slice(&self.pending_in[offset..offset + self.chunk_size]);
            let (_, nbr_out) = resampler
                .process_into_buffer(&self.in_buf, &mut self.out_buf, None)
                .map_err(|e| AudioError::Dsp(format!("rubato resample failed: {e}")))?;
            out.extend_from_slice(&self.out_buf[0][..nbr_out]);
            offset += self.chunk_size;
        }
        if offset > 0 {
            self.pending_in.drain(..offset);
        }
        Ok(out)
    }
}

/// Pure-Rust voice activity detector wrapping `earshot` over 16 kHz mono 20ms (`320`-sample) frames.
pub struct VadProcessor {
    vad: VoiceActivityDetector,
    pending_16k: Vec<i16>,
    last_speech: bool,
}

impl Default for VadProcessor {
    fn default() -> Self {
        Self::new()
    }
}

impl VadProcessor {
    pub fn new() -> Self {
        Self {
            vad: VoiceActivityDetector::new(VoiceActivityProfile::QUALITY),
            pending_16k: Vec::with_capacity(VAD_FRAME_SAMPLES_16K * 4),
            last_speech: false,
        }
    }

    /// Feeds 16 kHz mono `i16` samples and returns whether speech was detected in any 20ms frame
    /// (zero per-frame heap allocations).
    pub fn process_16k_i16(&mut self, samples: &[i16]) -> bool {
        self.pending_16k.extend_from_slice(samples);
        let mut any_speech = false;
        let mut offset = 0usize;
        while self.pending_16k.len() - offset >= VAD_FRAME_SAMPLES_16K {
            let frame = &self.pending_16k[offset..offset + VAD_FRAME_SAMPLES_16K];
            if let Ok(is_speech) = self.vad.predict_16khz(frame) {
                self.last_speech = is_speech;
                if is_speech {
                    any_speech = true;
                }
            }
            offset += VAD_FRAME_SAMPLES_16K;
        }
        if offset > 0 {
            self.pending_16k.drain(..offset);
        }
        any_speech || self.last_speech
    }

    pub fn reset(&mut self) {
        self.vad.reset();
        self.pending_16k.clear();
        self.last_speech = false;
    }
}

/// Maximum buffered 16 kHz system-audio drift before dropping oldest samples (~200 ms).
const MAX_SYSTEM_DRIFT_SAMPLES_16K: usize = (TARGET_ASR_SAMPLE_RATE as usize) / 5;

/// Output of one processed chunk through `DualTrackMixPipeline`.
#[derive(Debug, Clone)]
pub struct DualTrackFrameOutput {
    /// Interleaved 16 kHz `i16` PCM ready to write directly to `CrashSafeWavWriter` / `StreamingAudioChunker`:
    /// - `ChannelLayout::Mono`: `[M0, M1, ...]`
    /// - `ChannelLayout::DualTrackLr`: `[L0 (Mic), R0 (System), L1, R1, ...]` (strictly separated, zero downmix!)
    pub pcm_i16: Vec<i16>,
    /// Envelope samples (mono `f32`) for UI RMS/peak metering only (never written to audio file).
    pub meter_samples: Vec<f32>,
    /// True if speech was detected on either Mic (L) or System (R).
    pub speech_detected: bool,
    /// Longest consecutive all-zero duration observed across active capture streams.
    pub consecutive_silent_ms: u64,
    /// True when microphone delivered sustained all-zero PCM (TCC Microphone denial).
    pub mic_tcc_suspected: bool,
    /// True when system loopback/tap delivered sustained all-zero PCM (TCC System Audio denial).
    pub system_tcc_suspected: bool,
    /// Combined TCC warning flag (`mic_tcc_suspected || system_tcc_suspected`).
    pub tcc_permission_suspected: bool,
}

/// Cross-platform single-track (`Mono`) or true 2-channel (`DualTrackLr`: L = Mic, R = System)
/// resampling, VAD, and TCC silence detection pipeline.
///
/// Both macOS CoreAudio Process Tap and Windows WASAPI Loopback feed into this pipeline so
/// microphone and system output are resampled independently to 16 kHz and packed as strictly
/// separated stereo L/R channels without ever summing them into mono.
pub struct DualTrackMixPipeline {
    layout: ChannelLayout,
    mic_rate: u32,
    mic_channels: usize,
    sys_rate: Option<u32>,
    sys_channels: usize,
    mic_resampler: MonoResampler,
    sys_resampler: Option<MonoResampler>,
    mic_vad: VadProcessor,
    sys_vad: Option<VadProcessor>,
    mic_silence: SilenceDetector,
    sys_silence: Option<SilenceDetector>,
    sys_16k_queue: VecDeque<i16>,
    mic_mono_scratch: Vec<f32>,
    sys_mono_scratch: Vec<f32>,
    mic_i16_scratch: Vec<i16>,
    sys_i16_scratch: Vec<i16>,
    sys_aligned_i16: Vec<i16>,
}

impl DualTrackMixPipeline {
    pub fn new(
        mic_rate: u32,
        mic_channels: usize,
        sys_rate: Option<u32>,
        sys_channels: usize,
        tcc_threshold_ms: u64,
    ) -> AudioResult<Self> {
        let mic_resampler = MonoResampler::new(mic_rate, TARGET_ASR_SAMPLE_RATE)?;
        let (layout, sys_resampler, sys_vad, sys_silence) = match sys_rate {
            Some(sr) => (
                ChannelLayout::DualTrackLr,
                Some(MonoResampler::new(sr, TARGET_ASR_SAMPLE_RATE)?),
                Some(VadProcessor::new()),
                Some(SilenceDetector::new(tcc_threshold_ms)),
            ),
            None => (ChannelLayout::Mono, None, None, None),
        };
        Ok(Self {
            layout,
            mic_rate,
            mic_channels: mic_channels.max(1),
            sys_rate,
            sys_channels: sys_channels.max(1),
            mic_resampler,
            sys_resampler,
            mic_vad: VadProcessor::new(),
            sys_vad,
            mic_silence: SilenceDetector::new(tcc_threshold_ms),
            sys_silence,
            sys_16k_queue: VecDeque::with_capacity(4096),
            mic_mono_scratch: Vec::with_capacity(4096),
            sys_mono_scratch: Vec::with_capacity(4096),
            mic_i16_scratch: Vec::with_capacity(2048),
            sys_i16_scratch: Vec::with_capacity(2048),
            sys_aligned_i16: Vec::with_capacity(2048),
        })
    }

    pub fn channel_layout(&self) -> ChannelLayout {
        self.layout
    }

    pub fn is_tcc_suspected(&self) -> bool {
        self.mic_silence.is_tcc_suspected()
            || self
                .sys_silence
                .as_ref()
                .is_some_and(SilenceDetector::is_tcc_suspected)
    }

    pub fn is_mic_tcc_suspected(&self) -> bool {
        self.mic_silence.is_tcc_suspected()
    }

    pub fn is_system_tcc_suspected(&self) -> bool {
        self.sys_silence
            .as_ref()
            .is_some_and(SilenceDetector::is_tcc_suspected)
    }

    /// Processes a microphone PCM chunk and an optional system-audio PCM chunk.
    pub fn process_chunk(
        &mut self,
        mic_raw: &[f32],
        sys_raw: Option<&[f32]>,
    ) -> AudioResult<DualTrackFrameOutput> {
        downmix_interleaved_to_mono_into(mic_raw, self.mic_channels, &mut self.mic_mono_scratch);
        let (mic_silent_ms, mic_tcc) = self
            .mic_silence
            .observe(&self.mic_mono_scratch, self.mic_rate);

        let mic_16k = self.mic_resampler.process(&self.mic_mono_scratch)?;
        f32_to_i16_into(&mic_16k, &mut self.mic_i16_scratch);
        let mic_speech = self.mic_vad.process_16k_i16(&self.mic_i16_scratch);

        if self.layout == ChannelLayout::Mono {
            return Ok(DualTrackFrameOutput {
                pcm_i16: self.mic_i16_scratch.clone(),
                meter_samples: self.mic_mono_scratch.clone(),
                speech_detected: mic_speech,
                consecutive_silent_ms: mic_silent_ms,
                mic_tcc_suspected: mic_tcc,
                system_tcc_suspected: false,
                tcc_permission_suspected: mic_tcc,
            });
        }

        // Dual-track L/R mode: independently resample system audio into the right-channel queue.
        let mut sys_silent_ms = 0u64;
        let mut sys_tcc = self.is_system_tcc_suspected();
        if let (Some(raw_sys), Some(sys_rate), Some(sys_resampler), Some(sys_silence)) = (
            sys_raw.filter(|s| !s.is_empty()),
            self.sys_rate,
            self.sys_resampler.as_mut(),
            self.sys_silence.as_mut(),
        ) {
            downmix_interleaved_to_mono_into(
                raw_sys,
                self.sys_channels,
                &mut self.sys_mono_scratch,
            );
            let (sms, stcc) = sys_silence.observe(&self.sys_mono_scratch, sys_rate);
            sys_silent_ms = sms;
            sys_tcc = stcc;
            let sys_16k = sys_resampler.process(&self.sys_mono_scratch)?;
            f32_to_i16_into(&sys_16k, &mut self.sys_i16_scratch);
            self.sys_16k_queue
                .extend(self.sys_i16_scratch.iter().copied());
            if self.sys_16k_queue.len() > MAX_SYSTEM_DRIFT_SAMPLES_16K {
                let excess = self.sys_16k_queue.len() - MAX_SYSTEM_DRIFT_SAMPLES_16K;
                self.sys_16k_queue.drain(..excess);
            }
        }

        // Pack strictly separated 2-channel stereo frames: [L0 = Mic, R0 = System, L1, R1, ...].
        let frame_count = self.mic_i16_scratch.len();
        self.sys_aligned_i16.clear();
        self.sys_aligned_i16.reserve(frame_count);
        let mut interleaved = Vec::with_capacity(frame_count * 2);
        for &l_sample in &self.mic_i16_scratch {
            let r_sample = self.sys_16k_queue.pop_front().unwrap_or(0);
            self.sys_aligned_i16.push(r_sample);
            interleaved.push(l_sample);
            interleaved.push(r_sample);
        }

        let sys_speech = self
            .sys_vad
            .as_mut()
            .is_some_and(|v| v.process_16k_i16(&self.sys_aligned_i16));

        // Metering envelope reflects peak activity across L and R without altering recorded PCM.
        let mut meter_samples = Vec::with_capacity(frame_count.max(self.mic_mono_scratch.len()));
        if frame_count > 0 {
            for (&l, &r) in self.mic_i16_scratch.iter().zip(&self.sys_aligned_i16) {
                let lf = l as f32 / 32768.0;
                let rf = r as f32 / 32768.0;
                meter_samples.push(if lf.abs() >= rf.abs() { lf } else { rf });
            }
        } else {
            meter_samples.extend_from_slice(&self.mic_mono_scratch);
        }

        Ok(DualTrackFrameOutput {
            pcm_i16: interleaved,
            meter_samples,
            speech_detected: mic_speech || sys_speech,
            consecutive_silent_ms: mic_silent_ms.max(sys_silent_ms),
            mic_tcc_suspected: mic_tcc,
            system_tcc_suspected: sys_tcc,
            tcc_permission_suspected: mic_tcc || sys_tcc,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_detector_flags_sustained_all_zero_pcm_for_tcc_prompt() {
        let mut det = SilenceDetector::new(1_000);
        let zeros = vec![0.0_f32; 16_000]; // 1.0s at 16 kHz
        let (ms, suspected) = det.observe(&zeros, 16_000);
        assert_eq!(ms, 1_000);
        assert!(suspected);

        // Once real non-zero signal arrives, TCC warning clears permanently
        let tone = vec![0.25_f32; 160];
        let (ms2, suspected2) = det.observe(&tone, 16_000);
        assert_eq!(ms2, 0);
        assert!(!suspected2);
    }

    #[test]
    fn resampler_converts_48k_to_16k_and_vad_runs_cleanly() {
        let mut resampler = MonoResampler::new(48_000, TARGET_ASR_SAMPLE_RATE).unwrap();
        let mut input = Vec::with_capacity(4800);
        for i in 0..4800 {
            let t = i as f32 / 48_000.0;
            input.push((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 0.4);
        }
        let out = resampler.process(&input).unwrap();
        assert!(out.len() >= 1000 && out.len() <= 2000);

        let (rms, dbfs, peak) = compute_rms_dbfs_and_peak(&out);
        assert!(rms > 0.1 && peak > 0.2 && dbfs > -20.0);

        let mut vad = VadProcessor::new();
        let i16_buf = f32_to_i16(&out);
        let _ = vad.process_16k_i16(&i16_buf);
    }

    #[test]
    fn level_aggregator_throttles_to_20hz_and_preserves_peak_and_speech() {
        let mut agg = LevelAggregator::new(Duration::from_millis(DEFAULT_LEVEL_EMIT_INTERVAL_MS));
        let t0 = Instant::now();
        let mut emitted = Vec::new();
        // Simulate 100 callbacks spaced 1ms apart (1000Hz input -> ~20Hz output)
        for i in 0..100u64 {
            let amp = if i == 25 { 0.9_f32 } else { 0.1_f32 };
            let speech = i == 30;
            let samples = [amp; 16];
            if let Some(frame) =
                agg.observe(&samples, speech, 0, false, t0 + Duration::from_millis(i))
            {
                emitted.push(frame);
            }
        }
        // Expect 2 frames: t=0ms (initial) and t=50ms (aggregated window covering 1..=50ms)
        assert_eq!(emitted.len(), 2);
        assert!((emitted[0].peak_linear - 0.1).abs() < 1e-4);
        assert!(!emitted[0].speech_detected);
        assert!((emitted[1].peak_linear - 0.9).abs() < 1e-4);
        assert!(emitted[1].speech_detected);
    }
}
