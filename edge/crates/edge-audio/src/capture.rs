//! Cross-platform audio capture backends:
//! - Microphone input via `cpal` on macOS / Windows / Linux
//! - macOS 14.2+ CoreAudio Process Tap (`cidre`: `CATapDescription` / `AudioHardwareCreateProcessTap`)
//!   explicitly excluding own process PID to prevent acoustic feedback/echo
//! - Windows WASAPI Loopback (`wasapi` crate, compiled under `#[cfg(target_os = "windows")]`)

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc};

use crate::{AudioError, AudioResult};

/// Default lock-free PCM ring buffer capacity in `f32` samples (131,072 samples = 512 KiB,
/// ~1.36s at 48 kHz stereo or ~2.73s at 48 kHz mono).
pub const DEFAULT_PCM_RING_CAPACITY: usize = 131_072;

struct PcmRingInner {
    slots: Box<[AtomicU32]>,
    mask: usize,
    head: AtomicUsize, // producer write index (monotonic wrapping)
    tail: AtomicUsize, // consumer read index (monotonic wrapping)
    dropped_samples: AtomicU64,
    closed: AtomicBool,
    notify: Notify,
}

/// Lock-free, allocation-free SPSC ring buffer for real-time audio callbacks.
/// Stores `f32` samples via `AtomicU32` bit representation (zero `unsafe`, zero mutexes).
pub struct PcmRingBuffer;

impl PcmRingBuffer {
    pub fn split(min_capacity: usize) -> (PcmRingProducer, PcmRingConsumer) {
        let cap = min_capacity.max(1024).next_power_of_two();
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(AtomicU32::new(0));
        }
        let inner = Arc::new(PcmRingInner {
            slots: slots.into_boxed_slice(),
            mask: cap - 1,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            dropped_samples: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        });
        (
            PcmRingProducer {
                inner: Arc::clone(&inner),
            },
            PcmRingConsumer { inner },
        )
    }
}

/// Real-time audio callback producer half of `PcmRingBuffer` (zero heap allocations, wait-free).
pub struct PcmRingProducer {
    inner: Arc<PcmRingInner>,
}

impl PcmRingProducer {
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.slots.len()
    }

    #[inline]
    pub fn dropped_samples(&self) -> u64 {
        self.inner.dropped_samples.load(Ordering::Relaxed)
    }

    /// Pushes `f32` samples without allocating or blocking. Drops tail overflow if consumer stalls.
    pub fn push_f32(&self, samples: &[f32]) -> usize {
        if samples.is_empty() {
            return 0;
        }
        let cap = self.inner.slots.len();
        let head = self.inner.head.load(Ordering::Relaxed);
        let tail = self.inner.tail.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail);
        let avail = cap.saturating_sub(used);
        let to_write = samples.len().min(avail);
        if to_write < samples.len() {
            self.inner
                .dropped_samples
                .fetch_add((samples.len() - to_write) as u64, Ordering::Relaxed);
        }
        if to_write == 0 {
            return 0;
        }
        let mask = self.inner.mask;
        for (i, &s) in samples[..to_write].iter().enumerate() {
            let idx = head.wrapping_add(i) & mask;
            self.inner.slots[idx].store(s.to_bits(), Ordering::Relaxed);
        }
        self.inner
            .head
            .store(head.wrapping_add(to_write), Ordering::Release);
        self.inner.notify.notify_one();
        to_write
    }

    /// Converts and pushes `i16` samples directly into the ring buffer with zero heap allocation.
    pub fn push_i16(&self, samples: &[i16]) -> usize {
        if samples.is_empty() {
            return 0;
        }
        let cap = self.inner.slots.len();
        let head = self.inner.head.load(Ordering::Relaxed);
        let tail = self.inner.tail.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail);
        let avail = cap.saturating_sub(used);
        let to_write = samples.len().min(avail);
        if to_write < samples.len() {
            self.inner
                .dropped_samples
                .fetch_add((samples.len() - to_write) as u64, Ordering::Relaxed);
        }
        if to_write == 0 {
            return 0;
        }
        let mask = self.inner.mask;
        for (i, &s) in samples[..to_write].iter().enumerate() {
            let idx = head.wrapping_add(i) & mask;
            self.inner.slots[idx].store((s as f32 / 32768.0).to_bits(), Ordering::Relaxed);
        }
        self.inner
            .head
            .store(head.wrapping_add(to_write), Ordering::Release);
        self.inner.notify.notify_one();
        to_write
    }

    /// Converts and pushes `u16` samples directly into the ring buffer with zero heap allocation.
    pub fn push_u16(&self, samples: &[u16]) -> usize {
        if samples.is_empty() {
            return 0;
        }
        let cap = self.inner.slots.len();
        let head = self.inner.head.load(Ordering::Relaxed);
        let tail = self.inner.tail.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail);
        let avail = cap.saturating_sub(used);
        let to_write = samples.len().min(avail);
        if to_write < samples.len() {
            self.inner
                .dropped_samples
                .fetch_add((samples.len() - to_write) as u64, Ordering::Relaxed);
        }
        if to_write == 0 {
            return 0;
        }
        let mask = self.inner.mask;
        for (i, &s) in samples[..to_write].iter().enumerate() {
            let idx = head.wrapping_add(i) & mask;
            self.inner.slots[idx].store(
                ((s as f32 - 32768.0) / 32768.0).to_bits(),
                Ordering::Relaxed,
            );
        }
        self.inner
            .head
            .store(head.wrapping_add(to_write), Ordering::Release);
        self.inner.notify.notify_one();
        to_write
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.notify.notify_waiters();
    }
}

impl Drop for PcmRingProducer {
    fn drop(&mut self) {
        self.close();
    }
}

/// Async consumer half of `PcmRingBuffer`.
pub struct PcmRingConsumer {
    inner: Arc<PcmRingInner>,
}

impl PcmRingConsumer {
    #[inline]
    pub fn dropped_samples(&self) -> u64 {
        self.inner.dropped_samples.load(Ordering::Relaxed)
    }

    /// Drains up to `max_samples` into reusable `dst` (clears `dst` first).
    pub fn pop_into(&self, dst: &mut Vec<f32>, max_samples: usize) -> usize {
        dst.clear();
        let tail = self.inner.tail.load(Ordering::Relaxed);
        let head = self.inner.head.load(Ordering::Acquire);
        let avail = head.wrapping_sub(tail);
        let to_read = avail.min(max_samples);
        if to_read == 0 {
            return 0;
        }
        dst.reserve(to_read);
        let mask = self.inner.mask;
        for i in 0..to_read {
            let idx = tail.wrapping_add(i) & mask;
            let bits = self.inner.slots[idx].load(Ordering::Relaxed);
            dst.push(f32::from_bits(bits));
        }
        self.inner
            .tail
            .store(tail.wrapping_add(to_read), Ordering::Release);
        to_read
    }

    /// Asynchronously waits for PCM samples and drains up to `max_samples` into `dst`.
    /// Returns `false` only after the producer has closed AND all buffered samples are drained.
    pub async fn wait_and_pop(&self, dst: &mut Vec<f32>, max_samples: usize) -> bool {
        loop {
            if self.pop_into(dst, max_samples) > 0 {
                return true;
            }
            if self.inner.closed.load(Ordering::Acquire) {
                return self.pop_into(dst, max_samples) > 0;
            }
            let notified = self.inner.notify.notified();
            // Re-check after registering notification to avoid missed wakeups.
            if self.pop_into(dst, max_samples) > 0 {
                return true;
            }
            if self.inner.closed.load(Ordering::Acquire) {
                return self.pop_into(dst, max_samples) > 0;
            }
            notified.await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    Mic,
    SystemAndMic,
}

/// Indicates whether system-audio tapping targets a specific application bundle
/// (e.g. `com.tencent.meeting` on macOS 14.2+) or captures global system audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TapScope {
    TargetedProcess,
    GlobalSystem,
}

impl TapScope {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetedProcess => "targeted_process",
            Self::GlobalSystem => "global_system",
        }
    }
}

/// Case-insensitive bundle identifier matcher for targeted CoreAudio Process Tap filtering
/// (matches exact bundle ID or dot-delimited helper sub-bundles such as `com.tencent.meeting.*`).
pub fn bundle_id_matches_target(candidate: &str, target: &str) -> bool {
    let c = candidate.trim();
    let t = target.trim();
    if c.is_empty() || t.is_empty() {
        return false;
    }
    if c.eq_ignore_ascii_case(t) {
        return true;
    }
    c.len() > t.len()
        && c.as_bytes()[..t.len()].eq_ignore_ascii_case(t.as_bytes())
        && c.as_bytes()[t.len()] == b'.'
}

/// Output PCM channel layout for recorded meeting audio.
/// - `Mono`: single-channel microphone recording (`1ch`, 16 kHz)
/// - `DualTrackLr`: true 2-channel stereo separation (`L = Mic [local_user]`,
///   `R = System [remote_participants]`, 16 kHz)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelLayout {
    Mono,
    DualTrackLr,
}

impl ChannelLayout {
    #[inline]
    pub const fn channels(self) -> u16 {
        match self {
            Self::Mono => 1,
            Self::DualTrackLr => 2,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mono => "mono",
            Self::DualTrackLr => "dual_track_lr",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioDeviceInfo {
    pub id: String,
    pub name: String,
    pub is_default: bool,
    pub sample_rate: u32,
    pub channels: u16,
    pub kind: String, // "input" | "system_loopback"
}

/// Enumerates available audio input devices via `cpal` plus platform system-audio tap capability.
pub fn list_audio_devices() -> AudioResult<Vec<AudioDeviceInfo>> {
    let host = cpal::default_host();
    let default_name = host.default_input_device().and_then(|d| d.name().ok());
    let mut devices = Vec::new();

    if let Ok(input_devs) = host.input_devices() {
        for (idx, dev) in input_devs.enumerate() {
            let name = dev.name().unwrap_or_else(|_| format!("Input Device {idx}"));
            let cfg = dev.default_input_config().ok();
            let sample_rate = cfg.as_ref().map(|c| c.sample_rate().0).unwrap_or(48_000);
            let channels = cfg.as_ref().map(|c| c.channels()).unwrap_or(1);
            let is_default = default_name.as_deref() == Some(name.as_str());
            devices.push(AudioDeviceInfo {
                id: format!("input-{idx}"),
                name,
                is_default,
                sample_rate,
                channels,
                kind: "input".to_string(),
            });
        }
    }

    #[cfg(target_os = "macos")]
    devices.push(AudioDeviceInfo {
        id: "macos-coreaudio-process-tap".to_string(),
        name: "System Audio (macOS CoreAudio Process Tap)".to_string(),
        is_default: false,
        sample_rate: 48_000,
        channels: 2,
        kind: "system_loopback".to_string(),
    });

    #[cfg(target_os = "windows")]
    devices.push(AudioDeviceInfo {
        id: "windows-wasapi-loopback".to_string(),
        name: "System Audio (Windows WASAPI Loopback)".to_string(),
        is_default: false,
        sample_rate: 48_000,
        channels: 2,
        kind: "system_loopback".to_string(),
    });

    Ok(devices)
}

/// Active `cpal` microphone stream wrapper. Note `cpal::Stream` is `!Send` on some platforms,
/// so we own it on a dedicated audio host thread and stop via an `mpsc` control handle.
pub struct MicCaptureStream {
    stop_tx: Option<std::sync::mpsc::Sender<()>>,
    pub sample_rate: u32,
    pub channels: u16,
}

impl MicCaptureStream {
    /// Starts microphone capture writing directly into a lock-free `PcmRingProducer`
    /// with zero heap allocations inside the real-time audio callback.
    pub fn start_ringbuf(
        device_name: Option<String>,
        producer: PcmRingProducer,
    ) -> AudioResult<Self> {
        let (init_tx, init_rx) = std::sync::mpsc::channel::<AudioResult<(u32, u16)>>();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

        std::thread::Builder::new()
            .name("fdbase-cpal-mic".to_string())
            .spawn(move || {
                let host = cpal::default_host();
                let device = if let Some(ref wanted) = device_name {
                    host.input_devices()
                        .ok()
                        .and_then(|mut it| {
                            it.find(|d| d.name().ok().as_deref() == Some(wanted.as_str()))
                        })
                        .or_else(|| host.default_input_device())
                } else {
                    host.default_input_device()
                };

                let Some(device) = device else {
                    let _ = init_tx.send(Err(AudioError::Device(
                        "no default audio input device found".into(),
                    )));
                    return;
                };

                let config = match device.default_input_config() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = init_tx.send(Err(AudioError::Device(format!(
                            "default input config failed: {e}"
                        ))));
                        return;
                    }
                };
                let sample_rate = config.sample_rate().0;
                let channels = config.channels();

                let stream_res = match config.sample_format() {
                    cpal::SampleFormat::F32 => device.build_input_stream(
                        &config.into(),
                        move |data: &[f32], _| {
                            let _ = producer.push_f32(data);
                        },
                        |err| tracing::warn!(%err, "cpal f32 input stream error"),
                        None,
                    ),
                    cpal::SampleFormat::I16 => device.build_input_stream(
                        &config.into(),
                        move |data: &[i16], _| {
                            let _ = producer.push_i16(data);
                        },
                        |err| tracing::warn!(%err, "cpal i16 input stream error"),
                        None,
                    ),
                    cpal::SampleFormat::U16 => device.build_input_stream(
                        &config.into(),
                        move |data: &[u16], _| {
                            let _ = producer.push_u16(data);
                        },
                        |err| tracing::warn!(%err, "cpal u16 input stream error"),
                        None,
                    ),
                    other => {
                        let _ = init_tx.send(Err(AudioError::Device(format!(
                            "unsupported cpal sample format: {other:?}"
                        ))));
                        return;
                    }
                };

                let stream = match stream_res {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = init_tx.send(Err(AudioError::Capture(format!(
                            "failed building input stream: {e}"
                        ))));
                        return;
                    }
                };
                if let Err(e) = stream.play() {
                    let _ = init_tx.send(Err(AudioError::Capture(format!(
                        "failed starting input stream: {e}"
                    ))));
                    return;
                }
                let _ = init_tx.send(Ok((sample_rate, channels)));
                // Hold stream alive until stop signal arrives; dropping stream drops `producer` and closes ring.
                let _ = stop_rx.recv();
                drop(stream);
            })
            .map_err(|e| AudioError::Capture(format!("failed spawning cpal thread: {e}")))?;

        let (sample_rate, channels) = init_rx
            .recv()
            .map_err(|_| AudioError::Capture("cpal capture thread exited unexpectedly".into()))??;

        Ok(Self {
            stop_tx: Some(stop_tx),
            sample_rate,
            channels,
        })
    }

    pub fn start(device_name: Option<String>, pcm_tx: mpsc::Sender<Vec<f32>>) -> AudioResult<Self> {
        let (init_tx, init_rx) = std::sync::mpsc::channel::<AudioResult<(u32, u16)>>();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

        std::thread::Builder::new()
            .name("fdbase-cpal-mic".to_string())
            .spawn(move || {
                let host = cpal::default_host();
                let device = if let Some(ref wanted) = device_name {
                    host.input_devices()
                        .ok()
                        .and_then(|mut it| {
                            it.find(|d| d.name().ok().as_deref() == Some(wanted.as_str()))
                        })
                        .or_else(|| host.default_input_device())
                } else {
                    host.default_input_device()
                };

                let Some(device) = device else {
                    let _ = init_tx.send(Err(AudioError::Device(
                        "no default audio input device found".into(),
                    )));
                    return;
                };

                let config = match device.default_input_config() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = init_tx.send(Err(AudioError::Device(format!(
                            "default input config failed: {e}"
                        ))));
                        return;
                    }
                };
                let sample_rate = config.sample_rate().0;
                let channels = config.channels();

                let stream_res = match config.sample_format() {
                    cpal::SampleFormat::F32 => {
                        let tx = pcm_tx.clone();
                        device.build_input_stream(
                            &config.into(),
                            move |data: &[f32], _| {
                                let _ = tx.try_send(data.to_vec());
                            },
                            |err| tracing::warn!(%err, "cpal f32 input stream error"),
                            None,
                        )
                    }
                    cpal::SampleFormat::I16 => {
                        let tx = pcm_tx.clone();
                        device.build_input_stream(
                            &config.into(),
                            move |data: &[i16], _| {
                                let converted: Vec<f32> =
                                    data.iter().map(|&s| s as f32 / 32768.0).collect();
                                let _ = tx.try_send(converted);
                            },
                            |err| tracing::warn!(%err, "cpal i16 input stream error"),
                            None,
                        )
                    }
                    cpal::SampleFormat::U16 => {
                        let tx = pcm_tx.clone();
                        device.build_input_stream(
                            &config.into(),
                            move |data: &[u16], _| {
                                let converted: Vec<f32> = data
                                    .iter()
                                    .map(|&s| (s as f32 - 32768.0) / 32768.0)
                                    .collect();
                                let _ = tx.try_send(converted);
                            },
                            |err| tracing::warn!(%err, "cpal u16 input stream error"),
                            None,
                        )
                    }
                    other => {
                        let _ = init_tx.send(Err(AudioError::Device(format!(
                            "unsupported cpal sample format: {other:?}"
                        ))));
                        return;
                    }
                };

                let stream = match stream_res {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = init_tx.send(Err(AudioError::Capture(format!(
                            "failed building input stream: {e}"
                        ))));
                        return;
                    }
                };
                if let Err(e) = stream.play() {
                    let _ = init_tx.send(Err(AudioError::Capture(format!(
                        "failed starting input stream: {e}"
                    ))));
                    return;
                }
                let _ = init_tx.send(Ok((sample_rate, channels)));
                // Hold stream alive until stop signal arrives
                let _ = stop_rx.recv();
                drop(stream);
            })
            .map_err(|e| AudioError::Capture(format!("failed spawning cpal thread: {e}")))?;

        let (sample_rate, channels) = init_rx
            .recv()
            .map_err(|_| AudioError::Capture("cpal capture thread exited unexpectedly".into()))??;

        Ok(Self {
            stop_tx: Some(stop_tx),
            sample_rate,
            channels,
        })
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for MicCaptureStream {
    fn drop(&mut self) {
        self.stop();
    }
}

/// macOS 14.2+ CoreAudio Process Tap (`CATapDescription`, `AudioHardwareCreateProcessTap`,
/// private `AudioAggregateDevice`, and `AudioDeviceIOProcID`) via `cidre`, excluding our own
/// process to prevent echo/feedback and streaming system PCM into a lock-free `PcmRingProducer`.
#[cfg(target_os = "macos")]
pub mod macos_process_tap {
    use cidre::cat;
    use cidre::cf;
    use cidre::core_audio::hardware::{StartedDevice, sub_tap_keys};
    use cidre::core_audio::{
        AggregateDevice, Device, DeviceIoProcId, Process, TapDesc, TapGuard, TapMuteBehavior,
        aggregate_device_keys as agg_keys, device_start,
    };
    use cidre::ns;
    use cidre::os;

    use crate::capture::{PcmRingProducer, TapScope, bundle_id_matches_target};
    use crate::{AudioError, AudioResult};

    unsafe extern "C-unwind" {
        fn AudioDeviceDestroyIOProcID(device: Device, proc_id: DeviceIoProcId) -> os::Status;
    }

    /// Creates a macOS 14.2+ global CoreAudio Process Tap excluding the current process's
    /// CoreAudio process object ID (preventing feedback loops).
    ///
    /// Note: Requires `NSAudioCaptureUsageDescription` + user-granted System Audio Recording
    /// TCC permission when capturing real audio; if TCC is denied, CoreAudio delivers all-zero
    /// buffers which `dsp::SilenceDetector` catches and surfaces to the desktop UI.
    pub fn create_self_excluding_system_tap(stereo: bool) -> AudioResult<TapGuard> {
        let self_pid = std::process::id() as i32;
        let mut excluded_nums = Vec::new();
        if let Ok(procs) = Process::list() {
            for proc_obj in procs {
                if let Ok(pid) = proc_obj.pid()
                    && pid == self_pid
                {
                    excluded_nums.push(ns::Number::with_u32(proc_obj.0.0));
                }
            }
        }
        let excluded = ns::Array::from_slice_retained(&excluded_nums);

        let mut desc = if stereo {
            TapDesc::with_stereo_global_tap_excluding_processes(&excluded)
        } else {
            TapDesc::with_mono_global_tap_excluding_processes(&excluded)
        };
        desc.set_mute_behavior(TapMuteBehavior::Unmuted);
        desc.set_private(true);

        desc.create_process_tap().map_err(|status| {
            AudioError::PermissionDenied(format!(
                "AudioHardwareCreateProcessTap failed (OSStatus {status:?}); check macOS 14.2+ and Audio Capture TCC permission"
            ))
        })
    }

    /// Creates an optional single-process targeted CoreAudio Process Tap for `target_bundle_id`
    /// (e.g. `"com.tencent.meeting"`), falling back cleanly to `create_self_excluding_system_tap`
    /// whenever no target process is active or targeted tap creation fails.
    pub fn create_targeted_or_global_system_tap(
        stereo: bool,
        target_bundle_id: Option<&str>,
    ) -> AudioResult<(TapGuard, TapScope)> {
        if let Some(target) = target_bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
            let self_pid = std::process::id() as i32;
            let mut included_nums = Vec::new();
            if let Ok(procs) = Process::list() {
                for proc_obj in procs {
                    let Ok(pid) = proc_obj.pid() else {
                        continue;
                    };
                    if pid == self_pid {
                        continue;
                    }
                    if let Ok(cf_bid) = proc_obj.bundle_id() {
                        let bid = cf_bid.to_string();
                        if bundle_id_matches_target(&bid, target) {
                            included_nums.push(ns::Number::with_u32(proc_obj.0.0));
                        }
                    }
                }
            }
            if !included_nums.is_empty() {
                let included = ns::Array::from_slice_retained(&included_nums);
                let mut desc = if stereo {
                    TapDesc::with_stereo_mixdown_of_processes(&included)
                } else {
                    TapDesc::with_mono_mixdown_of_processes(&included)
                };
                desc.set_mute_behavior(TapMuteBehavior::Unmuted);
                desc.set_private(true);
                match desc.create_process_tap() {
                    Ok(tap) => return Ok((tap, TapScope::TargetedProcess)),
                    Err(status) => {
                        tracing::warn!(
                            target_bundle = %target,
                            ?status,
                            "Targeted CoreAudio Process Tap failed; falling back to global system tap"
                        );
                    }
                }
            } else {
                tracing::info!(
                    target_bundle = %target,
                    "No active CoreAudio process matched target bundle; falling back to global system tap"
                );
            }
        }
        let tap = create_self_excluding_system_tap(stereo)?;
        Ok((tap, TapScope::GlobalSystem))
    }

    struct TapIoContext {
        producer: PcmRingProducer,
        is_float: bool,
        bits_per_channel: u32,
    }

    /// Non-blocking, allocation-free CoreAudio `AudioDeviceIOProc` callback that reads
    /// tapped system audio buffers from the private `AggregateDevice` and downmixes into
    /// mono `f32` samples pushed directly into `PcmRingProducer` (right-channel source).
    extern "C" fn tap_io_proc(
        _device: Device,
        _now: &cat::AudioTimeStamp,
        input_data: &cat::AudioBufList<1>,
        _input_time: &cat::AudioTimeStamp,
        _output_data: &mut cat::AudioBufList<1>,
        _output_time: &cat::AudioTimeStamp,
        client_data: Option<&mut TapIoContext>,
    ) -> os::Status {
        let Some(ctx) = client_data else {
            return os::Status::NO_ERR;
        };
        let num_bufs = input_data.number_buffers as usize;
        if num_bufs == 0 {
            return os::Status::NO_ERR;
        }
        // SAFETY: CoreAudio passes a C variable-length `AudioBufferList` whose `mBuffers`
        // flexible array has `mNumberBuffers` contiguous `AudioBuffer` entries.
        let bufs = unsafe { std::slice::from_raw_parts(input_data.buffers.as_ptr(), num_bufs) };

        let mut mono_stack = [0.0_f32; 512];

        if num_bufs == 1 {
            let buf = &bufs[0];
            if buf.data.is_null() || buf.data_bytes_size == 0 {
                return os::Status::NO_ERR;
            }
            let ch = (buf.number_channels as usize).max(1);
            if ctx.is_float && ctx.bits_per_channel == 32 {
                let sample_count = (buf.data_bytes_size as usize) / std::mem::size_of::<f32>();
                if sample_count == 0 {
                    return os::Status::NO_ERR;
                }
                // SAFETY: `buf.data` is valid for `buf.data_bytes_size` bytes for the duration of IOProc.
                let samples =
                    unsafe { std::slice::from_raw_parts(buf.data as *const f32, sample_count) };
                if ch == 1 {
                    let _ = ctx.producer.push_f32(samples);
                } else {
                    let total_frames = sample_count / ch;
                    let inv = 1.0_f32 / ch as f32;
                    let mut frame_off = 0usize;
                    while frame_off < total_frames {
                        let batch = (total_frames - frame_off).min(mono_stack.len());
                        for (dst, f_idx) in mono_stack[..batch]
                            .iter_mut()
                            .zip(frame_off..frame_off + batch)
                        {
                            let base = f_idx * ch;
                            let mut sum = 0.0_f32;
                            for c in 0..ch {
                                sum += samples[base + c];
                            }
                            *dst = sum * inv;
                        }
                        let _ = ctx.producer.push_f32(&mono_stack[..batch]);
                        frame_off += batch;
                    }
                }
            } else if !ctx.is_float && ctx.bits_per_channel == 16 {
                let sample_count = (buf.data_bytes_size as usize) / std::mem::size_of::<i16>();
                if sample_count == 0 {
                    return os::Status::NO_ERR;
                }
                // SAFETY: `buf.data` is valid for `buf.data_bytes_size` bytes for the duration of IOProc.
                let samples =
                    unsafe { std::slice::from_raw_parts(buf.data as *const i16, sample_count) };
                let total_frames = sample_count / ch;
                let inv = 1.0_f32 / (ch as f32 * 32768.0_f32);
                let mut frame_off = 0usize;
                while frame_off < total_frames {
                    let batch = (total_frames - frame_off).min(mono_stack.len());
                    for (dst, f_idx) in mono_stack[..batch]
                        .iter_mut()
                        .zip(frame_off..frame_off + batch)
                    {
                        let base = f_idx * ch;
                        let mut sum = 0.0_f32;
                        for c in 0..ch {
                            sum += samples[base + c] as f32;
                        }
                        *dst = sum * inv;
                    }
                    let _ = ctx.producer.push_f32(&mono_stack[..batch]);
                    frame_off += batch;
                }
            }
        } else if ctx.is_float && ctx.bits_per_channel == 32 {
            // Non-interleaved (planar) float32 buffers: average across active channels frame-by-frame.
            let mut min_frames = usize::MAX;
            let mut active_bufs = 0usize;
            for b in bufs {
                if !b.data.is_null() && b.data_bytes_size >= 4 {
                    let frames = (b.data_bytes_size as usize) / std::mem::size_of::<f32>();
                    if frames > 0 {
                        min_frames = min_frames.min(frames);
                        active_bufs += 1;
                    }
                }
            }
            if active_bufs == 0 || min_frames == usize::MAX {
                return os::Status::NO_ERR;
            }
            let inv = 1.0_f32 / active_bufs as f32;
            let mut frame_off = 0usize;
            while frame_off < min_frames {
                let batch = (min_frames - frame_off).min(mono_stack.len());
                for slot in &mut mono_stack[..batch] {
                    *slot = 0.0;
                }
                for b in bufs {
                    if b.data.is_null() || b.data_bytes_size < 4 {
                        continue;
                    }
                    let frames = (b.data_bytes_size as usize) / std::mem::size_of::<f32>();
                    if frames < frame_off + batch {
                        continue;
                    }
                    // SAFETY: `b.data` is valid for at least `frames` f32 samples for this IOProc.
                    let plane = unsafe { std::slice::from_raw_parts(b.data as *const f32, frames) };
                    for (dst, &src) in mono_stack[..batch]
                        .iter_mut()
                        .zip(&plane[frame_off..frame_off + batch])
                    {
                        *dst += src;
                    }
                }
                for slot in &mut mono_stack[..batch] {
                    *slot *= inv;
                }
                let _ = ctx.producer.push_f32(&mono_stack[..batch]);
                frame_off += batch;
            }
        }

        os::Status::NO_ERR
    }

    /// Live macOS 14.2+ CoreAudio Process Tap capture stream backed by a private
    /// `AudioAggregateDevice` (`kAudioAggregateDeviceTapListKey` + `kAudioAggregateDeviceIsPrivateKey`)
    /// and a non-blocking `AudioDeviceIOProcID` streaming mono-downmixed system audio into a
    /// lock-free `PcmRingProducer`.
    pub struct MacosSystemTapStream {
        started: Option<StartedDevice<AggregateDevice>>,
        proc_id: Option<DeviceIoProcId>,
        ctx_ptr: *mut TapIoContext,
        _tap: TapGuard,
        pub sample_rate: u32,
        /// Samples pushed into `producer` are already mono-downmixed inside the RT callback (`1`).
        pub channels: u16,
        pub tap_scope: TapScope,
    }

    // SAFETY: `MacosSystemTapStream` owns its CoreAudio handles and `TapIoContext` allocation
    // exclusively; CoreAudio invokes `tap_io_proc` on its own HAL RT thread until `stop()` /
    // `Drop` synchronously calls `AudioDeviceStop` + `AudioDeviceDestroyIOProcID` before freeing `ctx_ptr`.
    unsafe impl Send for MacosSystemTapStream {}

    impl MacosSystemTapStream {
        pub fn start_ringbuf(producer: PcmRingProducer) -> AudioResult<Self> {
            Self::start_ringbuf_targeted(producer, None)
        }

        pub fn start_ringbuf_targeted(
            producer: PcmRingProducer,
            target_bundle_id: Option<&str>,
        ) -> AudioResult<Self> {
            let (tap, tap_scope) = create_targeted_or_global_system_tap(true, target_bundle_id)?;
            let tap_uid = tap.uid().map_err(|status| {
                AudioError::Capture(format!(
                    "failed reading CoreAudio tap UID (OSStatus {status:?})"
                ))
            })?;
            let tap_asbd = tap.asbd().ok();

            let sub_tap_dict = cf::DictionaryOf::with_keys_values(
                &[sub_tap_keys::uid(), sub_tap_keys::drift_compensation()],
                &[
                    tap_uid.as_type_ref(),
                    cf::Boolean::value_true().as_type_ref(),
                ],
            );
            let tap_list = cf::ArrayOf::from_slice(&[sub_tap_dict.as_ref()]);
            let agg_uid = cf::Uuid::new().to_cf_string();

            let agg_desc = cf::DictionaryOf::with_keys_values(
                &[
                    agg_keys::name(),
                    agg_keys::uid(),
                    agg_keys::is_private(),
                    agg_keys::is_stacked(),
                    agg_keys::tap_auto_start(),
                    agg_keys::tap_list(),
                ],
                &[
                    cf::str!(c"FDBase System Audio Tap").as_type_ref(),
                    agg_uid.as_type_ref(),
                    cf::Boolean::value_true().as_type_ref(),
                    cf::Boolean::value_false().as_type_ref(),
                    cf::Boolean::value_true().as_type_ref(),
                    tap_list.as_type_ref(),
                ],
            );

            let agg_device = AggregateDevice::with_desc(&agg_desc).map_err(|status| {
                AudioError::Capture(format!(
                    "AudioHardwareCreateAggregateDevice failed (OSStatus {status:?})"
                ))
            })?;

            let effective_asbd = agg_device.input_asbd().ok().or(tap_asbd);
            let sample_rate = effective_asbd
                .as_ref()
                .map(|a| a.sample_rate.round() as u32)
                .filter(|&sr| (8_000..=384_000).contains(&sr))
                .unwrap_or(48_000);
            let is_float = effective_asbd
                .as_ref()
                .map(|a| (a.format_flags.0 & cat::audio::FormatFlags::IS_FLOAT.0) != 0)
                .unwrap_or(true);
            let bits_per_channel = effective_asbd
                .as_ref()
                .map(|a| a.bits_per_channel)
                .filter(|&b| b == 16 || b == 32)
                .unwrap_or(32);

            let ctx_ptr = Box::into_raw(Box::new(TapIoContext {
                producer,
                is_float,
                bits_per_channel,
            }));

            // SAFETY: `ctx_ptr` stays alive until `AudioDeviceStop` and `AudioDeviceDestroyIOProcID`
            // complete inside `stop()` / `Drop` (or immediately on error below).
            let proc_id =
                match agg_device.create_io_proc_id(tap_io_proc, unsafe { ctx_ptr.as_mut() }) {
                    Ok(id) => id,
                    Err(status) => {
                        // SAFETY: IOProc registration failed, so CoreAudio holds no reference to `ctx_ptr`.
                        unsafe { drop(Box::from_raw(ctx_ptr)) };
                        return Err(AudioError::Capture(format!(
                            "AudioDeviceCreateIOProcID failed (OSStatus {status:?})"
                        )));
                    }
                };

            let raw_dev = Device(agg_device.0);
            let started = match device_start(agg_device, Some(proc_id)) {
                Ok(s) => s,
                Err(status) => {
                    // Clean up IOProc before freeing `ctx_ptr` (note `agg_device` was already dropped
                    // inside `device_start` on error, so best-effort destroy proc_id only if valid).
                    let _ = unsafe { AudioDeviceDestroyIOProcID(raw_dev, proc_id) };
                    unsafe { drop(Box::from_raw(ctx_ptr)) };
                    return Err(AudioError::Capture(format!(
                        "AudioDeviceStart failed for Process Tap aggregate device (OSStatus {status:?})"
                    )));
                }
            };

            Ok(Self {
                started: Some(started),
                proc_id: Some(proc_id),
                ctx_ptr,
                _tap: tap,
                sample_rate,
                channels: 1,
                tap_scope,
            })
        }

        pub fn stop(&mut self) {
            if let Some(started) = self.started.take() {
                let device_id = Device(started.as_ref().0);
                // Synchronously stop IO callbacks before destroying IOProcID and freeing `ctx_ptr`.
                let agg_device = match started.stop() {
                    Ok(dev) => Some(dev),
                    Err(err) => {
                        tracing::warn!(?err, "AudioDeviceStop returned error for Process Tap");
                        None
                    }
                };
                if let Some(proc_id) = self.proc_id.take() {
                    let _ = unsafe { AudioDeviceDestroyIOProcID(device_id, proc_id) };
                }
                if !self.ctx_ptr.is_null() {
                    let ptr = std::mem::replace(&mut self.ctx_ptr, std::ptr::null_mut());
                    // SAFETY: `AudioDeviceStop` + `AudioDeviceDestroyIOProcID` guarantee no further
                    // HAL callbacks will invoke `tap_io_proc` with `ptr`. Dropping closes `producer`.
                    unsafe { drop(Box::from_raw(ptr)) };
                }
                drop(agg_device);
            } else if !self.ctx_ptr.is_null() {
                let ptr = std::mem::replace(&mut self.ctx_ptr, std::ptr::null_mut());
                unsafe { drop(Box::from_raw(ptr)) };
            }
        }
    }

    impl Drop for MacosSystemTapStream {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

/// Windows WASAPI Loopback system audio capture via `wasapi`.
#[cfg(target_os = "windows")]
pub mod windows_wasapi_loopback {
    use crate::{AudioError, AudioResult};
    use tokio::sync::mpsc;

    pub struct WasapiLoopbackStream {
        stop_tx: Option<std::sync::mpsc::Sender<()>>,
        pub sample_rate: u32,
        pub channels: u16,
    }

    impl WasapiLoopbackStream {
        pub fn start_ringbuf(producer: crate::capture::PcmRingProducer) -> AudioResult<Self> {
            let (init_tx, init_rx) = std::sync::mpsc::channel::<AudioResult<(u32, u16)>>();
            let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

            std::thread::Builder::new()
                .name("fdbase-wasapi-loopback".to_string())
                .spawn(move || {
                    let res = (|| -> AudioResult<()> {
                        wasapi::initialize_mta().ok().map_err(|e| {
                            AudioError::Capture(format!("WASAPI COM init failed: {e:?}"))
                        })?;
                        let enumerator = wasapi::DeviceEnumerator::new().map_err(|e| {
                            AudioError::Device(format!("WASAPI enumerator failed: {e}"))
                        })?;
                        let device = enumerator
                            .get_default_device(&wasapi::Direction::Render)
                            .map_err(|e| {
                                AudioError::Device(format!("default render device failed: {e}"))
                            })?;
                        let mut audio_client = device.get_iaudioclient().map_err(|e| {
                            AudioError::Capture(format!("IAudioClient failed: {e}"))
                        })?;
                        let desired = wasapi::WaveFormat::new(
                            32,
                            32,
                            &wasapi::SampleType::Float,
                            48_000,
                            2,
                            None,
                        );
                        let (def_time, _) = audio_client.get_device_period().map_err(|e| {
                            AudioError::Capture(format!("device period failed: {e}"))
                        })?;
                        let mode = wasapi::StreamMode::EventsShared {
                            autoconvert: true,
                            buffer_duration_hns: def_time,
                        };
                        audio_client
                            .initialize_client(&desired, &wasapi::Direction::Capture, &mode)
                            .map_err(|e| {
                                AudioError::Capture(format!("WASAPI loopback init failed: {e}"))
                            })?;
                        let h_event = audio_client.set_get_eventhandle().map_err(|e| {
                            AudioError::Capture(format!("WASAPI event handle failed: {e}"))
                        })?;
                        let capture_client =
                            audio_client.get_audiocaptureclient().map_err(|e| {
                                AudioError::Capture(format!("WASAPI capture client failed: {e}"))
                            })?;
                        audio_client.start_stream().map_err(|e| {
                            AudioError::Capture(format!("WASAPI start_stream failed: {e}"))
                        })?;

                        let _ = init_tx.send(Ok((48_000, 2)));
                        let mut sample_queue = std::collections::VecDeque::with_capacity(8192);
                        let mut scratch_floats = Vec::with_capacity(2048);
                        loop {
                            if stop_rx.try_recv().is_ok() {
                                break;
                            }
                            if h_event.wait_for_event(100).is_ok() {
                                let _ = capture_client.read_from_device_to_deque(&mut sample_queue);
                                if sample_queue.len() >= 4 {
                                    let count = sample_queue.len() / 4;
                                    scratch_floats.clear();
                                    for _ in 0..count {
                                        let b = [
                                            sample_queue.pop_front().unwrap_or(0),
                                            sample_queue.pop_front().unwrap_or(0),
                                            sample_queue.pop_front().unwrap_or(0),
                                            sample_queue.pop_front().unwrap_or(0),
                                        ];
                                        scratch_floats.push(f32::from_le_bytes(b));
                                    }
                                    let _ = producer.push_f32(&scratch_floats);
                                }
                            }
                        }
                        let _ = audio_client.stop_stream();
                        producer.close();
                        Ok(())
                    })();
                    if let Err(err) = res {
                        let _ = init_tx.send(Err(err));
                    }
                })
                .map_err(|e| AudioError::Capture(format!("failed spawning WASAPI thread: {e}")))?;

            let (sample_rate, channels) = init_rx.recv().map_err(|_| {
                AudioError::Capture("WASAPI loopback thread exited unexpectedly".into())
            })??;
            Ok(Self {
                stop_tx: Some(stop_tx),
                sample_rate,
                channels,
            })
        }

        pub fn start(pcm_tx: mpsc::Sender<Vec<f32>>) -> AudioResult<Self> {
            let (init_tx, init_rx) = std::sync::mpsc::channel::<AudioResult<(u32, u16)>>();
            let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

            std::thread::Builder::new()
                .name("fdbase-wasapi-loopback".to_string())
                .spawn(move || {
                    let res = (|| -> AudioResult<()> {
                        wasapi::initialize_mta().ok().map_err(|e| {
                            AudioError::Capture(format!("WASAPI COM init failed: {e:?}"))
                        })?;
                        let enumerator = wasapi::DeviceEnumerator::new().map_err(|e| {
                            AudioError::Device(format!("WASAPI enumerator failed: {e}"))
                        })?;
                        let device = enumerator
                            .get_default_device(&wasapi::Direction::Render)
                            .map_err(|e| {
                                AudioError::Device(format!("default render device failed: {e}"))
                            })?;
                        let mut audio_client = device.get_iaudioclient().map_err(|e| {
                            AudioError::Capture(format!("IAudioClient failed: {e}"))
                        })?;
                        let desired = wasapi::WaveFormat::new(
                            32,
                            32,
                            &wasapi::SampleType::Float,
                            48_000,
                            2,
                            None,
                        );
                        let (def_time, _) = audio_client.get_device_period().map_err(|e| {
                            AudioError::Capture(format!("device period failed: {e}"))
                        })?;
                        let mode = wasapi::StreamMode::EventsShared {
                            autoconvert: true,
                            buffer_duration_hns: def_time,
                        };
                        audio_client
                            .initialize_client(&desired, &wasapi::Direction::Capture, &mode)
                            .map_err(|e| {
                                AudioError::Capture(format!("WASAPI loopback init failed: {e}"))
                            })?;
                        let h_event = audio_client.set_get_eventhandle().map_err(|e| {
                            AudioError::Capture(format!("WASAPI event handle failed: {e}"))
                        })?;
                        let capture_client =
                            audio_client.get_audiocaptureclient().map_err(|e| {
                                AudioError::Capture(format!("WASAPI capture client failed: {e}"))
                            })?;
                        audio_client.start_stream().map_err(|e| {
                            AudioError::Capture(format!("WASAPI start_stream failed: {e}"))
                        })?;

                        let _ = init_tx.send(Ok((48_000, 2)));
                        let mut sample_queue = std::collections::VecDeque::new();
                        loop {
                            if stop_rx.try_recv().is_ok() {
                                break;
                            }
                            if h_event.wait_for_event(100).is_ok() {
                                let _ = capture_client.read_from_device_to_deque(&mut sample_queue);
                                if sample_queue.len() >= 4 {
                                    let byte_len = (sample_queue.len() / 4) * 4;
                                    let mut floats = Vec::with_capacity(byte_len / 4);
                                    for _ in 0..(byte_len / 4) {
                                        let b = [
                                            sample_queue.pop_front().unwrap_or(0),
                                            sample_queue.pop_front().unwrap_or(0),
                                            sample_queue.pop_front().unwrap_or(0),
                                            sample_queue.pop_front().unwrap_or(0),
                                        ];
                                        floats.push(f32::from_le_bytes(b));
                                    }
                                    let _ = pcm_tx.try_send(floats);
                                }
                            }
                        }
                        let _ = audio_client.stop_stream();
                        Ok(())
                    })();
                    if let Err(err) = res {
                        let _ = init_tx.send(Err(err));
                    }
                })
                .map_err(|e| AudioError::Capture(format!("failed spawning WASAPI thread: {e}")))?;

            let (sample_rate, channels) = init_rx.recv().map_err(|_| {
                AudioError::Capture("WASAPI loopback thread exited unexpectedly".into())
            })??;
            Ok(Self {
                stop_tx: Some(stop_tx),
                sample_rate,
                channels,
            })
        }

        pub fn stop(&mut self) {
            if let Some(tx) = self.stop_tx.take() {
                let _ = tx.send(());
            }
        }
    }

    impl Drop for WasapiLoopbackStream {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pcm_ring_buffer_lock_free_push_pop_wraparound_and_conversions() {
        let (prod, cons) = PcmRingBuffer::split(1024);
        assert_eq!(prod.capacity(), 1024);

        // Push f32, i16, u16 samples across multiple wrap-arounds without allocation
        let f32_chunk: Vec<f32> = (0..600).map(|i| (i as f32) / 600.0).collect();
        assert_eq!(prod.push_f32(&f32_chunk), 600);

        let mut dst = Vec::with_capacity(512);
        assert_eq!(cons.pop_into(&mut dst, 400), 400);
        assert!((dst[0] - 0.0).abs() < 1e-6);
        assert!((dst[399] - (399.0 / 600.0)).abs() < 1e-6);

        // Push i16 causing wrap-around past capacity 1024 (200 remain + 700 = 900 <= 1024)
        let i16_chunk = vec![16384_i16; 700];
        assert_eq!(prod.push_i16(&i16_chunk), 700);
        assert_eq!(prod.dropped_samples(), 0);

        // Overflow drops cleanly without blocking
        let u16_chunk = vec![49152_u16; 300]; // only 124 slots free
        let pushed = prod.push_u16(&u16_chunk);
        assert_eq!(pushed, 124);
        assert_eq!(prod.dropped_samples(), 176);

        // Drain all remaining 1024 samples and verify async wait_and_pop exits on close
        let mut drained = Vec::new();
        assert_eq!(cons.pop_into(&mut drained, 2048), 1024);
        assert!((drained[200] - 0.5).abs() < 1e-4); // 16384 / 32768 = 0.5
        assert!((drained[900] - 0.5).abs() < 1e-4); // (49152 - 32768) / 32768 = 0.5

        let prod_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            prod.push_f32(&[0.25, -0.5]);
            prod.close();
        });

        assert!(cons.wait_and_pop(&mut dst, 64).await);
        assert_eq!(dst, vec![0.25, -0.5]);
        assert!(!cons.wait_and_pop(&mut dst, 64).await);
        prod_task.await.unwrap();
    }

    #[test]
    fn bundle_id_matcher_filters_single_process_tap_safely() {
        assert!(bundle_id_matches_target(
            "com.tencent.meeting",
            "com.tencent.meeting"
        ));
        assert!(bundle_id_matches_target(
            "COM.TENCENT.MEETING.helper",
            "com.tencent.meeting"
        ));
        assert!(!bundle_id_matches_target(
            "com.tencent.meetingevil",
            "com.tencent.meeting"
        ));
        assert!(!bundle_id_matches_target("", "com.tencent.meeting"));
        assert!(!bundle_id_matches_target("com.tencent.meeting", ""));
        assert_eq!(TapScope::TargetedProcess.as_str(), "targeted_process");
        assert_eq!(TapScope::GlobalSystem.as_str(), "global_system");
    }
}
