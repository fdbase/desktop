//! Cross-platform audio capture backends:
//! - Microphone input via `cpal` on macOS / Windows / Linux
//! - macOS 14.2+ CoreAudio Process Tap (`cidre`: `CATapDescription` / `AudioHardwareCreateProcessTap`)
//!   explicitly excluding own process PID to prevent acoustic feedback/echo
//! - Windows WASAPI Loopback (`wasapi` crate, compiled under `#[cfg(target_os = "windows")]`)

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{AudioError, AudioResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    Mic,
    SystemAndMic,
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
            let name = dev
                .name()
                .unwrap_or_else(|_| format!("Input Device {idx}"));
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
    pub fn start(
        device_name: Option<String>,
        pcm_tx: mpsc::Sender<Vec<f32>>,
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
                        .and_then(|mut it| it.find(|d| d.name().ok().as_deref() == Some(wanted.as_str())))
                        .or_else(|| host.default_input_device())
                } else {
                    host.default_input_device()
                };

                let Some(device) = device else {
                    let _ = init_tx.send(Err(AudioError::Device("no default audio input device found".into())));
                    return;
                };

                let config = match device.default_input_config() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = init_tx.send(Err(AudioError::Device(format!("default input config failed: {e}"))));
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

/// macOS 14.2+ CoreAudio Process Tap (`CATapDescription` + `AudioHardwareCreateProcessTap`)
/// via `cidre`, excluding our own process to prevent echo/feedback.
#[cfg(target_os = "macos")]
pub mod macos_process_tap {
    use cidre::core_audio::{Process, TapDesc, TapGuard, TapMuteBehavior};
    use cidre::ns;

    use crate::{AudioError, AudioResult};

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
        pub fn start(pcm_tx: mpsc::Sender<Vec<f32>>) -> AudioResult<Self> {
            let (init_tx, init_rx) = std::sync::mpsc::channel::<AudioResult<(u32, u16)>>();
            let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

            std::thread::Builder::new()
                .name("fdbase-wasapi-loopback".to_string())
                .spawn(move || {
                    let res = (|| -> AudioResult<()> {
                        wasapi::initialize_mta()
                            .ok()
                            .map_err(|e| AudioError::Capture(format!("WASAPI COM init failed: {e:?}")))?;
                        let enumerator = wasapi::DeviceEnumerator::new()
                            .map_err(|e| AudioError::Device(format!("WASAPI enumerator failed: {e}")))?;
                        let device = enumerator
                            .get_default_device(&wasapi::Direction::Render)
                            .map_err(|e| AudioError::Device(format!("default render device failed: {e}")))?;
                        let mut audio_client = device
                            .get_iaudioclient()
                            .map_err(|e| AudioError::Capture(format!("IAudioClient failed: {e}")))?;
                        let desired = wasapi::WaveFormat::new(
                            32,
                            32,
                            &wasapi::SampleType::Float,
                            48_000,
                            2,
                            None,
                        );
                        let (def_time, _) = audio_client
                            .get_device_period()
                            .map_err(|e| AudioError::Capture(format!("device period failed: {e}")))?;
                        let mode = wasapi::StreamMode::EventsShared {
                            autoconvert: true,
                            buffer_duration_hns: def_time,
                        };
                        audio_client
                            .initialize_client(&desired, &wasapi::Direction::Capture, &mode)
                            .map_err(|e| AudioError::Capture(format!("WASAPI loopback init failed: {e}")))?;
                        let h_event = audio_client
                            .set_get_eventhandle()
                            .map_err(|e| AudioError::Capture(format!("WASAPI event handle failed: {e}")))?;
                        let capture_client = audio_client
                            .get_audiocaptureclient()
                            .map_err(|e| AudioError::Capture(format!("WASAPI capture client failed: {e}")))?;
                        audio_client
                            .start_stream()
                            .map_err(|e| AudioError::Capture(format!("WASAPI start_stream failed: {e}")))?;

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

            let (sample_rate, channels) = init_rx
                .recv()
                .map_err(|_| AudioError::Capture("WASAPI loopback thread exited unexpectedly".into()))??;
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
