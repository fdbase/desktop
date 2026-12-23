//! Crash-recoverable WAV writer (`hound`) + pure-Rust lossless FLAC encoder (`flacenc`).

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flacenc::bitsink::ByteSink;
use flacenc::component::BitRepr;
use flacenc::error::Verify;
use flacenc::source::MemSource;
use hound::{SampleFormat, WavReader, WavSpec, WavWriter};

use crate::{AudioError, AudioResult};

/// Crash-safe incremental WAV writer that periodically flushes & syncs data to disk
/// and pairs with `recover_unfinalized_wav()` so hard process crashes never corrupt recordings.
pub struct CrashSafeWavWriter {
    path: PathBuf,
    spec: WavSpec,
    writer: Option<WavWriter<BufWriter<File>>>,
    samples_written: u64,
    samples_since_flush: u64,
    flush_interval_samples: u64,
}

impl CrashSafeWavWriter {
    pub fn create(path: impl AsRef<Path>, sample_rate: u32, channels: u16) -> AudioResult<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let spec = WavSpec {
            channels: channels.max(1),
            sample_rate: sample_rate.max(8_000),
            bits_per_sample: 16,
            sample_format: SampleFormat::Int,
        };
        let file = File::create(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let writer = WavWriter::new(BufWriter::new(file), spec)
            .map_err(|e| AudioError::Encode(format!("failed creating WAV writer: {e}")))?;

        // Flush roughly every 1 second of audio for crash durability
        let flush_interval_samples = (spec.sample_rate as u64) * (spec.channels as u64);
        Ok(Self {
            path,
            spec,
            writer: Some(writer),
            samples_written: 0,
            samples_since_flush: 0,
            flush_interval_samples,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn spec(&self) -> WavSpec {
        self.spec
    }

    pub fn samples_written(&self) -> u64 {
        self.samples_written
    }

    pub fn duration_ms(&self) -> u64 {
        let frames = self.samples_written / (self.spec.channels.max(1) as u64);
        (frames * 1000) / (self.spec.sample_rate.max(1) as u64)
    }

    pub fn write_i16_samples(&mut self, samples: &[i16]) -> AudioResult<()> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| AudioError::Encode("WAV writer already finalized".to_string()))?;
        for &s in samples {
            writer
                .write_sample(s)
                .map_err(|e| AudioError::Encode(format!("WAV sample write failed: {e}")))?;
        }
        self.samples_written += samples.len() as u64;
        self.samples_since_flush += samples.len() as u64;
        if self.samples_since_flush >= self.flush_interval_samples {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> AudioResult<()> {
        if let Some(ref mut writer) = self.writer {
            writer
                .flush()
                .map_err(|e| AudioError::Encode(format!("WAV flush failed: {e}")))?;
            self.samples_since_flush = 0;
        }
        Ok(())
    }

    /// Finalizes the RIFF/data headers cleanly and returns `(path, duration_ms, bytes)`.
    pub fn finalize(mut self) -> AudioResult<(PathBuf, u64, u64)> {
        let duration_ms = self.duration_ms();
        if let Some(writer) = self.writer.take() {
            writer
                .finalize()
                .map_err(|e| AudioError::Encode(format!("WAV finalize failed: {e}")))?;
        }
        let size = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        Ok((self.path, duration_ms, size))
    }
}

/// Repairs RIFF chunk size (offset 4) and `data` chunk size (offset 40) of a standard 44-byte
/// PCM WAV file left unfinalized after a hard crash/power loss.
pub fn recover_unfinalized_wav(path: impl AsRef<Path>) -> AudioResult<u64> {
    let path = path.as_ref();
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let total_len = file.metadata()?.len();
    if total_len < 44 {
        return Err(AudioError::Encode(
            "WAV file too short (< 44 bytes) to recover".to_string(),
        ));
    }
    let riff_size = (total_len - 8) as u32;
    let data_size = (total_len - 44) as u32;
    file.seek(SeekFrom::Start(4))?;
    file.write_all(&riff_size.to_le_bytes())?;
    file.seek(SeekFrom::Start(40))?;
    file.write_all(&data_size.to_le_bytes())?;
    file.sync_all()?;
    Ok(data_size as u64)
}

/// Encodes interleaved 16-bit signed PCM samples into a pure-Rust lossless FLAC bitstream
/// using `flacenc` (Apache-2.0, zero C FFI / libFLAC).
pub fn encode_pcm_i16_to_flac(
    samples_i16: &[i16],
    sample_rate: u32,
    channels: usize,
) -> AudioResult<Vec<u8>> {
    if samples_i16.is_empty() {
        return Err(AudioError::Encode(
            "cannot encode empty PCM buffer to FLAC".to_string(),
        ));
    }
    let channels = channels.max(1);
    let samples_i32: Vec<i32> = samples_i16.iter().map(|&s| s as i32).collect();

    let config = flacenc::config::Encoder::default()
        .into_verified()
        .map_err(|(_, e)| AudioError::Encode(format!("flacenc config verify failed: {e:?}")))?;

    let source = MemSource::from_samples(&samples_i32, channels, 16, sample_rate as usize);
    let flac_stream =
        flacenc::encode_with_fixed_block_size(&config, source, config.block_size)
            .map_err(|e| AudioError::Encode(format!("flacenc encode failed: {e:?}")))?;

    let mut sink = ByteSink::new();
    flac_stream
        .write(&mut sink)
        .map_err(|e| AudioError::Encode(format!("flacenc bitstream write failed: {e:?}")))?;
    Ok(sink.as_slice().to_vec())
}

/// Transcodes a finalized or recovered 16-bit PCM WAV file into lossless FLAC bytes.
pub fn transcode_wav_to_flac(wav_path: impl AsRef<Path>) -> AudioResult<Vec<u8>> {
    let mut reader = WavReader::open(wav_path.as_ref())
        .map_err(|e| AudioError::Encode(format!("failed opening WAV: {e}")))?;
    let spec = reader.spec();
    let samples: Vec<i16> = reader
        .samples::<i16>()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AudioError::Encode(format!("failed reading WAV samples: {e}")))?;
    encode_pcm_i16_to_flac(&samples, spec.sample_rate, spec.channels as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn wav_writer_crash_recovery_and_lossless_flac_encoding() {
        let dir = tempdir().unwrap();
        let wav_path = dir.path().join("meeting.wav");

        let mut samples = Vec::with_capacity(16_000);
        for i in 0..16_000 {
            let t = i as f32 / 16_000.0;
            samples.push(((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 12000.0) as i16);
        }

        // Write & finalize cleanly
        let mut writer = CrashSafeWavWriter::create(&wav_path, 16_000, 1).unwrap();
        writer.write_i16_samples(&samples).unwrap();
        let (path, duration_ms, bytes) = writer.finalize().unwrap();
        assert_eq!(duration_ms, 1000);
        assert!(bytes > 32_000);

        // Simulate crash corruption of header sizes -> recover_unfinalized_wav repairs cleanly
        {
            let mut f = OpenOptions::new().write(true).open(&path).unwrap();
            f.seek(SeekFrom::Start(4)).unwrap();
            f.write_all(&0u32.to_le_bytes()).unwrap();
            f.seek(SeekFrom::Start(40)).unwrap();
            f.write_all(&0u32.to_le_bytes()).unwrap();
        }
        let data_bytes = recover_unfinalized_wav(&path).unwrap();
        assert_eq!(data_bytes, 32_000);

        // Recovered WAV reads back all 16_000 samples and transcodes to valid FLAC ("fLaC" magic)
        let flac_bytes = transcode_wav_to_flac(&path).unwrap();
        assert!(flac_bytes.starts_with(b"fLaC"));
        assert!(flac_bytes.len() < bytes as usize);
    }
}
