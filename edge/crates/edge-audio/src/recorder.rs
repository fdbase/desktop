//! Crash-recoverable WAV writer (`hound`) + pure-Rust lossless FLAC encoder (`flacenc`).

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flacenc::bitsink::ByteSink;
use flacenc::component::{BitRepr, Stream, StreamInfo};
use flacenc::error::Verify;
use flacenc::source::{Context, Fill, FrameBuf};
use hound::{SampleFormat, WavReader, WavSpec, WavWriter};
use serde::{Deserialize, Serialize};

use crate::capture::ChannelLayout;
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

fn create_private_file(path: &Path) -> AudioResult<File> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(AudioError::Encode(format!(
            "refusing to write audio file through symlink '{}'",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

impl CrashSafeWavWriter {
    pub fn create(path: impl AsRef<Path>, sample_rate: u32, channels: u16) -> AudioResult<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            crate::spool::ensure_private_dir(parent)?;
        }
        let spec = WavSpec {
            channels: channels.max(1),
            sample_rate: sample_rate.max(8_000),
            bits_per_sample: 16,
            sample_format: SampleFormat::Int,
        };
        let file = create_private_file(&path)?;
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
        if let Ok(f) = File::open(&self.path) {
            let _ = f.sync_data();
        }
        let size = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        Ok((self.path, duration_ms, size))
    }
}

/// Parses RIFF chunks starting at offset 12 to locate the real `data` chunk header and repairs
/// both the top-level `RIFF` chunk size (offset 4) and the `data` chunk size (even when extra
/// metadata chunks like `JUNK`, `LIST`, `fact`, or `bext` precede `data`).
pub fn recover_unfinalized_wav(path: impl AsRef<Path>) -> AudioResult<u64> {
    let path = path.as_ref();
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let total_len = file.metadata()?.len();
    if total_len < 44 {
        return Err(AudioError::Encode(
            "WAV file too short (< 44 bytes) to recover".to_string(),
        ));
    }
    if total_len - 8 > u32::MAX as u64 {
        return Err(AudioError::Encode(
            "WAV file exceeds 4 GiB RIFF size limit".to_string(),
        ));
    }
    let mut magic = [0u8; 12];
    file.read_exact(&mut magic)?;
    if &magic[0..4] != b"RIFF" || &magic[8..12] != b"WAVE" {
        return Err(AudioError::Encode(
            "file is not a valid RIFF/WAVE header".to_string(),
        ));
    }

    // Walk RIFF sub-chunks starting at offset 12 to find the actual `data` chunk.
    let mut pos: u64 = 12;
    let mut data_chunk_offset: Option<u64> = None;
    let mut hdr = [0u8; 8];
    while pos.saturating_add(8) <= total_len {
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut hdr)?;
        let chunk_id = &hdr[0..4];
        let chunk_size = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
        if chunk_id == b"data" {
            data_chunk_offset = Some(pos);
            break;
        }
        // RIFF chunks are word-aligned (odd sizes include 1 padding byte).
        let padded_size = chunk_size + (chunk_size & 1);
        let next_pos = pos.saturating_add(8).saturating_add(padded_size);
        if next_pos <= pos || next_pos > total_len {
            break;
        }
        pos = next_pos;
    }

    let data_offset = data_chunk_offset.ok_or_else(|| {
        AudioError::Encode("RIFF/WAVE file is missing a 'data' chunk".to_string())
    })?;
    let data_payload_start = data_offset.saturating_add(8);
    if data_payload_start > total_len {
        return Err(AudioError::Encode(
            "WAV 'data' chunk header is truncated".to_string(),
        ));
    }

    let riff_size = (total_len - 8) as u32;
    let data_size = (total_len - data_payload_start) as u32;
    file.seek(SeekFrom::Start(4))?;
    file.write_all(&riff_size.to_le_bytes())?;
    file.seek(SeekFrom::Start(data_offset + 4))?;
    file.write_all(&data_size.to_le_bytes())?;
    file.sync_all()?;
    Ok(data_size as u64)
}

/// Streaming block-by-block FLAC encoder that reads one block (`config.block_size` frames)
/// at a time, encodes each frame independently, writes it straight to `writer`, and backfills
/// the 42-byte `fLaC` + `STREAMINFO` header (with exact MD5 & total_samples) at offset 0.
///
/// Peak memory is `O(block_size)` (~100–256 KiB) regardless of recording duration (even 2h+).
fn encode_interleaved_i16_iter_to_flac_writer<I, W>(
    mut samples_iter: I,
    sample_rate: u32,
    channels: usize,
    mut writer: W,
) -> AudioResult<u64>
where
    I: Iterator<Item = AudioResult<i16>>,
    W: Write + Seek,
{
    if sample_rate == 0 {
        return Err(AudioError::Encode(
            "FLAC sample_rate must be non-zero".to_string(),
        ));
    }
    if channels == 0 || channels > 8 {
        return Err(AudioError::Encode(format!(
            "FLAC channels must be in 1..=8, got {channels}"
        )));
    }
    let config = flacenc::config::Encoder::default()
        .into_verified()
        .map_err(|(_, e)| AudioError::Encode(format!("flacenc config verify failed: {e:?}")))?;
    let block_size = config.block_size;

    let mut stream_info = StreamInfo::new(sample_rate as usize, channels, 16)
        .map_err(|e| AudioError::Encode(format!("flacenc StreamInfo init failed: {e:?}")))?;
    stream_info
        .set_block_sizes(block_size, block_size)
        .map_err(|e| AudioError::Encode(format!("flacenc block size failed: {e:?}")))?;

    // Write fixed-size placeholder header (`fLaC` + STREAMINFO = 42 bytes) at offset 0.
    let mut header_sink = ByteSink::new();
    Stream::with_stream_info(stream_info.clone())
        .write(&mut header_sink)
        .map_err(|e| AudioError::Encode(format!("flacenc header write failed: {e:?}")))?;
    let header_len = header_sink.as_slice().len();
    writer.write_all(header_sink.as_slice())?;
    let mut total_bytes_written = header_len as u64;

    let mut framebuf_and_ctx = (
        FrameBuf::with_size(channels, block_size)
            .map_err(|e| AudioError::Encode(format!("flacenc FrameBuf init failed: {e:?}")))?,
        Context::new(16, channels),
    );
    let max_block_samples = block_size * channels;
    let mut block_i32: Vec<i32> = Vec::with_capacity(max_block_samples);
    let mut frame_sink = ByteSink::new();

    loop {
        block_i32.clear();
        for _ in 0..max_block_samples {
            match samples_iter.next() {
                Some(Ok(sample)) => block_i32.push(sample as i32),
                Some(Err(e)) => return Err(e),
                None => break,
            }
        }
        // Align to whole inter-channel frames.
        let usable = (block_i32.len() / channels) * channels;
        if usable == 0 {
            break;
        }
        block_i32.truncate(usable);

        framebuf_and_ctx
            .fill_interleaved(&block_i32)
            .map_err(|e| AudioError::Encode(format!("flacenc fill_interleaved failed: {e:?}")))?;
        let frame_number = framebuf_and_ctx
            .1
            .current_frame_number()
            .ok_or_else(|| AudioError::Encode("flacenc missing frame number".to_string()))?;
        let frame = flacenc::encode_fixed_size_frame(
            &config,
            &framebuf_and_ctx.0,
            frame_number,
            &stream_info,
        )
        .map_err(|e| AudioError::Encode(format!("flacenc frame encode failed: {e:?}")))?;

        stream_info.update_frame_info(&frame);
        frame_sink.clear();
        frame
            .write(&mut frame_sink)
            .map_err(|e| AudioError::Encode(format!("flacenc frame write failed: {e:?}")))?;
        let encoded_slice = frame_sink.as_slice();
        writer.write_all(encoded_slice)?;
        total_bytes_written += encoded_slice.len() as u64;
    }

    let (_, context) = framebuf_and_ctx;
    if context.total_samples() == 0 {
        return Err(AudioError::Encode(
            "cannot encode empty PCM buffer to FLAC".to_string(),
        ));
    }

    // Backfill finalized STREAMINFO (exact MD5 digest, total_samples, min/max frame sizes).
    stream_info.set_md5_digest(&context.md5_digest());
    stream_info.set_total_samples(context.total_samples());
    let mut final_header_sink = ByteSink::new();
    Stream::with_stream_info(stream_info)
        .write(&mut final_header_sink)
        .map_err(|e| AudioError::Encode(format!("flacenc final header write failed: {e:?}")))?;
    debug_assert_eq!(final_header_sink.as_slice().len(), header_len);

    writer.flush()?;
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(final_header_sink.as_slice())?;
    writer.flush()?;
    Ok(total_bytes_written)
}

/// Encodes interleaved 16-bit signed PCM samples into a pure-Rust lossless FLAC bitstream
/// using `flacenc` (Apache-2.0, zero C FFI / libFLAC) in streaming block chunks.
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
    let mut cursor = Cursor::new(Vec::new());
    encode_interleaved_i16_iter_to_flac_writer(
        samples_i16.iter().copied().map(Ok),
        sample_rate,
        channels,
        &mut cursor,
    )?;
    Ok(cursor.into_inner())
}

/// Streams a finalized or recovered 16-bit PCM WAV file directly into a FLAC file on disk
/// with O(block_size) (< 1 MiB) peak memory, eliminating full-file PCM/FLAC heap copies.
pub fn transcode_wav_to_flac_file(
    wav_path: impl AsRef<Path>,
    flac_path: impl AsRef<Path>,
) -> AudioResult<u64> {
    let mut reader = WavReader::open(wav_path.as_ref())
        .map_err(|e| AudioError::Encode(format!("failed opening WAV: {e}")))?;
    let spec = reader.spec();
    let flac_path = flac_path.as_ref();
    if let Some(parent) = flac_path.parent() {
        crate::spool::ensure_private_dir(parent)?;
    }
    let out_file = create_private_file(flac_path)?;
    let writer = BufWriter::with_capacity(64 * 1024, out_file);
    let iter = reader
        .samples::<i16>()
        .map(|r| r.map_err(|e| AudioError::Encode(format!("failed reading WAV samples: {e}"))));
    encode_interleaved_i16_iter_to_flac_writer(
        iter,
        spec.sample_rate,
        spec.channels as usize,
        writer,
    )
}

/// Transcodes a finalized or recovered 16-bit PCM WAV file into lossless FLAC bytes
/// via streaming block-by-block reads (never buffers full PCM `Vec<i16>` + `Vec<i32>`).
pub fn transcode_wav_to_flac(wav_path: impl AsRef<Path>) -> AudioResult<Vec<u8>> {
    let mut reader = WavReader::open(wav_path.as_ref())
        .map_err(|e| AudioError::Encode(format!("failed opening WAV: {e}")))?;
    let spec = reader.spec();
    let mut cursor = Cursor::new(Vec::new());
    let iter = reader
        .samples::<i16>()
        .map(|r| r.map_err(|e| AudioError::Encode(format!("failed reading WAV samples: {e}"))));
    encode_interleaved_i16_iter_to_flac_writer(
        iter,
        spec.sample_rate,
        spec.channels as usize,
        &mut cursor,
    )?;
    Ok(cursor.into_inner())
}

pub const DEFAULT_STREAMING_CHUNK_TARGET_MS: u64 = 30_000;
pub const DEFAULT_STREAMING_CHUNK_MAX_MS: u64 = 60_000;

/// Relative speech activity interval inside an audio segment chunk (milliseconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VadSpan {
    pub start_ms: u64,
    pub end_ms: u64,
}

/// Metadata for an atomically finalized streaming audio segment ready for resumable upload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioSegmentChunk {
    pub segment_seq: u32,
    pub path: PathBuf,
    pub mime_type: String,
    pub channel_layout: ChannelLayout,
    pub sample_rate: u32,
    pub channels: u16,
    pub start_ms: u64,
    pub end_ms: u64,
    pub duration_ms: u64,
    pub size_bytes: u64,
    pub vad_spans: Vec<VadSpan>,
}

/// Pure-Rust streaming audio chunker that slices 16 kHz mono or dual-track L/R PCM streams
/// into crash-safe, atomically finalized lossless FLAC segments (`audio/flac`, MIT/Apache-2.0,
/// zero native codec library dependencies) sized to fit cleanly under 5 MiB upload parts.
///
/// Prefers cutting at VAD silence boundaries once `target_duration_ms` is reached, and forces
/// a cut at `max_duration_ms` or `max_pcm_bytes` so upload latency stays bounded.
pub struct StreamingAudioChunker {
    output_dir: PathBuf,
    session_id: String,
    sample_rate: u32,
    channel_layout: ChannelLayout,
    target_duration_ms: u64,
    max_duration_ms: u64,
    max_pcm_samples: usize,
    next_seq: u32,
    timeline_frames: u64,
    chunk_start_ms: u64,
    chunk_pcm: Vec<i16>,
    vad_spans: Vec<VadSpan>,
    open_speech_start_ms: Option<u64>,
    finalized: Vec<AudioSegmentChunk>,
}

impl StreamingAudioChunker {
    pub fn new(
        output_dir: impl AsRef<Path>,
        session_id: impl Into<String>,
        sample_rate: u32,
        channel_layout: ChannelLayout,
        target_duration_ms: u64,
        max_duration_ms: u64,
    ) -> AudioResult<Self> {
        let output_dir = output_dir.as_ref().to_path_buf();
        crate::spool::ensure_private_dir(&output_dir)?;
        let sr = sample_rate.max(8_000);
        let target = target_duration_ms.max(200);
        let max_dur = max_duration_ms.max(target);
        // Cap raw PCM buffer so each FLAC segment stays comfortably below 4.5 MiB (< 5 MiB part).
        let max_pcm_samples = (4 * 1024 * 1024) / std::mem::size_of::<i16>();
        Ok(Self {
            output_dir,
            session_id: session_id.into(),
            sample_rate: sr,
            channel_layout,
            target_duration_ms: target,
            max_duration_ms: max_dur,
            max_pcm_samples,
            next_seq: 0,
            timeline_frames: 0,
            chunk_start_ms: 0,
            chunk_pcm: Vec::with_capacity(sr as usize * channel_layout.channels() as usize),
            vad_spans: Vec::new(),
            open_speech_start_ms: None,
            finalized: Vec::new(),
        })
    }

    pub fn channel_layout(&self) -> ChannelLayout {
        self.channel_layout
    }

    fn current_chunk_duration_ms(&self) -> u64 {
        let ch = self.channel_layout.channels() as u64;
        let frames = (self.chunk_pcm.len() as u64) / ch.max(1);
        (frames * 1000) / (self.sample_rate as u64)
    }

    /// Pushes interleaved 16-bit PCM frames and the corresponding VAD decision.
    /// Returns `Some(chunk)` whenever a segment boundary triggers an atomic flush.
    pub fn push_interleaved_i16(
        &mut self,
        interleaved_i16: &[i16],
        speech_detected: bool,
    ) -> AudioResult<Option<AudioSegmentChunk>> {
        let ch = self.channel_layout.channels() as usize;
        let usable = (interleaved_i16.len() / ch) * ch;
        if usable == 0 {
            return Ok(None);
        }

        let rel_start_ms = self.current_chunk_duration_ms();
        self.chunk_pcm.extend_from_slice(&interleaved_i16[..usable]);
        let added_frames = (usable / ch) as u64;
        self.timeline_frames = self.timeline_frames.saturating_add(added_frames);
        let rel_end_ms = self.current_chunk_duration_ms();

        if speech_detected {
            if self.open_speech_start_ms.is_none() {
                self.open_speech_start_ms = Some(rel_start_ms);
            }
        } else if let Some(s) = self.open_speech_start_ms.take()
            && rel_end_ms > s
        {
            self.vad_spans.push(VadSpan {
                start_ms: s,
                end_ms: rel_end_ms,
            });
        }

        let should_cut = self.chunk_pcm.len() >= self.max_pcm_samples
            || rel_end_ms >= self.max_duration_ms
            || (!speech_detected && rel_end_ms >= self.target_duration_ms);
        if should_cut {
            let chunk = self.flush_chunk()?;
            return Ok(Some(chunk));
        }
        Ok(None)
    }

    fn flush_chunk(&mut self) -> AudioResult<AudioSegmentChunk> {
        let dur_ms = self.current_chunk_duration_ms();
        if let Some(s) = self.open_speech_start_ms.take()
            && dur_ms > s
        {
            self.vad_spans.push(VadSpan {
                start_ms: s,
                end_ms: dur_ms,
            });
        }

        let seq = self.next_seq;
        let final_path = self
            .output_dir
            .join(format!("{}-seg-{seq:05}.flac", self.session_id));
        let part_path = self
            .output_dir
            .join(format!("{}-seg-{seq:05}.flac.part", self.session_id));

        let channels = self.channel_layout.channels() as usize;
        let part_file = create_private_file(&part_path)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, part_file);
        let encode_res = encode_interleaved_i16_iter_to_flac_writer(
            self.chunk_pcm.iter().copied().map(Ok),
            self.sample_rate,
            channels,
            &mut writer,
        );
        let size_bytes = match encode_res {
            Ok(bytes) => {
                if let Ok(inner) = writer.into_inner() {
                    let _ = inner.sync_all();
                }
                std::fs::rename(&part_path, &final_path)?;
                bytes
            }
            Err(err) => {
                let _ = std::fs::remove_file(&part_path);
                return Err(err);
            }
        };

        let start_ms = self.chunk_start_ms;
        let end_ms = start_ms.saturating_add(dur_ms);
        let chunk = AudioSegmentChunk {
            segment_seq: seq,
            path: final_path,
            mime_type: "audio/flac".to_string(),
            channel_layout: self.channel_layout,
            sample_rate: self.sample_rate,
            channels: self.channel_layout.channels(),
            start_ms,
            end_ms,
            duration_ms: dur_ms,
            size_bytes,
            vad_spans: std::mem::take(&mut self.vad_spans),
        };
        self.next_seq = self.next_seq.saturating_add(1);
        self.chunk_start_ms = end_ms;
        self.chunk_pcm.clear();
        self.finalized.push(chunk.clone());
        Ok(chunk)
    }

    /// Flushes any trailing buffered PCM into a final segment and returns all produced segments.
    pub fn finish(mut self) -> AudioResult<Vec<AudioSegmentChunk>> {
        if !self.chunk_pcm.is_empty() {
            let _ = self.flush_chunk()?;
        }
        Ok(self.finalized)
    }
}

/// Streams an existing 16-bit PCM WAV file in bounded blocks through `StreamingAudioChunker`
/// (O(block) RAM — never reads the whole file into memory) to produce `< 5 MiB` FLAC segments
/// suitable for resumable segmented upload without hitting single-request size caps.
pub fn chunk_wav_file_streaming(
    wav_path: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    session_id: impl Into<String>,
    target_duration_ms: u64,
    max_duration_ms: u64,
) -> AudioResult<Vec<AudioSegmentChunk>> {
    let mut reader = WavReader::open(wav_path.as_ref())
        .map_err(|e| AudioError::Encode(format!("failed opening WAV for chunking: {e}")))?;
    let spec = reader.spec();
    if spec.sample_format != SampleFormat::Int || spec.bits_per_sample != 16 {
        return Err(AudioError::Encode(format!(
            "unsupported WAV format for streaming chunking: {:?} {}-bit",
            spec.sample_format, spec.bits_per_sample
        )));
    }
    let layout = match spec.channels {
        1 => ChannelLayout::Mono,
        2 => ChannelLayout::DualTrackLr,
        other => {
            return Err(AudioError::Encode(format!(
                "unsupported WAV channel count for streaming chunking: {other}"
            )));
        }
    };
    let mut chunker = StreamingAudioChunker::new(
        output_dir,
        session_id,
        spec.sample_rate,
        layout,
        target_duration_ms,
        max_duration_ms,
    )?;

    // Stream ~100ms per block (~1600 frames at 16 kHz) to keep peak heap tiny and detect silence cuts.
    let block_frames = ((spec.sample_rate as usize) / 10).max(320);
    let block_samples = block_frames * (spec.channels as usize);
    let mut buf = Vec::with_capacity(block_samples);
    let mut samples_iter = reader.samples::<i16>();

    loop {
        buf.clear();
        for _ in 0..block_samples {
            match samples_iter.next() {
                Some(Ok(s)) => buf.push(s),
                Some(Err(e)) => {
                    return Err(AudioError::Encode(format!(
                        "failed reading WAV sample during streaming chunking: {e}"
                    )));
                }
                None => break,
            }
        }
        if buf.is_empty() {
            break;
        }
        // Simple RMS energy heuristic (~-42 dBFS threshold) to prefer cutting at silence gaps.
        let sum_sq: f64 = buf
            .iter()
            .map(|&s| {
                let f = (s as f64) / 32768.0;
                f * f
            })
            .sum();
        let rms = (sum_sq / (buf.len() as f64)).sqrt();
        let speech_detected = rms >= 0.008;
        let _ = chunker.push_interleaved_i16(&buf, speech_detected)?;
    }

    chunker.finish()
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

    #[tokio::test]
    async fn streaming_flac_matches_reference_encoder_and_handles_long_audio_in_spawn_blocking() {
        let dir = tempdir().unwrap();

        // 1. Verify streaming block-by-block encoder matches flacenc::encode_with_fixed_block_size byte-for-byte
        let mut ref_i16 = Vec::with_capacity(20_000);
        for i in 0..20_000 {
            let t = i as f32 / 16_000.0;
            ref_i16.push(((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 14000.0) as i16);
        }
        let ref_i32: Vec<i32> = ref_i16.iter().map(|&s| s as i32).collect();
        let cfg = flacenc::config::Encoder::default().into_verified().unwrap();
        let ref_stream = flacenc::encode_with_fixed_block_size(
            &cfg,
            flacenc::source::MemSource::from_samples(&ref_i32, 1, 16, 16_000),
            cfg.block_size,
        )
        .unwrap();
        let mut ref_sink = ByteSink::new();
        ref_stream.write(&mut ref_sink).unwrap();

        let streamed = encode_pcm_i16_to_flac(&ref_i16, 16_000, 1).unwrap();
        assert_eq!(
            streamed,
            ref_sink.as_slice(),
            "streaming FLAC bitstream must match reference flacenc output byte-for-byte"
        );

        // 2. Stream a 3-minute (2,880,000 samples = ~5.76 MB WAV) file directly to disk via spawn_blocking
        let wav_path = dir.path().join("long-meeting.wav");
        let flac_path = dir.path().join("long-meeting.flac");
        let total_samples: u64 = 16_000 * 180; // 3 minutes @ 16 kHz mono
        {
            let mut writer = CrashSafeWavWriter::create(&wav_path, 16_000, 1).unwrap();
            let mut chunk = Vec::with_capacity(16_000);
            for sec in 0..180u32 {
                chunk.clear();
                let freq = 220.0 + ((sec % 8) as f32) * 55.0;
                for i in 0..16_000u32 {
                    let t = i as f32 / 16_000.0;
                    chunk.push(((2.0 * std::f32::consts::PI * freq * t).sin() * 10000.0) as i16);
                }
                writer.write_i16_samples(&chunk).unwrap();
            }
            let (_, dur_ms, wav_size) = writer.finalize().unwrap();
            assert_eq!(dur_ms, 180_000);
            assert!(wav_size > 5_700_000);
        }

        let wav_clone = wav_path.clone();
        let flac_clone = flac_path.clone();
        let flac_size = tokio::task::spawn_blocking(move || {
            transcode_wav_to_flac_file(&wav_clone, &flac_clone)
        })
        .await
        .unwrap()
        .unwrap();

        let disk_size = std::fs::metadata(&flac_path).unwrap().len();
        assert_eq!(flac_size, disk_size);
        let wav_size = std::fs::metadata(&wav_path).unwrap().len();
        assert!(
            flac_size < wav_size,
            "FLAC ({flac_size}) should be smaller than PCM WAV ({wav_size})"
        );

        // Verify fLaC header + STREAMINFO total_samples (36-bit big-endian at bytes 21..26) + non-zero MD5
        let mut header = [0u8; 42];
        use std::io::Read;
        File::open(&flac_path)
            .unwrap()
            .read_exact(&mut header)
            .unwrap();
        assert_eq!(&header[0..4], b"fLaC");
        assert_eq!(header[4] & 0x7f, 0); // STREAMINFO metadata block type = 0
        let decoded_total_samples: u64 = (((header[21] & 0x0f) as u64) << 32)
            | ((header[22] as u64) << 24)
            | ((header[23] as u64) << 16)
            | ((header[24] as u64) << 8)
            | (header[25] as u64);
        assert_eq!(decoded_total_samples, total_samples);
        assert!(
            header[26..42].iter().any(|&b| b != 0),
            "STREAMINFO MD5 digest must be populated"
        );
    }

    #[test]
    fn chunk_wav_file_streaming_produces_bounded_flac_segments_with_monotonic_timestamps() {
        let dir = tempdir().unwrap();
        let wav_path = dir.path().join("meeting-stream.wav");
        let mut writer = CrashSafeWavWriter::create(&wav_path, 16_000, 2).unwrap();
        let mut speech_block = Vec::with_capacity(16_000 * 2);
        for i in 0..16_000 {
            let s = (((i as f32) * 0.06).sin() * 10_000.0) as i16;
            speech_block.push(s);
            speech_block.push(s / 2);
        }
        let silence_block = vec![0i16; 8_000 * 2]; // 500ms silence
        writer.write_i16_samples(&speech_block).unwrap();
        writer.write_i16_samples(&silence_block).unwrap();
        writer.write_i16_samples(&speech_block).unwrap();
        let _ = writer.finalize().unwrap();

        let segs = chunk_wav_file_streaming(
            &wav_path,
            dir.path().join("chunks"),
            "rec-stream-test",
            800,
            1_600,
        )
        .unwrap();
        assert!(segs.len() >= 2, "expected >=2 segments, got {}", segs.len());
        let mut prev_end = 0u64;
        for (idx, seg) in segs.iter().enumerate() {
            assert_eq!(seg.segment_seq, idx as u32);
            assert_eq!(seg.mime_type, "audio/flac");
            assert_eq!(seg.channel_layout, ChannelLayout::DualTrackLr);
            assert_eq!(seg.start_ms, prev_end);
            assert!(seg.end_ms > seg.start_ms);
            assert!(std::fs::read(&seg.path).unwrap().starts_with(b"fLaC"));
            prev_end = seg.end_ms;
        }
        assert_eq!(prev_end, 2_500);
    }
}
