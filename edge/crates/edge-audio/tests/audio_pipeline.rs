//! Comprehensive audio pipeline tests for `edge-audio`:
//! spool security & path traversal defense, DSP framing/resampling/VAD/silence edge cases,
//! WAV crash recovery magic/bounds checks, FLAC stereo & error paths, SPSC ring buffer concurrency,
//! and `AudioEngine` lifecycle.

use std::fs;
use std::time::{Duration, Instant};

use edge_audio::capture::{CaptureMode, ChannelLayout, PcmRingBuffer};
use edge_audio::dsp::{
    DualTrackMixPipeline, MonoResampler, SilenceDetector, TARGET_ASR_SAMPLE_RATE, VadProcessor,
    compute_rms_dbfs_and_peak, downmix_interleaved_to_mono, f32_to_i16,
};
use edge_audio::recorder::{
    CrashSafeWavWriter, StreamingAudioChunker, encode_pcm_i16_to_flac, recover_unfinalized_wav,
    transcode_wav_to_flac_file,
};
use edge_audio::spool::{MeetingAudioSpool, SaveSpooledAudioParams};
use edge_audio::{AudioEngine, AudioSyncJobState};
use tempfile::tempdir;

#[test]
fn spool_save_list_delete_mime_limits_and_path_traversal_defense() {
    let dir = tempdir().unwrap();
    let spool = MeetingAudioSpool::open(dir.path().join("spool"), Some(4096)).unwrap();

    // Empty payload & oversized payload rejected
    assert!(
        spool
            .save_bytes(SaveSpooledAudioParams {
                server_id: "srv-1",
                title: "Empty",
                space_slug: None,
                mime_type: "audio/wav",
                bytes: &[],
                duration_ms: None,
                capture_mode: CaptureMode::Mic,
            })
            .is_err()
    );
    assert!(
        spool
            .save_bytes(SaveSpooledAudioParams {
                server_id: "srv-1",
                title: "Too Big",
                space_slug: None,
                mime_type: "audio/wav",
                bytes: &vec![1u8; 5000],
                duration_ms: None,
                capture_mode: CaptureMode::Mic,
            })
            .is_err()
    );

    // Invalid server IDs rejected
    for bad_srv in ["", "  ", ".hidden", "../escape", "a/b", "a\\b", "bad\0id"] {
        assert!(
            MeetingAudioSpool::sanitize_server_id(bad_srv).is_err(),
            "{bad_srv} must fail"
        );
    }

    // Save multiple MIME types & verify extension mapping
    let e_wav = spool
        .save_bytes(SaveSpooledAudioParams {
            server_id: "srv-1",
            title: "Standup",
            space_slug: Some("eng".into()),
            mime_type: "audio/wav; codecs=pcm",
            bytes: b"RIFFfakewav",
            duration_ms: Some(1200),
            capture_mode: CaptureMode::Mic,
        })
        .unwrap();
    assert!(e_wav.filename.ends_with(".wav"));

    let e_flac = spool
        .save_bytes(SaveSpooledAudioParams {
            server_id: "srv-1",
            title: "Design Review",
            space_slug: None,
            mime_type: "audio/flac",
            bytes: b"fLaCfake",
            duration_ms: Some(3400),
            capture_mode: CaptureMode::SystemAndMic,
        })
        .unwrap();
    assert!(e_flac.filename.ends_with(".flac"));

    let e_m4a = spool
        .save_bytes(SaveSpooledAudioParams {
            server_id: "srv-1",
            title: "Voice Memo",
            space_slug: None,
            mime_type: "audio/mp4",
            bytes: b"ftypm4a",
            duration_ms: None,
            capture_mode: CaptureMode::Mic,
        })
        .unwrap();
    assert!(e_m4a.filename.ends_with(".m4a"));

    let listed = spool.list("srv-1").unwrap();
    assert_eq!(listed.len(), 3);
    assert!(spool.list("srv-empty").unwrap().is_empty());

    // CRITICAL SECURITY TEST: path traversal on `delete(server_id, id)` MUST be rejected!
    let victim = dir.path().join("victim.json");
    fs::write(&victim, r#"{"important":true}"#).unwrap();
    for bad_id in [
        "../../victim",
        "../victim",
        "a/b",
        "a\\b",
        ".",
        "..",
        "",
        "bad\0id",
    ] {
        assert!(
            spool.delete("srv-1", bad_id).is_err(),
            "delete must reject malicious id '{bad_id}'"
        );
    }
    assert!(
        victim.exists(),
        "victim file outside spool must NEVER be deleted"
    );

    // Malicious metadata JSON referencing `../victim.json` as filename must be ignored & not deleted
    let malicious_meta = dir.path().join("spool/srv-1/rec-evil.json");
    fs::write(
        &malicious_meta,
        r#"{"id":"rec-evil","serverId":"srv-1","title":"evil","mimeType":"audio/wav","filename":"../../victim.json","sizeBytes":10,"captureMode":"mic","createdAt":"2026-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    let listed2 = spool.list("srv-1").unwrap();
    assert!(!listed2.iter().any(|e| e.id == "rec-evil"));
    assert!(spool.delete("srv-1", "rec-evil").unwrap());
    assert!(
        victim.exists(),
        "malicious entry.filename must NEVER delete outside spool"
    );

    // Legitimate delete works and second delete returns false
    assert!(spool.delete("srv-1", &e_wav.id).unwrap());
    assert!(!spool.delete("srv-1", &e_wav.id).unwrap());
    assert_eq!(spool.list("srv-1").unwrap().len(), 2);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(dir.path().join("spool/srv-1"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::metadata(dir.path().join("spool/srv-1").join(&e_flac.filename))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
    }
}

#[test]
fn dsp_rms_downmix_i16_resampler_vad_and_silence_edge_cases() {
    // RMS/dBFS/peak edge cases
    assert_eq!(compute_rms_dbfs_and_peak(&[]), (0.0, -96.0, 0.0));
    let (rms_z, dbfs_z, peak_z) = compute_rms_dbfs_and_peak(&[0.0; 100]);
    assert_eq!(rms_z, 0.0);
    assert_eq!(dbfs_z, -96.0);
    assert_eq!(peak_z, 0.0);
    let (rms_full, dbfs_full, peak_full) = compute_rms_dbfs_and_peak(&[1.0, -1.0, 1.0, -1.0]);
    assert!((rms_full - 1.0).abs() < 1e-5);
    assert!((dbfs_full - 0.0).abs() < 1e-4);
    assert!((peak_full - 1.0).abs() < 1e-5);

    // Downmix 1ch, 2ch, 4ch + partial trailing samples dropped cleanly
    assert_eq!(downmix_interleaved_to_mono(&[0.2, 0.4], 1), vec![0.2, 0.4]);
    assert_eq!(
        downmix_interleaved_to_mono(&[1.0, 0.0, -0.5, 0.5, 0.9], 2),
        vec![0.5, 0.0]
    );
    assert_eq!(
        downmix_interleaved_to_mono(&[1.0, 1.0, 0.0, 0.0], 4),
        vec![0.5]
    );

    // f32_to_i16 clamping
    assert_eq!(
        f32_to_i16(&[-2.5, -1.0, 0.0, 1.0, 2.5]),
        vec![-32767, -32767, 0, 32767, 32767]
    );

    // Resampler error paths, same-rate passthrough, and 44.1k->16k streaming with perf check
    assert!(MonoResampler::new(0, 16_000).is_err());
    assert!(MonoResampler::new(48_000, 0).is_err());

    let mut passthrough = MonoResampler::new(16_000, 16_000).unwrap();
    assert_eq!(passthrough.source_rate(), 16_000);
    assert_eq!(passthrough.target_rate(), 16_000);
    assert_eq!(
        passthrough.process(&[0.1, 0.2, 0.3]).unwrap(),
        vec![0.1, 0.2, 0.3]
    );

    let mut resampler = MonoResampler::new(44_100, TARGET_ASR_SAMPLE_RATE).unwrap();
    // Feed 1 second of 44.1 kHz audio in odd 333-sample chunks (exercises reusable buffer & cursor)
    let mut total_out = 0usize;
    let started = Instant::now();
    let chunk = vec![0.25_f32; 333];
    for _ in 0..133 {
        let out = resampler.process(&chunk).unwrap();
        total_out += out.len();
    }
    assert!(
        total_out > 14_000 && total_out < 17_000,
        "unexpected resampled len: {total_out}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));

    // VadProcessor partial frame buffering & reset
    let mut vad = VadProcessor::new();
    assert!(!vad.process_16k_i16(&[0i16; 100])); // < 320 samples
    assert!(!vad.process_16k_i16(&[0i16; 600])); // silence frames
    vad.reset();

    // SilenceDetector edge cases
    let mut det = SilenceDetector::new(50); // clamped to 200ms min
    assert_eq!(det.observe(&[], 16_000), (0, false));
    assert_eq!(det.observe(&[0.0; 160], 0), (0, false));
    let (ms, sus) = det.observe(&[0.0; 3_200], 16_000); // 200ms
    assert_eq!(ms, 200);
    assert!(sus);
    det.reset();
    assert!(!det.is_tcc_suspected());
}

#[test]
fn recorder_wav_magic_validation_bounds_and_stereo_flac() {
    let dir = tempdir().unwrap();

    // recover_unfinalized_wav rejects too-short files AND non-RIFF/WAVE files without corrupting them
    let short_path = dir.path().join("short.wav");
    fs::write(&short_path, b"RIFF123").unwrap();
    assert!(recover_unfinalized_wav(&short_path).is_err());

    let non_wav = dir.path().join("not-a-wav.bin");
    let orig_bytes = vec![0xABu8; 128];
    fs::write(&non_wav, &orig_bytes).unwrap();
    assert!(recover_unfinalized_wav(&non_wav).is_err());
    assert_eq!(
        fs::read(&non_wav).unwrap(),
        orig_bytes,
        "recover_unfinalized_wav must never overwrite non-WAV files"
    );

    // FLAC bounds checks: empty, sample_rate=0, channels=0, channels=9
    assert!(encode_pcm_i16_to_flac(&[], 16_000, 1).is_err());
    assert!(encode_pcm_i16_to_flac(&[100, 200], 0, 1).is_err());
    assert!(encode_pcm_i16_to_flac(&[100, 200], 16_000, 0).is_err());
    assert!(encode_pcm_i16_to_flac(&[100, 200], 16_000, 9).is_err());

    // Stereo 2-channel WAV -> FLAC file transcode
    let wav_path = dir.path().join("stereo.wav");
    let flac_path = dir.path().join("stereo.flac");
    let mut writer = CrashSafeWavWriter::create(&wav_path, 16_000, 2).unwrap();
    assert_eq!(writer.spec().channels, 2);
    let mut stereo_pcm = Vec::with_capacity(16_000 * 2);
    for i in 0..16_000 {
        let s = (((i as f32) * 0.05).sin() * 8000.0) as i16;
        stereo_pcm.push(s);
        stereo_pcm.push(-s);
    }
    writer.write_i16_samples(&stereo_pcm).unwrap();
    assert_eq!(writer.samples_written(), 32_000);
    let (_, dur_ms, _) = writer.finalize().unwrap();
    assert_eq!(dur_ms, 1000);

    let flac_len = transcode_wav_to_flac_file(&wav_path, &flac_path).unwrap();
    assert!(flac_len > 42);
    let raw_flac = fs::read(&flac_path).unwrap();
    assert_eq!(&raw_flac[0..4], b"fLaC");

    // Missing WAV returns error
    assert!(transcode_wav_to_flac_file(dir.path().join("missing.wav"), &flac_path).is_err());
}

#[tokio::test]
async fn pcm_ring_buffer_concurrent_stress_and_audio_engine_idle_lifecycle() {
    // Power-of-two capacity rounding & empty push no-ops
    let (prod, cons) = PcmRingBuffer::split(1500);
    assert_eq!(prod.capacity(), 2048);
    assert_eq!(prod.push_f32(&[]), 0);
    assert_eq!(prod.push_i16(&[]), 0);
    assert_eq!(prod.push_u16(&[]), 0);

    // Concurrent producer thread + async consumer streaming 50,000 ordered samples
    let total = 50_000usize;
    let prod_thread = std::thread::spawn(move || {
        let mut batch = Vec::with_capacity(256);
        let mut sent = 0usize;
        while sent < total {
            batch.clear();
            let n = (total - sent).min(256);
            for i in 0..n {
                batch.push((sent + i) as f32);
            }
            let pushed = prod.push_f32(&batch);
            sent += pushed;
            if pushed < n {
                std::thread::yield_now();
            }
        }
        prod.close();
    });

    let mut received = 0usize;
    let mut dst = Vec::with_capacity(512);
    while cons.wait_and_pop(&mut dst, 512).await {
        for &val in &dst {
            assert_eq!(
                val, received as f32,
                "SPSC sample order mismatch at {received}"
            );
            received += 1;
        }
    }
    prod_thread.join().unwrap();
    assert_eq!(received, total);

    // AudioEngine idle lifecycle & error path
    let dir = tempdir().unwrap();
    let engine = AudioEngine::new(dir.path()).unwrap();
    let st = engine.status().await;
    assert!(!st.active);
    assert!(st.session_id.is_none());
    assert!(engine.stop_capture().await.is_err());
    let _rx = engine.subscribe_levels();
    assert!(engine.spool().list("srv1").unwrap().is_empty());
}

#[test]
fn seal35_wav_recovery_parses_extra_riff_chunks_and_spool_enforces_total_cap() {
    use edge_audio::capture::CaptureMode;
    use edge_audio::recorder::recover_unfinalized_wav;
    use edge_audio::spool::{MeetingAudioSpool, SaveSpooledAudioParams};
    use std::fs;

    let dir = tempdir().unwrap();

    // 1. Construct a WAV file with an extra 12-byte JUNK chunk BEFORE the data chunk
    //    (so `data` starts at offset 56, NOT hardcoded offset 36/40!)
    let wav_path = dir.path().join("with-junk.wav");
    let mut raw = Vec::new();
    raw.extend_from_slice(b"RIFF");
    raw.extend_from_slice(&0u32.to_le_bytes()); // unfinalized RIFF size = 0
    raw.extend_from_slice(b"WAVE");
    // fmt  chunk (16 bytes payload)
    raw.extend_from_slice(b"fmt ");
    raw.extend_from_slice(&16u32.to_le_bytes());
    raw.extend_from_slice(&1u16.to_le_bytes()); // PCM
    raw.extend_from_slice(&1u16.to_le_bytes()); // mono
    raw.extend_from_slice(&16_000u32.to_le_bytes()); // sample rate
    raw.extend_from_slice(&32_000u32.to_le_bytes()); // byte rate
    raw.extend_from_slice(&2u16.to_le_bytes()); // block align
    raw.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    // Extra JUNK chunk (12 bytes payload)
    raw.extend_from_slice(b"JUNK");
    raw.extend_from_slice(&12u32.to_le_bytes());
    raw.extend_from_slice(&[0u8; 12]);
    // data chunk at offset 56 (size at offset 60, payload at offset 64)
    raw.extend_from_slice(b"data");
    raw.extend_from_slice(&0u32.to_le_bytes()); // unfinalized data size = 0
    let pcm_bytes = vec![0x11u8; 320]; // 160 samples
    raw.extend_from_slice(&pcm_bytes);
    fs::write(&wav_path, &raw).unwrap();

    let recovered_data_bytes = recover_unfinalized_wav(&wav_path).unwrap();
    assert_eq!(recovered_data_bytes, 320);

    let patched = fs::read(&wav_path).unwrap();
    assert_eq!(
        u32::from_le_bytes(patched[4..8].try_into().unwrap()) as usize,
        patched.len() - 8
    );
    assert_eq!(u32::from_le_bytes(patched[60..64].try_into().unwrap()), 320);
    // JUNK chunk at offset 36..56 must NOT have been corrupted!
    assert_eq!(&patched[36..40], b"JUNK");

    // 2. MeetingAudioSpool enforces total cap across multiple recordings
    let spool = MeetingAudioSpool::open_with_limits(dir.path().join("spool"), 2048, 3000).unwrap();
    let payload = vec![0x42u8; 1800];
    let first = spool
        .save_bytes(SaveSpooledAudioParams {
            server_id: "srv-cap",
            title: "Rec 1",
            space_slug: None,
            mime_type: "audio/wav",
            bytes: &payload,
            duration_ms: Some(100),
            capture_mode: CaptureMode::Mic,
        })
        .unwrap();
    assert_eq!(first.size_bytes, 1800);
    // Second 1800-byte save exceeds 3000-byte total cap -> must fail
    let second = spool.save_bytes(SaveSpooledAudioParams {
        server_id: "srv-cap",
        title: "Rec 2",
        space_slug: None,
        mime_type: "audio/wav",
        bytes: &payload,
        duration_ms: Some(100),
        capture_mode: CaptureMode::Mic,
    });
    assert!(
        second.is_err(),
        "total spool size cap must reject second recording"
    );
}

#[test]
fn audio_spool_symlink_attacks_corrupt_metadata_and_concurrent_quota() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempdir().unwrap();
    let spool_dir = dir.path().join("audio-spool");
    let spool = Arc::new(MeetingAudioSpool::open_with_limits(&spool_dir, 2048, 4500).unwrap());

    // 1. Concurrent writes from 12 OS threads must never exceed max_total_bytes (4500)
    let accepted = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));
    let mut threads = Vec::new();
    for i in 0..12usize {
        let sp = Arc::clone(&spool);
        let acc = Arc::clone(&accepted);
        let rej = Arc::clone(&rejected);
        threads.push(std::thread::spawn(move || {
            let data = vec![0x55u8; 1400];
            match sp.save_bytes(SaveSpooledAudioParams {
                server_id: "srv-race",
                title: &format!("Meeting {i}"),
                space_slug: None,
                mime_type: "audio/wav",
                bytes: &data,
                duration_ms: Some(250),
                capture_mode: CaptureMode::Mic,
            }) {
                Ok(_) => {
                    acc.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => {
                    rej.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    let acc_count = accepted.load(Ordering::SeqCst);
    assert!((1..=3).contains(&acc_count), "accepted={acc_count}");
    assert!(rejected.load(Ordering::SeqCst) >= 9);
    assert!(
        spool.total_spooled_bytes() <= 4500 + 2048, // meta JSON adds ~250B per accepted entry
        "total spooled bytes too high: {}",
        spool.total_spooled_bytes()
    );
    let listed = spool.list("srv-race").unwrap();
    assert_eq!(listed.len(), acc_count);

    // 2. Corrupt/truncated metadata JSON is skipped cleanly without hiding valid recordings
    fs::write(spool_dir.join("srv-race/rec-corrupt.json"), "{truncated").unwrap();
    assert_eq!(spool.list("srv-race").unwrap().len(), acc_count);

    // 3. Unix symlink attacks (O_NOFOLLOW + symlink_metadata) & 0700/0600 permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let victim_json = dir.path().join("victim.json");
        let victim_wav = dir.path().join("victim.wav");
        fs::write(&victim_json, r#"{"secret":"keep"}"#).unwrap();
        fs::write(&victim_wav, b"SENSITIVE_AUDIO").unwrap();

        // Symlinked metadata JSON inside server dir -> ignored by list(), rejected by delete()
        let sym_meta = spool_dir.join("srv-race/rec-symmeta.json");
        symlink(&victim_json, &sym_meta).unwrap();
        assert_eq!(spool.list("srv-race").unwrap().len(), acc_count);
        assert!(spool.delete("srv-race", "rec-symmeta").is_err());
        assert_eq!(
            fs::read_to_string(&victim_json).unwrap(),
            r#"{"secret":"keep"}"#
        );

        // Valid metadata pointing to symlinked audio file -> ignored by list(), delete() leaves victim untouched
        let sym_wav = spool_dir.join("srv-race/rec-symwav.wav");
        symlink(&victim_wav, &sym_wav).unwrap();
        fs::write(
            spool_dir.join("srv-race/rec-symwav.json"),
            r#"{"id":"rec-symwav","serverId":"srv-race","title":"sym","mimeType":"audio/wav","filename":"rec-symwav.wav","sizeBytes":15,"captureMode":"mic","createdAt":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert!(
            !spool
                .list("srv-race")
                .unwrap()
                .iter()
                .any(|e| e.id == "rec-symwav")
        );
        let _ = spool.delete("srv-race", "rec-symwav").unwrap();
        assert_eq!(fs::read(&victim_wav).unwrap(), b"SENSITIVE_AUDIO");

        // Symlinked server directory -> rejected by save_bytes, list, and delete
        let outside = dir.path().join("outside-srv");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, spool_dir.join("srv-symlinked")).unwrap();
        assert!(spool.list("srv-symlinked").is_err());
        assert!(spool.delete("srv-symlinked", "rec-1").is_err());
        assert!(
            spool
                .save_bytes(SaveSpooledAudioParams {
                    server_id: "srv-symlinked",
                    title: "Attack",
                    space_slug: None,
                    mime_type: "audio/wav",
                    bytes: b"1234",
                    duration_ms: None,
                    capture_mode: CaptureMode::Mic,
                })
                .is_err()
        );

        // Verify 0700/0600 permissions
        assert_eq!(
            fs::metadata(&spool_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(spool_dir.join("srv-race"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        for entry in &listed {
            let amode = fs::metadata(spool_dir.join("srv-race").join(&entry.filename))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let mmode = fs::metadata(
                spool_dir
                    .join("srv-race")
                    .join(format!("{}.json", entry.id)),
            )
            .unwrap()
            .permissions()
            .mode()
                & 0o777;
            assert_eq!(amode, 0o600);
            assert_eq!(mmode, 0o600);
        }
    }
}

#[test]
fn dual_track_pipeline_separates_left_mic_and_right_system_without_downmix() {
    let dir = tempdir().unwrap();

    // 1. Mic = 48 kHz stereo (440 Hz tone), System = 44.1 kHz stereo (silence first, then 880 Hz tone)
    let mut pipe = DualTrackMixPipeline::new(48_000, 2, Some(44_100), 2, 1_000).unwrap();
    assert_eq!(pipe.channel_layout(), ChannelLayout::DualTrackLr);
    assert_eq!(pipe.channel_layout().as_str(), "dual_track_lr");
    assert_eq!(pipe.channel_layout().channels(), 2);

    // Phase A: Mic active (440 Hz), System strictly silent -> R channel must stay zero (zero crosstalk)
    let mut mic_phase_a = Vec::with_capacity(4800 * 2);
    for i in 0..4800 {
        let s = (2.0 * std::f32::consts::PI * 440.0 * (i as f32 / 48_000.0)).sin() * 0.5;
        mic_phase_a.push(s);
        mic_phase_a.push(s);
    }
    let sys_silence = vec![0.0_f32; 4410 * 2];
    let out_a = pipe
        .process_chunk(&mic_phase_a, Some(&sys_silence))
        .unwrap();
    assert!(!out_a.pcm_i16.is_empty());
    assert_eq!(out_a.pcm_i16.len() % 2, 0);

    let mut l_energy_a = 0.0_f64;
    let mut r_max_a = 0i32;
    for &[l, r] in out_a.pcm_i16.as_chunks::<2>().0 {
        l_energy_a += (l as f64) * (l as f64);
        r_max_a = r_max_a.max((r as i32).abs());
    }
    assert!(l_energy_a > 1e8, "L (Mic) must carry strong mic energy");
    assert_eq!(r_max_a, 0, "R (System) must have ZERO crosstalk from Mic");

    // Phase B: Mic silent, System active (880 Hz) -> L channel must stay zero, R must carry System audio
    let mut pipe_b = DualTrackMixPipeline::new(48_000, 1, Some(48_000), 2, 1_000).unwrap();
    let mic_silence = vec![0.0_f32; 4800];
    let mut sys_tone = Vec::with_capacity(4800 * 2);
    for i in 0..4800 {
        let s = (2.0 * std::f32::consts::PI * 880.0 * (i as f32 / 48_000.0)).sin() * 0.6;
        sys_tone.push(s);
        sys_tone.push(s);
    }
    let out_b = pipe_b.process_chunk(&mic_silence, Some(&sys_tone)).unwrap();
    assert!(!out_b.pcm_i16.is_empty());
    let mut l_max_b = 0i32;
    let mut r_energy_b = 0.0_f64;
    for &[l, r] in out_b.pcm_i16.as_chunks::<2>().0 {
        l_max_b = l_max_b.max((l as i32).abs());
        r_energy_b += (r as f64) * (r as f64);
    }
    assert_eq!(l_max_b, 0, "L (Mic) must have ZERO crosstalk from System");
    assert!(
        r_energy_b > 1e8,
        "R (System) must carry strong system energy"
    );

    // Write dual-track PCM to 2-channel CrashSafeWavWriter -> verify WAV spec & FLAC transcode
    let wav_path = dir.path().join("dual-track.wav");
    let flac_path = dir.path().join("dual-track.flac");
    let mut writer = CrashSafeWavWriter::create(
        &wav_path,
        TARGET_ASR_SAMPLE_RATE,
        ChannelLayout::DualTrackLr.channels(),
    )
    .unwrap();
    writer.write_i16_samples(&out_a.pcm_i16).unwrap();
    writer.write_i16_samples(&out_b.pcm_i16).unwrap();
    let (final_wav, dur_ms, size) = writer.finalize().unwrap();
    assert!(dur_ms > 0 && size > 44);

    let reader = hound::WavReader::open(&final_wav).unwrap();
    assert_eq!(reader.spec().channels, 2);
    assert_eq!(reader.spec().sample_rate, TARGET_ASR_SAMPLE_RATE);

    let flac_bytes = transcode_wav_to_flac_file(&final_wav, &flac_path).unwrap();
    assert!(flac_bytes > 42);
    assert!(fs::read(&flac_path).unwrap().starts_with(b"fLaC"));

    // 2. Mono Mic mode remains 100% backward compatible (1-channel)
    let mut mono_pipe = DualTrackMixPipeline::new(48_000, 1, None, 1, 1_000).unwrap();
    assert_eq!(mono_pipe.channel_layout(), ChannelLayout::Mono);
    assert_eq!(mono_pipe.channel_layout().as_str(), "mono");
    assert_eq!(mono_pipe.channel_layout().channels(), 1);
    let mono_in = vec![0.25_f32; 4800];
    let mono_out = mono_pipe.process_chunk(&mono_in, None).unwrap();
    assert!(!mono_out.pcm_i16.is_empty());
    assert!(!mono_out.tcc_permission_suspected);
}

#[test]
fn dual_track_pipeline_detects_tcc_denied_all_zero_system_and_mic_pcm() {
    // Mic active with noise floor, but macOS Process Tap TCC denied -> all-zero system buffers
    let mut pipe = DualTrackMixPipeline::new(16_000, 1, Some(16_000), 1, 500).unwrap();
    let mic_active = vec![0.05_f32; 8_000]; // 500ms non-zero mic
    let sys_tcc_zeros = vec![0.0_f32; 8_000]; // 500ms all-zero system audio
    let frame = pipe
        .process_chunk(&mic_active, Some(&sys_tcc_zeros))
        .unwrap();
    assert!(!frame.mic_tcc_suspected);
    assert!(
        frame.system_tcc_suspected,
        "all-zero system PCM must trigger system TCC warning"
    );
    assert!(frame.tcc_permission_suspected);
    assert!(pipe.is_tcc_suspected());
}

#[test]
fn streaming_audio_chunker_slices_dual_track_at_vad_boundaries_into_atomic_flac() {
    let dir = tempdir().unwrap();
    let mut chunker = StreamingAudioChunker::new(
        dir.path().join("chunks"),
        "sess-dual",
        TARGET_ASR_SAMPLE_RATE,
        ChannelLayout::DualTrackLr,
        500,  // target 500ms
        1500, // max 1500ms
    )
    .unwrap();
    assert_eq!(chunker.channel_layout(), ChannelLayout::DualTrackLr);

    // 250ms speech chunk (4000 stereo frames = 8000 samples)
    let mut speech_frame = Vec::with_capacity(8000);
    for i in 0..4000 {
        let l = ((i as f32 * 0.08).sin() * 9000.0) as i16;
        let r = ((i as f32 * 0.16).sin() * 7000.0) as i16;
        speech_frame.push(l);
        speech_frame.push(r);
    }
    let silent_frame = vec![0i16; 8000]; // 250ms silence

    // 250ms speech + 250ms speech (500ms still speaking -> waits for silence) + 250ms silence (750ms -> cuts!)
    assert!(
        chunker
            .push_interleaved_i16(&speech_frame, true)
            .unwrap()
            .is_none()
    );
    assert!(
        chunker
            .push_interleaved_i16(&speech_frame, true)
            .unwrap()
            .is_none()
    );
    let cut1 = chunker
        .push_interleaved_i16(&silent_frame, false)
        .unwrap()
        .expect("must cut cleanly on silence boundary after target duration");
    assert_eq!(cut1.segment_seq, 0);
    assert_eq!(cut1.channel_layout, ChannelLayout::DualTrackLr);
    assert_eq!(cut1.channels, 2);
    assert_eq!(cut1.start_ms, 0);
    assert_eq!(cut1.duration_ms, 750);
    assert!(!cut1.vad_spans.is_empty());
    assert!(fs::read(&cut1.path).unwrap().starts_with(b"fLaC"));

    // Trailing 250ms speech flushed cleanly on finish()
    assert!(
        chunker
            .push_interleaved_i16(&speech_frame, true)
            .unwrap()
            .is_none()
    );
    let all = chunker.finish().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].segment_seq, 1);
    assert_eq!(all[1].start_ms, 750);
    assert_eq!(all[1].end_ms, 1000);
    assert!(fs::read(&all[1].path).unwrap().starts_with(b"fLaC"));
}

#[tokio::test]
async fn audio_engine_decouples_background_sync_jobs_from_live_capture_domain() {
    let dir = tempdir().unwrap();
    let engine = AudioEngine::new(dir.path()).unwrap();

    let job = engine
        .start_sync_job(
            "usb_recorder",
            "/Volumes/RECORDER/MEETING_001.WAV",
            "srv-1",
            Some("personal-demo".into()),
            1024 * 1024,
        )
        .await;
    assert_eq!(job.state, AudioSyncJobState::Queued);
    assert_eq!(job.bytes_synced, 0);

    let updated = engine
        .update_sync_job(&job.job_id, AudioSyncJobState::Syncing, 512 * 1024, None)
        .await
        .unwrap();
    assert_eq!(updated.state, AudioSyncJobState::Syncing);
    assert_eq!(updated.bytes_synced, 512 * 1024);

    let completed = engine
        .update_sync_job(&job.job_id, AudioSyncJobState::Completed, 1024 * 1024, None)
        .await
        .unwrap();
    assert_eq!(completed.state, AudioSyncJobState::Completed);

    let jobs = engine.list_sync_jobs().await;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].job_id, job.job_id);
    assert!(!engine.status().await.active);
}
