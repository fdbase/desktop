//! Crash recovery, symlink (`O_NOFOLLOW`), path traversal, concurrent quota enforcement,
//! and `0600`/`0700` Unix permission tests for spools, credential vaults, and watch manifests.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use edge_core::credentials::{CredentialStore, EncryptedFileCredentialStore};
use edge_core::harness::spool::{SpoolRunMetadata, TransientRunSpool};
use edge_core::harness::types::{LocalHarnessEvent, LocalHarnessEventPayload};
use edge_core::watch_folder::{
    AddWatchFolderInput, BoxFuture, UploadPayload, WatchFolderManager, WatchUploader,
};
use tempfile::tempdir;

struct NoopUploader;
impl WatchUploader for NoopUploader {
    fn upload<'a>(&'a self, _payload: UploadPayload) -> BoxFuture<'a, edge_core::EdgeResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn transient_spool_crash_recovery_handles_truncated_and_corrupt_jsonl_lines() {
    let dir = tempdir().unwrap();
    let spool = TransientRunSpool::new(dir.path(), Some(64 * 1024)).unwrap();

    spool
        .write_header(
            "srv-crash",
            "run-torn-1",
            SpoolRunMetadata {
                conversation_id: Some("conv-recovery".into()),
                lease_epoch: Some(7),
                external_message_id: Some("msg-77".into()),
                billing_mode: Some("byos_local".into()),
            },
        )
        .await
        .unwrap();

    let ev1 = LocalHarnessEvent::new(
        "run-torn-1",
        Some("srv-crash".into()),
        Some("conv-recovery".into()),
        1,
        LocalHarnessEventPayload::TextDelta {
            text: "first valid chunk".into(),
            message_id: None,
        },
    );
    let ev2 = LocalHarnessEvent::new(
        "run-torn-1",
        Some("srv-crash".into()),
        Some("conv-recovery".into()),
        2,
        LocalHarnessEventPayload::TextDelta {
            text: "second valid chunk".into(),
            message_id: None,
        },
    );
    spool
        .append_batch("srv-crash", "run-torn-1", std::slice::from_ref(&ev1))
        .await
        .unwrap();

    // Inject torn JSON line, invalid UTF-8 garbage line, non-matching JSON object, then valid ev2, then torn tail
    let path = spool.spool_path("srv-crash", "run-torn-1").unwrap();
    let mut raw = fs::read(&path).unwrap();
    raw.extend_from_slice(b"{\"runId\":\"run-torn-1\",\"type\":\"text_delta\",\"text\":\"half\n");
    raw.extend_from_slice(&[0xff, 0xfe, 0x80, b'\n']);
    raw.extend_from_slice(b"{\"unexpected\":123}\n");
    raw.extend_from_slice(serde_json::to_string(&ev2).unwrap().as_bytes());
    raw.push(b'\n');
    raw.extend_from_slice(b"{\"truncated_tail_without_newline");
    fs::write(&path, &raw).unwrap();

    let (events, meta) = spool
        .read_all_with_meta("srv-crash", "run-torn-1")
        .await
        .unwrap();
    assert_eq!(meta.conversation_id.as_deref(), Some("conv-recovery"));
    assert_eq!(meta.lease_epoch, Some(7));
    assert_eq!(
        events.len(),
        2,
        "both valid NDJSON lines must survive crash recovery"
    );
    assert_eq!(events[0].seq, 1);
    assert_eq!(events[1].seq, 2);
}

#[tokio::test]
async fn transient_spool_enforces_quotas_under_concurrent_writes() {
    let dir = tempdir().unwrap();
    let per_run_cap = 1600u64;
    let global_cap = 3200u64;
    let spool = TransientRunSpool::new_with_limits(dir.path(), per_run_cap, global_cap).unwrap();

    let accepted = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();

    // 16 concurrent tasks racing to append ~450-byte events across 4 runs
    for idx in 0..16usize {
        let sp = Arc::clone(&spool);
        let acc = Arc::clone(&accepted);
        let rej = Arc::clone(&rejected);
        let run_id = format!("run-{}", idx % 4);
        handles.push(tokio::spawn(async move {
            let ev = LocalHarnessEvent::new(
                &run_id,
                Some("srv-race".into()),
                None,
                idx as u64 + 1,
                LocalHarnessEventPayload::TextDelta {
                    text: "Z".repeat(320),
                    message_id: None,
                },
            );
            match sp.append_batch("srv-race", &run_id, &[ev]).await {
                Ok(n) if n > 0 => {
                    acc.fetch_add(1, Ordering::SeqCst);
                }
                Ok(_) => {}
                Err(_) => {
                    rej.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert!(accepted.load(Ordering::SeqCst) > 0);
    assert!(rejected.load(Ordering::SeqCst) > 0);

    // Verify hard ceilings on disk: no single file > per_run_cap and sum <= global_cap
    let pending = spool.list_pending(Some("srv-race")).await.unwrap();
    let mut total_disk = 0u64;
    let mut total_events = 0usize;
    for entry in &pending {
        assert!(
            entry.size_bytes <= per_run_cap,
            "run {} exceeded per-run cap: {}",
            entry.run_id,
            entry.size_bytes
        );
        total_disk += entry.size_bytes;
        let (evs, _) = spool
            .read_all_with_meta(&entry.server_id, &entry.run_id)
            .await
            .unwrap();
        total_events += evs.len();
    }
    assert!(
        total_disk <= global_cap,
        "global spool exceeded cap: {total_disk} > {global_cap}"
    );
    assert_eq!(total_events, accepted.load(Ordering::SeqCst));
}

#[tokio::test]
async fn transient_spool_rejects_traversal_and_absolute_paths() {
    let dir = tempdir().unwrap();
    let spool = TransientRunSpool::new(dir.path(), None).unwrap();

    for bad in [
        "",
        "   ",
        ".",
        "..",
        "../escape",
        "a/b",
        "a\\b",
        "/etc/passwd",
        "foo..bar",
        "bad\0id",
        "bad\nid",
        &"x".repeat(129),
    ] {
        assert!(
            spool.spool_path(bad, "run1").is_err(),
            "server_id '{bad}' must be rejected"
        );
        assert!(
            spool.spool_path("srv1", bad).is_err(),
            "run_id '{bad}' must be rejected"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn storage_rejects_symlink_attacks_and_enforces_0600_0700_permissions() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempdir().unwrap();
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, "DO_NOT_TOUCH").unwrap();

    // 1. TransientRunSpool symlink file attack (O_NOFOLLOW + symlink_metadata)
    let spool_root = dir.path().join("spool");
    let spool = TransientRunSpool::new(&spool_root, None).unwrap();
    let srv_dir = spool_root.join("srv-sym");
    fs::create_dir_all(&srv_dir).unwrap();
    let sym_ndjson = srv_dir.join("run-evil.ndjson");
    symlink(&victim, &sym_ndjson).unwrap();

    let ev = LocalHarnessEvent::new(
        "run-evil",
        Some("srv-sym".into()),
        None,
        1,
        LocalHarnessEventPayload::TextDelta {
            text: "attack".into(),
            message_id: None,
        },
    );
    assert!(
        spool
            .write_header("srv-sym", "run-evil", SpoolRunMetadata::default())
            .await
            .is_err(),
        "write_header must reject symlink spool file"
    );
    assert!(
        spool
            .append_batch("srv-sym", "run-evil", std::slice::from_ref(&ev))
            .await
            .is_err(),
        "append_batch must reject symlink spool file"
    );
    assert!(
        spool
            .read_all_with_meta("srv-sym", "run-evil")
            .await
            .is_err(),
        "read_all_with_meta must reject symlink spool file via O_NOFOLLOW"
    );
    assert!(
        spool
            .list_pending(Some("srv-sym"))
            .await
            .unwrap()
            .is_empty(),
        "list_pending must ignore symlink spool files"
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "DO_NOT_TOUCH");

    // 2. TransientRunSpool symlink directory attack
    let outside_dir = dir.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();
    symlink(&outside_dir, spool_root.join("srv-dir-sym")).unwrap();
    assert!(
        spool
            .append_batch("srv-dir-sym", "run1", &[ev])
            .await
            .is_err(),
        "append_batch must reject symlink server directory"
    );

    // 3. Legitimate spool dir & file have strict 0700 / 0600 Unix permissions
    spool
        .write_header("srv-ok", "run-ok", SpoolRunMetadata::default())
        .await
        .unwrap();
    assert_eq!(
        fs::metadata(&spool_root).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(spool_root.join("srv-ok"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(spool.spool_path("srv-ok", "run-ok").unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // 4. EncryptedFileCredentialStore permissions (0700/0600) + symlink vault rejection
    let cred_dir = dir.path().join("creds");
    let store = EncryptedFileCredentialStore::open_in_dir(&cred_dir).unwrap();
    store.set_secret("srv:tok", "super-secret").unwrap();
    assert_eq!(
        fs::metadata(&cred_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(cred_dir.join("credentials.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(cred_dir.join("credentials.enc.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fs::remove_file(cred_dir.join("credentials.enc.json")).unwrap();
    symlink(&victim, cred_dir.join("credentials.enc.json")).unwrap();
    assert!(
        store.get_secret("srv:tok").is_err(),
        "credential vault read must reject symlink"
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "DO_NOT_TOUCH");

    // 5. WatchFolderManager config & manifest have strict 0700 / 0600 permissions
    let watch_data = dir.path().join("watch-data");
    let watch_src = dir.path().join("watch-src");
    fs::create_dir_all(&watch_src).unwrap();
    fs::write(watch_src.join("note.md"), "# hi").unwrap();
    let mgr = WatchFolderManager::open(&watch_data, Arc::new(NoopUploader)).unwrap();
    let folder = mgr
        .add(AddWatchFolderInput {
            server_id: "srv-1".into(),
            local_dir: watch_src.to_string_lossy().into(),
            space_slug: "kb".into(),
            remote_prefix: String::new(),
            enabled: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    mgr.sync_folder(&folder.id).await.unwrap();
    assert_eq!(
        fs::metadata(&watch_data).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(watch_data.join("watch-folders.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(watch_data.join(format!("watch-manifest-{}.json", folder.id)))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
