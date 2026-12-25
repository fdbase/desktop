//! Live `watch_folder` debounce coalescing, `.gitignore` + hardcoded ignore-pattern filtering,
//! symlink rejection (`O_NOFOLLOW` + canonicalize jail), and bounded streaming fingerprint tests.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use edge_core::watch_folder::{
    AddWatchFolderInput, BoxFuture, UploadPayload, WatchFolderManager, WatchUploader,
    fingerprint_file_streaming_bounded,
};
use tempfile::tempdir;
use tokio::sync::{Mutex, Notify};

struct NotifyingUploader {
    uploads: Mutex<Vec<UploadPayload>>,
    notify: Arc<Notify>,
}

impl WatchUploader for NotifyingUploader {
    fn upload<'a>(&'a self, payload: UploadPayload) -> BoxFuture<'a, edge_core::EdgeResult<()>> {
        Box::pin(async move {
            self.uploads.lock().await.push(payload);
            self.notify.notify_waiters();
            Ok(())
        })
    }
}

#[tokio::test]
async fn watch_folder_live_debounce_coalesces_writes_and_skips_ignored_and_symlinks() {
    let data_dir = tempdir().unwrap();
    let watch_dir = tempdir().unwrap();
    let outside_dir = tempdir().unwrap();

    fs::write(outside_dir.path().join("outside-secret.txt"), "top-secret").unwrap();
    fs::write(
        watch_dir.path().join(".gitignore"),
        "*.log\nbuild/\n!.env\n",
    )
    .unwrap();
    fs::create_dir_all(watch_dir.path().join("build")).unwrap();

    let notify = Arc::new(Notify::new());
    let uploader = Arc::new(NotifyingUploader {
        uploads: Mutex::new(Vec::new()),
        notify: Arc::clone(&notify),
    });

    // Short 100ms debounce for fast deterministic coalescing verification
    let mgr = WatchFolderManager::open_with_debounce(
        data_dir.path(),
        uploader.clone(),
        Duration::from_millis(100),
    )
    .unwrap();

    let folder = mgr
        .add(AddWatchFolderInput {
            server_id: "srv-live".into(),
            local_dir: watch_dir.path().to_string_lossy().into(),
            space_slug: "live-kb".into(),
            remote_prefix: "docs".into(),
            enabled: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(folder.watching, "enabled watch folder must start watching");

    // Seed ignored/blacklisted/symlink files + rapid burst of writes to `notes.md`
    fs::write(watch_dir.path().join("debug.log"), "ignored by gitignore").unwrap();
    fs::write(watch_dir.path().join("build/out.txt"), "ignored build dir").unwrap();
    fs::write(watch_dir.path().join(".env"), "API_KEY=must-never-sync").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(
            outside_dir.path().join("outside-secret.txt"),
            watch_dir.path().join("escape.md"),
        )
        .unwrap();
        symlink(outside_dir.path(), watch_dir.path().join("escape-dir")).unwrap();
    }

    // Rapid burst of 3 writes to the same file within a few ms -> debouncer coalesces to latest content
    let notes_path = watch_dir.path().join("notes.md");
    fs::write(&notes_path, "draft-v1").unwrap();
    fs::write(&notes_path, "draft-v2").unwrap();
    fs::write(&notes_path, "final-v3").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&notes_path, watch_dir.path().join("internal-link.md")).unwrap();
    }

    // Wait reactively for the debounced watcher to upload `docs/notes.md` with `"final-v3"`
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notified = notify.notified();
            {
                let ups = uploader.uploads.lock().await;
                if ups
                    .iter()
                    .any(|u| u.rel_path == "docs/notes.md" && u.bytes == b"final-v3")
                {
                    return;
                }
            }
            notified.await;
        }
    })
    .await
    .expect("live watch debouncer must sync notes.md with final-v3");

    mgr.stop_all().await;

    let ups = uploader.uploads.lock().await;
    let paths: Vec<&str> = ups.iter().map(|u| u.rel_path.as_str()).collect();
    assert!(paths.contains(&"docs/notes.md"));
    assert!(
        !paths.iter().any(|p| p.contains(".log")
            || p.contains("build/")
            || p.contains(".env")
            || p.contains("escape")
            || p.contains("internal-link")),
        "ignored/blacklisted/symlink paths must NEVER be uploaded, got: {paths:?}"
    );
    // Burst of 3 writes should coalesce (<= 2 uploads even under slow FS notification delivery)
    let notes_uploads = ups.iter().filter(|u| u.rel_path == "docs/notes.md").count();
    assert!(
        notes_uploads <= 2,
        "rapid burst should coalesce via debouncer, saw {notes_uploads} uploads"
    );
}

#[tokio::test]
async fn watch_folder_streaming_fingerprint_rejects_symlinks_and_enforces_byte_cap() {
    let dir = tempdir().unwrap();
    let real_file = dir.path().join("payload.bin");
    fs::write(&real_file, vec![b'K'; 4096]).unwrap();

    // Bounded reader aborts when file exceeds max_bytes ceiling
    let err = fingerprint_file_streaming_bounded(&real_file, 1024)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("exceeded maximum allowed size"),
        "unexpected error: {err}"
    );

    // Exact boundary succeeds
    let fp = fingerprint_file_streaming_bounded(&real_file, 4096)
        .await
        .unwrap();
    assert_eq!(fp.size_bytes, 4096);

    // Unix O_NOFOLLOW rejects symlink target
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym = dir.path().join("sym.bin");
        symlink(&real_file, &sym).unwrap();
        assert!(
            fingerprint_file_streaming_bounded(&sym, 8192)
                .await
                .is_err(),
            "O_NOFOLLOW must reject symlinked file during streaming fingerprint"
        );
    }
}
