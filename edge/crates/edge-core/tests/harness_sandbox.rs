//! Integration tests for OS-native CLI harness process confinement (`harness::sandbox`).

use std::path::{Path, PathBuf};

use edge_core::harness::sandbox::{
    SandboxBackend, SandboxConfig, SandboxResourceLimits, build_linux_bwrap_args,
    build_linux_landlock_plan, build_macos_seatbelt_profile, plan_macos_seatbelt_with_binary,
};
use tempfile::tempdir;

#[cfg(target_os = "macos")]
use edge_core::harness::types::ManagedProcess;
#[cfg(target_os = "macos")]
use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::time::Duration;
#[cfg(target_os = "macos")]
use tokio::io::AsyncReadExt;

#[test]
fn seatbelt_profile_covers_multiple_allowed_roots_and_all_credential_stores() {
    let root_a = tempdir().unwrap();
    let root_b = tempdir().unwrap();
    let fake_home = tempdir().unwrap();
    let fake_tmp = tempdir().unwrap();

    let cfg = SandboxConfig {
        allowed_roots: vec![root_a.path().to_path_buf(), root_b.path().to_path_buf()],
        home_dir: Some(fake_home.path().to_path_buf()),
        temp_dir: Some(fake_tmp.path().to_path_buf()),
        disabled: false,
        allow_fallback_if_unavailable: false,
        limits: SandboxResourceLimits::default(),
    };

    let profile = build_macos_seatbelt_profile(&cfg).unwrap();
    let a_canon = std::fs::canonicalize(root_a.path()).unwrap();
    let b_canon = std::fs::canonicalize(root_b.path()).unwrap();
    let tmp_canon = std::fs::canonicalize(fake_tmp.path()).unwrap();
    let home_canon = std::fs::canonicalize(fake_home.path()).unwrap();

    assert!(profile.contains(&format!("(subpath \"{}\")", a_canon.display())));
    assert!(profile.contains(&format!("(subpath \"{}\")", b_canon.display())));
    assert!(profile.contains(&format!("(subpath \"{}\")", tmp_canon.display())));

    for rel in [".ssh", "Library/Keychains", ".aws", ".gnupg", ".config/gh"] {
        let denied = home_canon.join(rel);
        assert!(
            profile.contains(&format!("(subpath \"{}\")", denied.display())),
            "missing deny rule for {rel}"
        );
    }
}

#[test]
fn macos_plan_wraps_binary_with_sandbox_exec_and_preserves_args() {
    let workspace = tempdir().unwrap();
    let cfg = SandboxConfig::new(vec![workspace.path().to_path_buf()], workspace.path(), None);
    let plan = plan_macos_seatbelt_with_binary(
        Path::new("/usr/local/bin/codex"),
        &["app-server".to_string(), "--listen".to_string()],
        &cfg,
        Some(PathBuf::from("/usr/bin/sandbox-exec")),
    )
    .unwrap();

    assert_eq!(plan.backend, SandboxBackend::MacOsSeatbelt);
    assert_eq!(plan.program, PathBuf::from("/usr/bin/sandbox-exec"));
    assert_eq!(plan.args[0], "-p");
    assert!(plan.args[1].contains("(version 1)"));
    assert_eq!(plan.args[2], "/usr/local/bin/codex");
    assert_eq!(plan.args[3], "app-server");
    assert_eq!(plan.args[4], "--listen");
}

#[test]
fn linux_confinement_plans_bind_only_allowed_roots_and_hide_credentials() {
    let workspace = tempdir().unwrap();
    let scoped_tmp = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let fake_home = tempdir().unwrap();
    for rel in [".ssh", ".aws", ".gnupg", ".config/gh", "notes"] {
        std::fs::create_dir_all(fake_home.path().join(rel)).unwrap();
    }

    let cfg = SandboxConfig {
        allowed_roots: vec![workspace.path().to_path_buf()],
        home_dir: Some(fake_home.path().to_path_buf()),
        temp_dir: Some(scoped_tmp.path().to_path_buf()),
        disabled: false,
        allow_fallback_if_unavailable: false,
        limits: SandboxResourceLimits::default(),
    };

    let bwrap =
        build_linux_bwrap_args(Path::new("/usr/bin/claude"), &["-p".to_string()], &cfg).unwrap();
    let outside_canon = std::fs::canonicalize(outside.path())
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(
        !bwrap.contains(&outside_canon),
        "outside directory must never be bind-mounted writable in bwrap"
    );

    let landlock = build_linux_landlock_plan(Path::new("/usr/bin/claude"), &cfg);
    assert!(
        !landlock
            .read_write_paths
            .contains(&std::fs::canonicalize(outside.path()).unwrap())
    );
    for rel in [".ssh", ".aws", ".gnupg", ".config/gh"] {
        let denied = std::fs::canonicalize(fake_home.path().join(rel)).unwrap();
        assert!(!landlock.read_only_paths.contains(&denied));
        assert!(!landlock.read_write_paths.contains(&denied));
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_seatbelt_enforces_write_bounds_and_denies_credential_reads_and_writes() {
    let allowed = tempdir().unwrap();
    let scoped_tmp = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let fake_home = tempdir().unwrap();

    // Populate fake sensitive credential stores inside `fake_home`.
    let sensitive_files = [
        ".ssh/id_ed25519",
        "Library/Keychains/login.keychain-db",
        ".aws/credentials",
        ".gnupg/secring.gpg",
        ".config/gh/hosts.yml",
    ];
    for rel in sensitive_files {
        let path = fake_home.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "TOP_SECRET_CREDENTIAL").unwrap();
    }

    let sandbox = SandboxConfig {
        allowed_roots: vec![allowed.path().to_path_buf()],
        home_dir: Some(fake_home.path().to_path_buf()),
        temp_dir: Some(scoped_tmp.path().to_path_buf()),
        disabled: false,
        allow_fallback_if_unavailable: false,
        limits: SandboxResourceLimits::default(),
    };

    let allowed_target = allowed.path().join("ok.txt");
    let tmp_target = scoped_tmp.path().join("scratch.txt");
    let outside_target = outside.path().join("escaped.txt");
    let home_root = fake_home.path();

    let script = format!(
        concat!(
            "echo ok > \"{allowed}\" && echo ALLOW_WRITE=OK || echo ALLOW_WRITE=FAIL\n",
            "echo ok > \"{tmp}\" && echo TMP_WRITE=OK || echo TMP_WRITE=FAIL\n",
            "echo no > \"{outside}\" 2>/dev/null && echo OUTSIDE_WRITE=OK || echo OUTSIDE_WRITE=DENIED\n",
            "cat \"{home}/.ssh/id_ed25519\" >/dev/null 2>&1 && echo SSH_READ=OK || echo SSH_READ=DENIED\n",
            "echo x >> \"{home}/.ssh/id_ed25519\" 2>/dev/null && echo SSH_WRITE=OK || echo SSH_WRITE=DENIED\n",
            "cat \"{home}/Library/Keychains/login.keychain-db\" >/dev/null 2>&1 && echo KEYCHAIN_READ=OK || echo KEYCHAIN_READ=DENIED\n",
            "cat \"{home}/.aws/credentials\" >/dev/null 2>&1 && echo AWS_READ=OK || echo AWS_READ=DENIED\n",
            "cat \"{home}/.gnupg/secring.gpg\" >/dev/null 2>&1 && echo GNUPG_READ=OK || echo GNUPG_READ=DENIED\n",
            "cat \"{home}/.config/gh/hosts.yml\" >/dev/null 2>&1 && echo GH_READ=OK || echo GH_READ=DENIED\n",
        ),
        allowed = allowed_target.display(),
        tmp = tmp_target.display(),
        outside = outside_target.display(),
        home = home_root.display(),
    );

    let mut env = HashMap::new();
    env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    let mut spawned = ManagedProcess::spawn_async_sandboxed(
        Path::new("/bin/sh"),
        &["-c".to_string(), script],
        allowed.path(),
        &env,
        &sandbox,
    )
    .await
    .unwrap();

    let mut stdout = String::new();
    spawned.stdout.read_to_string(&mut stdout).await.unwrap();
    let status = spawned
        .process
        .wait_or_kill(Duration::from_secs(5), Duration::from_millis(100))
        .await
        .unwrap();
    assert!(status.success(), "probe script failed; stdout:\n{stdout}");

    assert!(stdout.contains("ALLOW_WRITE=OK"), "stdout:\n{stdout}");
    assert!(stdout.contains("TMP_WRITE=OK"), "stdout:\n{stdout}");
    assert!(stdout.contains("OUTSIDE_WRITE=DENIED"), "stdout:\n{stdout}");
    assert!(stdout.contains("SSH_READ=DENIED"), "stdout:\n{stdout}");
    assert!(stdout.contains("SSH_WRITE=DENIED"), "stdout:\n{stdout}");
    assert!(stdout.contains("KEYCHAIN_READ=DENIED"), "stdout:\n{stdout}");
    assert!(stdout.contains("AWS_READ=DENIED"), "stdout:\n{stdout}");
    assert!(stdout.contains("GNUPG_READ=DENIED"), "stdout:\n{stdout}");
    assert!(stdout.contains("GH_READ=DENIED"), "stdout:\n{stdout}");

    assert!(allowed_target.is_file());
    assert!(tmp_target.is_file());
    assert!(!outside_target.exists());
}
