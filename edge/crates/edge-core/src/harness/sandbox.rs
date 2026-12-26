//! OS-native process confinement for local CLI harnesses (`pi`, `codex`, `claude`, `agy`,
//! `opencode`, `goose`, `gemini`, and ACP engines).
//!
//! Enforces defense-in-depth beyond initial `cwd` validation:
//! - **macOS**: Generates a strict Seatbelt (SBPL v1) profile executed via `/usr/bin/sandbox-exec`,
//!   denying all file writes outside `allowed_roots` + `$TMPDIR` (and standard `/dev` nodes) and
//!   explicitly denying both read and write access to sensitive credential stores (`~/.ssh`,
//!   `~/Library/Keychains`, `~/.aws`, `~/.gnupg`, `~/.config/gh`). Falls back to unconfined
//!   execution ONLY when explicitly opted in (`SandboxConfig::disabled` or
//!   `FDBASE_UNSAFE_DISABLE_HARNESS_SANDBOX=1` / `FDBASE_ALLOW_UNSANDBOXED_HARNESS=1`).
//! - **Linux**: Prefers `bwrap` (Bubblewrap) read-only root mount + writable `allowed_roots` +
//!   `/tmp` + tmpfs-masked credential directories when available and functional; otherwise applies
//!   in-process Linux Landlock LSM (ABI v1+) filesystem confinement + `RLIMIT` ceilings
//!   (`RLIMIT_CORE=0`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, optional `RLIMIT_CPU`) inside `pre_exec`.
//! - **Windows**: Attaches a nested Win32 `JobObject` enforcing committed job memory cap,
//!   active process limit, CPU hard-rate control, and `KILL_ON_JOB_CLOSE`.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use tracing::warn;

use crate::discovery::home_dir_fallback;
use crate::error::{EdgeError, EdgeResult};

/// Explicit opt-in environment variable to disable OS-native CLI harness confinement.
pub const ENV_DISABLE_HARNESS_SANDBOX: &str = "FDBASE_UNSAFE_DISABLE_HARNESS_SANDBOX";
/// Explicit opt-in environment variable allowing fallback when `sandbox-exec` / `bwrap` / Landlock
/// is unavailable on the host OS.
pub const ENV_ALLOW_UNSANDBOXED_FALLBACK: &str = "FDBASE_ALLOW_UNSANDBOXED_HARNESS";

/// Sensitive paths relative to the user's home directory that CLI harnesses must NEVER read or write.
pub const SENSITIVE_HOME_RELATIVE_PATHS: &[&str] =
    &[".ssh", "Library/Keychains", ".aws", ".gnupg", ".config/gh"];

/// Linux-specific sensitive home-relative credential paths.
pub const LINUX_SENSITIVE_HOME_RELATIVE_PATHS: &[&str] = &[".ssh", ".aws", ".gnupg", ".config/gh"];

/// Default committed memory limit for Windows JobObject confinement (4 GiB).
pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default active process ceiling for Windows JobObject confinement.
pub const DEFAULT_MAX_PROCESSES: u32 = 128;
/// Default open file descriptor ceiling (`RLIMIT_NOFILE` on Unix).
pub const DEFAULT_MAX_OPEN_FILES: u64 = 4096;
/// Default maximum single file size written (`RLIMIT_FSIZE` on Linux, 512 MiB).
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 512 * 1024 * 1024;
/// Default CPU rate hard cap on Windows (90% of host CPU).
pub const DEFAULT_WINDOWS_CPU_RATE_PERCENT: u32 = 90;

/// Cross-platform resource ceilings applied alongside OS filesystem confinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxResourceLimits {
    /// Maximum committed memory in bytes (Windows `JOB_OBJECT_LIMIT_JOB_MEMORY`).
    pub max_memory_bytes: Option<u64>,
    /// Maximum concurrent processes in the confined process tree (Windows `ActiveProcessLimit`).
    pub max_processes: Option<u32>,
    /// Optional CPU time limit in seconds (Unix `RLIMIT_CPU` / Windows `PerJobUserTimeLimit`).
    pub max_cpu_seconds: Option<u64>,
    /// Maximum open file descriptors (`RLIMIT_NOFILE` on Unix).
    pub max_open_files: Option<u64>,
    /// Maximum single file size in bytes (`RLIMIT_FSIZE` on Linux).
    pub max_file_size_bytes: Option<u64>,
    /// Hard CPU utilization cap percentage (`1..=100`) on Windows JobObject.
    pub max_cpu_rate_percent: Option<u32>,
}

impl Default for SandboxResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: Some(DEFAULT_MAX_MEMORY_BYTES),
            max_processes: Some(DEFAULT_MAX_PROCESSES),
            max_cpu_seconds: None,
            max_open_files: Some(DEFAULT_MAX_OPEN_FILES),
            max_file_size_bytes: Some(DEFAULT_MAX_FILE_SIZE_BYTES),
            max_cpu_rate_percent: Some(DEFAULT_WINDOWS_CPU_RATE_PERCENT),
        }
    }
}

/// Confinement policy for a spawned CLI harness process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    /// Workspace roots where file writes are allowed.
    pub allowed_roots: Vec<PathBuf>,
    /// User home directory used to derive sensitive credential deny rules.
    pub home_dir: Option<PathBuf>,
    /// Temporary directory where writes are permitted (defaults to `std::env::temp_dir()`).
    pub temp_dir: Option<PathBuf>,
    /// When `true`, explicitly opts out of OS-native confinement (logs a warning).
    pub disabled: bool,
    /// When `true`, logs a warning and falls back to unconfined execution if the host OS sandbox
    /// primitive (e.g. `sandbox-exec` on macOS) is unavailable.
    pub allow_fallback_if_unavailable: bool,
    /// Resource limits enforced via `RLIMIT` (Linux) or `JobObject` (Windows).
    pub limits: SandboxResourceLimits,
}

impl SandboxConfig {
    /// Builds a default confinement configuration scoped to `allowed_roots` + `cwd`.
    pub fn new(allowed_roots: Vec<PathBuf>, cwd: &Path, home_dir: Option<PathBuf>) -> Self {
        let mut roots = allowed_roots;
        if !roots.iter().any(|r| r == cwd) {
            roots.push(cwd.to_path_buf());
        }
        Self {
            allowed_roots: roots,
            home_dir,
            temp_dir: Some(std::env::temp_dir()),
            disabled: env_flag_enabled(ENV_DISABLE_HARNESS_SANDBOX),
            allow_fallback_if_unavailable: env_flag_enabled(ENV_ALLOW_UNSANDBOXED_FALLBACK),
            limits: SandboxResourceLimits::default(),
        }
    }

    /// Convenience constructor when only `cwd` is known (e.g. direct `ManagedProcess::spawn`).
    pub fn for_cwd(cwd: &Path) -> Self {
        Self::new(vec![cwd.to_path_buf()], cwd, home_dir_fallback())
    }

    /// Returns all sensitive home-relative paths that must be denied read/write access.
    pub fn denied_credential_paths(&self, include_macos_keychains: bool) -> Vec<PathBuf> {
        let Some(ref home) = self.home_dir else {
            return Vec::new();
        };
        let rels = if include_macos_keychains {
            SENSITIVE_HOME_RELATIVE_PATHS
        } else {
            LINUX_SENSITIVE_HOME_RELATIVE_PATHS
        };
        let mut out = BTreeSet::new();
        for rel in rels {
            for variant in expand_path_variants(&home.join(rel)) {
                out.insert(variant);
            }
        }
        out.into_iter().collect()
    }

    /// Returns all normalized writable roots (`allowed_roots` + `temp_dir` + `/tmp` on Unix).
    pub fn writable_roots(&self, include_system_tmp: bool) -> Vec<PathBuf> {
        let mut out = BTreeSet::new();
        for root in &self.allowed_roots {
            for variant in expand_path_variants(root) {
                out.insert(variant);
            }
        }
        if let Some(ref tmp) = self.temp_dir {
            for variant in expand_path_variants(tmp) {
                out.insert(variant);
            }
        }
        if include_system_tmp {
            for variant in expand_path_variants(Path::new("/tmp")) {
                out.insert(variant);
            }
        }
        out.into_iter().collect()
    }
}

/// Resolved command invocation produced by OS-native confinement planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinedCommandPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub backend: SandboxBackend,
}

/// Active confinement backend selected for a harness process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxBackend {
    MacOsSeatbelt,
    LinuxBwrap,
    LinuxLandlockRlimit,
    WindowsJobObject,
    UnconfinedOptOut,
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Lexically normalizes a path without requiring it to exist on disk.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Expands a path into both its lexically normalized form and its canonicalized form
/// (resolving symlinks on the longest existing ancestor even when the leaf does not yet exist,
/// which is critical on macOS where `/var` -> `/private/var` and `/tmp` -> `/private/tmp`).
pub fn expand_path_variants(path: &Path) -> Vec<PathBuf> {
    let mut variants = BTreeSet::new();
    let lex = normalize_lexical(path);
    if !lex.as_os_str().is_empty() {
        variants.insert(lex.clone());
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        variants.insert(canon);
    } else {
        // Walk up to the longest existing ancestor so non-existent paths under symlinked
        // directories (e.g. `/var/folders/.../.ssh`) also gain their `/private/...` canonical form.
        let mut suffix_parts: Vec<std::ffi::OsString> = Vec::new();
        let mut cursor = lex.as_path();
        while let Some(name) = cursor.file_name() {
            suffix_parts.push(name.to_os_string());
            let Some(parent) = cursor.parent() else {
                break;
            };
            if parent.as_os_str().is_empty() {
                break;
            }
            if let Ok(mut canon_parent) = std::fs::canonicalize(parent) {
                for part in suffix_parts.iter().rev() {
                    canon_parent.push(part);
                }
                variants.insert(canon_parent);
                break;
            }
            cursor = parent;
        }
    }
    variants.into_iter().collect()
}

/// Escapes a filesystem path for inclusion inside a Seatbelt SBPL double-quoted string literal,
/// rejecting control characters and NUL bytes to prevent profile injection.
pub fn escape_sbpl_path(path: &Path) -> EdgeResult<String> {
    let raw = path.to_str().ok_or_else(|| EdgeError::Harness {
        code: "INVALID_SANDBOX_PATH",
        message: format!("sandbox path is not valid UTF-8: {}", path.display()),
    })?;
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(EdgeError::Harness {
            code: "INVALID_SANDBOX_PATH",
            message: "sandbox path contains empty or illegal control characters".to_string(),
        });
    }
    let mut escaped = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    Ok(escaped)
}

/// Generates a macOS Seatbelt (SBPL v1) confinement profile:
/// 1. Starts with `(allow default)` for normal CLI tool execution (system libraries, compilers,
///    network API calls to model providers).
/// 2. Denies ALL file writes globally via `(deny file-write*)`.
/// 3. Re-allows file writes ONLY to standard device nodes, `allowed_roots`, and `temp_dir`
///    (with canonicalized symlink variants).
/// 4. Explicitly denies BOTH read and write access to sensitive credential stores (`~/.ssh`,
///    `~/Library/Keychains`, `~/.aws`, `~/.gnupg`, `~/.config/gh`) LAST so deny rules override
///    any broader allow rule.
pub fn build_macos_seatbelt_profile(config: &SandboxConfig) -> EdgeResult<String> {
    let mut profile = String::with_capacity(1024);
    profile.push_str("(version 1)\n");
    profile.push_str("(allow default)\n");
    profile.push_str("(deny file-write*)\n");

    profile.push_str("(allow file-write*\n");
    profile.push_str("    (literal \"/dev/null\")\n");
    profile.push_str("    (literal \"/dev/zero\")\n");
    profile.push_str("    (literal \"/dev/tty\")\n");
    profile.push_str("    (literal \"/dev/dtracehelper\")\n");
    profile.push_str("    (regex #\"^/dev/fd/\")\n");

    // Include `/tmp` only if temp_dir is unset or is `/tmp` itself; when a caller sets a custom
    // `temp_dir`, honor it precisely alongside `allowed_roots` without widening writes to `/tmp`.
    let include_system_tmp = config.temp_dir.is_none();
    for writable in config.writable_roots(include_system_tmp) {
        let escaped = escape_sbpl_path(&writable)?;
        profile.push_str(&format!("    (subpath \"{escaped}\")\n"));
    }
    profile.push_str(")\n");

    let denied = config.denied_credential_paths(true);
    if !denied.is_empty() {
        profile.push_str("(deny file-read* file-write*\n");
        for path in denied {
            let escaped = escape_sbpl_path(&path)?;
            profile.push_str(&format!("    (literal \"{escaped}\")\n"));
            profile.push_str(&format!("    (subpath \"{escaped}\")\n"));
        }
        profile.push_str(")\n");
    }

    Ok(profile)
}

/// Builds a Linux `bwrap` (Bubblewrap) argument vector that mounts `/` read-only, binds
/// `allowed_roots` + `/tmp` (+ `$TMPDIR`) read-write, masks sensitive credential directories
/// (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`) with isolated empty tmpfs overlays, and
/// executes `binary` with `args`.
pub fn build_linux_bwrap_args(
    binary: &Path,
    args: &[String],
    config: &SandboxConfig,
) -> EdgeResult<Vec<String>> {
    let mut bwrap_args: Vec<String> = vec![
        "--die-with-parent".to_string(),
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
    ];

    let include_system_tmp = config.temp_dir.is_none();
    let mut writable_binds: Vec<PathBuf> = Vec::new();
    for writable in config.writable_roots(include_system_tmp) {
        if writable.exists() {
            let s = path_to_clean_utf8(&writable)?;
            bwrap_args.push("--bind".to_string());
            bwrap_args.push(s.clone());
            bwrap_args.push(s);
            writable_binds.push(writable);
        }
    }

    // Mask sensitive credential paths without triggering `bwrap` mkdir failures on read-only `/`:
    // - Existing directory -> `--tmpfs <denied>` (hides contents behind an empty tmpfs)
    // - Existing regular file -> `--ro-bind /dev/null <denied>` (avoids ENOTDIR from --tmpfs)
    // - Non-existent path -> only mask with `--tmpfs` when inside a writable `--bind` root
    //   (under read-only `$HOME`, a non-existent path cannot be read or created anyway).
    for denied in config.denied_credential_paths(false) {
        if denied.is_dir() {
            let s = path_to_clean_utf8(&denied)?;
            bwrap_args.push("--tmpfs".to_string());
            bwrap_args.push(s);
        } else if denied.is_file() {
            let s = path_to_clean_utf8(&denied)?;
            bwrap_args.push("--ro-bind".to_string());
            bwrap_args.push("/dev/null".to_string());
            bwrap_args.push(s);
        } else if writable_binds.iter().any(|w| denied.starts_with(w)) {
            let s = path_to_clean_utf8(&denied)?;
            bwrap_args.push("--tmpfs".to_string());
            bwrap_args.push(s);
        }
    }

    bwrap_args.push("--".to_string());
    bwrap_args.push(path_to_clean_utf8(binary)?);
    bwrap_args.extend(args.iter().cloned());
    Ok(bwrap_args)
}

fn path_to_clean_utf8(path: &Path) -> EdgeResult<String> {
    let raw = path.to_str().ok_or_else(|| EdgeError::Harness {
        code: "INVALID_SANDBOX_PATH",
        message: format!("sandbox path is not valid UTF-8: {}", path.display()),
    })?;
    if raw.is_empty() || raw.bytes().any(|b| b == 0) {
        return Err(EdgeError::Harness {
            code: "INVALID_SANDBOX_PATH",
            message: "sandbox path contains NUL or is empty".to_string(),
        });
    }
    Ok(raw.to_string())
}

/// Plans the confined command execution for the current OS.
pub fn plan_confined_command(
    binary: &Path,
    args: &[String],
    config: &SandboxConfig,
) -> EdgeResult<ConfinedCommandPlan> {
    if config.disabled {
        warn!(
            binary = %binary.display(),
            env_flag = ENV_DISABLE_HARNESS_SANDBOX,
            "CLI harness OS sandbox explicitly disabled via opt-out flag"
        );
        return Ok(ConfinedCommandPlan {
            program: binary.to_path_buf(),
            args: args.to_vec(),
            backend: SandboxBackend::UnconfinedOptOut,
        });
    }

    #[cfg(target_os = "macos")]
    {
        plan_macos_seatbelt_with_binary(binary, args, config, locate_macos_sandbox_exec())
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(bwrap_bin) = locate_linux_bwrap() {
            let bwrap_args = build_linux_bwrap_args(binary, args, config)?;
            return Ok(ConfinedCommandPlan {
                program: bwrap_bin,
                args: bwrap_args,
                backend: SandboxBackend::LinuxBwrap,
            });
        }
        Ok(ConfinedCommandPlan {
            program: binary.to_path_buf(),
            args: args.to_vec(),
            backend: SandboxBackend::LinuxLandlockRlimit,
        })
    }

    #[cfg(target_os = "windows")]
    {
        Ok(ConfinedCommandPlan {
            program: binary.to_path_buf(),
            args: args.to_vec(),
            backend: SandboxBackend::WindowsJobObject,
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        warn!(
            binary = %binary.display(),
            "no OS-native CLI harness sandbox implemented for this target platform"
        );
        Ok(ConfinedCommandPlan {
            program: binary.to_path_buf(),
            args: args.to_vec(),
            backend: SandboxBackend::UnconfinedOptOut,
        })
    }
}

/// Plans macOS `sandbox-exec` wrapping with an injectable `sandbox_exec_path` for deterministic testing.
pub fn plan_macos_seatbelt_with_binary(
    binary: &Path,
    args: &[String],
    config: &SandboxConfig,
    sandbox_exec_path: Option<PathBuf>,
) -> EdgeResult<ConfinedCommandPlan> {
    if config.disabled {
        warn!(
            binary = %binary.display(),
            "macOS Seatbelt confinement disabled via explicit opt-out"
        );
        return Ok(ConfinedCommandPlan {
            program: binary.to_path_buf(),
            args: args.to_vec(),
            backend: SandboxBackend::UnconfinedOptOut,
        });
    }

    let Some(sandbox_exec) = sandbox_exec_path else {
        if config.allow_fallback_if_unavailable {
            warn!(
                binary = %binary.display(),
                env_flag = ENV_ALLOW_UNSANDBOXED_FALLBACK,
                "macOS sandbox-exec unavailable; falling back to unconfined execution per explicit opt-in"
            );
            return Ok(ConfinedCommandPlan {
                program: binary.to_path_buf(),
                args: args.to_vec(),
                backend: SandboxBackend::UnconfinedOptOut,
            });
        }
        return Err(EdgeError::Harness {
            code: "SANDBOX_UNAVAILABLE",
            message: "macOS sandbox-exec is unavailable; refusing to spawn unconfined CLI harness"
                .to_string(),
        });
    };

    let profile = build_macos_seatbelt_profile(config)?;
    let mut wrapped_args = Vec::with_capacity(args.len() + 3);
    wrapped_args.push("-p".to_string());
    wrapped_args.push(profile);
    wrapped_args.push(path_to_clean_utf8(binary)?);
    wrapped_args.extend(args.iter().cloned());

    Ok(ConfinedCommandPlan {
        program: sandbox_exec,
        args: wrapped_args,
        backend: SandboxBackend::MacOsSeatbelt,
    })
}

#[cfg(target_os = "macos")]
fn locate_macos_sandbox_exec() -> Option<PathBuf> {
    let canonical = Path::new("/usr/bin/sandbox-exec");
    if canonical.is_file() {
        return Some(canonical.to_path_buf());
    }
    crate::discovery::resolve_binary_in_path("sandbox-exec")
}

#[cfg(target_os = "linux")]
fn locate_linux_bwrap() -> Option<PathBuf> {
    use std::sync::OnceLock;
    static VERIFIED_BWRAP: OnceLock<Option<PathBuf>> = OnceLock::new();
    VERIFIED_BWRAP
        .get_or_init(|| {
            let candidate = ["/usr/bin/bwrap", "/bin/bwrap"]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
                .or_else(|| crate::discovery::resolve_binary_in_path("bwrap"))?;
            // Probe whether unprivileged mount/user namespaces are permitted on this host
            // (Ubuntu 24.04 AppArmor or locked-down containers may block bwrap even when installed).
            let probe_ok = std::process::Command::new(&candidate)
                .args(["--ro-bind", "/", "/", "--", "/bin/true"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if probe_ok {
                Some(candidate)
            } else {
                warn!(
                    bwrap = %candidate.display(),
                    "bwrap is installed but unprivileged namespace setup failed; falling back to Linux Landlock + RLIMIT confinement"
                );
                None
            }
        })
        .clone()
}

/// Pure, cross-platform representation of Linux Landlock path rules computed ahead of `fork()`
/// so the `pre_exec` hook performs zero heap allocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxLandlockPlan {
    /// Paths granted read + execute + write permissions (`allowed_roots`, `/tmp`, `$TMPDIR`, `/dev/null`).
    pub read_write_paths: Vec<PathBuf>,
    /// Paths granted read + execute permissions (system roots + non-sensitive `$HOME` entries).
    pub read_only_paths: Vec<PathBuf>,
    /// Sensitive paths explicitly excluded from both read-only and read-write grants.
    pub excluded_paths: Vec<PathBuf>,
}

/// Computes an allowlist-based Landlock filesystem plan that permits writes strictly in
/// `allowed_roots` + `/tmp` (+ `$TMPDIR`) and excludes `~/.ssh`, `~/.aws`, `~/.gnupg`, and
/// `~/.config/gh` from both read and write grants.
pub fn build_linux_landlock_plan(binary: &Path, config: &SandboxConfig) -> LinuxLandlockPlan {
    let mut rw_set = BTreeSet::new();
    let include_system_tmp = config.temp_dir.is_none();
    for w in config.writable_roots(include_system_tmp) {
        rw_set.insert(w);
    }
    rw_set.insert(PathBuf::from("/dev/null"));

    let excluded_set: BTreeSet<PathBuf> =
        config.denied_credential_paths(false).into_iter().collect();

    let mut ro_set = BTreeSet::new();
    for sys_root in [
        "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/sys", "/dev", "/opt", "/var",
        "/run",
    ] {
        let p = PathBuf::from(sys_root);
        if p.exists() {
            ro_set.insert(p);
        }
    }
    if let Some(bin_parent) = binary.parent() {
        for v in expand_path_variants(bin_parent) {
            if !excluded_set.contains(&v) {
                ro_set.insert(v);
            }
        }
    }

    // Grant read access to non-sensitive entries inside `home_dir` while omitting
    // `.ssh`, `.aws`, `.gnupg`, and `.config/gh`.
    if let Some(ref home) = config.home_dir
        && let Ok(entries) = std::fs::read_dir(home)
    {
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(name_str.as_ref(), ".ssh" | ".aws" | ".gnupg") {
                continue;
            }
            if name_str == ".config" {
                if let Ok(cfg_entries) = std::fs::read_dir(&entry_path) {
                    for cfg_entry in cfg_entries.flatten() {
                        if cfg_entry.file_name().to_string_lossy() == "gh" {
                            continue;
                        }
                        for v in expand_path_variants(&cfg_entry.path()) {
                            if !excluded_set.contains(&v) {
                                ro_set.insert(v);
                            }
                        }
                    }
                }
                continue;
            }
            for v in expand_path_variants(&entry_path) {
                if !excluded_set.contains(&v) {
                    ro_set.insert(v);
                }
            }
        }
    }

    // Remove any excluded paths from both sets as defense-in-depth.
    for ex in &excluded_set {
        rw_set.remove(ex);
        ro_set.remove(ex);
    }

    LinuxLandlockPlan {
        read_write_paths: rw_set.into_iter().collect(),
        read_only_paths: ro_set.into_iter().collect(),
        excluded_paths: excluded_set.into_iter().collect(),
    }
}

/// Linux Landlock ABI v1 filesystem access bitmask constants (kernel 5.13+).
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

/// File-valid read-only Landlock ABI v1 access rights (safe for regular files and devices).
pub const LANDLOCK_FILE_READ_ACCESS: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE;
/// File-valid read-write Landlock ABI v1 access rights (safe for `/dev/null` and regular files).
pub const LANDLOCK_FILE_RW_ACCESS: u64 = LANDLOCK_FILE_READ_ACCESS | LANDLOCK_ACCESS_FS_WRITE_FILE;
/// Directory-only Landlock ABI v1 access rights (passing these on a non-directory fd returns `-EINVAL`).
pub const LANDLOCK_DIR_ONLY_ACCESS: u64 = LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;
/// Directory read-only Landlock ABI v1 access rights.
pub const LANDLOCK_DIR_READ_ACCESS: u64 = LANDLOCK_FILE_READ_ACCESS | LANDLOCK_ACCESS_FS_READ_DIR;
/// Full Landlock ABI v1 directory read-write access rights.
pub const LANDLOCK_ALL_V1_ACCESS: u64 = LANDLOCK_FILE_RW_ACCESS | LANDLOCK_DIR_ONLY_ACCESS;

/// Computes a kernel-valid Landlock ABI v1 access mask for a target inode, stripping
/// directory-only flags when `is_dir == false` so `landlock_add_rule(2)` never fails
/// with `-EINVAL` on non-directory paths (e.g. `/dev/null` or `~/.gitconfig`).
pub const fn landlock_access_mask(writable: bool, is_dir: bool) -> u64 {
    match (writable, is_dir) {
        (true, true) => LANDLOCK_ALL_V1_ACCESS,
        (true, false) => LANDLOCK_FILE_RW_ACCESS,
        (false, true) => LANDLOCK_DIR_READ_ACCESS,
        (false, false) => LANDLOCK_FILE_READ_ACCESS,
    }
}

fn is_landlock_unsupported_errno(errno: i32) -> bool {
    #[cfg(unix)]
    {
        errno == libc::ENOSYS || errno == libc::EOPNOTSUPP
    }
    #[cfg(not(unix))]
    {
        errno == 38 || errno == 95
    }
}

/// Decides whether a Linux Landlock error should fail closed (`Err`) or fall back to
/// `RLIMIT`-only execution (`Ok(())`) when the kernel lacks Landlock (`ENOSYS`/`EOPNOTSUPP`)
/// AND the caller explicitly opted in (`allow_fallback == true`).
pub fn resolve_landlock_error(err: std::io::Error, allow_fallback: bool) -> std::io::Result<()> {
    let unsupported = err
        .raw_os_error()
        .is_some_and(is_landlock_unsupported_errno);
    if allow_fallback && unsupported {
        Ok(())
    } else {
        Err(err)
    }
}

/// Applies Linux `RLIMIT` ceilings and Landlock LSM filesystem confinement inside `Command::pre_exec`.
#[cfg(target_os = "linux")]
pub fn install_linux_pre_exec_confinement(
    cmd: &mut tokio::process::Command,
    binary: &Path,
    config: &SandboxConfig,
) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let plan = build_linux_landlock_plan(binary, config);
    let limits = config.limits;
    let allow_fallback = config.allow_fallback_if_unavailable;

    let mut rw_cstrings = Vec::new();
    for p in &plan.read_write_paths {
        if p.exists()
            && let Ok(c) = CString::new(p.as_os_str().as_bytes())
        {
            rw_cstrings.push(c);
        }
    }
    let mut ro_cstrings = Vec::new();
    for p in &plan.read_only_paths {
        if p.exists()
            && let Ok(c) = CString::new(p.as_os_str().as_bytes())
        {
            ro_cstrings.push(c);
        }
    }

    // SAFETY: `pre_exec` executes only async-signal-safe syscalls (`setrlimit`, `prctl`,
    // `open`, `fstat`, `close`, `syscall(SYS_landlock_*)`) using pre-allocated `CString` buffers.
    unsafe {
        cmd.pre_exec(move || {
            apply_linux_rlimits(limits)?;
            if let Err(err) = apply_linux_landlock(&rw_cstrings, &ro_cstrings) {
                resolve_landlock_error(err, allow_fallback)?;
            }
            Ok(())
        });
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_rlimits(limits: SandboxResourceLimits) -> std::io::Result<()> {
    fn clamp_rlimit(resource: libc::__rlimit_resource_t, target: u64) {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `cur` is a valid stack-allocated `rlimit`.
        if unsafe { libc::getrlimit(resource, &mut cur) } == 0 {
            let new_max = cur.rlim_max.min(target);
            let new_cur = cur.rlim_cur.min(new_max);
            let updated = libc::rlimit {
                rlim_cur: new_cur,
                rlim_max: new_max,
            };
            // SAFETY: `updated` never raises `rlim_max`.
            let _ = unsafe { libc::setrlimit(resource, &updated) };
        }
    }

    // Always disable core dumps to prevent secret leakage on crash.
    clamp_rlimit(libc::RLIMIT_CORE, 0);
    if let Some(nofile) = limits.max_open_files {
        clamp_rlimit(libc::RLIMIT_NOFILE, nofile);
    }
    if let Some(fsize) = limits.max_file_size_bytes {
        clamp_rlimit(libc::RLIMIT_FSIZE, fsize);
    }
    if let Some(cpu_secs) = limits.max_cpu_seconds {
        clamp_rlimit(libc::RLIMIT_CPU, cpu_secs);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_linux_landlock(
    rw_paths: &[std::ffi::CString],
    ro_paths: &[std::ffi::CString],
) -> std::io::Result<()> {
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: LANDLOCK_ALL_V1_ACCESS,
    };

    // SAFETY: `SYS_landlock_create_ruleset` with valid `attr` pointer and size.
    let ruleset_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ruleset_fd = ruleset_fd as libc::c_int;

    let add_path_rule = |path: &std::ffi::CString, writable: bool| {
        // SAFETY: opening an existing path with `O_PATH | O_CLOEXEC`.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        // Inspect the opened inode directly via `fstat(2)` (supported on `O_PATH` fds since Linux 3.6)
        // so non-directory paths (`/dev/null`, `~/.gitconfig`) receive file-only access masks.
        // SAFETY: `st` is zero-initialized stack memory passed to `fstat` on a valid `fd`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            // SAFETY: closing our own fd.
            unsafe {
                libc::close(fd);
            }
            return;
        }
        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let access = landlock_access_mask(writable, is_dir);
        let rule = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        // SAFETY: `SYS_landlock_add_rule` with valid `ruleset_fd` and `rule`.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        // SAFETY: closing our own fd.
        unsafe {
            libc::close(fd);
        }
    };

    for p in rw_paths {
        add_path_rule(p, true);
    }
    for p in ro_paths {
        add_path_rule(p, false);
    }

    // Landlock requires PR_SET_NO_NEW_PRIVS before `landlock_restrict_self`.
    // SAFETY: standard `prctl` syscall.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(ruleset_fd);
        }
        return Err(err);
    }

    // SAFETY: `SYS_landlock_restrict_self` enforces the ruleset on this child process.
    let restrict_rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) };
    let restrict_err = if restrict_rc < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: closing ruleset fd after restriction is applied.
    unsafe {
        libc::close(ruleset_fd);
    }
    match restrict_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Owned Windows JobObject handle enforcing memory, active-process, and CPU hard-cap limits.
#[cfg(windows)]
pub struct WindowsResourceJob {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
// SAFETY: Win32 JobObject HANDLEs are kernel objects safe to move/close across threads.
unsafe impl Send for WindowsResourceJob {}
#[cfg(windows)]
// SAFETY: Handle is only read/closed on Drop and never mutated concurrently.
unsafe impl Sync for WindowsResourceJob {}

#[cfg(windows)]
impl Drop for WindowsResourceJob {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: closing owned JobObject handle.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

/// Pure helper computing normalized Windows CPU rate control units (1..=10_000, where 100 == 1%).
pub fn windows_cpu_rate_units(percent: u32) -> u32 {
    percent.clamp(1, 100) * 100
}

/// Attaches a nested Win32 `JobObject` with memory, process-count, and CPU hard-cap limits
/// to a newly spawned child process by PID.
#[cfg(windows)]
pub fn attach_windows_job_limits(
    pid: u32,
    limits: SandboxResourceLimits,
) -> EdgeResult<WindowsResourceJob> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
        JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    // SAFETY: creating an unnamed JobObject with default security attributes.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(EdgeError::Harness {
            code: "SANDBOX_ERROR",
            message: format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    let guard = WindowsResourceJob { handle: job };

    // SAFETY: zero-initializing C struct before populating limit fields.
    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    let mut flags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

    if let Some(mem_bytes) = limits.max_memory_bytes {
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext.JobMemoryLimit = usize::try_from(mem_bytes).unwrap_or(usize::MAX);
    }
    if let Some(max_procs) = limits.max_processes {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = max_procs.max(1);
    }
    if let Some(cpu_secs) = limits.max_cpu_seconds {
        flags |= JOB_OBJECT_LIMIT_JOB_TIME;
        // Win32 job time is in 100-nanosecond ticks.
        ext.BasicLimitInformation.PerJobUserTimeLimit =
            i64::try_from(cpu_secs.saturating_mul(10_000_000)).unwrap_or(i64::MAX);
    }
    ext.BasicLimitInformation.LimitFlags = flags;

    // SAFETY: setting extended limit info on our newly created JobObject.
    let ok = unsafe {
        SetInformationJobObject(
            guard.handle,
            JobObjectExtendedLimitInformation,
            (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(EdgeError::Harness {
            code: "SANDBOX_ERROR",
            message: format!(
                "SetInformationJobObject(ExtendedLimit) failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }

    if let Some(cpu_pct) = limits.max_cpu_rate_percent {
        // SAFETY: zero-initializing C struct with union payload.
        let mut cpu_info: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = unsafe { zeroed() };
        cpu_info.ControlFlags =
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpu_info.Anonymous.CpuRate = windows_cpu_rate_units(cpu_pct);
        // SAFETY: setting CPU rate hard cap on our JobObject.
        let cpu_ok = unsafe {
            SetInformationJobObject(
                guard.handle,
                JobObjectCpuRateControlInformation,
                (&cpu_info as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast(),
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            )
        };
        if cpu_ok == 0 {
            warn!(
                error = %std::io::Error::last_os_error(),
                "SetInformationJobObject(CpuRateControl) failed; continuing with memory/process limits"
            );
        }
    }

    // SAFETY: opening child process handle to assign it to the resource JobObject.
    let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
    if proc_handle.is_null() {
        warn!(
            pid,
            error = %std::io::Error::last_os_error(),
            "OpenProcess failed when attaching Windows JobObject resource limits"
        );
        return Ok(guard);
    }

    // SAFETY: assigning valid child process handle to our JobObject, then closing process handle.
    let assign_ok = unsafe { AssignProcessToJobObject(guard.handle, proc_handle) };
    unsafe {
        CloseHandle(proc_handle);
    }
    if assign_ok == 0 {
        warn!(
            pid,
            error = %std::io::Error::last_os_error(),
            "AssignProcessToJobObject failed; process remains under process-wrap kill job"
        );
    }

    Ok(guard)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn seatbelt_profile_restricts_writes_and_denies_sensitive_credential_paths() {
        let workspace = tempdir().unwrap();
        let fake_home = tempdir().unwrap();
        let fake_tmp = tempdir().unwrap();

        let cfg = SandboxConfig {
            allowed_roots: vec![workspace.path().to_path_buf()],
            home_dir: Some(fake_home.path().to_path_buf()),
            temp_dir: Some(fake_tmp.path().to_path_buf()),
            disabled: false,
            allow_fallback_if_unavailable: false,
            limits: SandboxResourceLimits::default(),
        };

        let profile = build_macos_seatbelt_profile(&cfg).unwrap();
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("(allow file-write*"));

        // Writable roots include workspace + temp_dir (canonicalized).
        let ws_canon = std::fs::canonicalize(workspace.path()).unwrap();
        let tmp_canon = std::fs::canonicalize(fake_tmp.path()).unwrap();
        assert!(
            profile.contains(&format!("(subpath \"{}\")", ws_canon.display())),
            "profile should allow writes in allowed_roots:\n{profile}"
        );
        assert!(
            profile.contains(&format!("(subpath \"{}\")", tmp_canon.display())),
            "profile should allow writes in temp_dir:\n{profile}"
        );

        // Sensitive credential paths are explicitly denied for BOTH read and write, placed AFTER allow.
        let allow_pos = profile.find("(allow file-write*").unwrap();
        let deny_cred_pos = profile.find("(deny file-read* file-write*").unwrap();
        assert!(
            deny_cred_pos > allow_pos,
            "credential deny block must come after allow file-write* so deny takes precedence"
        );

        let home_canon = std::fs::canonicalize(fake_home.path()).unwrap();
        for rel in [".ssh", "Library/Keychains", ".aws", ".gnupg", ".config/gh"] {
            let expected = home_canon.join(rel);
            assert!(
                profile.contains(&format!("(subpath \"{}\")", expected.display())),
                "missing credential deny rule for {rel}:\n{profile}"
            );
        }
    }

    #[test]
    fn seatbelt_plan_fails_closed_when_sandbox_exec_missing_unless_opt_in() {
        let workspace = tempdir().unwrap();
        let cfg_strict = SandboxConfig {
            allowed_roots: vec![workspace.path().to_path_buf()],
            home_dir: None,
            temp_dir: Some(workspace.path().to_path_buf()),
            disabled: false,
            allow_fallback_if_unavailable: false,
            limits: SandboxResourceLimits::default(),
        };
        let err = plan_macos_seatbelt_with_binary(
            Path::new("/bin/echo"),
            &["hi".to_string()],
            &cfg_strict,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("sandbox-exec is unavailable"));

        let mut cfg_opt_in = cfg_strict.clone();
        cfg_opt_in.allow_fallback_if_unavailable = true;
        let fallback_plan = plan_macos_seatbelt_with_binary(
            Path::new("/bin/echo"),
            &["hi".to_string()],
            &cfg_opt_in,
            None,
        )
        .unwrap();
        assert_eq!(fallback_plan.backend, SandboxBackend::UnconfinedOptOut);
        assert_eq!(fallback_plan.program, PathBuf::from("/bin/echo"));
    }

    #[test]
    fn escape_sbpl_path_blocks_control_chars_and_escapes_quotes() {
        let escaped = escape_sbpl_path(Path::new("/tmp/dir\"with\\quote")).unwrap();
        assert_eq!(escaped, "/tmp/dir\\\"with\\\\quote");

        assert!(escape_sbpl_path(Path::new("/tmp/bad\nline")).is_err());
        assert!(escape_sbpl_path(Path::new("")).is_err());
    }

    #[test]
    fn linux_bwrap_and_landlock_plans_restrict_writes_and_exclude_credentials() {
        let workspace = tempdir().unwrap();
        let fake_home = tempdir().unwrap();
        std::fs::create_dir_all(fake_home.path().join(".ssh")).unwrap();
        std::fs::create_dir_all(fake_home.path().join(".aws")).unwrap();
        std::fs::create_dir_all(fake_home.path().join(".gnupg")).unwrap();
        std::fs::create_dir_all(fake_home.path().join(".config/gh")).unwrap();
        std::fs::create_dir_all(fake_home.path().join(".config/safe-tool")).unwrap();
        std::fs::create_dir_all(fake_home.path().join("projects")).unwrap();

        let cfg = SandboxConfig {
            allowed_roots: vec![workspace.path().to_path_buf()],
            home_dir: Some(fake_home.path().to_path_buf()),
            temp_dir: Some(PathBuf::from("/tmp")),
            disabled: false,
            allow_fallback_if_unavailable: false,
            limits: SandboxResourceLimits::default(),
        };

        let bwrap_args =
            build_linux_bwrap_args(Path::new("/usr/bin/env"), &["sh".to_string()], &cfg).unwrap();
        assert!(bwrap_args.windows(3).any(|w| w == ["--ro-bind", "/", "/"]));
        let ws_canon = std::fs::canonicalize(workspace.path()).unwrap();
        let ws_str = ws_canon.to_string_lossy().to_string();
        assert!(
            bwrap_args
                .windows(3)
                .any(|w| w[0] == "--bind" && w[1] == ws_str && w[2] == ws_str)
        );
        for rel in [".ssh", ".aws", ".gnupg", ".config/gh"] {
            let denied = std::fs::canonicalize(fake_home.path().join(rel))
                .unwrap()
                .to_string_lossy()
                .to_string();
            assert!(
                bwrap_args
                    .windows(2)
                    .any(|w| w[0] == "--tmpfs" && w[1] == denied),
                "expected bwrap --tmpfs mask for {rel}"
            );
        }

        let ll_plan = build_linux_landlock_plan(Path::new("/usr/bin/env"), &cfg);
        assert!(ll_plan.read_write_paths.contains(&ws_canon));
        let safe_projects = std::fs::canonicalize(fake_home.path().join("projects")).unwrap();
        let safe_cfg = std::fs::canonicalize(fake_home.path().join(".config/safe-tool")).unwrap();
        assert!(ll_plan.read_only_paths.contains(&safe_projects));
        assert!(ll_plan.read_only_paths.contains(&safe_cfg));
        for rel in [".ssh", ".aws", ".gnupg", ".config/gh"] {
            let denied = std::fs::canonicalize(fake_home.path().join(rel)).unwrap();
            assert!(!ll_plan.read_only_paths.contains(&denied));
            assert!(!ll_plan.read_write_paths.contains(&denied));
            assert!(ll_plan.excluded_paths.contains(&denied));
        }
    }

    #[test]
    fn linux_bwrap_skips_missing_credential_dirs_under_readonly_home_and_masks_regular_files() {
        let workspace = tempdir().unwrap();
        let scoped_tmp = tempdir().unwrap();
        let fake_home = tempdir().unwrap();
        // `.ssh` exists as a dir; `.aws` exists as a regular file; `.gnupg` & `.config/gh` do NOT exist.
        std::fs::create_dir_all(fake_home.path().join(".ssh")).unwrap();
        std::fs::write(fake_home.path().join(".aws"), "secret-file").unwrap();

        // Use a dedicated `scoped_tmp` (not `/tmp`) so `fake_home` is strictly outside all writable
        // bind roots on both Linux (where `tempdir()` lives under `/tmp`) and macOS.
        let cfg = SandboxConfig {
            allowed_roots: vec![workspace.path().to_path_buf()],
            home_dir: Some(fake_home.path().to_path_buf()),
            temp_dir: Some(scoped_tmp.path().to_path_buf()),
            disabled: false,
            allow_fallback_if_unavailable: false,
            limits: SandboxResourceLimits::default(),
        };

        let bwrap_args =
            build_linux_bwrap_args(Path::new("/usr/bin/env"), &["sh".to_string()], &cfg).unwrap();

        let ssh_canon = std::fs::canonicalize(fake_home.path().join(".ssh"))
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(
            bwrap_args
                .windows(2)
                .any(|w| w[0] == "--tmpfs" && w[1] == ssh_canon),
            "existing directory .ssh must be masked with --tmpfs"
        );

        let aws_canon = std::fs::canonicalize(fake_home.path().join(".aws"))
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(
            bwrap_args
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == aws_canon),
            "regular file .aws must be masked with --ro-bind /dev/null, not --tmpfs"
        );
        assert!(
            !bwrap_args
                .windows(2)
                .any(|w| w[0] == "--tmpfs" && w[1] == aws_canon),
            "regular file .aws must never receive --tmpfs"
        );

        // Missing `.gnupg` under read-only `$HOME` must NOT emit `--tmpfs` (would fail mkdir on RO root).
        let gnupg_missing = fake_home.path().join(".gnupg");
        for variant in expand_path_variants(&gnupg_missing) {
            let v_str = variant.to_string_lossy().to_string();
            assert!(
                !bwrap_args
                    .windows(2)
                    .any(|w| w[0] == "--tmpfs" && w[1] == v_str),
                "non-existent .gnupg under read-only home must not emit --tmpfs: {bwrap_args:?}"
            );
        }

        // Also verify an explicit non-existent home path outside `/tmp` is skipped cleanly even when
        // `temp_dir` is `/tmp`.
        let cfg_ro_home = SandboxConfig {
            allowed_roots: vec![workspace.path().to_path_buf()],
            home_dir: Some(PathBuf::from("/var/empty/fdbase-ro-home")),
            temp_dir: Some(PathBuf::from("/tmp")),
            disabled: false,
            allow_fallback_if_unavailable: false,
            limits: SandboxResourceLimits::default(),
        };
        let bwrap_ro =
            build_linux_bwrap_args(Path::new("/usr/bin/env"), &["sh".to_string()], &cfg_ro_home)
                .unwrap();
        assert!(
            !bwrap_ro.iter().any(|arg| arg.contains("fdbase-ro-home")),
            "non-existent credential dirs under read-only home must not emit --tmpfs: {bwrap_ro:?}"
        );

        // If `allowed_roots` happens to include `home_dir` (writable bind), missing `.gnupg` IS masked.
        let cfg_home_writable = SandboxConfig {
            allowed_roots: vec![fake_home.path().to_path_buf()],
            home_dir: Some(fake_home.path().to_path_buf()),
            temp_dir: Some(scoped_tmp.path().to_path_buf()),
            disabled: false,
            allow_fallback_if_unavailable: false,
            limits: SandboxResourceLimits::default(),
        };
        let bwrap_writable = build_linux_bwrap_args(
            Path::new("/usr/bin/env"),
            &["sh".to_string()],
            &cfg_home_writable,
        )
        .unwrap();
        let home_canon = std::fs::canonicalize(fake_home.path()).unwrap();
        let gnupg_canon = home_canon.join(".gnupg").to_string_lossy().to_string();
        assert!(
            bwrap_writable
                .windows(2)
                .any(|w| w[0] == "--tmpfs" && w[1] == gnupg_canon),
            "missing .gnupg inside writable allowed_root should be masked with --tmpfs"
        );
    }

    #[test]
    fn landlock_access_mask_strips_directory_only_bits_for_non_directories() {
        let dir_rw = landlock_access_mask(true, true);
        assert_eq!(dir_rw, LANDLOCK_ALL_V1_ACCESS);
        assert_ne!(dir_rw & LANDLOCK_DIR_ONLY_ACCESS, 0);

        let file_rw = landlock_access_mask(true, false);
        assert_eq!(file_rw, LANDLOCK_FILE_RW_ACCESS);
        assert_eq!(
            file_rw & LANDLOCK_DIR_ONLY_ACCESS,
            0,
            "RW non-directory (/dev/null) must have zero directory-only Landlock bits"
        );
        assert_ne!(file_rw & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);

        let dir_ro = landlock_access_mask(false, true);
        assert_eq!(dir_ro, LANDLOCK_DIR_READ_ACCESS);
        assert_eq!(dir_ro & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_ne!(dir_ro & LANDLOCK_ACCESS_FS_READ_DIR, 0);

        let file_ro = landlock_access_mask(false, false);
        assert_eq!(file_ro, LANDLOCK_FILE_READ_ACCESS);
        assert_eq!(
            file_ro & LANDLOCK_DIR_ONLY_ACCESS,
            0,
            "RO non-directory (~/.gitconfig) must have zero directory-only Landlock bits"
        );
        assert_eq!(file_ro & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
    }

    #[test]
    fn resolve_landlock_error_fails_closed_unless_explicit_fallback_for_enosys_or_eopnotsupp() {
        #[cfg(unix)]
        let (enosys, eopnotsupp, eperm) = (libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM);
        #[cfg(not(unix))]
        let (enosys, eopnotsupp, eperm) = (38, 95, 1);

        // Fail-closed when allow_fallback == false
        assert!(resolve_landlock_error(std::io::Error::from_raw_os_error(enosys), false).is_err());
        assert!(
            resolve_landlock_error(std::io::Error::from_raw_os_error(eopnotsupp), false).is_err()
        );
        assert!(resolve_landlock_error(std::io::Error::from_raw_os_error(eperm), false).is_err());

        // Explicit opt-in fallback succeeds ONLY for ENOSYS / EOPNOTSUPP
        assert!(resolve_landlock_error(std::io::Error::from_raw_os_error(enosys), true).is_ok());
        assert!(
            resolve_landlock_error(std::io::Error::from_raw_os_error(eopnotsupp), true).is_ok()
        );
        // Unexpected errno MUST still fail closed even when allow_fallback == true
        assert!(resolve_landlock_error(std::io::Error::from_raw_os_error(eperm), true).is_err());
    }

    #[test]
    fn windows_cpu_rate_units_clamps_percentage() {
        assert_eq!(windows_cpu_rate_units(0), 100);
        assert_eq!(windows_cpu_rate_units(90), 9000);
        assert_eq!(windows_cpu_rate_units(150), 10_000);
    }
}
