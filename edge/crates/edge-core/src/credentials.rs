//! Secure credential storage backed by OS Keyring (macOS Keychain, Windows Credential
//! Manager, Linux pure-Rust `zbus` Secret Service) with a verifiable AES-256-GCM + `zeroize`
//! `0600` encrypted file fallback for headless servers and unsigned dev builds.
//!
//! Plaintext tokens/PATs are NEVER accepted via CLI `argv` and NEVER written to disk unencrypted.

use std::collections::BTreeMap;
use std::fs;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tracing::warn;
use zeroize::Zeroizing;

use crate::error::{EdgeError, EdgeResult};

const KEYRING_SERVICE: &str = "com.fdbase.edge";
const AES_GCM_PREFIX: &str = "enc:aes256gcm:v1:";
const AES_GCM_AAD: &[u8] = b"fdbase-edge-secret:v1";
const AES_KEY_BYTES: usize = 32;
const AES_NONCE_BYTES: usize = 12;

/// Trait implemented by secure secret storage backends.
pub trait CredentialStore: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn set_secret(&self, key: &str, secret: &str) -> EdgeResult<()>;
    fn get_secret(&self, key: &str) -> EdgeResult<Option<Zeroizing<String>>>;
    fn delete_secret(&self, key: &str) -> EdgeResult<bool>;
}

/// OS-native keyring backend powered by `keyring` (`apple-native`, `windows-native`,
/// and Linux pure-Rust `sync-secret-service` / `zbus` + `crypto-rust`).
pub struct KeyringCredentialStore {
    service: String,
}

impl Default for KeyringCredentialStore {
    fn default() -> Self {
        Self::new(KEYRING_SERVICE)
    }
}

impl KeyringCredentialStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, key: &str) -> EdgeResult<keyring::Entry> {
        validate_secret_key(key)?;
        keyring::Entry::new(&self.service, key)
            .map_err(|e| EdgeError::Credentials(format!("keyring init failed: {e}")))
    }
}

impl CredentialStore for KeyringCredentialStore {
    fn backend_name(&self) -> &'static str {
        "os-keyring"
    }

    fn set_secret(&self, key: &str, secret: &str) -> EdgeResult<()> {
        let entry = self.entry(key)?;
        entry
            .set_password(secret)
            .map_err(|e| EdgeError::Credentials(format!("keyring set_password failed: {e}")))
    }

    fn get_secret(&self, key: &str) -> EdgeResult<Option<Zeroizing<String>>> {
        let entry = self.entry(key)?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(Zeroizing::new(pw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(EdgeError::Credentials(format!(
                "keyring get_password failed: {e}"
            ))),
        }
    }

    fn delete_secret(&self, key: &str) -> EdgeResult<bool> {
        let entry = self.entry(key)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(EdgeError::Credentials(format!(
                "keyring delete_credential failed: {e}"
            ))),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u32,
    entries: BTreeMap<String, String>,
}

/// Headless-safe AES-256-GCM encrypted file store (`0700` dir, `0600` key & vault files,
/// zeroized in-memory key and plaintext buffers).
pub struct EncryptedFileCredentialStore {
    vault_path: PathBuf,
    key: Zeroizing<[u8; AES_KEY_BYTES]>,
    lock: Mutex<()>,
}

impl EncryptedFileCredentialStore {
    /// Opens or initializes an encrypted file store inside `dir`.
    pub fn open_in_dir(dir: impl AsRef<Path>) -> EdgeResult<Self> {
        let dir = dir.as_ref();
        ensure_private_dir(dir)?;
        let key_path = dir.join("credentials.key");
        let vault_path = dir.join("credentials.enc.json");
        let key = load_or_create_key_file(&key_path)?;
        Ok(Self {
            vault_path,
            key,
            lock: Mutex::new(()),
        })
    }

    /// Creates a store backed by an explicit 32-byte key (useful for deterministic tests).
    pub fn with_explicit_key(
        vault_path: PathBuf,
        raw_key: [u8; AES_KEY_BYTES],
    ) -> EdgeResult<Self> {
        if let Some(parent) = vault_path.parent() {
            ensure_private_dir(parent)?;
        }
        Ok(Self {
            vault_path,
            key: Zeroizing::new(raw_key),
            lock: Mutex::new(()),
        })
    }

    /// Encrypts a plaintext secret into the versioned AES-256-GCM envelope.
    pub fn encrypt_value(&self, plaintext: &str) -> EdgeResult<String> {
        let cipher = Aes256Gcm::new_from_slice(&*self.key)
            .map_err(|e| EdgeError::Credentials(format!("cipher init failed: {e}")))?;
        let mut nonce_bytes = [0u8; AES_NONCE_BYTES];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: AES_GCM_AAD,
                },
            )
            .map_err(|e| EdgeError::Credentials(format!("AES-256-GCM encryption failed: {e}")))?;

        Ok(format!(
            "{}{}:{}",
            AES_GCM_PREFIX,
            BASE64.encode(nonce_bytes),
            BASE64.encode(ciphertext)
        ))
    }

    /// Decrypts a versioned AES-256-GCM envelope into a zeroizing string buffer.
    pub fn decrypt_value(&self, envelope: &str) -> EdgeResult<Zeroizing<String>> {
        let rest = envelope.strip_prefix(AES_GCM_PREFIX).ok_or_else(|| {
            EdgeError::Credentials("invalid AES-256-GCM ciphertext envelope prefix".to_string())
        })?;
        let (nonce_b64, ct_b64) = rest.split_once(':').ok_or_else(|| {
            EdgeError::Credentials("malformed AES-256-GCM ciphertext envelope".to_string())
        })?;
        let nonce_bytes = BASE64
            .decode(nonce_b64)
            .map_err(|e| EdgeError::Credentials(format!("invalid nonce base64: {e}")))?;
        if nonce_bytes.len() != AES_NONCE_BYTES {
            return Err(EdgeError::Credentials(
                "invalid AES-256-GCM nonce length".to_string(),
            ));
        }
        let ct = BASE64
            .decode(ct_b64)
            .map_err(|e| EdgeError::Credentials(format!("invalid ciphertext base64: {e}")))?;

        let cipher = Aes256Gcm::new_from_slice(&*self.key)
            .map_err(|e| EdgeError::Credentials(format!("cipher init failed: {e}")))?;
        let plain_bytes = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ct,
                        aad: AES_GCM_AAD,
                    },
                )
                .map_err(|_| {
                    EdgeError::Credentials(
                        "AES-256-GCM decryption failed (wrong key or tampered ciphertext)"
                            .to_string(),
                    )
                })?,
        );
        let text = String::from_utf8(plain_bytes.to_vec())
            .map_err(|e| EdgeError::Credentials(format!("decrypted secret is not UTF-8: {e}")))?;
        Ok(Zeroizing::new(text))
    }

    fn read_vault(&self) -> EdgeResult<EncryptedVaultFile> {
        match fs::symlink_metadata(&self.vault_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(EdgeError::Credentials(format!(
                        "refusing to read symlink or non-regular vault file '{}'",
                        self.vault_path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(EncryptedVaultFile {
                    version: 1,
                    entries: BTreeMap::new(),
                });
            }
            Err(e) => return Err(EdgeError::Io(e)),
        }
        let raw = read_regular_file_nofollow(&self.vault_path)?;
        let vault: EncryptedVaultFile = serde_json::from_str(&raw)?;
        for (k, v) in &vault.entries {
            if !v.starts_with(AES_GCM_PREFIX) {
                return Err(EdgeError::Credentials(format!(
                    "refusing to load unencrypted credential entry for key '{k}'"
                )));
            }
        }
        Ok(vault)
    }

    fn write_vault(&self, vault: &EncryptedVaultFile) -> EdgeResult<()> {
        let mut data = serde_json::to_string_pretty(vault)?;
        data.push('\n');
        atomic_write_private_file(&self.vault_path, data.as_bytes())
    }
}

impl CredentialStore for EncryptedFileCredentialStore {
    fn backend_name(&self) -> &'static str {
        "aes-256-gcm-file"
    }

    fn set_secret(&self, key: &str, secret: &str) -> EdgeResult<()> {
        validate_secret_key(key)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| EdgeError::Credentials("credential store mutex poisoned".to_string()))?;
        let mut vault = self.read_vault()?;
        vault.version = 1;
        vault
            .entries
            .insert(key.to_string(), self.encrypt_value(secret)?);
        self.write_vault(&vault)
    }

    fn get_secret(&self, key: &str) -> EdgeResult<Option<Zeroizing<String>>> {
        validate_secret_key(key)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| EdgeError::Credentials("credential store mutex poisoned".to_string()))?;
        let vault = self.read_vault()?;
        match vault.entries.get(key) {
            Some(enc) => Ok(Some(self.decrypt_value(enc)?)),
            None => Ok(None),
        }
    }

    fn delete_secret(&self, key: &str) -> EdgeResult<bool> {
        validate_secret_key(key)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| EdgeError::Credentials("credential store mutex poisoned".to_string()))?;
        let mut vault = self.read_vault()?;
        let removed = vault.entries.remove(key).is_some();
        if removed {
            self.write_vault(&vault)?;
        }
        Ok(removed)
    }
}

/// Hybrid store that uses OS keyring when available and falls back to `aes-256-gcm` `0600`
/// encrypted file storage in headless / CI / unsigned desktop environments.
pub struct HybridCredentialStore {
    keyring: Option<KeyringCredentialStore>,
    file_fallback: EncryptedFileCredentialStore,
}

impl HybridCredentialStore {
    pub fn open(fallback_dir: impl AsRef<Path>, prefer_file_fallback: bool) -> EdgeResult<Self> {
        let file_fallback = EncryptedFileCredentialStore::open_in_dir(fallback_dir)?;
        let keyring = if prefer_file_fallback {
            None
        } else {
            Some(KeyringCredentialStore::default())
        };
        Ok(Self {
            keyring,
            file_fallback,
        })
    }

    pub fn backend_summary(&self) -> &'static str {
        if self.keyring.is_some() {
            "os-keyring+aes-256-gcm-fallback"
        } else {
            "aes-256-gcm-file"
        }
    }
}

impl CredentialStore for HybridCredentialStore {
    fn backend_name(&self) -> &'static str {
        self.backend_summary()
    }

    fn set_secret(&self, key: &str, secret: &str) -> EdgeResult<()> {
        if let Some(ref kr) = self.keyring {
            match kr.set_secret(key, secret) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    warn!(%err, "OS keyring unavailable; storing secret in AES-256-GCM 0600 fallback");
                }
            }
        }
        self.file_fallback.set_secret(key, secret)
    }

    fn get_secret(&self, key: &str) -> EdgeResult<Option<Zeroizing<String>>> {
        if let Some(ref kr) = self.keyring {
            match kr.get_secret(key) {
                Ok(Some(v)) => return Ok(Some(v)),
                Ok(None) => {}
                Err(err) => {
                    warn!(%err, "OS keyring read failed; checking AES-256-GCM 0600 fallback");
                }
            }
        }
        self.file_fallback.get_secret(key)
    }

    fn delete_secret(&self, key: &str) -> EdgeResult<bool> {
        let mut deleted = false;
        if let Some(ref kr) = self.keyring
            && let Ok(true) = kr.delete_secret(key)
        {
            deleted = true;
        }
        if self.file_fallback.delete_secret(key)? {
            deleted = true;
        }
        Ok(deleted)
    }
}

/// Safely acquires a token from an environment variable or a single stdin line,
/// eliminating plaintext PAT leakage via process `argv`.
pub fn read_secret_from_env_or_stdin(env_var: &str) -> EdgeResult<Zeroizing<String>> {
    use std::io::Read;
    if let Ok(val) = std::env::var(env_var) {
        let val = Zeroizing::new(val);
        let trimmed = val.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed));
        }
    }
    let stdin = std::io::stdin();
    let mut line = Zeroizing::new(String::new());
    let mut limited = std::io::BufReader::new(stdin.lock().take(16 * 1024));
    limited.read_line(&mut line)?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        return Err(EdgeError::Auth(format!(
            "missing secret: provide via env {env_var} or stdin (CLI argv is prohibited)"
        )));
    }
    Ok(Zeroizing::new(trimmed))
}

fn validate_secret_key(key: &str) -> EdgeResult<()> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.len() > 160
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(EdgeError::Credentials(format!(
            "invalid secret key '{key}'"
        )));
    }
    Ok(())
}

pub fn ensure_private_dir(dir: &Path) -> EdgeResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let expected_uid = unsafe { libc::geteuid() };
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(EdgeError::Credentials(format!(
                        "private directory '{}' must be a real directory (not a symlink)",
                        dir.display()
                    )));
                }
                if meta.uid() != expected_uid {
                    return Err(EdgeError::Credentials(format!(
                        "private directory '{}' is owned by uid {}, expected {expected_uid}",
                        dir.display(),
                        meta.uid()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
                let meta = fs::symlink_metadata(dir)?;
                if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_uid {
                    return Err(EdgeError::Credentials(format!(
                        "private directory '{}' failed ownership/non-symlink verification",
                        dir.display()
                    )));
                }
            }
            Err(e) => return Err(EdgeError::Io(e)),
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(EdgeError::Credentials(format!(
                        "private directory '{}' must be a real directory (not a symlink)",
                        dir.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(dir)?;
                let meta = fs::symlink_metadata(dir)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(EdgeError::Credentials(format!(
                        "private directory '{}' failed non-symlink directory verification",
                        dir.display()
                    )));
                }
            }
            Err(e) => return Err(EdgeError::Io(e)),
        }
        apply_windows_owner_only_dacl(dir, true)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

pub fn atomic_write_private_file(target: &Path, bytes: &[u8]) -> EdgeResult<()> {
    if let Some(parent) = target.parent() {
        ensure_private_dir(parent)?;
    }
    let suffix: u64 = rand::thread_rng().next_u64();
    let tmp = target.with_extension(format!("tmp.{}.{suffix:016x}", std::process::id()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let write_res = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, target)?;
            if let Some(parent) = target.parent()
                && let Ok(dir_fd) = fs::File::open(parent)
            {
                let _ = dir_fd.sync_all();
            }
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(EdgeError::Io(err));
        }
    }
    #[cfg(windows)]
    {
        use std::io::Write;
        let write_res: EdgeResult<()> = (|| {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            apply_windows_owner_only_dacl(&tmp, false)?;
            windows_atomic_replace(&tmp, target)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, target)?;
    }
    Ok(())
}

#[cfg(windows)]
fn encode_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn apply_windows_owner_only_dacl(path: &Path, is_dir: bool) -> EdgeResult<()> {
    use windows_sys::Win32::Foundation::{BOOL, CloseHandle, ERROR_SUCCESS, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token_handle: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) == 0 {
            return Err(EdgeError::Credentials("OpenProcessToken failed".into()));
        }

        let mut needed: u32 = 0;
        let _ = GetTokenInformation(
            token_handle,
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 {
            CloseHandle(token_handle);
            return Err(EdgeError::Credentials(
                "GetTokenInformation(TokenUser) returned zero length".into(),
            ));
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token_handle,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        CloseHandle(token_handle);
        if ok == 0 {
            return Err(EdgeError::Credentials(
                "GetTokenInformation(TokenUser) failed".into(),
            ));
        }

        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_wide: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide) == 0 || sid_wide.is_null() {
            return Err(EdgeError::Credentials(
                "ConvertSidToStringSidW failed".into(),
            ));
        }

        let mut len = 0usize;
        while *sid_wide.add(len) != 0 {
            len += 1;
        }
        let sid_str = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wide, len));
        LocalFree(sid_wide.cast());

        // Protected DACL granting GENERIC_ALL exclusively to the current user's SID.
        let sddl = if is_dir {
            format!("D:P(A;OICI;GA;;;{sid_str})\0")
        } else {
            format!("D:P(A;;GA;;;{sid_str})\0")
        };
        let sddl_wide: Vec<u16> = sddl.encode_utf16().collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(EdgeError::Credentials(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed".into(),
            ));
        }

        let mut dacl_present: BOOL = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted: BOOL = 0;
        let got_dacl =
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted);
        if got_dacl == 0 || dacl_present == 0 || dacl.is_null() {
            LocalFree(sd);
            return Err(EdgeError::Credentials(
                "GetSecurityDescriptorDacl failed".into(),
            ));
        }

        let path_wide = encode_wide_null(path);
        let status = SetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl.cast_const(),
            std::ptr::null(),
        );
        LocalFree(sd);
        if status != ERROR_SUCCESS {
            return Err(EdgeError::Credentials(format!(
                "SetNamedSecurityInfoW failed for '{}' (win32 error {status})",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn windows_atomic_replace(src: &Path, dst: &Path) -> EdgeResult<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let src_wide = encode_wide_null(src);
    let dst_wide = encode_wide_null(dst);
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(EdgeError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn read_regular_file_nofollow(path: &Path) -> EdgeResult<String> {
    use std::io::Read;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(EdgeError::Credentials(format!(
            "refusing to read non-regular credential file '{}'",
            path.display()
        )));
    }
    let mut buf = String::new();
    file.read_to_string(&mut buf)?;
    Ok(buf)
}

fn load_or_create_key_file(key_path: &Path) -> EdgeResult<Zeroizing<[u8; AES_KEY_BYTES]>> {
    match fs::symlink_metadata(key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(EdgeError::Credentials(format!(
                    "refusing to load non-regular or symlink key file at {}",
                    key_path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
            }
            let raw_hex = Zeroizing::new(read_regular_file_nofollow(key_path)?);
            let decoded = Zeroizing::new(
                hex::decode(raw_hex.trim())
                    .map_err(|e| EdgeError::Credentials(format!("invalid key file hex: {e}")))?,
            );
            if decoded.len() != AES_KEY_BYTES {
                return Err(EdgeError::Credentials(format!(
                    "invalid key file length at {}",
                    key_path.display()
                )));
            }
            let mut out = Zeroizing::new([0u8; AES_KEY_BYTES]);
            out.copy_from_slice(&decoded);
            return Ok(out);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(EdgeError::Io(e)),
    }

    let mut key = Zeroizing::new([0u8; AES_KEY_BYTES]);
    rand::thread_rng().fill_bytes(&mut *key);
    let encoded = Zeroizing::new(hex::encode(*key));
    atomic_write_private_file(key_path, encoded.as_bytes())?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn encrypted_file_store_roundtrip_and_zero_plaintext_on_disk() {
        let dir = tempdir().unwrap();
        let store = EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap();
        let secret = "fdbnode_super_secret_token_2026";
        store.set_secret("server-prod:node_token", secret).unwrap();

        // Raw file must never contain plaintext secret
        let raw_disk = fs::read_to_string(dir.path().join("credentials.enc.json")).unwrap();
        assert!(!raw_disk.contains(secret));
        assert!(raw_disk.contains(AES_GCM_PREFIX));

        let loaded = store
            .get_secret("server-prod:node_token")
            .unwrap()
            .expect("secret should exist");
        assert_eq!(loaded.as_str(), secret);

        // Tampering ciphertext must fail AEAD authentication
        let tampered = raw_disk.replace("enc:aes256gcm:v1:", "enc:aes256gcm:v1:AAAA");
        fs::write(dir.path().join("credentials.enc.json"), tampered).unwrap();
        assert!(store.get_secret("server-prod:node_token").is_err());

        // Fresh store with same key file can delete & re-write cleanly
        fs::remove_file(dir.path().join("credentials.enc.json")).unwrap();
        let store2 = EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap();
        store2.set_secret("k1", "v1").unwrap();
        assert!(store2.delete_secret("k1").unwrap());
        assert!(store2.get_secret("k1").unwrap().is_none());
    }

    #[test]
    fn rejects_unencrypted_vault_entries() {
        let dir = tempdir().unwrap();
        let store = EncryptedFileCredentialStore::open_in_dir(dir.path()).unwrap();
        fs::write(
            dir.path().join("credentials.enc.json"),
            r#"{"version":1,"entries":{"bad":"plaintext_pat"}}"#,
        )
        .unwrap();
        assert!(store.get_secret("bad").is_err());
    }
}
