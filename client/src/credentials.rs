//! Secure per-source bearer token storage for `add-on-me`.
//!
//! Tokens are NEVER stored in `settings.kdl` and NEVER included in exported
//! profiles (`export_profile`).
//!
//! - On Windows (production settings path), tokens are stored in **Windows
//!   Credential Manager** (`CredWriteW` / `CredReadW` / `CredDeleteW`) under
//!   target `add-on-me:<source_url>`.
//! - On Unix (and in isolated custom/test settings paths), tokens are stored in
//!   a separate `credentials.json` file beside `settings.kdl` with mode `0600`,
//!   written atomically and refusing symlinks.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};

const MAX_CREDS_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone)]
pub struct CredentialStore {
    file_path: PathBuf,
    #[cfg(windows)]
    use_win_credman: bool,
}

impl CredentialStore {
    pub fn for_settings(settings_path: &Path) -> Self {
        let file_path = settings_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("credentials.json");
        #[cfg(windows)]
        let use_win_credman = !cfg!(test) && crate::settings::default_path() == settings_path;
        CredentialStore {
            file_path,
            #[cfg(windows)]
            use_win_credman,
        }
    }

    pub fn get(&self, source_url: &str) -> Option<String> {
        let key = normalize_key(source_url);
        #[cfg(windows)]
        if self.use_win_credman {
            return win_cred_read(&key);
        }
        read_file_map(&self.file_path).ok()?.remove(&key)
    }

    pub fn set(&self, source_url: &str, token: &str) -> Result<()> {
        let key = normalize_key(source_url);
        #[cfg(windows)]
        if self.use_win_credman {
            return win_cred_write(&key, token);
        }
        let mut map = read_file_map(&self.file_path).unwrap_or_default();
        map.insert(key, token.to_string());
        write_file_map(&self.file_path, &map)
    }

    pub fn delete(&self, source_url: &str) -> Result<()> {
        let key = normalize_key(source_url);
        #[cfg(windows)]
        if self.use_win_credman {
            win_cred_delete(&key);
            return Ok(());
        }
        let mut map = read_file_map(&self.file_path).unwrap_or_default();
        if map.remove(&key).is_some() {
            if map.is_empty() {
                let _ = std::fs::remove_file(&self.file_path);
            } else {
                write_file_map(&self.file_path, &map)?;
            }
        }
        Ok(())
    }

    /// Reads the locally generated Ed25519 author signing key for `source_url`, if any.
    pub fn get_author_key(&self, source_url: &str) -> Option<ed25519_dalek::SigningKey> {
        let key = author_storage_key(source_url);
        let raw = self.get(&key)?;
        addon_shared::parse_secret_key(&raw)
    }

    /// Saves an Ed25519 author signing key for `source_url` in the OS credential store.
    pub fn set_author_key(&self, source_url: &str, signing_key: &ed25519_dalek::SigningKey) -> Result<()> {
        let key = author_storage_key(source_url);
        let formatted = addon_shared::format_secret_key(signing_key);
        self.set(&key, &formatted)
    }

    /// Returns the existing local Ed25519 author key for `source_url`, or generates
    /// and saves a fresh CSPRNG keypair automatically if none exists yet.
    /// Returns `(signing_key, formatted_public_key, newly_created)`.
    pub fn ensure_author_key(&self, source_url: &str) -> Result<(ed25519_dalek::SigningKey, String, bool)> {
        if let Some(existing) = self.get_author_key(source_url) {
            let pub_text = addon_shared::format_public_key(&existing.verifying_key());
            return Ok((existing, pub_text, false));
        }
        let (sk, pub_text) = self.rotate_author_key(source_url)?;
        Ok((sk, pub_text, true))
    }

    /// Generates a brand new CSPRNG Ed25519 author key in memory without saving it yet.
    pub fn generate_author_key() -> Result<(ed25519_dalek::SigningKey, String)> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| anyhow::anyhow!("generating author signing key: {e}"))?;
        let sk = ed25519_dalek::SigningKey::from_bytes(&raw);
        zeroize_slice(&mut raw);
        let pub_text = addon_shared::format_public_key(&sk.verifying_key());
        Ok((sk, pub_text))
    }

    /// Generates and stores a brand new CSPRNG Ed25519 author key for `source_url`.
    pub fn rotate_author_key(&self, source_url: &str) -> Result<(ed25519_dalek::SigningKey, String)> {
        let (sk, pub_text) = Self::generate_author_key()?;
        self.set_author_key(source_url, &sk)?;
        Ok((sk, pub_text))
    }

    /// Deletes the saved author signing key for `source_url`, if any.
    #[allow(dead_code)]
    pub fn delete_author_key(&self, source_url: &str) -> Result<()> {
        let key = author_storage_key(source_url);
        self.delete(&key)
    }
}

fn author_storage_key(source_url: &str) -> String {
    format!("author-key:{}", normalize_key(source_url))
}

fn normalize_key(source_url: &str) -> String {
    source_url.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn read_file_map(path: &Path) -> Result<BTreeMap<String, String>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
    };
    if meta.file_type().is_symlink() {
        bail!("refusing to follow symlink for credentials ({})", path.display());
    }
    if !meta.is_file() || meta.len() > MAX_CREDS_BYTES {
        bail!("credentials file {} is invalid or too large", path.display());
    }
    let mut bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let map: BTreeMap<String, String> = serde_json::from_slice(&bytes).unwrap_or_default();
    zeroize_slice(&mut bytes);
    Ok(map)
}

fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn write_file_map(path: &Path, map: &BTreeMap<String, String>) -> Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing to overwrite symlink {}", path.display());
        }
    }
    let mut data = serde_json::to_vec(map)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".credentials-")
        .tempfile_in(parent)
        .with_context(|| format!("creating temporary credentials file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting permissions on {}", path.display()))?;
    }
    let write_res = {
        use std::io::Write;
        tmp.as_file_mut()
            .write_all(&data)
            .and_then(|()| tmp.as_file().sync_all())
    };
    zeroize_slice(&mut data);
    write_res.with_context(|| format!("writing {}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("saving {}", path.display()))?;
    Ok(())
}

#[cfg(windows)]
fn win_target_wide(key: &str) -> Vec<u16> {
    format!("add-on-me:{key}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn win_cred_read(key: &str) -> Option<String> {
    use windows_sys::Win32::Security::Credentials::{CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC};
    let target = win_target_wide(key);
    let mut ptr: *mut CREDENTIALW = std::ptr::null_mut();
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
    if ok == 0 || ptr.is_null() {
        return None;
    }
    let token = unsafe {
        let cred = &*ptr;
        if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            None
        } else {
            let slice = std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            String::from_utf8(slice.to_vec()).ok()
        }
    };
    unsafe { CredFree(ptr.cast()) };
    token
}

#[cfg(windows)]
fn win_cred_write(key: &str, token: &str) -> Result<()> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };
    let mut target = win_target_wide(key);
    let mut user: Vec<u16> = "add-on-me".encode_utf16().chain(std::iter::once(0)).collect();
    let mut blob = token.as_bytes().to_vec();
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        Comment: std::ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: u32::try_from(blob.len()).context("token too large")?,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: user.as_mut_ptr(),
    };
    let ok = unsafe { CredWriteW(&cred, 0) };
    zeroize_slice(&mut blob);
    if ok == 0 {
        bail!("failed to save credential in Windows Credential Manager");
    }
    Ok(())
}

#[cfg(windows)]
fn win_cred_delete(key: &str) {
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
    let target = win_target_wide(key);
    unsafe {
        CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_store_roundtrip_permissions_and_symlink_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let settings_path = tmp.path().join("settings.kdl");
        let creds_path = tmp.path().join("credentials.json");
        let store = CredentialStore::for_settings(&settings_path);

        assert!(store.get("https://addons.example.org").is_none());

        // Normalized keys (case + trailing slash) resolve to the same credential.
        store.set("https://Addons.Example.Org/", "tok-1").unwrap();
        assert_eq!(store.get("https://addons.example.org").as_deref(), Some("tok-1"));
        assert!(creds_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "credentials.json must be mode 0600");
        }

        // Deleting the last token removes credentials.json cleanly.
        store.delete("https://addons.example.org/").unwrap();
        assert!(store.get("https://addons.example.org").is_none());
        assert!(!creds_path.exists());

        // Corrupted JSON recovers gracefully as empty and can be overwritten.
        std::fs::write(&creds_path, "{not valid json").unwrap();
        assert!(store.get("https://addons.example.org").is_none());
        store.set("https://addons.example.org", "tok-2").unwrap();
        assert_eq!(store.get("https://addons.example.org").as_deref(), Some("tok-2"));

        // Symlinked credentials.json is rejected on both read and write.
        #[cfg(unix)]
        {
            std::fs::remove_file(&creds_path).unwrap();
            let outside = tmp.path().join("outside.json");
            std::fs::write(&outside, r#"{"https://addons.example.org":"leaked"}"#).unwrap();
            std::os::unix::fs::symlink(&outside, &creds_path).unwrap();
            assert!(store.get("https://addons.example.org").is_none());
            let err = store.set("https://addons.example.org", "new").unwrap_err().to_string();
            assert!(err.contains("symlink"), "{err}");
        }
    }
}
