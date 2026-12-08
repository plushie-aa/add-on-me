//! Per-source bearer token and author key storage via `keyring` (Windows Credential Manager,
//! macOS Keychain, Linux Secret Service via `zbus`), with a mode-0600 `credentials.json` fallback
//! for tests, custom settings paths, and headless Linux systems; never written to `settings.kdl`.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

static FILE_IO_LOCK: Mutex<()> = Mutex::new(());

fn lock_creds_file() -> std::sync::MutexGuard<'static, ()> {
    FILE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

const MAX_CREDS_BYTES: u64 = 256 * 1024;
const KEYRING_SERVICE: &str = "add-on-me";

fn open_keyring_entry(key: &str) -> keyring::Result<keyring::Entry> {
    #[cfg(windows)]
    {
        if keyring::Entry::store_status().is_err() {
            return Err(keyring::Error::NoDefaultStore);
        }
        // Preserve the exact `add-on-me:<key>` Windows Credential Manager target name and
        // local-machine persistence so existing Windows installs keep tokens/author keys on upgrade.
        let target = format!("{KEYRING_SERVICE}:{key}");
        let mut mods = std::collections::HashMap::with_capacity(2);
        mods.insert("target", target.as_str());
        mods.insert("persistence", "local");
        let inner = keyring_core::Entry::new_with_modifiers(KEYRING_SERVICE, key, &mods)?;
        Ok(keyring::Entry { inner })
    }
    #[cfg(not(windows))]
    {
        keyring::Entry::new(KEYRING_SERVICE, key)
    }
}

#[derive(Debug, Clone)]
pub struct CredentialStore {
    file_path: PathBuf,
    use_os_keyring: bool,
}

impl CredentialStore {
    pub fn for_settings(settings_path: &Path) -> Self {
        let file_path = settings_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("credentials.json");
        let use_os_keyring =
            !cfg!(test) && crate::settings::default_path() == settings_path && keyring::Entry::store_status().is_ok();
        CredentialStore {
            file_path,
            use_os_keyring,
        }
    }

    pub fn get(&self, source_url: &str) -> Option<String> {
        let key = normalize_key(source_url);
        if self.use_os_keyring {
            if let Ok(entry) = open_keyring_entry(&key) {
                match entry.get_password() {
                    Ok(secret) => return Some(secret),
                    Err(keyring::Error::NoEntry) => {
                        // Smooth migration: check any legacy `credentials.json` entry,
                        // only deleting it from the file if the OS keyring actually accepted it.
                        let _guard = lock_creds_file();
                        if let Some(legacy) = read_file_map(&self.file_path).ok().and_then(|mut m| m.remove(&key)) {
                            if entry.set_password(&legacy).is_ok() {
                                let _ = delete_from_file_locked(&self.file_path, &key);
                            }
                            return Some(legacy);
                        }
                        return None;
                    }
                    Err(_) => {
                        // Headless/locked keyring daemon: fall back to mode-0600 file.
                    }
                }
            }
        }
        let _guard = lock_creds_file();
        read_file_map(&self.file_path).ok()?.remove(&key)
    }

    pub fn set(&self, source_url: &str, token: &str) -> Result<()> {
        let key = normalize_key(source_url);
        if self.use_os_keyring {
            match open_keyring_entry(&key).and_then(|e| e.set_password(token)) {
                Ok(()) => {
                    let _guard = lock_creds_file();
                    let _ = delete_from_file_locked(&self.file_path, &key);
                    return Ok(());
                }
                Err(e) => {
                    // On Windows/macOS the OS store is always available; surface errors there.
                    // On Linux/Unix, gracefully fall back to mode-0600 `credentials.json` if
                    // Secret Service is unavailable or locked (e.g. headless / minimal WM).
                    #[cfg(any(windows, target_os = "macos"))]
                    return Err(anyhow::anyhow!("failed to save credential in OS keyring: {e}"));
                    #[cfg(not(any(windows, target_os = "macos")))]
                    let _ = e;
                }
            }
        }
        let _guard = lock_creds_file();
        let mut map = read_file_map(&self.file_path)?;
        map.insert(key, token.to_string());
        write_file_map(&self.file_path, &map)
    }

    pub fn delete(&self, source_url: &str) -> Result<()> {
        let key = normalize_key(source_url);
        if self.use_os_keyring {
            match open_keyring_entry(&key) {
                Ok(entry) => match entry.delete_credential() {
                    Ok(()) | Err(keyring::Error::NoEntry) => {}
                    Err(e) => {
                        #[cfg(any(windows, target_os = "macos"))]
                        return Err(anyhow::anyhow!("failed to remove credential from OS keyring: {e}"));
                        #[cfg(not(any(windows, target_os = "macos")))]
                        let _ = e;
                    }
                },
                Err(e) => {
                    #[cfg(any(windows, target_os = "macos"))]
                    return Err(anyhow::anyhow!("failed to open OS keyring entry for deletion: {e}"));
                    #[cfg(not(any(windows, target_os = "macos")))]
                    let _ = e;
                }
            }
        }
        let _guard = lock_creds_file();
        delete_from_file_locked(&self.file_path, &key)
    }

    pub fn get_author_key(&self, source_url: &str) -> Option<ed25519_dalek::SigningKey> {
        let key = author_storage_key(source_url);
        let raw = Zeroizing::new(self.get(&key)?);
        addon_shared::parse_secret_key(&raw)
    }

    pub fn set_author_key(&self, source_url: &str, signing_key: &ed25519_dalek::SigningKey) -> Result<()> {
        let key = author_storage_key(source_url);
        let formatted = Zeroizing::new(addon_shared::format_secret_key(signing_key));
        self.set(&key, &formatted)
    }

    /// Returns the existing author key or generates and saves one: `(signing_key, pub_key, newly_created)`.
    pub fn ensure_author_key(&self, source_url: &str) -> Result<(ed25519_dalek::SigningKey, String, bool)> {
        if let Some(existing) = self.get_author_key(source_url) {
            let pub_text = addon_shared::format_public_key(&existing.verifying_key());
            return Ok((existing, pub_text, false));
        }
        let (sk, pub_text) = self.rotate_author_key(source_url)?;
        Ok((sk, pub_text, true))
    }

    pub fn generate_author_key() -> Result<(ed25519_dalek::SigningKey, String)> {
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(raw.as_mut()).map_err(|e| anyhow::anyhow!("generating author signing key: {e}"))?;
        let sk = ed25519_dalek::SigningKey::from_bytes(&raw);
        let pub_text = addon_shared::format_public_key(&sk.verifying_key());
        Ok((sk, pub_text))
    }

    pub fn rotate_author_key(&self, source_url: &str) -> Result<(ed25519_dalek::SigningKey, String)> {
        let (sk, pub_text) = Self::generate_author_key()?;
        self.set_author_key(source_url, &sk)?;
        Ok((sk, pub_text))
    }
}

fn delete_from_file_locked(path: &Path, key: &str) -> Result<()> {
    let mut map = read_file_map(path)?;
    if map.remove(key).is_some() {
        if map.is_empty() {
            let _ = std::fs::remove_file(path);
        } else {
            write_file_map(path, &map)?;
        }
    }
    Ok(())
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
    let bytes = Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?);
    if bytes.is_empty() {
        return Ok(BTreeMap::new());
    }
    Ok(serde_json::from_slice(&bytes).unwrap_or_default())
}

fn write_file_map(path: &Path, map: &BTreeMap<String, String>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing to overwrite symlink {}", path.display());
        }
    }
    let data = Zeroizing::new(serde_json::to_vec(map)?);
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
    {
        use std::io::Write;
        tmp.as_file_mut()
            .write_all(&data)
            .and_then(|()| tmp.as_file().sync_all())
            .with_context(|| format!("writing {}", path.display()))?;
    }
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("saving {}", path.display()))?;
    Ok(())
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

        store.set("https://Addons.Example.Org/", "tok-1").unwrap();
        assert_eq!(store.get("https://addons.example.org").as_deref(), Some("tok-1"));
        assert!(creds_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "credentials.json must be mode 0600");
        }

        store.delete("https://addons.example.org/").unwrap();
        assert!(store.get("https://addons.example.org").is_none());
        assert!(!creds_path.exists());

        std::fs::write(&creds_path, "{not valid json").unwrap();
        assert!(store.get("https://addons.example.org").is_none());
        store.set("https://addons.example.org", "tok-2").unwrap();
        assert_eq!(store.get("https://addons.example.org").as_deref(), Some("tok-2"));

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
