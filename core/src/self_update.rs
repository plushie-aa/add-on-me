//! Signed self-updates (Ed25519 + expiry + anti-rollback + binary format check + atomic swap).

use std::{
    cmp::Ordering,
    io::Read,
    path::{Path, PathBuf},
};

use addon_shared::{
    compare_versions, parse_public_key, parse_utc_timestamp_secs, verify_client_release, ClientRelease, ClientTarget,
};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const MAX_CLIENT_RELEASE_BYTES: u64 = 1024 * 1024;

pub const MAX_CLIENT_BINARY_BYTES: u64 = 256 * 1024 * 1024;

pub fn baked_release() -> u64 {
    option_env!("ADDON_MANAGER_RELEASE")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

pub fn baked_update_url() -> Option<String> {
    option_env!("ADDON_MANAGER_UPDATE_URL")
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Build-time pinned update keys (`ADDON_MANAGER_UPDATE_KEYS` / `ADDON_MANAGER_UPDATE_KEY`); locks out settings overrides.
pub fn baked_update_keys() -> Vec<String> {
    let mut keys = Vec::new();
    for raw in [
        option_env!("ADDON_MANAGER_UPDATE_KEYS"),
        option_env!("ADDON_MANAGER_UPDATE_KEY"),
    ]
    .into_iter()
    .flatten()
    {
        for k in parse_key_list(raw) {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
    }
    keys
}

pub fn baked_update_key() -> Option<String> {
    baked_update_keys().into_iter().next()
}

pub fn parse_key_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let trimmed = part.trim();
        if !trimmed.is_empty() && parse_public_key(trimmed).is_some() {
            let s = trimmed.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// A verified newer client release ready to download and install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub version: String,
    pub release: u64,
    pub notes: String,
    pub target: ClientTarget,
}

/// Result of verifying and evaluating a remote [`ClientRelease`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    UpToDate,
    Available(AvailableUpdate),
    NoTargetForPlatform { version: String, target: String },
}

fn now_unix_secs() -> i64 {
    addon_shared::now_unix_secs()
}

/// Verifies Ed25519 signature, expiry, and monotonic version/release, selecting the target binary.
pub fn evaluate_release(
    release: &ClientRelease,
    pinned_keys: &str,
    current_version: &str,
    min_release: u64,
    target: &str,
) -> Result<CheckOutcome> {
    let keys = parse_key_list(pinned_keys);
    evaluate_release_at(release, &keys, current_version, min_release, target, now_unix_secs())
}

pub fn evaluate_release_at(
    release: &ClientRelease,
    pinned_keys: &[String],
    current_version: &str,
    min_release: u64,
    target: &str,
    now_unix: i64,
) -> Result<CheckOutcome> {
    let parsed_keys: Vec<_> = pinned_keys.iter().filter_map(|k| parse_public_key(k)).collect();
    if parsed_keys.is_empty() {
        bail!("the configured app-update publisher key is not valid (expected ed25519:…)");
    }
    let mut last_problem = None;
    let mut verified = false;
    for key in &parsed_keys {
        match verify_client_release(release, key) {
            Ok(()) => {
                verified = true;
                break;
            }
            Err(problem) => last_problem = Some(problem),
        }
    }
    if !verified {
        let problem = last_problem.expect("at least one key checked");
        bail!("app update was refused because {problem}");
    }

    // Anti-freeze check: reject expired signed manifests even if version <= current.
    if let Some(ref ts) = release.expires_at {
        let Some(exp_secs) = parse_utc_timestamp_secs(ts) else {
            bail!("the app update manifest has an invalid expires-at timestamp {ts:?}");
        };
        if exp_secs < now_unix {
            bail!("the app update manifest expired on {ts}; refusing a possibly stale or frozen update feed");
        }
    }

    let ordering = compare_versions(&release.version, current_version)
        .with_context(|| format!("the server advertised an invalid app version {:?}", release.version))?;

    if release.release < min_release {
        bail!(
            "the server offered release {}, which is older than the minimum accepted release \
             {min_release}; refusing a possible rollback",
            release.release
        );
    }

    match ordering {
        Ordering::Less | Ordering::Equal => return Ok(CheckOutcome::UpToDate),
        Ordering::Greater => {}
    }

    if release.release <= min_release {
        bail!(
            "the server offered release {}, which is not newer than the minimum accepted release \
             {min_release}; refusing a possible rollback",
            release.release
        );
    }

    let Some(asset) = release.targets.iter().find(|t| t.target == target) else {
        return Ok(CheckOutcome::NoTargetForPlatform {
            version: release.version.clone(),
            target: target.to_string(),
        });
    };

    if asset.size == 0 || asset.size > MAX_CLIENT_BINARY_BYTES {
        bail!(
            "the app update binary size ({} bytes) is outside the allowed range",
            asset.size
        );
    }
    if asset.sha256.len() != 64 || !asset.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("the app update checksum is not a valid SHA-256 hex digest");
    }

    Ok(CheckOutcome::Available(AvailableUpdate {
        version: release.version.clone(),
        release: release.release,
        notes: release.notes.clone(),
        target: asset.clone(),
    }))
}

/// Verifies `bytes` has a valid PE/ELF/Mach-O header matching `target`.
pub fn verify_executable_format(bytes: &[u8], target: &str) -> Result<()> {
    if target.starts_with("windows-") {
        if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
            bail!("the downloaded Windows update is not a valid PE executable (missing MZ header)");
        }
        let pe_offset = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
        if pe_offset.checked_add(6).is_none_or(|end| end > bytes.len()) || &bytes[pe_offset..pe_offset + 4] != b"PE\0\0"
        {
            bail!("the downloaded Windows update is not a valid PE executable (missing PE signature)");
        }
        let machine = u16::from_le_bytes([bytes[pe_offset + 4], bytes[pe_offset + 5]]);
        let expected = match target {
            "windows-x86_64" => Some(0x8664),
            "windows-aarch64" => Some(0xAA64),
            "windows-x86" => Some(0x014C),
            _ => None,
        };
        if let Some(exp) = expected {
            if machine != exp {
                bail!("the downloaded Windows update targets CPU 0x{machine:04x}, expected 0x{exp:04x} for {target}");
            }
        }
        return Ok(());
    }

    if target.starts_with("linux-") {
        if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
            bail!("the downloaded Linux update is not a valid ELF executable");
        }
        let ei_class = bytes[4];
        let ei_data = bytes[5];
        if ei_class != 2 || ei_data != 1 {
            bail!("the downloaded Linux update is not a 64-bit little-endian ELF executable");
        }
        let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
        if e_type != 2 && e_type != 3 {
            bail!("the downloaded Linux update is not an ELF executable (e_type={e_type})");
        }
        let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        let expected = match target {
            "linux-x86_64" => Some(0x003E),
            "linux-aarch64" => Some(0x00B7),
            _ => None,
        };
        if let Some(exp) = expected {
            if e_machine != exp {
                bail!("the downloaded Linux update targets CPU 0x{e_machine:04x}, expected 0x{exp:04x} for {target}");
            }
        }
        return Ok(());
    }

    if target.starts_with("macos-") {
        if bytes.len() < 4 {
            bail!("the downloaded macOS update is not a valid Mach-O executable");
        }
        let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let ok = matches!(
            magic,
            0xFEED_FACF | 0xCFFA_EDFE | 0xCAFE_BABE | 0xBEBA_FECA | 0xCAFE_BABF | 0xBFBA_FECA
        );
        if !ok {
            bail!("the downloaded macOS update is not a valid Mach-O executable");
        }
        return Ok(());
    }

    bail!("unsupported self-update target format: {target:?}")
}

/// Re-verifies `path` is a non-symlink regular file matching `expected_sha256` (TOCTOU guard before restart).
pub fn verify_on_disk_sha256(path: &Path, expected_sha256: &str) -> Result<()> {
    let meta =
        std::fs::symlink_metadata(path).with_context(|| format!("inspecting updated binary {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to launch symlinked executable {}", path.display());
    }
    if !meta.is_file() {
        bail!("updated binary {} is not a regular file", path.display());
    }
    let mut file = std::fs::File::open(path).with_context(|| format!("opening updated binary {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        bail!(
            "updated binary {} changed on disk before restart (expected SHA-256 {expected_sha256}, found {actual})",
            path.display()
        );
    }
    Ok(())
}

/// Verifies a [`crate::spool::Spool`] payload has a valid PE/ELF/Mach-O header matching `target`.
pub fn verify_executable_format_spool(spool: &mut crate::spool::Spool, target: &str) -> Result<()> {
    use std::io::Seek;
    if spool.is_empty() {
        bail!("refusing to replace the executable with an empty file");
    }
    if target.starts_with("windows-") {
        let dos = spool.read_prefix(64).context("reading executable DOS header")?;
        if dos.len() < 64 || &dos[0..2] != b"MZ" {
            bail!("the downloaded Windows update is not a valid PE executable (missing MZ header)");
        }
        let pe_offset = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
        if pe_offset.checked_add(6).is_none_or(|end| end > spool.len()) {
            bail!("the downloaded Windows update is not a valid PE executable (missing PE signature)");
        }
        spool.seek(std::io::SeekFrom::Start(pe_offset))?;
        let mut sig = [0u8; 6];
        spool.read_exact(&mut sig).context("reading executable PE header")?;
        spool.rewind_to_start()?;
        if &sig[0..4] != b"PE\0\0" {
            bail!("the downloaded Windows update is not a valid PE executable (missing PE signature)");
        }
        let machine = u16::from_le_bytes([sig[4], sig[5]]);
        let expected = match target {
            "windows-x86_64" => Some(0x8664),
            "windows-aarch64" => Some(0xAA64),
            "windows-x86" => Some(0x014C),
            _ => None,
        };
        if let Some(exp) = expected {
            if machine != exp {
                bail!("the downloaded Windows update targets CPU 0x{machine:04x}, expected 0x{exp:04x} for {target}");
            }
        }
        return Ok(());
    }
    let head = spool.read_prefix(64).context("reading executable header")?;
    verify_executable_format(&head, target)
}

/// Atomically replaces `exe_path` after format and symlink checks (direct rename on Unix, `.old` swap on Windows).
#[cfg(test)]
pub fn replace_executable(exe_path: &Path, new_bytes: &[u8]) -> Result<PathBuf> {
    replace_executable_for_target(exe_path, new_bytes, &addon_shared::current_target())
}

#[cfg(test)]
pub fn replace_executable_for_target(exe_path: &Path, new_bytes: &[u8], target: &str) -> Result<PathBuf> {
    let mut spool = crate::spool::Spool::from_vec(new_bytes.to_vec());
    replace_executable_spool_for_target(exe_path, &mut spool, target)
}

pub fn replace_executable_spool_for_target(
    exe_path: &Path,
    spool: &mut crate::spool::Spool,
    target: &str,
) -> Result<PathBuf> {
    if spool.is_empty() {
        bail!("refusing to replace the executable with an empty file");
    }
    verify_executable_format_spool(spool, target)?;

    // Refuse symlinks on the target executable path to prevent redirect attacks.
    let target_meta = std::fs::symlink_metadata(exe_path)
        .with_context(|| format!("inspecting current executable {}", exe_path.display()))?;
    if target_meta.file_type().is_symlink() {
        bail!(
            "refusing to self-update through symlinked executable {}",
            exe_path.display()
        );
    }
    if !target_meta.is_file() {
        bail!("current executable {} is not a regular file", exe_path.display());
    }
    let parent = exe_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .with_context(|| format!("finding parent folder of {}", exe_path.display()))?;
    let parent_meta =
        std::fs::symlink_metadata(parent).with_context(|| format!("inspecting parent folder {}", parent.display()))?;
    if parent_meta.file_type().is_symlink() {
        bail!("refusing to self-update inside symlinked folder {}", parent.display());
    }
    if !parent_meta.is_dir() {
        bail!("parent folder {} is not a directory", parent.display());
    }
    let mut anc = parent.parent();
    while let Some(dir) = anc {
        if let Ok(m) = std::fs::symlink_metadata(dir) {
            if m.file_type().is_symlink() {
                bail!("refusing to self-update under symlinked folder {}", dir.display());
            }
        }
        anc = dir.parent();
    }

    let resolved = strip_windows_verbatim(exe_path.to_path_buf());
    #[cfg(unix)]
    {
        replace_unix_spool(&resolved, spool)?;
        Ok(resolved)
    }
    #[cfg(windows)]
    {
        replace_via_backup_spool(&resolved, spool)?;
        Ok(resolved)
    }
}

fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                if !stripped.starts_with("UNC\\") && stripped.len() < 248 {
                    return PathBuf::from(stripped);
                }
            }
        }
    }
    path
}

#[cfg(unix)]
fn replace_unix_spool(target_exe: &Path, spool: &mut crate::spool::Spool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = target_exe
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .with_context(|| format!("finding parent folder of {}", target_exe.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".addon-manager-update-")
        .tempfile_in(dir)
        .with_context(|| format!("creating update file in {}", dir.display()))?;
    spool.copy_to(&mut tmp).context("writing the new add on me binary")?;
    tmp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o755))
        .context("marking the new add on me binary executable")?;
    tmp.as_file().sync_all().ok();
    tmp.persist(target_exe)
        .map_err(|e| e.error)
        .with_context(|| format!("replacing {}", target_exe.display()))?;
    Ok(())
}

/// Two-step `.old` swap for Windows (cannot overwrite a running exe), rolling back on failure.
#[cfg(test)]
fn replace_via_backup(target_exe: &Path, new_bytes: &[u8]) -> Result<PathBuf> {
    let mut spool = crate::spool::Spool::from_vec(new_bytes.to_vec());
    replace_via_backup_spool(target_exe, &mut spool)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn replace_via_backup_spool(target_exe: &Path, spool: &mut crate::spool::Spool) -> Result<PathBuf> {
    let dir = target_exe
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .with_context(|| format!("finding parent folder of {}", target_exe.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".addon-manager-update-")
        .tempfile_in(dir)
        .with_context(|| format!("creating update file in {}", dir.display()))?;
    spool.copy_to(&mut tmp).context("writing the new add on me binary")?;
    tmp.as_file().sync_all().ok();
    // Close the file handle before renaming so Windows does not reject the move.
    let staged = tmp.into_temp_path();

    let backup = pick_backup_path(target_exe)?;
    std::fs::rename(target_exe, &backup)
        .with_context(|| format!("moving current executable {} aside", target_exe.display()))?;

    if let Err(err) = staged.persist(target_exe) {
        let _ = std::fs::rename(&backup, target_exe);
        return Err(err.error).with_context(|| format!("putting new executable into {}", target_exe.display()));
    }
    Ok(backup)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn pick_backup_path(target_exe: &Path) -> Result<PathBuf> {
    let base = old_path_for(target_exe);
    match base.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(base),
        Ok(m) if !m.file_type().is_symlink() && m.is_file() && std::fs::remove_file(&base).is_ok() => {
            return Ok(base);
        }
        _ => {}
    }
    let pid = std::process::id();
    let mut alt = target_exe.as_os_str().to_owned();
    alt.push(format!(".old-{pid}"));
    let alt = PathBuf::from(alt);
    if alt.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("refusing to use symlinked backup path {}", alt.display());
    }
    if alt.symlink_metadata().is_ok() {
        std::fs::remove_file(&alt).with_context(|| format!("removing stale backup {}", alt.display()))?;
    }
    Ok(alt)
}

fn old_path_for(exe_path: &Path) -> PathBuf {
    let mut s = exe_path.as_os_str().to_owned();
    s.push(".old");
    PathBuf::from(s)
}

pub fn cleanup_old_binaries() {
    if let Ok(exe) = std::env::current_exe() {
        let resolved = strip_windows_verbatim(exe);
        cleanup_old_binaries_for(&resolved);
    }
}

fn cleanup_old_binaries_for(exe_path: &Path) {
    let Some(dir) = exe_path.parent() else { return };
    let Some(name) = exe_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let exact_old = format!("{name}.old");
    let prefix_old = format!("{name}.old-");
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(fname) = fname.to_str() else { continue };
        if fname != exact_old && !fname.starts_with(&prefix_old) {
            continue;
        }
        let path = entry.path();
        if path
            .symlink_metadata()
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
pub fn minimal_valid_binary(target: &str, tag: &[u8]) -> Vec<u8> {
    let mut out = if target.starts_with("windows-") {
        let mut buf = vec![0u8; 0x88];
        buf[0..2].copy_from_slice(b"MZ");
        let pe_off: u32 = 0x80;
        buf[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        let machine: u16 = match target {
            "windows-aarch64" => 0xAA64,
            "windows-x86" => 0x014C,
            _ => 0x8664,
        };
        buf[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        buf
    } else if target.starts_with("linux-") {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // little-endian
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
        let machine: u16 = if target == "linux-aarch64" { 0x00B7 } else { 0x003E };
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf
    } else if target.starts_with("macos-") {
        vec![0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]
    } else {
        b"BIN".to_vec()
    };
    out.extend_from_slice(tag);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use addon_shared::{format_public_key, sign_client_release};
    use ed25519_dalek::SigningKey;

    fn sample_release(version: &str, release: u64, expires_at: Option<&str>, key: &SigningKey) -> ClientRelease {
        let mut r = ClientRelease {
            version: version.into(),
            release,
            notes: "Bug fixes".into(),
            expires_at: expires_at.map(str::to_string),
            targets: vec![
                ClientTarget {
                    target: "linux-x86_64".into(),
                    size: 1024,
                    sha256: "ab".repeat(32),
                },
                ClientTarget {
                    target: "windows-x86_64".into(),
                    size: 2048,
                    sha256: "cd".repeat(32),
                },
            ],
            signature: None,
        };
        r.signature = Some(sign_client_release(&r, key));
        r
    }

    #[test]
    fn evaluates_signatures_versions_expiry_rotation_and_rollbacks() {
        let key1 = SigningKey::from_bytes(&[11u8; 32]);
        let key2 = SigningKey::from_bytes(&[12u8; 32]);
        let key3 = SigningKey::from_bytes(&[13u8; 32]);
        let pub1 = format_public_key(&key1.verifying_key());
        let pub2 = format_public_key(&key2.verifying_key());
        let pub3 = format_public_key(&key3.verifying_key());

        let rel = sample_release("0.2.0", 2, Some("2028-01-01T00:00:00Z"), &key1);
        let before_exp = addon_shared::parse_utc_timestamp_secs("2027-06-01T00:00:00Z").unwrap();
        let after_exp = addon_shared::parse_utc_timestamp_secs("2028-02-01T00:00:00Z").unwrap();

        let outcome = evaluate_release_at(
            &rel,
            std::slice::from_ref(&pub1),
            "0.1.0",
            0,
            "windows-x86_64",
            before_exp,
        )
        .unwrap();
        assert!(matches!(outcome, CheckOutcome::Available(u) if u.version == "0.2.0" && u.release == 2));

        let rel_k2 = sample_release("0.2.0", 2, Some("2028-01-01T00:00:00Z"), &key2);
        let rot = evaluate_release_at(
            &rel_k2,
            &[pub1.clone(), pub2.clone()],
            "0.1.0",
            0,
            "windows-x86_64",
            before_exp,
        )
        .unwrap();
        assert!(matches!(rot, CheckOutcome::Available(_)));

        let exp_err = evaluate_release_at(
            &rel,
            std::slice::from_ref(&pub1),
            "0.2.0",
            1,
            "windows-x86_64",
            after_exp,
        )
        .unwrap_err();
        assert!(exp_err.to_string().contains("expired"), "{exp_err}");

        assert_eq!(
            evaluate_release_at(
                &rel,
                std::slice::from_ref(&pub1),
                "0.2.0",
                1,
                "windows-x86_64",
                before_exp
            )
            .unwrap(),
            CheckOutcome::UpToDate
        );
        assert_eq!(
            evaluate_release_at(
                &rel,
                std::slice::from_ref(&pub1),
                "0.3.0",
                1,
                "windows-x86_64",
                before_exp
            )
            .unwrap(),
            CheckOutcome::UpToDate
        );

        let err = evaluate_release_at(
            &rel,
            std::slice::from_ref(&pub1),
            "0.1.0",
            2,
            "windows-x86_64",
            before_exp,
        )
        .unwrap_err();
        assert!(err.to_string().contains("rollback"), "{err}");

        // Monotonic release rollback must be flagged even when `version <= current` (not silently UpToDate).
        let err_rollback_same_ver = evaluate_release_at(
            &rel,
            std::slice::from_ref(&pub1),
            "0.2.0",
            3,
            "windows-x86_64",
            before_exp,
        )
        .unwrap_err();
        assert!(
            err_rollback_same_ver.to_string().contains("rollback"),
            "{err_rollback_same_ver}"
        );

        assert!(evaluate_release_at(
            &rel,
            std::slice::from_ref(&pub3),
            "0.1.0",
            0,
            "windows-x86_64",
            before_exp
        )
        .is_err());
        let mut unsigned = rel.clone();
        unsigned.signature = None;
        assert!(evaluate_release_at(
            &unsigned,
            std::slice::from_ref(&pub1),
            "0.1.0",
            0,
            "windows-x86_64",
            before_exp
        )
        .is_err());

        assert_eq!(
            evaluate_release_at(
                &rel,
                std::slice::from_ref(&pub1),
                "0.1.0",
                0,
                "macos-aarch64",
                before_exp
            )
            .unwrap(),
            CheckOutcome::NoTargetForPlatform {
                version: "0.2.0".into(),
                target: "macos-aarch64".into()
            }
        );
    }

    #[test]
    fn executable_format_and_on_disk_sha256_verification() {
        let win_bin = minimal_valid_binary("windows-x86_64", b"v1");
        let lin_bin = minimal_valid_binary("linux-x86_64", b"v1");
        verify_executable_format(&win_bin, "windows-x86_64").unwrap();
        verify_executable_format(&lin_bin, "linux-x86_64").unwrap();
        assert!(verify_executable_format(&win_bin, "linux-x86_64").is_err());
        assert!(verify_executable_format(&lin_bin, "windows-x86_64").is_err());
        assert!(verify_executable_format(&win_bin, "windows-aarch64").is_err());
        assert!(verify_executable_format(b"PK\x03\x04not-an-exe", "windows-x86_64").is_err());
        assert!(verify_executable_format(b"<html>error</html>", "linux-x86_64").is_err());

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bin");
        std::fs::write(&p, &lin_bin).unwrap();
        let sha = hex::encode(Sha256::digest(&lin_bin));
        verify_on_disk_sha256(&p, &sha).unwrap();
        assert!(verify_on_disk_sha256(&p, &"00".repeat(32)).is_err());
    }

    #[test]
    fn atomic_replace_backup_swap_symlinks_and_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("addon-manager.exe");
        let old_bin = minimal_valid_binary(&addon_shared::current_target(), b"old");
        let new_bin = minimal_valid_binary(&addon_shared::current_target(), b"new");
        let v3_bin = minimal_valid_binary(&addon_shared::current_target(), b"v3");
        std::fs::write(&exe, &old_bin).unwrap();

        let backup = replace_via_backup(&exe, &new_bin).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), new_bin);
        assert_eq!(std::fs::read(&backup).unwrap(), old_bin);

        let extra = dir.path().join("addon-manager.exe.old-999");
        std::fs::write(&extra, b"older").unwrap();
        cleanup_old_binaries_for(&exe);
        assert!(exe.is_file());
        assert!(!backup.exists());
        assert!(!extra.exists());

        assert!(replace_executable(&exe, b"not-a-valid-binary").is_err());
        replace_executable(&exe, &v3_bin).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), v3_bin);

        #[cfg(unix)]
        {
            let link = dir.path().join("link-exe");
            std::os::unix::fs::symlink(&exe, &link).unwrap();
            let err = replace_executable(&link, &v3_bin).unwrap_err().to_string();
            assert!(err.contains("symlink"), "{err}");
            assert!(verify_on_disk_sha256(&link, &hex::encode(Sha256::digest(&v3_bin))).is_err());
        }
    }
}
