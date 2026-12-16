//! Identifier, path, SemVer, image/live-data, loopback, KDL quoting, and addon pack walking helpers.

use crate::main_lua;

/// Compares two SemVer 2.0 strings (optional leading `v`); returns `None` if invalid.
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let a = parse_semver(a)?;
    let b = parse_semver(b)?;
    match a.core.cmp(&b.core) {
        std::cmp::Ordering::Equal => Some(compare_prerelease(a.pre, b.pre)),
        other => Some(other),
    }
}

struct SemVer<'a> {
    core: (u64, u64, u64),
    pre: Option<&'a str>,
}

fn parse_semver(raw: &str) -> Option<SemVer<'_>> {
    let s = raw.trim();
    let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
    // Drop +build metadata (ignored in version precedence per SemVer 2.0).
    let s = s.split_once('+').map_or(s, |(before, _)| before);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p)),
        Some(_) => return None,
        None => (s, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(SemVer {
        core: (major, minor, patch),
        pre,
    })
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let mut ai = a.split('.');
            let mut bi = b.split('.');
            loop {
                match (ai.next(), bi.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(x), Some(y)) => {
                        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                            (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => x.cmp(y),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

/// Returns true if `name` ends with a macOS executable/installer bundle suffix
/// or a Windows Shell CLSID namespace suffix (`.{GUID}`).
pub fn is_unsafe_bundle_name(name: &str) -> bool {
    const BUNDLE_EXTS: &[&str] = &[
        ".app",
        ".workflow",
        ".action",
        ".pkg",
        ".mpkg",
        ".prefpane",
        ".bundle",
        ".command",
    ];
    let lower = name.to_ascii_lowercase();
    BUNDLE_EXTS.iter().any(|ext| lower.ends_with(ext)) || (lower.contains(".{") && lower.ends_with('}'))
}

/// Validates a single relative path segment across Windows, macOS, and Linux, returning a
/// human-readable reason if it is unsafe or reserved.
pub fn path_segment_problem(seg: &str) -> Option<&'static str> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Some("empty or traversal segment");
    }
    if seg.len() > 255 {
        return Some("longer than 255 bytes");
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return Some("ends with a dot or space");
    }
    let lower = seg.to_ascii_lowercase();
    if lower.contains(".{") && lower.ends_with('}') {
        return Some("uses a Windows shell CLSID folder name");
    }
    if is_unsafe_bundle_name(seg) {
        return Some("uses a macOS bundle/executable extension");
    }
    const RESERVED_NAMES: &[&str] = &[
        "con", "prn", "aux", "nul", "conin$", "conout$", "com0", "com1", "com2", "com3", "com4", "com5", "com6",
        "com7", "com8", "com9", "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    ];
    let stem = seg
        .split('.')
        .next()
        .unwrap_or("")
        .to_lowercase()
        .replace('¹', "1")
        .replace('²', "2")
        .replace('³', "3");
    if RESERVED_NAMES.contains(&stem.trim_end()) {
        return Some("a name Windows reserves");
    }
    if seg.chars().any(|c| {
        c.is_control()
            || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\')
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'
                    | '\u{1160}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{3164}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{E0000}'..='\u{E0FFF}'
            )
    }) {
        return Some("contains a character that is not allowed");
    }
    None
}

/// Checks whether `bytes` starts with valid magic bytes for the given lowercase image extension.
pub fn has_valid_image_magic(ext: &str, bytes: &[u8]) -> bool {
    match ext {
        "png" => bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
        "jpg" | "jpeg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        "webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    }
}

/// Reads a regular, non-symlink file up to `max_bytes` with post-open inode verification on Unix.
pub fn read_bounded_no_symlink(path: &std::path::Path, max_bytes: u64, label: &str) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| anyhow::anyhow!("reading metadata for {label} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("refusing to read symlinked {label}: {}", path.display());
    }
    if !meta.is_file() {
        anyhow::bail!("{label} {} is not a regular file", path.display());
    }
    if meta.len() > max_bytes {
        anyhow::bail!("{label} {} exceeds the {} byte limit", path.display(), max_bytes);
    }
    let file = std::fs::File::open(path).map_err(|e| anyhow::anyhow!("opening {label} {}: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| anyhow::anyhow!("inspecting opened {label} {}: {e}", path.display()))?;
    if !opened_meta.is_file() {
        anyhow::bail!("{label} {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
            anyhow::bail!("{label} {} changed while opening", path.display());
        }
    }
    let cap = (opened_meta.len().min(max_bytes) as usize).min(4 * 1024 * 1024);
    let mut out = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| anyhow::anyhow!("reading {label} {}: {e}", path.display()))?;
    if out.len() as u64 > max_bytes {
        anyhow::bail!("{label} {} exceeds the {} byte limit", path.display(), max_bytes);
    }
    Ok(out)
}

/// Strict allowlist for `live=#true` synced data paths (all path segments validated; `.lua` is
/// allowed for pure literal data tables excluding `main.lua`, and requires [`validate_live_data_bytes`]).
pub fn is_safe_live_data_path(path: &str) -> bool {
    let Some(clean) = clean_rel_path(path) else {
        return false;
    };
    if clean.split('/').any(|seg| path_segment_problem(seg).is_some()) {
        return false;
    }
    let leaf = clean.rsplit('/').next().unwrap_or("");
    let lower = leaf.to_ascii_lowercase();
    if lower == "main.lua" {
        return false;
    }
    const ALLOWED_EXTS: &[&str] = &[
        ".json", ".csv", ".tsv", ".txt", ".xml", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".dat", ".md", ".png",
        ".jpg", ".jpeg", ".webp", ".lua",
    ];
    ALLOWED_EXTS
        .iter()
        .any(|ext| lower.len() > ext.len() && lower.ends_with(ext))
}

/// Validates both the path and file contents of a `live=#true` synced file:
/// - Enforces the strict data extension allowlist ([`is_safe_live_data_path`]).
/// - For `.lua`, requires a pure literal AST via [`crate::main_lua::validate_lua_data_literal`].
/// - For image extensions, requires valid image magic bytes.
/// - For all other data extensions, rejects executable/bytecode headers (`PE`, `ELF`, `Mach-O`, `Lua/LuaJIT`, `#!`).
pub fn validate_live_data_bytes(path: &str, bytes: &[u8]) -> Result<(), String> {
    let Some(clean) = clean_rel_path(path).filter(|c| is_safe_live_data_path(c)) else {
        return Err(format!(
            "live synced file {path:?} is not an allowed data path (allowed: .json, .csv, .tsv, .txt, .xml, .toml, .yaml, .yml, .ini, .cfg, .dat, .md, .png, .jpg, .webp, or pure-literal .lua excluding main.lua)"
        ));
    };
    let leaf = clean.rsplit('/').next().unwrap_or(&clean);
    let ext = leaf
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "lua" => main_lua::validate_lua_data_literal(bytes),
        "png" | "jpg" | "jpeg" | "webp" => {
            if has_valid_image_magic(&ext, bytes) {
                Ok(())
            } else {
                Err(format!(
                    "live file {path:?} does not have a valid {} header",
                    ext.to_ascii_uppercase()
                ))
            }
        }
        _ => {
            if has_disallowed_executable_header(bytes) {
                return Err(format!(
                    "live file {path:?} contains an executable, script shebang, or compiled bytecode header"
                ));
            }
            Ok(())
        }
    }
}

fn has_disallowed_executable_header(bytes: &[u8]) -> bool {
    let mut after_bom = bytes;
    while let Some(rest) = after_bom.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        after_bom = rest;
    }
    const PREFIXES: &[&[u8]] = &[b"\x1bLua", b"\x1bLJ", b"\x7fELF", b"#!"];
    if [bytes, after_bom]
        .into_iter()
        .any(|slice| PREFIXES.iter().any(|p| slice.starts_with(p)))
    {
        return true;
    }
    if bytes.len() >= 4 {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if matches!(
            magic,
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
        ) {
            return true;
        }
    }
    // Windows PE / COFF executables & DLLs (`MZ` + `e_lfanew` -> `PE\0\0` or DOS stub marker).
    if bytes.len() >= 64 && bytes.starts_with(b"MZ") {
        let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if let Some(sig) = bytes.get(pe_off..pe_off.saturating_add(4)) {
            if sig == b"PE\0\0" {
                return true;
            }
        }
        if bytes
            .windows(b"This program cannot be run in DOS mode".len())
            .any(|w| w == b"This program cannot be run in DOS mode")
        {
            return true;
        }
    }
    false
}

pub fn is_valid_discord_snowflake(s: &str) -> bool {
    (15..=22).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn kdl_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control()
                || matches!(
                    c,
                    '\u{0085}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                ) =>
            {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn apply_lua_fallbacks(
    author: &mut String,
    version: &mut String,
    description: &mut String,
    lua: &main_lua::MainLuaInfo,
) {
    if author.trim().is_empty() {
        if let Some(ref a) = lua.author {
            *author = a.clone();
        }
    }
    if version.trim().is_empty() {
        if let Some(ref v) = lua.version {
            *version = v.clone();
        }
    }
    if description.trim().is_empty() {
        if let Some(ref d) = lua.description {
            *description = d.clone();
        }
    }
}

/// Normalizes a relative path and rejects traversal, absolute paths, backslashes, colons, and control chars.
pub fn clean_rel_path(p: &str) -> Option<String> {
    if p.starts_with('/') || p.contains('\\') || p.contains(':') || p.chars().any(char::is_control) {
        return None;
    }
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if parts.is_empty() || parts.contains(&"..") {
        return None;
    }
    Some(parts.join("/"))
}

pub fn is_valid_github_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && p != "."
            && p != ".."
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    valid_part(owner) && valid_part(name)
}

pub fn is_valid_git_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 128
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.contains("..")
        && !branch.contains('\\')
        && branch.bytes().all(|b| b > 0x20 && b < 0x7f)
}

pub fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 100
        && !id.starts_with('.')
        && !id.ends_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Splits a comma/whitespace-separated list of Discord role tokens, preserving order and deduplicating.
pub fn parse_role_tokens(raw: &str) -> Vec<String> {
    let mut roles = Vec::new();
    for part in raw.split([',', ' ', '\n', '\r', '\t']) {
        let trimmed = part.trim();
        if !trimmed.is_empty() && !roles.iter().any(|r| r == trimmed) {
            roles.push(trimmed.to_string());
        }
    }
    roles
}

/// File or directory names omitted when packing an addon directory into a release zip.
pub fn is_skipped_pack_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".data")
        || name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("__macosx")
        || name.eq_ignore_ascii_case(".ds_store")
        || name.eq_ignore_ascii_case("thumbs.db")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackSymlinkPolicy {
    Reject,
    Skip,
}

#[derive(Debug, Clone, Copy)]
pub struct PackWalkOptions {
    pub max_files: usize,
    pub max_depth: usize,
    pub max_unpacked_bytes: Option<u64>,
    pub symlinks: PackSymlinkPolicy,
    pub reject_special_files: bool,
}

#[derive(Debug, Default)]
pub struct PackWalkResult {
    pub files: Vec<(String, std::path::PathBuf)>,
    pub skipped_symlinks: usize,
    pub total_bytes: u64,
}

/// Recursively walks an addon folder for zip packing, enforcing UTF-8 names, reserved-name and
/// traversal guards, case-collision checks, symlink policy, and file/depth/byte caps.
pub fn collect_addon_pack_files(root: &std::path::Path, opts: &PackWalkOptions) -> anyhow::Result<PackWalkResult> {
    let mut result = PackWalkResult::default();
    let mut seen_files_lower = std::collections::HashSet::new();
    let mut seen_dirs_lower = std::collections::HashSet::new();
    collect_addon_pack_files_rec(
        root,
        "",
        0,
        opts,
        &mut result,
        &mut seen_files_lower,
        &mut seen_dirs_lower,
    )?;
    Ok(result)
}

fn collect_addon_pack_files_rec(
    dir: &std::path::Path,
    prefix: &str,
    depth: usize,
    opts: &PackWalkOptions,
    out: &mut PackWalkResult,
    seen_files_lower: &mut std::collections::HashSet<String>,
    seen_dirs_lower: &mut std::collections::HashSet<String>,
) -> anyhow::Result<()> {
    use anyhow::Context;
    if depth > opts.max_depth {
        anyhow::bail!("Addon folder nesting exceeds {} levels.", opts.max_depth);
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("listing {}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            anyhow::bail!("Refusing to pack non-UTF-8 file name in {}.", dir.display());
        };
        if is_skipped_pack_name(name) {
            continue;
        }
        if let Some(why) = path_segment_problem(name) {
            anyhow::bail!(
                "Refusing to pack disallowed file name {name:?} in {}: {why}",
                dir.display()
            );
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).with_context(|| format!("inspecting {}", path.display()))?;
        if meta.file_type().is_symlink() {
            match opts.symlinks {
                PackSymlinkPolicy::Reject => {
                    anyhow::bail!(
                        "Addon folder contains a symbolic link ({}), which is not allowed.",
                        path.display()
                    );
                }
                PackSymlinkPolicy::Skip => {
                    out.skipped_symlinks += 1;
                    continue;
                }
            }
        }
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if clean_rel_path(&rel).as_deref() != Some(rel.as_str()) {
            anyhow::bail!("Refusing to pack unsafe relative path {rel:?}.");
        }
        let low = rel.to_ascii_lowercase();
        if meta.is_dir() {
            if seen_files_lower.contains(&low) || !seen_dirs_lower.insert(low) {
                anyhow::bail!("Addon folder contains case-colliding directory {rel:?}.");
            }
            collect_addon_pack_files_rec(&path, &rel, depth + 1, opts, out, seen_files_lower, seen_dirs_lower)?;
        } else if meta.is_file() {
            if !seen_files_lower.insert(low.clone()) || seen_dirs_lower.contains(&low) {
                anyhow::bail!("Addon folder contains duplicate or case-colliding file {rel:?}.");
            }
            if out.files.len() >= opts.max_files {
                anyhow::bail!("Addon folder contains more than {} files.", opts.max_files);
            }
            out.total_bytes = out.total_bytes.saturating_add(meta.len());
            if let Some(max_bytes) = opts.max_unpacked_bytes {
                if out.total_bytes > max_bytes {
                    anyhow::bail!(
                        "Addon folder exceeds the {} MiB unpacked limit.",
                        max_bytes / (1024 * 1024)
                    );
                }
            }
            out.files.push((rel, path));
        } else if opts.reject_special_files {
            anyhow::bail!(
                "Addon folder contains a special file ({}), which is not allowed.",
                path.display()
            );
        }
    }
    Ok(())
}
