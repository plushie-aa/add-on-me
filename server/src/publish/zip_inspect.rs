use super::*;

pub(super) fn is_disallowed_native_executable(rel: &str) -> bool {
    let Some(ext) = Path::new(rel).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "dll"
            | "com"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "scr"
            | "msi"
            | "msp"
            | "mst"
            | "pif"
            | "lnk"
            | "cpl"
            | "hta"
            | "jar"
            | "sh"
            | "app"
            | "command"
            | "so"
            | "dylib"
    )
}


fn collect_zip_entry_paths<R: Read + std::io::Seek>(archive: &mut ZipArchive<R>) -> anyhow::Result<Vec<String>> {
    let mut paths = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("reading zip entry")?;
        if let Some(enclosed) = entry.enclosed_name() {
            let rel = enclosed
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if !rel.is_empty() {
                paths.push(rel);
            }
        }
    }
    Ok(paths)
}

pub(super) fn zip_file_conflicts_with_path(zip_path: &Path, target: &str) -> anyhow::Result<Option<String>> {
    let file = std::fs::File::open(zip_path).with_context(|| format!("opening {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(file).with_context(|| format!("reading {}", zip_path.display()))?;
    for rel in collect_zip_entry_paths(&mut archive)? {
        if paths_overlap_ci(&rel, target) {
            return Ok(Some(rel));
        }
    }
    Ok(None)
}

pub(super) fn zip_bytes_conflicts_with_sync(
    zip_bytes: &[u8],
    sync: &[SyncConfigEntry],
) -> anyhow::Result<Option<(String, String)>> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("reading addon zip")?;
    for rel in collect_zip_entry_paths(&mut archive)? {
        for entry in sync {
            if paths_overlap_ci(&rel, &entry.target) {
                return Ok(Some((rel, entry.target.clone())));
            }
        }
    }
    Ok(None)
}

pub(super) struct ValidatedZip {
    pub(super) root_name: String,
    pub(super) main_lua: main_lua::MainLuaInfo,
}

pub(super) fn validate_publish_zip(zip_bytes: &[u8]) -> anyhow::Result<ValidatedZip> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("not a valid zip file")?;
    if archive.len() > MAX_ZIP_ENTRIES {
        bail!("zip holds {} entries (max {MAX_ZIP_ENTRIES})", archive.len());
    }
    let mut declared_unpacked: u64 = 0;
    let mut all_files: Vec<(usize, String)> = Vec::new();
    let mut all_dirs: Vec<String> = Vec::new();
    let mut seen_files_lower: HashSet<String> = HashSet::new();
    let mut seen_dirs_lower: HashSet<String> = HashSet::new();
    let mut roots: HashMap<String, usize> = HashMap::new();

    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("reading zip entry")?;
        declared_unpacked = declared_unpacked.saturating_add(entry.size());
        if declared_unpacked > MAX_UNPACKED_BYTES {
            bail!(
                "zip unpacks to more than {} MiB",
                MAX_UNPACKED_BYTES / (1024 * 1024)
            );
        }
        let raw_name = String::from_utf8_lossy(entry.name_raw()).into_owned();
        if entry.is_symlink() {
            bail!("zip contains a symbolic link ({raw_name}), which is not allowed");
        }
        if let Some(mode) = entry.unix_mode() {
            let ftype = mode & 0o170000;
            if ftype != 0 && ftype != 0o040000 && ftype != 0o100000 {
                bail!("zip contains a special file ({raw_name}), which is not allowed");
            }
        }
        let Some(enclosed) = entry.enclosed_name() else {
            bail!("zip contains an unsafe path: {raw_name:?}");
        };
        let rel = enclosed
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => s.to_str(),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        if rel.is_empty() || clean_rel_path(&rel).as_deref() != Some(rel.as_str()) {
            bail!("zip contains an invalid path: {raw_name:?}");
        }
        for seg in rel.split('/') {
            if let Some(why) = path_segment_problem(seg) {
                bail!("zip contains a disallowed file name ({rel:?}: {why})");
            }
            if seg.eq_ignore_ascii_case(".data")
                || seg.eq_ignore_ascii_case(".git")
                || seg.eq_ignore_ascii_case("__macosx")
            {
                bail!("zip contains a disallowed metadata directory ({rel:?})");
            }
        }
        let low = rel.to_ascii_lowercase();
        if entry.is_dir() {
            if seen_files_lower.contains(&low) {
                bail!("zip has a file/directory collision at {rel:?}");
            }
            let mut prefix = String::new();
            for seg in rel.split('/') {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(&seg.to_ascii_lowercase());
                if seen_files_lower.contains(&prefix) {
                    bail!("zip has a file/directory collision at {rel:?}");
                }
                seen_dirs_lower.insert(prefix.clone());
            }
            all_dirs.push(rel);
        } else {
            if !seen_files_lower.insert(low.clone()) || seen_dirs_lower.contains(&low) {
                bail!("zip contains duplicate or colliding file/directory names ({rel:?})");
            }
            // Register every parent directory segment and check for prefix collisions.
            let mut prefix = String::new();
            let parts: Vec<&str> = rel.split('/').collect();
            for seg in &parts[..parts.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(&seg.to_ascii_lowercase());
                if seen_files_lower.contains(&prefix) {
                    bail!("zip has a file/directory collision at {rel:?}");
                }
                seen_dirs_lower.insert(prefix.clone());
            }
            if let Some((top, "main.lua")) = rel.split_once('/') {
                roots.insert(top.to_string(), i);
            }
            all_files.push((i, rel));
        }
    }

    let mut root_names: Vec<String> = roots.keys().cloned().collect();
    root_names.sort();
    let Some(root_name) = root_names.first().cloned() else {
        bail!("invalid addon zip: no top-level folder contains main.lua");
    };
    if root_names.len() > 1 {
        bail!(
            "invalid addon zip: multiple top-level folders contain main.lua ({:?} and {:?})",
            root_names[0],
            root_names[1]
        );
    }

    // Reject any entry outside `<root_name>/` (exact case) so stray files/dirs cannot hide outside validation.
    let prefix = format!("{root_name}/");
    for (_, rel) in &all_files {
        if !rel.starts_with(&prefix) {
            bail!("zip contains file {rel:?} outside the addon folder {root_name:?}");
        }
    }
    for rel in &all_dirs {
        if rel != &root_name && !rel.starts_with(&prefix) {
            bail!("zip contains directory {rel:?} outside the addon folder {root_name:?}");
        }
    }

    let mut actual_unpacked: u64 = 0;
    let read_lua = |archive: &mut ZipArchive<Cursor<&[u8]>>,
                    idx: usize,
                    label: &str,
                    total_unpacked: &mut u64|
     -> anyhow::Result<Vec<u8>> {
        let mut entry = archive
            .by_index(idx)
            .with_context(|| format!("reading {label} from zip"))?;
        let declared = entry.size();
        if declared > main_lua::MAX_MAIN_LUA_BYTES as u64 {
            bail!("{label} exceeds maximum Lua script size");
        }
        let mut bytes = Vec::with_capacity((declared as usize).min(64 * 1024));
        let limit = (main_lua::MAX_MAIN_LUA_BYTES as u64).min(declared) + 1;
        Read::take(&mut entry, limit)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {label} from zip"))?;
        if bytes.len() as u64 != declared {
            bail!("{label} in zip has mismatched uncompressed size");
        }
        *total_unpacked = total_unpacked.saturating_add(bytes.len() as u64);
        if *total_unpacked > MAX_UNPACKED_BYTES {
            bail!(
                "zip unpacks to more than {} MiB",
                MAX_UNPACKED_BYTES / (1024 * 1024)
            );
        }
        Ok(bytes)
    };

    let main_bytes = read_lua(&mut archive, roots[&root_name], "main.lua", &mut actual_unpacked)?;
    let mut sub_files = Vec::new();
    let mut extra_lints: Vec<(String, main_lua::ScriptLint)> = Vec::new();
    let mut total_lua_bytes: u64 = main_bytes.len() as u64;
    let mut lua_script_count: usize = 1;

    for (idx, rel) in &all_files {
        let sub = rel.strip_prefix(&prefix).expect("checked above");
        if sub.eq_ignore_ascii_case("main.lua") {
            sub_files.push(sub.to_string());
            continue;
        }
        if !main_lua::is_skipped_addon_subpath(sub) {
            sub_files.push(sub.to_string());
        }
        if !main_lua::is_skipped_addon_subpath(sub) && main_lua::is_lua_rel_path(sub) {
            lua_script_count += 1;
            if lua_script_count > MAX_LUA_SCRIPTS {
                bail!("zip contains more than {MAX_LUA_SCRIPTS} Lua scripts");
            }
            let bytes = read_lua(&mut archive, *idx, rel, &mut actual_unpacked)?;
            total_lua_bytes = total_lua_bytes.saturating_add(bytes.len() as u64);
            if total_lua_bytes > MAX_TOTAL_LUA_BYTES {
                bail!(
                    "total Lua script size exceeds {} MiB",
                    MAX_TOTAL_LUA_BYTES / (1024 * 1024)
                );
            }
            let lint = main_lua::lint_lua_script(&bytes)
                .map_err(|why| anyhow::anyhow!("invalid ArcheAge Classic addon ({why})"))?;
            extra_lints.push((sub.to_string(), lint));
        } else {
            // Stream-decompress non-Lua entries to verify actual size and CRC32 against zip bombs.
            let mut entry = archive
                .by_index(*idx)
                .with_context(|| format!("reading {rel} from zip"))?;
            let declared = entry.size();
            let remaining = MAX_UNPACKED_BYTES.saturating_sub(actual_unpacked);
            let limit = declared.min(remaining).saturating_add(1);
            let copied = std::io::copy(&mut Read::take(&mut entry, limit), &mut std::io::sink())
                .with_context(|| format!("decompressing {rel} from zip"))?;
            if copied != declared {
                bail!("{rel} in zip has mismatched uncompressed size");
            }
            actual_unpacked = actual_unpacked.saturating_add(copied);
            if actual_unpacked > MAX_UNPACKED_BYTES {
                bail!(
                    "zip unpacks to more than {} MiB",
                    MAX_UNPACKED_BYTES / (1024 * 1024)
                );
            }
        }
    }

    let main_lua = main_lua::finalize_addon_validation(&root_name, &main_bytes, &sub_files, extra_lints)
        .map_err(|why| anyhow::anyhow!("invalid ArcheAge Classic addon ({why})"))?;

    Ok(ValidatedZip { root_name, main_lua })
}

pub(super) fn inspect_zip_files(zip_path: &Path, expected_sha: &str) -> anyhow::Result<Vec<SubmissionFileEntry>> {
    let bytes = read_no_symlink(zip_path)?
        .ok_or_else(|| anyhow::anyhow!("staged zip {} missing", zip_path.display()))?;
    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        bail!("staged zip hash mismatch");
    }
    let mut archive = ZipArchive::new(Cursor::new(bytes)).context("opening staged zip")?;
    let mut items: Vec<(String, usize)> = Vec::new();
    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("reading zip entry")?;
        if entry.is_dir() {
            continue;
        }
        let rel = entry
            .enclosed_name()
            .and_then(|p| p.to_str().map(|s| s.replace('\\', "/")))
            .unwrap_or_else(|| String::from_utf8_lossy(entry.name_raw()).into_owned());
        items.push((rel, i));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));

    let mut total_preview_bytes: usize = 0;
    let mut out = Vec::with_capacity(items.len());
    for (rel, idx) in items {
        let mut entry = archive.by_index(idx).context("reading zip entry")?;
        let size = entry.size();
        let is_text = is_previewable_text_path(&rel);
        let mut hasher = Sha256::new();
        let mut preview_buf = Vec::new();
        let mut truncated = false;
        let max_preview = if is_text {
            MAX_INSPECT_FILE_PREVIEW_BYTES
                .min(MAX_INSPECT_TOTAL_PREVIEW_BYTES.saturating_sub(total_preview_bytes))
        } else {
            0
        };
        let mut buf = [0u8; 8192];
        loop {
            let n = entry.read(&mut buf).context("reading staged zip file")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            if is_text {
                if preview_buf.len() < max_preview {
                    let take = n.min(max_preview - preview_buf.len());
                    preview_buf.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
        let sha256 = hex::encode(hasher.finalize());
        let preview = if is_text && (!preview_buf.is_empty() || size == 0) {
            total_preview_bytes = total_preview_bytes.saturating_add(preview_buf.len());
            // Trim any trailing incomplete UTF-8 sequence caused by byte truncation.
            let text = String::from_utf8(preview_buf)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            Some(text)
        } else {
            None
        };
        out.push(SubmissionFileEntry {
            path: rel,
            size,
            sha256,
            preview,
            truncated,
        });
    }
    Ok(out)
}

fn is_previewable_text_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    matches!(
        lower.rsplit('.').next(),
        Some("lua" | "txt" | "md" | "kdl" | "json" | "cfg" | "ini" | "toc" | "xml" | "yml" | "yaml")
    )
}
