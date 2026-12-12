use super::*;

pub(crate) fn format_executable_warning(exec_paths: &[&str]) -> Option<String> {
    if exec_paths.is_empty() {
        return None;
    }
    let mut sorted: Vec<&str> = exec_paths.to_vec();
    sorted.sort_unstable();
    let preview: Vec<&str> = sorted.iter().take(5).copied().collect();
    let suffix = if sorted.len() > 5 {
        format!(" (+{} more)", sorted.len() - 5)
    } else {
        String::new()
    };
    Some(format!(
        "Warning: directory contains executables ({}{suffix}) — only install/run if you trust this author.",
        preview.join(", ")
    ))
}

pub(crate) fn is_disallowed_native_executable(rel: &str) -> bool {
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

fn enclosed_rel_path(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn collect_zip_entry_paths<R: Read + std::io::Seek>(archive: &mut ZipArchive<R>) -> anyhow::Result<Vec<String>> {
    let mut paths = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).context("reading zip entry")?;
        if let Some(enclosed) = entry.enclosed_name() {
            let rel = enclosed_rel_path(&enclosed);
            if !rel.is_empty() {
                paths.push(rel);
            }
        }
    }
    Ok(paths)
}

pub(super) fn zip_file_conflicts_with_path(zip_path: &Path, target: &str) -> anyhow::Result<Option<String>> {
    let file = std::fs::File::open(zip_path).with_context(|| format!("opening {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(std::io::BufReader::with_capacity(64 * 1024, file))
        .with_context(|| format!("reading {}", zip_path.display()))?;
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

fn add_unpacked_bytes(total: &mut u64, delta: u64) -> anyhow::Result<()> {
    *total = total.saturating_add(delta);
    if *total > MAX_UNPACKED_BYTES {
        bail!("zip unpacks to more than {} MiB", MAX_UNPACKED_BYTES / (1024 * 1024));
    }
    Ok(())
}

fn register_dir_prefixes(
    rel: &str,
    dir_path: &str,
    seen_files_lower: &HashSet<String>,
    seen_dirs_lower: &mut HashSet<String>,
) -> anyhow::Result<()> {
    let mut prefix = String::new();
    for seg in dir_path.split('/').filter(|s| !s.is_empty()) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(&seg.to_ascii_lowercase());
        if seen_files_lower.contains(&prefix) {
            bail!("zip has a file/directory collision at {rel:?}");
        }
        seen_dirs_lower.insert(prefix.clone());
    }
    Ok(())
}

fn read_validated_lua_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    idx: usize,
    label: &str,
    total_unpacked: &mut u64,
) -> anyhow::Result<Vec<u8>> {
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
    add_unpacked_bytes(total_unpacked, bytes.len() as u64)?;
    Ok(bytes)
}

pub(super) fn validate_publish_zip(zip_bytes: &[u8]) -> anyhow::Result<ValidatedZip> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("not a valid zip file")?;
    if archive.has_duplicate_names() {
        bail!("zip contains duplicate entries for the same file");
    }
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
        add_unpacked_bytes(&mut declared_unpacked, entry.size())?;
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
        let rel = enclosed_rel_path(&enclosed);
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
            register_dir_prefixes(&rel, &rel, &seen_files_lower, &mut seen_dirs_lower)?;
            all_dirs.push(rel);
        } else {
            if !seen_files_lower.insert(low.clone()) || seen_dirs_lower.contains(&low) {
                bail!("zip contains duplicate or colliding file/directory names ({rel:?})");
            }
            if let Some((parent, _)) = rel.rsplit_once('/') {
                register_dir_prefixes(&rel, parent, &seen_files_lower, &mut seen_dirs_lower)?;
            }
            if let Some((top, file)) = rel.split_once('/') {
                if file.eq_ignore_ascii_case("main.lua") {
                    roots.insert(top.to_string(), i);
                }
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
    let main_bytes = read_validated_lua_entry(&mut archive, roots[&root_name], "main.lua", &mut actual_unpacked)?;
    let mut sub_files = Vec::new();
    let mut extra_lints: Vec<(String, main_lua::ScriptLint)> = Vec::new();
    let mut total_lua_bytes: u64 = main_bytes.len() as u64;
    let mut lua_script_count: usize = 1;

    let mut exec_paths: Vec<String> = Vec::new();
    for (idx, rel) in &all_files {
        let sub = rel.strip_prefix(&prefix).expect("checked above");
        if is_disallowed_native_executable(rel) {
            exec_paths.push(sub.to_string());
        }
        if sub.eq_ignore_ascii_case("main.lua") {
            sub_files.push(sub.to_string());
            continue;
        }
        let skipped = main_lua::is_skipped_addon_subpath(sub);
        if !skipped {
            sub_files.push(sub.to_string());
        }
        if !skipped && main_lua::is_lua_rel_path(sub) {
            lua_script_count += 1;
            if lua_script_count > MAX_LUA_SCRIPTS {
                bail!("zip contains more than {MAX_LUA_SCRIPTS} Lua scripts");
            }
            let bytes = read_validated_lua_entry(&mut archive, *idx, rel, &mut actual_unpacked)?;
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
            add_unpacked_bytes(&mut actual_unpacked, copied)?;
        }
    }

    let mut main_lua = main_lua::finalize_addon_validation(&root_name, &main_bytes, &sub_files, extra_lints)
        .map_err(|why| anyhow::anyhow!("invalid ArcheAge Classic addon ({why})"))?;
    let exec_refs: Vec<&str> = exec_paths.iter().map(String::as_str).collect();
    if let Some(msg) = format_executable_warning(&exec_refs) {
        main_lua.warnings.insert(0, msg);
    }

    Ok(ValidatedZip { root_name, main_lua })
}

const MAX_DIFF_FILE_BYTES: usize = 256 * 1024;
const MAX_DIFF_TOTAL_LINES: usize = 2000;
const DIFF_PER_FILE_DEADLINE: Duration = Duration::from_millis(250);
const DIFF_CONTEXT_LINES: usize = 3;

struct ArchiveEntrySnapshot {
    path: String,
    size: u64,
    sha256: String,
    zip_index: usize,
    is_text: bool,
    diff_too_large: bool,
}

fn normalize_diff_key(rel: &str) -> String {
    match rel.split_once('/') {
        Some((_, rest)) if !rest.is_empty() => rest.to_string(),
        _ => rel.to_string(),
    }
}

fn bytes_to_utf8_lossy(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn preview_budget(total_preview_bytes: usize) -> usize {
    MAX_INSPECT_FILE_PREVIEW_BYTES.min(MAX_INSPECT_TOTAL_PREVIEW_BYTES.saturating_sub(total_preview_bytes))
}

fn truncate_preview(text: &str, total_preview_bytes: &mut usize) -> (Option<String>, bool) {
    let budget = preview_budget(*total_preview_bytes);
    if text.len() <= budget {
        *total_preview_bytes = total_preview_bytes.saturating_add(text.len());
        (Some(text.to_string()), false)
    } else if budget > 0 {
        let cut = text.floor_char_boundary(budget);
        *total_preview_bytes = total_preview_bytes.saturating_add(cut);
        (Some(text[..cut].to_string()), true)
    } else {
        (None, true)
    }
}

fn sorted_zip_file_entries<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    limit: usize,
    ctx: &'static str,
) -> anyhow::Result<Vec<(String, usize)>> {
    let mut items = Vec::new();
    for i in 0..archive.len().min(limit) {
        let entry = archive.by_index(i).context(ctx)?;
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
    Ok(items)
}

fn read_archive_for_diff<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
) -> anyhow::Result<BTreeMap<String, ArchiveEntrySnapshot>> {
    let items = sorted_zip_file_entries(archive, MAX_ZIP_ENTRIES, "reading live zip entry")?;
    let mut total_unpacked: u64 = 0;
    let mut map = BTreeMap::new();
    let mut buf = [0u8; 8192];
    for (rel, idx) in items {
        let mut entry = archive.by_index(idx).context("reading live zip entry")?;
        let size = entry.size();
        let is_text = is_previewable_text_path(&rel);
        let mut hasher = Sha256::new();
        let mut entry_bytes: usize = 0;
        let mut diff_too_large = false;
        loop {
            let n = entry.read(&mut buf).context("reading live zip file")?;
            if n == 0 {
                break;
            }
            total_unpacked = total_unpacked.saturating_add(n as u64);
            if total_unpacked > MAX_UNPACKED_BYTES {
                bail!("live zip exceeds unpacked inspection limit");
            }
            hasher.update(&buf[..n]);
            entry_bytes = entry_bytes.saturating_add(n);
            if is_text && entry_bytes > MAX_DIFF_FILE_BYTES {
                diff_too_large = true;
            }
        }
        let sha256 = hex::encode(hasher.finalize());
        map.insert(
            normalize_diff_key(&rel),
            ArchiveEntrySnapshot {
                path: rel,
                size,
                sha256,
                zip_index: idx,
                is_text,
                diff_too_large,
            },
        );
    }
    Ok(map)
}

/// Trims any incomplete trailing UTF-8 sequence caused by cutting a byte slice mid-character.
fn trim_incomplete_utf8_tail(bytes: &mut Vec<u8>) {
    let len = bytes.len();
    let max_back = len.min(3);
    for back in 1..=max_back {
        let idx = len - back;
        let b = bytes[idx];
        if (b & 0b1100_0000) != 0b1000_0000 {
            let expected = if b < 0x80 {
                1
            } else if (b & 0b1110_0000) == 0b1100_0000 {
                2
            } else if (b & 0b1111_0000) == 0b1110_0000 {
                3
            } else if (b & 0b1111_1000) == 0b1111_0000 {
                4
            } else {
                1
            };
            if expected > back {
                bytes.truncate(idx);
            }
            return;
        }
    }
}

/// Lazily decompresses one live zip entry up to `max_bytes`, returning `(text, truncated)`.
fn read_zip_entry_text_bounded<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    zip_index: usize,
    max_bytes: usize,
) -> anyhow::Result<(String, bool)> {
    let mut entry = archive.by_index(zip_index).context("reading live zip entry")?;
    let mut out = Vec::with_capacity(max_bytes.min(entry.size() as usize));
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = entry.read(&mut buf).context("reading live zip file")?;
        if n == 0 {
            break;
        }
        let take = n.min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&buf[..take]);
        if take < n {
            truncated = true;
            break;
        }
    }
    if truncated {
        trim_incomplete_utf8_tail(&mut out);
    }
    Ok((bytes_to_utf8_lossy(out), truncated))
}

fn compute_unified_diff(
    old_text: &str,
    new_text: &str,
    remaining_lines: &mut usize,
    summary: &mut SubmissionDiffSummary,
) -> (Vec<SubmissionDiffLine>, bool) {
    use similar::{ChangeTag, TextDiff};

    let diff = TextDiff::configure()
        .deadline(Instant::now() + DIFF_PER_FILE_DEADLINE)
        .diff_lines(old_text, new_text);
    let mut lines = Vec::new();
    let mut truncated = false;

    for group in diff.grouped_ops(DIFF_CONTEXT_LINES) {
        let old_start = group.first().map_or(0, |op| op.old_range().start);
        let old_end = group.last().map_or(0, |op| op.old_range().end);
        let new_start = group.first().map_or(0, |op| op.new_range().start);
        let new_end = group.last().map_or(0, |op| op.new_range().end);
        let old_len = old_end.saturating_sub(old_start);
        let new_len = new_end.saturating_sub(new_start);
        let old_hdr = if old_len == 0 { old_start } else { old_start + 1 };
        let new_hdr = if new_len == 0 { new_start } else { new_start + 1 };

        if *remaining_lines == 0 {
            truncated = true;
            break;
        }
        *remaining_lines -= 1;
        lines.push(SubmissionDiffLine {
            kind: "hunk".into(),
            old_line: None,
            new_line: None,
            text: format!("@@ -{old_hdr},{old_len} +{new_hdr},{new_len} @@"),
        });

        for op in group {
            for change in diff.iter_changes(&op) {
                let kind = match change.tag() {
                    ChangeTag::Equal => "ctx",
                    ChangeTag::Delete => {
                        summary.lines_removed += 1;
                        "del"
                    }
                    ChangeTag::Insert => {
                        summary.lines_added += 1;
                        "add"
                    }
                };
                if *remaining_lines == 0 {
                    truncated = true;
                    continue;
                }
                *remaining_lines -= 1;
                lines.push(SubmissionDiffLine {
                    kind: kind.into(),
                    old_line: change.old_index().map(|i| (i + 1) as u32),
                    new_line: change.new_index().map(|i| (i + 1) as u32),
                    text: change.value().trim_end_matches(['\r', '\n']).to_string(),
                });
            }
        }
    }

    (lines, truncated)
}

fn change_sort_rank(change: &str) -> u8 {
    match change {
        "modified" => 0,
        "added" => 1,
        "removed" => 2,
        "unchanged" => 3,
        _ => 4,
    }
}

#[cfg(test)]
pub(super) fn inspect_zip_files_with_diff(
    zip_path: &Path,
    expected_sha: &str,
    live_zip_path: Option<&Path>,
) -> anyhow::Result<(Vec<SubmissionFileEntry>, Option<SubmissionDiffSummary>)> {
    inspect_submission_files_with_diff(zip_path, expected_sha, live_zip_path, None, &[], None)
}

#[derive(Default)]
struct EntryDiffResult {
    change: String,
    diff: Vec<SubmissionDiffLine>,
    diff_truncated: bool,
}

enum DiffTextPair {
    Texts(String, String),
    Truncated,
    Binary,
}

fn classify_and_diff_entry(
    new_sha256: &str,
    live_sha256: Option<&str>,
    remaining_diff_lines: &mut usize,
    summary: &mut SubmissionDiffSummary,
    load_texts: impl FnOnce(bool) -> anyhow::Result<DiffTextPair>,
) -> anyhow::Result<EntryDiffResult> {
    let Some(old_sha) = live_sha256 else {
        summary.files_added += 1;
        return Ok(EntryDiffResult {
            change: "added".into(),
            ..Default::default()
        });
    };
    if old_sha.eq_ignore_ascii_case(new_sha256) {
        summary.files_unchanged += 1;
        return Ok(EntryDiffResult {
            change: "unchanged".into(),
            ..Default::default()
        });
    }
    summary.files_modified += 1;
    let (diff, diff_truncated) = match load_texts(*remaining_diff_lines > 0)? {
        DiffTextPair::Binary => (Vec::new(), false),
        DiffTextPair::Truncated => (Vec::new(), true),
        DiffTextPair::Texts(old_text, new_text) => {
            compute_unified_diff(&old_text, &new_text, remaining_diff_lines, summary)
        }
    };
    Ok(EntryDiffResult {
        change: "modified".into(),
        diff,
        diff_truncated,
    })
}

struct InspectDiffState<R: Read + std::io::Seek> {
    live_archive: Option<ZipArchive<R>>,
    live_entries: Option<BTreeMap<String, ArchiveEntrySnapshot>>,
    summary: Option<SubmissionDiffSummary>,
    remaining_diff_lines: usize,
    total_preview_bytes: usize,
}

fn inspect_staged_zip_entries<R1: Read + std::io::Seek, R2: Read + std::io::Seek>(
    archive: &mut ZipArchive<R1>,
    state: &mut InspectDiffState<R2>,
    out: &mut Vec<SubmissionFileEntry>,
) -> anyhow::Result<()> {
    if archive.len() > MAX_ZIP_ENTRIES {
        bail!("staged zip exceeds maximum entry count ({MAX_ZIP_ENTRIES})");
    }
    let items = sorted_zip_file_entries(archive, MAX_ZIP_ENTRIES, "reading zip entry")?;
    out.reserve(items.len());

    let mut buf = [0u8; 8192];
    for (rel, idx) in items {
        let mut entry = archive.by_index(idx).context("reading zip entry")?;
        let size = entry.size();
        let is_text = is_previewable_text_path(&rel);
        let max_preview = if is_text {
            preview_budget(state.total_preview_bytes)
        } else {
            0
        };
        let collect_diff_text = state.live_entries.is_some() && is_text && state.remaining_diff_lines > 0;
        let mut hasher = Sha256::new();
        let mut preview_buf = Vec::new();
        let mut truncated = false;
        let mut diff_buf = Vec::new();
        let mut diff_too_large = false;
        loop {
            let n = entry.read(&mut buf).context("reading staged zip file")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            if is_text {
                let take = n.min(max_preview.saturating_sub(preview_buf.len()));
                preview_buf.extend_from_slice(&buf[..take]);
                if take < n {
                    truncated = true;
                }
            }
            if collect_diff_text && !diff_too_large {
                if diff_buf.len().saturating_add(n) <= MAX_DIFF_FILE_BYTES {
                    diff_buf.extend_from_slice(&buf[..n]);
                } else {
                    diff_buf.clear();
                    diff_too_large = true;
                }
            }
        }
        let sha256 = hex::encode(hasher.finalize());
        let preview = if is_text && (!preview_buf.is_empty() || size == 0) {
            if truncated {
                trim_incomplete_utf8_tail(&mut preview_buf);
            }
            state.total_preview_bytes = state.total_preview_bytes.saturating_add(preview_buf.len());
            Some(bytes_to_utf8_lossy(preview_buf))
        } else {
            None
        };

        let diff_res = if let (Some(live_map), Some(sum)) = (state.live_entries.as_mut(), state.summary.as_mut()) {
            let live = live_map.remove(&normalize_diff_key(&rel));
            let live_sha = live.as_ref().map(|l| l.sha256.as_str());
            let live_archive = &mut state.live_archive;
            classify_and_diff_entry(&sha256, live_sha, &mut state.remaining_diff_lines, sum, |has_budget| {
                if !is_text {
                    return Ok(DiffTextPair::Binary);
                }
                let live = live.as_ref().expect("present when modified");
                if !has_budget || diff_too_large || live.diff_too_large {
                    return Ok(DiffTextPair::Truncated);
                }
                let Some(live_arch) = live_archive.as_mut() else {
                    return Ok(DiffTextPair::Binary);
                };
                let (old_text, old_trunc) =
                    read_zip_entry_text_bounded(live_arch, live.zip_index, MAX_DIFF_FILE_BYTES)?;
                if old_trunc {
                    return Ok(DiffTextPair::Truncated);
                }
                Ok(DiffTextPair::Texts(old_text, bytes_to_utf8_lossy(diff_buf)))
            })?
        } else {
            EntryDiffResult::default()
        };

        out.push(SubmissionFileEntry {
            path: rel,
            size,
            sha256,
            preview,
            truncated,
            change: diff_res.change,
            diff: diff_res.diff,
            diff_truncated: diff_res.diff_truncated,
        });
    }
    Ok(())
}

fn append_removed_live_entries<R: Read + std::io::Seek>(
    state: &mut InspectDiffState<R>,
    out: &mut Vec<SubmissionFileEntry>,
) -> anyhow::Result<()> {
    let (Some(remaining_live), Some(sum)) = (state.live_entries.take(), state.summary.as_mut()) else {
        return Ok(());
    };
    for (_, live) in remaining_live {
        sum.files_removed += 1;
        let (preview, truncated) = if !live.is_text {
            (None, false)
        } else if live.size == 0 {
            (Some(String::new()), false)
        } else {
            let budget = preview_budget(state.total_preview_bytes);
            if budget == 0 {
                (None, true)
            } else if let Some(live_arch) = state.live_archive.as_mut() {
                let (text, was_trunc) = read_zip_entry_text_bounded(live_arch, live.zip_index, budget)?;
                state.total_preview_bytes = state.total_preview_bytes.saturating_add(text.len());
                (Some(text), was_trunc)
            } else {
                (None, live.diff_too_large)
            }
        };
        out.push(SubmissionFileEntry {
            path: live.path,
            size: live.size,
            sha256: live.sha256,
            preview,
            truncated,
            change: "removed".into(),
            diff: Vec::new(),
            diff_truncated: false,
        });
    }
    Ok(())
}

fn inspect_staged_sync_files<R: Read + std::io::Seek>(
    sdir: &Path,
    sync_meta: &[StagedSyncFile],
    live_catalog: Option<(&Path, &str)>,
    state: &mut InspectDiffState<R>,
    out: &mut Vec<SubmissionFileEntry>,
) -> anyhow::Result<()> {
    let live_sync_map: HashMap<String, String> = live_catalog
        .and_then(|(cat_dir, addon_id)| read_catalog_kdl(cat_dir, addon_id).ok().flatten())
        .map(|(_, cfg)| {
            cfg.sync
                .into_iter()
                .map(|e| (e.target.to_ascii_lowercase(), e.path))
                .collect()
        })
        .unwrap_or_default();

    for sf in sync_meta {
        let sf_path = sdir.join(&sf.staged_name);
        let bytes = read_no_symlink(&sf_path)?
            .ok_or_else(|| anyhow::anyhow!("staged sync file {} missing", sf_path.display()))?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(&sf.sha256) {
            bail!("staged sync file hash mismatch for {:?}", sf.target);
        }
        let new_utf8 = (!bytes.contains(&0))
            .then(|| std::str::from_utf8(&bytes).ok())
            .flatten();
        let (preview, truncated) = match new_utf8 {
            Some(text) => truncate_preview(text, &mut state.total_preview_bytes),
            None => (None, false),
        };

        let diff_res = if let Some(sum) = state.summary.as_mut() {
            let live_bytes = live_catalog.and_then(|(cat_dir, addon_id)| {
                let live_rel = live_sync_map
                    .get(&sf.target.to_ascii_lowercase())
                    .map(String::as_str)
                    .unwrap_or(sf.target.as_str());
                read_no_symlink(&cat_dir.join(addon_id).join(live_rel)).ok().flatten()
            });
            let old_sha = live_bytes.as_deref().map(|b| hex::encode(Sha256::digest(b)));
            classify_and_diff_entry(
                &sf.sha256,
                old_sha.as_deref(),
                &mut state.remaining_diff_lines,
                sum,
                |has_budget| {
                    let Some(new_text) = new_utf8 else {
                        return Ok(DiffTextPair::Binary);
                    };
                    let old_bytes = live_bytes.as_deref().expect("present when modified");
                    if !has_budget || bytes.len() > MAX_DIFF_FILE_BYTES || old_bytes.len() > MAX_DIFF_FILE_BYTES {
                        return Ok(DiffTextPair::Truncated);
                    }
                    match (!old_bytes.contains(&0))
                        .then(|| std::str::from_utf8(old_bytes).ok())
                        .flatten()
                    {
                        Some(old_text) => Ok(DiffTextPair::Texts(old_text.to_string(), new_text.to_string())),
                        None => Ok(DiffTextPair::Binary),
                    }
                },
            )?
        } else {
            EntryDiffResult::default()
        };

        let tag = if sf.live { "[sync live]" } else { "[sync]" };
        out.push(SubmissionFileEntry {
            path: format!("{tag} {}", sf.target),
            size: sf.size,
            sha256: sf.sha256.clone(),
            preview,
            truncated,
            change: diff_res.change,
            diff: diff_res.diff,
            diff_truncated: diff_res.diff_truncated,
        });
    }
    Ok(())
}

pub(super) fn inspect_submission_files_with_diff(
    zip_path: &Path,
    expected_sha: &str,
    live_zip_path: Option<&Path>,
    sync_dir: Option<&Path>,
    sync_meta: &[StagedSyncFile],
    live_catalog: Option<(&Path, &str)>,
) -> anyhow::Result<(Vec<SubmissionFileEntry>, Option<SubmissionDiffSummary>)> {
    use std::io::BufReader;

    let (staged_file, _) = open_verified_staged_zip(zip_path, expected_sha, None)?;
    let mut live_archive = match live_zip_path {
        Some(path) => match open_regular_no_symlink(path)? {
            Some((f, len)) if len <= MAX_PUBLISH_READ_BYTES => {
                Some(ZipArchive::new(BufReader::new(f)).context("opening live zip for diff")?)
            }
            Some(_) => bail!("live zip exceeds inspection size limit"),
            None => None,
        },
        None => None,
    };
    let live_entries = match live_archive.as_mut() {
        Some(arch) => Some(read_archive_for_diff(arch)?),
        None => None,
    };
    let summary = live_entries.as_ref().map(|_| SubmissionDiffSummary::default());
    let mut state = InspectDiffState {
        live_archive,
        live_entries,
        summary,
        remaining_diff_lines: MAX_DIFF_TOTAL_LINES,
        total_preview_bytes: 0,
    };

    let mut archive = ZipArchive::new(BufReader::new(staged_file)).context("opening staged zip")?;
    let mut out = Vec::new();
    inspect_staged_zip_entries(&mut archive, &mut state, &mut out)?;
    append_removed_live_entries(&mut state, &mut out)?;
    if let Some(sdir) = sync_dir {
        inspect_staged_sync_files(sdir, sync_meta, live_catalog, &mut state, &mut out)?;
    }

    if state.summary.is_some() {
        out.sort_by(|a, b| {
            change_sort_rank(&a.change)
                .cmp(&change_sort_rank(&b.change))
                .then_with(|| a.path.cmp(&b.path))
        });
    }

    Ok((out, state.summary))
}

fn is_previewable_text_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    matches!(
        lower.rsplit('.').next(),
        Some("lua" | "txt" | "md" | "kdl" | "json" | "cfg" | "ini" | "toc" | "xml" | "yml" | "yaml")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{write::SimpleFileOptions, ZipWriter};

    fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default();
            for (path, data) in files {
                w.start_file(*path, opts).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        cur.into_inner()
    }

    #[test]
    fn diff_classifies_added_modified_removed_unchanged_across_root_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let live_bytes = build_zip(&[
            ("OldRoot/main.lua", b"local a = 1\nlocal b = 2\nlocal c = 3\n"),
            ("OldRoot/keep.lua", b"-- unchanged\n"),
            ("OldRoot/gone.lua", b"-- removed file\n"),
        ]);
        let staged_bytes = build_zip(&[
            (
                "NewRoot/main.lua",
                b"local a = 1\nlocal b = 42\nlocal c = 3\nlocal d = 4\n",
            ),
            ("NewRoot/keep.lua", b"-- unchanged\n"),
            ("NewRoot/added.lua", b"-- brand new\n"),
        ]);
        let live_path = tmp.path().join("live.zip");
        let staged_path = tmp.path().join("staged.zip");
        std::fs::write(&live_path, &live_bytes).unwrap();
        std::fs::write(&staged_path, &staged_bytes).unwrap();
        let staged_sha = hex::encode(Sha256::digest(&staged_bytes));

        let (entries, summary) = inspect_zip_files_with_diff(&staged_path, &staged_sha, Some(&live_path)).unwrap();
        let summary = summary.expect("diff summary");
        assert_eq!(summary.files_added, 1);
        assert_eq!(summary.files_modified, 1);
        assert_eq!(summary.files_removed, 1);
        assert_eq!(summary.files_unchanged, 1);
        assert_eq!(summary.lines_added, 2);
        assert_eq!(summary.lines_removed, 1);

        // Changed files are sorted first: modified -> added -> removed -> unchanged.
        let order: Vec<&str> = entries.iter().map(|e| e.change.as_str()).collect();
        assert_eq!(order, vec!["modified", "added", "removed", "unchanged"]);

        let main_entry = &entries[0];
        assert_eq!(main_entry.path, "NewRoot/main.lua");
        assert!(!main_entry.diff.is_empty());
        assert_eq!(main_entry.diff[0].kind, "hunk");
        assert!(main_entry
            .diff
            .iter()
            .any(|l| l.kind == "del" && l.text == "local b = 2"));
        assert!(main_entry
            .diff
            .iter()
            .any(|l| l.kind == "add" && l.text == "local b = 42"));
        assert!(main_entry
            .diff
            .iter()
            .any(|l| l.kind == "add" && l.text == "local d = 4"));

        let removed_entry = &entries[2];
        assert_eq!(removed_entry.path, "OldRoot/gone.lua");
        assert_eq!(removed_entry.preview.as_deref(), Some("-- removed file\n"));
    }

    #[test]
    fn new_submission_without_live_zip_has_no_diff_summary() {
        let tmp = tempfile::tempdir().unwrap();
        let staged_bytes = build_zip(&[("MyAddon/main.lua", b"print('hi')\n")]);
        let staged_path = tmp.path().join("staged.zip");
        std::fs::write(&staged_path, &staged_bytes).unwrap();
        let staged_sha = hex::encode(Sha256::digest(&staged_bytes));

        let (entries, summary) = inspect_zip_files_with_diff(&staged_path, &staged_sha, None).unwrap();
        assert!(summary.is_none());
        assert_eq!(entries.len(), 1);
        assert!(entries[0].change.is_empty());
        assert!(entries[0].diff.is_empty());
    }

    #[test]
    fn executables_in_zip_are_allowed_with_warning() {
        let zip_bytes = build_zip(&[
            (
                "MyAddon/main.lua",
                b"return { name = 'MyAddon', version = '1.0.0', OnLoad = function() end }\n",
            ),
            ("MyAddon/helper.exe", b"MZfake"),
        ]);
        let inspected = validate_publish_zip(&zip_bytes).expect("executables should warn, not fail");
        assert!(
            inspected
                .main_lua
                .warnings
                .iter()
                .any(|w| w.contains("directory contains executables") && w.contains("helper.exe")),
            "expected executable warning, got: {:?}",
            inspected.main_lua.warnings
        );
    }

    #[test]
    fn trim_incomplete_utf8_tail_avoids_replacement_chars() {
        for sample in ["aé", "a€", "a🦀"] {
            let raw = sample.as_bytes();
            for cut in 1..raw.len() {
                let mut slice = raw[..cut].to_vec();
                trim_incomplete_utf8_tail(&mut slice);
                let s = String::from_utf8(slice).expect("trimmed bytes must be valid UTF-8");
                assert_eq!(s, "a", "sample={sample} cut={cut}");
            }
            let mut full = raw.to_vec();
            trim_incomplete_utf8_tail(&mut full);
            assert_eq!(String::from_utf8(full).unwrap(), sample);
        }
    }
}
