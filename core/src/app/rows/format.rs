//! Pure row sorting, search matching, metadata facts, and human-readable formatters.

use std::path::Path;

use addon_shared::{is_valid_github_repo, AddonInfo};

use crate::{
    api::RemoteAddon,
    detected::CamAddon,
    settings::{SortBy, Source},
};

use super::super::*;

pub(super) fn combine_warnings(existing: Option<&str>, extra: Option<&str>) -> String {
    match (
        existing.map(str::trim).filter(|s| !s.is_empty()),
        extra.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) => format!("{a} · {b}"),
        (Some(a), None) => a.to_string(),
        (None, Some(b)) => b.to_string(),
        (None, None) => String::new(),
    }
}

pub(super) fn same_version_label(a: &str, b: &str) -> bool {
    fn norm(s: &str) -> &str {
        let t = s.trim();
        t.strip_prefix('v').or_else(|| t.strip_prefix('V')).unwrap_or(t)
    }
    norm(a).eq_ignore_ascii_case(norm(b))
}

/// Case-insensitive string ordering without allocating when both inputs are ASCII.
fn cmp_ci(a: &str, b: &str) -> std::cmp::Ordering {
    if a.is_ascii() && b.is_ascii() {
        for (&ab, &bb) in a.as_bytes().iter().zip(b.as_bytes()) {
            let ord = ab.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    } else {
        a.to_lowercase().cmp(&b.to_lowercase())
    }
}

/// Sorts rows by `sort` (ties by name) using a zero-allocation ASCII permutation sort.
pub fn sort_rows(rows: &mut [Row], sort: SortBy, descending: bool, installed_first: bool) {
    if rows.len() <= 1 {
        return;
    }
    // Precompute compact `(not_update, not_installed, idx)` keys so O(N log N) comparisons avoid
    // repeated `"Update available"` string checks and cache-unfriendly jumps into 400-byte `Row`s.
    let mut keys: Vec<(bool, bool, usize)> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            (
                r.status != "Update available",
                if installed_first { !r.installed } else { false },
                i,
            )
        })
        .collect();
    keys.sort_unstable_by(|&(au, ai, ia), &(bu, bi, ib)| {
        let head = au.cmp(&bu).then_with(|| ai.cmp(&bi));
        if head != std::cmp::Ordering::Equal {
            return head;
        }
        let (a, b) = (&rows[ia], &rows[ib]);
        if matches!(sort, SortBy::Name | SortBy::Tag) {
            let name_ord = cmp_ci(&a.name, &b.name);
            let primary = if descending { name_ord.reverse() } else { name_ord };
            return primary.then_with(|| a.id.cmp(&b.id));
        }
        let primary = match sort {
            SortBy::Name | SortBy::Tag => unreachable!(),
            SortBy::Status => status_rank(a).cmp(&status_rank(b)),
            SortBy::Size => a.size.cmp(&b.size),
            // Metric sorts put the highest/newest first by default (reversed when descending).
            SortBy::Downloads => b.downloads.cmp(&a.downloads),
            SortBy::Rating => (b.like_percentage.is_some(), b.like_percentage.unwrap_or(0), b.votes).cmp(&(
                a.like_percentage.is_some(),
                a.like_percentage.unwrap_or(0),
                a.votes,
            )),
            SortBy::Updated => b
                .published_at
                .as_deref()
                .or(b.added_at.as_deref())
                .unwrap_or("")
                .cmp(a.published_at.as_deref().or(a.added_at.as_deref()).unwrap_or("")),
            SortBy::Added => b
                .added_at
                .as_deref()
                .unwrap_or("")
                .cmp(a.added_at.as_deref().unwrap_or("")),
        };
        let primary = if descending { primary.reverse() } else { primary };
        primary
            .then_with(|| cmp_ci(&a.name, &b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    // Apply the computed permutation in place.
    let mut visited = vec![false; rows.len()];
    for i in 0..rows.len() {
        if visited[i] || keys[i].2 == i {
            continue;
        }
        let mut cur = i;
        while !visited[keys[cur].2] {
            visited[cur] = true;
            let next = keys[cur].2;
            if next == i {
                break;
            }
            rows.swap(cur, next);
            cur = next;
        }
        visited[cur] = true;
    }
}

/// Matches `classic-addon-manager`'s `has_update` rule for an addon recorded in
/// `managed_addons.json`.
pub(crate) fn cam_has_update(cam: &CamAddon, remote: &RemoteAddon) -> bool {
    if !remote.has_release || remote.info.version.is_empty() {
        return false;
    }
    if cam.version != remote.info.version {
        return true;
    }
    match (&cam.published_at, &remote.info.published_at) {
        (Some(installed_at), Some(offered_at)) => offered_at > installed_at,
        _ => false,
    }
}

/// Things needing attention first, then installed, then the rest.
fn status_rank(row: &Row) -> u8 {
    match row.status.as_str() {
        "Update available" => 0,
        "Not trusted" | "Changed without a new release" | "Server has an older release" | "Not in addons.txt" => 1,
        "Up to date" | "Installed manually" | "Classic Addon Manager" => 2,
        "" | "No release" => 4,
        _ => 3, // From another source, no longer offered
    }
}

/// True when both sources have the same pinned publisher key.
pub(crate) fn same_publisher(a: &Source, b: &Source) -> bool {
    match (
        a.key.as_deref().and_then(parse_public_key),
        b.key.as_deref().and_then(parse_public_key),
    ) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Case-insensitive substring check that avoids allocating when both strings are ASCII.
fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        return h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Zero-allocation search matcher against pre-lowercased query tokens.
pub(super) fn matches_query_tokens(row: &Row, tokens: &[String]) -> bool {
    tokens.iter().all(|tok| {
        contains_ci(&row.name, tok)
            || contains_ci(&row.alias, tok)
            || contains_ci(&row.id, tok)
            || contains_ci(&row.author, tok)
            || contains_ci(&row.description, tok)
            || row.tags.iter().any(|t| contains_ci(t, tok))
            || row.keywords.iter().any(|k| contains_ci(k, tok))
    })
}

/// Same zero-allocation search matcher evaluated directly on [`AddonInfo`] before building a [`Row`].
pub(super) fn matches_query_info(info: &AddonInfo, tokens: &[String]) -> bool {
    tokens.iter().all(|tok| {
        contains_ci(&info.name, tok)
            || contains_ci(&info.alias, tok)
            || contains_ci(&info.id, tok)
            || contains_ci(&info.author, tok)
            || contains_ci(&info.description, tok)
            || info.tags.iter().any(|t| contains_ci(t, tok))
            || info.keywords.iter().any(|k| contains_ci(k, tok))
    })
}

pub(in crate::app) struct MetadataView<'a> {
    pub(in crate::app) author: &'a str,
    pub(in crate::app) repo: &'a str,
    pub(in crate::app) branch: &'a str,
    pub(in crate::app) dependencies: &'a [String],
    pub(in crate::app) keywords: &'a [String],
    pub(in crate::app) library: bool,
    pub(in crate::app) kofi: Option<&'a str>,
    pub(in crate::app) added_at: Option<&'a str>,
    pub(in crate::app) published_at: Option<&'a str>,
    pub(in crate::app) commit: Option<&'a str>,
    pub(in crate::app) downloads: Option<u64>,
    pub(in crate::app) like_percentage: Option<u8>,
    pub(in crate::app) votes: Option<u64>,
}

impl<'a> MetadataView<'a> {
    pub(super) fn from_info(info: &'a AddonInfo) -> Self {
        MetadataView {
            author: &info.author,
            repo: &info.repo,
            branch: &info.branch,
            dependencies: &info.dependencies,
            keywords: &info.keywords,
            library: info.library,
            kofi: info.kofi.as_deref(),
            added_at: info.added_at.as_deref(),
            published_at: info.published_at.as_deref(),
            commit: info.commit.as_deref(),
            downloads: info.downloads,
            like_percentage: info.like_percentage,
            votes: info.votes,
        }
    }

    pub(super) fn from_managed(m: &'a ManagedAddon) -> Self {
        MetadataView {
            author: &m.author,
            repo: &m.repo,
            branch: &m.branch,
            dependencies: &m.dependencies,
            keywords: &m.keywords,
            library: m.library,
            kofi: m.kofi.as_deref(),
            added_at: m.added_at.as_deref(),
            published_at: m.published_at.as_deref(),
            commit: m.commit.as_deref(),
            downloads: m.downloads,
            like_percentage: m.like_percentage,
            votes: m.votes,
        }
    }
}

/// Validates a Ko-fi handle or URL and normalizes it strictly to `https://ko-fi.com/<handle>`.
pub fn safe_kofi_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let handle = if trimmed.to_ascii_lowercase().starts_with("https://")
        || trimmed.to_ascii_lowercase().starts_with("http://")
    {
        let parsed = reqwest::Url::parse(trimmed).ok()?;
        if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
            return None;
        }
        let host = parsed.host_str()?.to_ascii_lowercase();
        if host != "ko-fi.com" && host != "www.ko-fi.com" {
            return None;
        }
        let mut segs = parsed.path_segments()?.filter(|s| !s.is_empty());
        let first = segs.next()?;
        if segs.next().is_some() {
            return None;
        }
        first.to_string()
    } else {
        trimmed.trim_start_matches('/').to_string()
    };
    if handle.is_empty()
        || handle.len() > 64
        || handle == "."
        || handle == ".."
        || !handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(format!("https://ko-fi.com/{handle}"))
}

pub(in crate::app) fn push_metadata_facts(facts: &mut Vec<FactItem>, m: MetadataView<'_>) {
    if !m.author.trim().is_empty() {
        facts.push(FactItem::plain("Author", m.author.trim().to_string()));
    }
    if !m.repo.trim().is_empty() {
        let repo = m.repo.trim().trim_matches('/');
        let branch = m.branch.trim();
        if is_valid_github_repo(repo) {
            let url = format!("https://github.com/{repo}");
            let value = if branch.is_empty() || branch == "main" {
                url.clone()
            } else {
                format!("{url} ({branch})")
            };
            facts.push(FactItem::linked("Repository", value, url));
        } else {
            facts.push(FactItem::plain("Repository", repo.to_string()));
        }
    }
    if let Some(kofi) = m.kofi.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(url) = safe_kofi_url(kofi) {
            facts.push(FactItem::linked("Ko-fi", url.clone(), url));
        } else {
            facts.push(FactItem::plain("Ko-fi", kofi.to_string()));
        }
    }
    if let Some(downloads) = m.downloads {
        facts.push(FactItem::plain("Downloads", format_count(downloads)));
    }
    match (m.like_percentage, m.votes) {
        (Some(pct), Some(v)) => {
            let label = if v == 1 { "vote" } else { "votes" };
            facts.push(FactItem::plain(
                "Rating",
                format!("{pct}% positive ({} {label})", format_count(v)),
            ));
        }
        (Some(pct), None) => {
            facts.push(FactItem::plain("Rating", format!("{pct}% positive")));
        }
        (None, Some(v)) if v > 0 => {
            let label = if v == 1 { "vote" } else { "votes" };
            facts.push(FactItem::plain("Rating", format!("{} {label}", format_count(v))));
        }
        _ => {}
    }
    if !m.dependencies.is_empty() {
        facts.push(FactItem::plain("Dependencies", m.dependencies.join(", ")));
    }
    if !m.keywords.is_empty() {
        facts.push(FactItem::plain("Keywords", m.keywords.join(", ")));
    }
    if m.library {
        facts.push(FactItem::plain("Library", "Yes"));
    }
    if let Some(sha) = m.commit.map(str::trim).filter(|s| !s.is_empty()) {
        let short: String = sha.chars().take(8).collect();
        facts.push(FactItem::plain("Commit", short));
    }
    if let Some(ts) = m.published_at.and_then(format_timestamp) {
        facts.push(FactItem::plain("Updated", ts));
    }
    if let Some(ts) = m.added_at.and_then(format_timestamp) {
        facts.push(FactItem::plain("Added", ts));
    }
}

fn format_count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn format_timestamp(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        if let Some(date) = s.get(..10) {
            return Some(date.to_string());
        }
    }
    Some(s.to_string())
}

pub(super) fn sync_note(info: &AddonInfo, is_enabled: impl Fn(&str) -> bool) -> Option<String> {
    let total = info.sync.len();
    if total == 0 {
        return None;
    }
    let enabled = info.sync.iter().filter(|f| is_enabled(&f.target)).count();
    match (enabled, total) {
        (0, _) => Some("file sync off".into()),
        (1, 1) => Some("syncs 1 file".into()),
        (e, t) if e == t => Some(format!("syncs {t} files")),
        (e, t) => Some(format!("syncs {e} of {t} files")),
    }
}

pub(super) fn join_note<const N: usize>(parts: [Option<String>; N]) -> String {
    let mut it = parts.into_iter().flatten();
    let Some(mut first) = it.next() else {
        return String::new();
    };
    let Some(second) = it.next() else {
        return first;
    };
    first.push_str(" · ");
    first.push_str(&second);
    for p in it {
        first.push_str(" · ");
        first.push_str(&p);
    }
    first
}

pub(super) fn base_row_for_view(info: &AddonInfo, include_keywords: bool) -> Row {
    Row {
        id: info.id.clone(),
        name: info.name.clone(),
        alias: info.alias.clone(),
        author: info.author.clone(),
        description: info.description.clone(),
        tags: info.tags.clone(),
        keywords: if include_keywords {
            info.keywords.clone()
        } else {
            Vec::new()
        },
        warning: info.warning.as_deref().map(str::trim).unwrap_or_default().to_string(),
        library: info.library,
        restricted: info.restricted,
        downloads: info.downloads.unwrap_or(0),
        like_percentage: info.like_percentage,
        votes: info.votes.unwrap_or(0),
        published_at: info.published_at.clone(),
        added_at: info.added_at.clone(),
        ..Row::default()
    }
}

fn compact_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

pub fn format_compact_metrics(like_percentage: Option<u8>, downloads: u64) -> String {
    match (like_percentage, downloads > 0) {
        (Some(pct), true) => format!("{pct}% · {}", compact_count(downloads)),
        (Some(pct), false) => format!("{pct}%"),
        (None, true) => compact_count(downloads),
        (None, false) => String::new(),
    }
}

/// Single uppercase initial for a source/heading avatar (first alphanumeric char, else `"?"`).
pub fn first_alnum_upper(name: &str) -> String {
    name.chars()
        .find(|c| c.is_alphanumeric())
        .unwrap_or('?')
        .to_uppercase()
        .collect()
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

pub(crate) fn same_dir(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(x), Ok(y)) if x == y)
}
