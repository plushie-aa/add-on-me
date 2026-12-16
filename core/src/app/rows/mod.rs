//! Building the window's addon list, filter counts, sorting, search, and details.

mod builders;
mod details;
mod format;
mod index;

#[cfg(test)]
pub use format::safe_kofi_url;
pub(crate) use format::{cam_has_update, same_dir, same_publisher};
use format::{combine_warnings, join_note, matches_query_info, matches_query_tokens, same_version_label, sync_note};
pub use format::{first_alnum_upper, format_compact_metrics, human_size, sort_rows};
pub(in crate::app) use format::{push_metadata_facts, MetadataView};
use index::{IconLookup, ItemsSummary, ReadmeLookup, RowIndex, SectionBuildState};

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::{
    self_update::CURRENT_VERSION,
    settings::{SortBy, SourceKind},
};

use super::*;

fn row_key_hash(source_url: &str, id: &str) -> (u64, u64) {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::sync::OnceLock;

    static SEEDS: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    let (s1, s2) = SEEDS.get_or_init(|| (RandomState::new(), RandomState::new()));
    let mut h1 = s1.build_hasher();
    source_url.hash(&mut h1);
    id.hash(&mut h1);
    let mut h2 = s2.build_hasher();
    source_url.hash(&mut h2);
    id.hash(&mut h2);
    (h1.finish(), h2.finish())
}

const MAX_TOP_TAGS: usize = 8;
const MAX_DISCOVERY_ITEMS: usize = 4;

fn tally_tags_slice(counts: &mut HashMap<String, usize>, tags: &[String]) {
    if tags.is_empty() {
        return;
    }
    let bump = |counts: &mut HashMap<String, usize>, raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed.is_ascii() && trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
            if let Some(c) = counts.get_mut(trimmed) {
                *c += 1;
            } else {
                counts.insert(trimmed.to_string(), 1);
            }
        } else {
            *counts.entry(trimmed.to_lowercase()).or_insert(0) += 1;
        }
    };
    match tags {
        [t] => bump(counts, t),
        [t1, t2] => {
            let a = t1.trim();
            let b = t2.trim();
            bump(counts, a);
            let same = if a.is_ascii() && b.is_ascii() {
                a.eq_ignore_ascii_case(b)
            } else {
                a.to_lowercase() == b.to_lowercase()
            };
            if !same {
                bump(counts, b);
            }
        }
        many => {
            let mut uniq: Vec<String> = many
                .iter()
                .map(|t| t.trim().to_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            uniq.sort();
            uniq.dedup();
            for t in uniq {
                *counts.entry(t).or_insert(0) += 1;
            }
        }
    }
}

fn tally_row_tags_into(counts: &mut HashMap<String, usize>, rows: &[Row]) {
    for r in rows {
        tally_tags_slice(counts, &r.tags);
    }
}

fn tally_row_tags(rows: &[Row]) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    tally_row_tags_into(&mut counts, rows);
    counts
}

fn compute_remote_tag_counts(list: &[crate::api::RemoteAddon]) -> Vec<(String, usize)> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(list.len());
    for remote in list {
        if seen_ids.insert(remote.info.id.as_str()) {
            tally_tags_slice(&mut counts, &remote.info.tags);
        }
    }
    let mut pairs: Vec<(String, usize)> = counts.into_iter().collect();
    pairs.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs
}

fn finalize_top_tags(counts: HashMap<String, usize>, has_active_tag_query: bool) -> Vec<(String, usize)> {
    let min_tags = if has_active_tag_query { 1 } else { 2 };
    if counts.len() < min_tags {
        return Vec::new();
    }
    let mut pairs: Vec<(String, usize)> = counts.into_iter().collect();
    pairs.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs.truncate(MAX_TOP_TAGS);
    pairs
}

fn build_discovery_items(rows: &[Row]) -> Vec<DiscoveryItem> {
    fn ts_of(r: &Row) -> &str {
        r.published_at.as_deref().or(r.added_at.as_deref()).unwrap_or("")
    }
    fn insert_top_k(
        top: &mut Vec<usize>,
        candidate: usize,
        k: usize,
        cmp: impl Fn(usize, usize) -> std::cmp::Ordering,
    ) {
        if top.len() == k && cmp(candidate, *top.last().unwrap()) != std::cmp::Ordering::Less {
            return;
        }
        let pos = top
            .iter()
            .position(|&existing| cmp(candidate, existing) == std::cmp::Ordering::Less)
            .unwrap_or(top.len());
        if top.len() < k {
            top.insert(pos, candidate);
        } else if pos < k {
            top.pop();
            top.insert(pos, candidate);
        }
    }

    let cmp_recent = |a: usize, b: usize| {
        ts_of(&rows[b])
            .cmp(ts_of(&rows[a]))
            .then_with(|| rows[b].downloads.cmp(&rows[a].downloads))
            .then_with(|| rows[a].name.cmp(&rows[b].name))
    };
    let cmp_popular = |a: usize, b: usize| {
        rows[b]
            .downloads
            .cmp(&rows[a].downloads)
            .then_with(|| {
                rows[b]
                    .like_percentage
                    .unwrap_or(0)
                    .cmp(&rows[a].like_percentage.unwrap_or(0))
            })
            .then_with(|| rows[b].votes.cmp(&rows[a].votes))
            .then_with(|| rows[a].name.cmp(&rows[b].name))
    };

    let mut eligible_count = 0usize;
    let mut recent: Vec<usize> = Vec::with_capacity(MAX_DISCOVERY_ITEMS);
    let mut popular: Vec<usize> = Vec::with_capacity(MAX_DISCOVERY_ITEMS);
    for (i, r) in rows.iter().enumerate() {
        if r.installed || r.tone == Tone::Error || r.action != "Install" {
            continue;
        }
        eligible_count += 1;
        if !ts_of(r).is_empty() {
            insert_top_k(&mut recent, i, MAX_DISCOVERY_ITEMS, cmp_recent);
        }
        if r.downloads > 0 || r.like_percentage.is_some() {
            insert_top_k(&mut popular, i, MAX_DISCOVERY_ITEMS, cmp_popular);
        }
    }
    if eligible_count < 2 {
        return Vec::new();
    }

    let mut chosen: Vec<(usize, bool)> = Vec::with_capacity(MAX_DISCOVERY_ITEMS);
    let mut used = HashSet::with_capacity(MAX_DISCOVERY_ITEMS);
    // Up to 2 recently updated/new picks first.
    for &i in recent.iter().take(2) {
        if used.insert(i) {
            chosen.push((i, false));
        }
    }
    // Fill remaining slots (up to 4) with top popular picks.
    for &i in &popular {
        if chosen.len() >= MAX_DISCOVERY_ITEMS {
            break;
        }
        if used.insert(i) {
            chosen.push((i, true));
        }
    }
    // Backfill from remaining recent picks if the catalog has timestamps but few/no metrics.
    for &i in &recent {
        if chosen.len() >= MAX_DISCOVERY_ITEMS {
            break;
        }
        if used.insert(i) {
            chosen.push((i, false));
        }
    }
    if chosen.len() < 2 {
        return Vec::new();
    }
    chosen
        .into_iter()
        .map(|(i, is_popular)| {
            let r = &rows[i];
            let (badge, badge_tone, has_rating) = if is_popular {
                let m = format_compact_metrics(r.like_percentage, r.downloads);
                (
                    if m.is_empty() { "Popular".into() } else { m },
                    "ok",
                    r.like_percentage.is_some(),
                )
            } else {
                let is_new = r.published_at.is_none() || r.published_at == r.added_at;
                (if is_new { "New" } else { "Updated" }.into(), "accent", false)
            };
            DiscoveryItem {
                source_url: r.source_url.clone(),
                id: r.id.clone(),
                name: r.name.clone(),
                author: r.author.clone(),
                description: r.description.clone(),
                badge,
                badge_tone,
                has_rating,
                icon: r.icon.clone(),
                icon_source: r.icon_source.clone(),
            }
        })
        .collect()
}

impl App {
    /// `None` in headless tests populates all cards; `Some` populates only the expanded GUI card.
    fn is_card_expanded(&self, source_url: &str, id: &str) -> bool {
        match self.expanded_key.as_deref() {
            None => true,
            Some(active) => {
                active.len() == source_url.len() + 1 + id.len()
                    && active.starts_with(source_url)
                    && active.as_bytes().get(source_url.len()) == Some(&b'|')
                    && active[source_url.len() + 1..] == *id
            }
        }
    }

    #[cfg(test)]
    pub fn items(&self) -> Vec<Item> {
        self.items_with_counts().items
    }

    fn items_with_counts(&self) -> ItemsSummary {
        self.items_with_counts_inner(false)
    }

    fn items_with_counts_inner(&self, expand_all: bool) -> ItemsSummary {
        let idx = RowIndex::build(self);
        let mut items = Vec::new();
        let mut counts = FilterCounts::default();
        let mut seen_for_counts: HashSet<(u64, u64)> = HashSet::new();
        let mut seen_installed_ids: HashSet<String> = HashSet::new();
        let mut seen_disabled_ids: HashSet<String> = HashSet::new();
        let mut shown_count = 0usize;
        let mut total_updates = 0usize;
        let query_tokens: Vec<String> = self
            .query
            .split_whitespace()
            .map(|w| w.trim_start_matches('#').to_lowercase())
            .filter(|w| !w.is_empty())
            .collect();
        let filtering = !query_tokens.is_empty() || self.filter != FilterBy::All;

        struct SectionEntry {
            heading: SourceHeading,
            rows: Vec<Row>,
            /// Total addons in this section (equals `rows.len() + skipped_count`).
            total_count: usize,
            skipped_count: usize,
            skipped_warnings: usize,
            pre_filtered_uninstalled: bool,
            sidebar_kind: &'static str,
            status_tone: &'static str,
        }
        let mut sections: Vec<SectionEntry> = Vec::new();
        let selected_hint = if expand_all {
            None
        } else {
            self.settings.selected_source.as_deref()
        };
        let is_narrow_selection = matches!(selected_hint, Some(k) if k != ALL_SOURCES_KEY);

        // Addon sources come first (with ArcheAge Classic catalogs ahead of custom servers).
        let ordered_sources = self
            .settings
            .sources
            .iter()
            .filter(|s| s.kind == SourceKind::Classic)
            .chain(self.settings.sources.iter().filter(|s| s.kind != SourceKind::Classic));
        for source in ordered_sources {
            let auth = self.source_auth.get(&source.url);
            let auth_status = auth
                .and_then(|a| a.status.as_deref())
                .unwrap_or_else(|| {
                    if auth.is_some_and(|a| a.user.is_some()) {
                        "ok"
                    } else {
                        ""
                    }
                })
                .to_string();
            let auth_message = auth.and_then(|a| a.message.clone()).unwrap_or_default();
            let auth_enabled = auth.is_some_and(|a| a.enabled);
            let auth_required = auth.is_some_and(|a| a.required);
            let auth_user = auth
                .and_then(|a| a.user.as_ref())
                .map(|u| u.username.clone())
                .unwrap_or_default();
            let is_classic = source.kind == SourceKind::Classic;
            let (icon, icon_source) = if is_classic {
                (None, None)
            } else {
                let icon_ref = auth.and_then(|a| a.server_icon.as_deref());
                self.resolve_server_icon(source.url.as_str(), icon_ref, &idx.allowed_hosts, idx.allow_http_images)
            };
            let mut heading = SourceHeading {
                address: source.url.clone(),
                insecure: !source.url.to_ascii_lowercase().starts_with("https://"),
                auth_enabled,
                auth_required,
                auth_user: auth_user.clone(),
                auth_status: auth_status.clone(),
                auth_message: auth_message.clone(),
                is_classic,
                icon,
                icon_source,
                ..SourceHeading::new(&source.url, &source.name)
            };
            let collapsed_summary =
                !expand_all && !filtering && !is_narrow_selection && !self.expanded_sections.contains(&source.url);
            let installed_only =
                (is_narrow_selection && selected_hint != Some(source.url.as_str())) || collapsed_summary;
            let (rows, total_count, skipped_count, skipped_warnings, pre_filtered_uninstalled) =
                match self.remote.get(&source.url) {
                    Some(Ok(list)) => {
                        if heading.note.is_empty() && matches!(auth_status.as_str(), "forbidden" | "unavailable") {
                            heading.note = if !auth_message.is_empty() {
                                format!("Discord: {auth_message}")
                            } else if auth_status == "unavailable" {
                                "Discord is temporarily unreachable; retrying on next refresh.".into()
                            } else {
                                "Your Discord account is missing a required role on this server.".into()
                            };
                        }
                        let res = self.source_rows(source, list, &idx, installed_only, &query_tokens);
                        heading.key_mismatch_count = res.key_mismatch_count;
                        (
                            res.rows,
                            res.total_count,
                            res.skipped_count,
                            res.skipped_warnings,
                            !query_tokens.is_empty(),
                        )
                    }
                    Some(Err(why)) => {
                        if auth_enabled && auth_required && auth_user.is_empty() && why.contains("Sign in with Discord")
                        {
                            heading.note = "Sign in with Discord to browse addons on this server.".into();
                            heading.error = false;
                        } else {
                            heading.note = why.clone();
                            heading.error = true;
                        }
                        let rows = self.record_rows(|m| m.source.url == source.url, "Installed", &idx);
                        let len = rows.len();
                        (rows, len, 0, 0, false)
                    }
                    None => {
                        heading.note = "Not checked yet".into();
                        let rows = self.record_rows(|m| m.source.url == source.url, "Installed", &idx);
                        let len = rows.len();
                        (rows, len, 0, 0, false)
                    }
                };
            let status_tone = if heading.error || heading.auth_status == "forbidden" || heading.key_mismatch_count > 0 {
                "error"
            } else if heading.auth_enabled && heading.auth_required && heading.auth_user.is_empty() {
                "auth"
            } else if heading.auth_status == "unavailable" || heading.insecure {
                "attention"
            } else if self.remote.get(&source.url).is_some_and(Result::is_ok) {
                "ok"
            } else {
                ""
            };
            sections.push(SectionEntry {
                heading,
                total_count,
                skipped_count,
                skipped_warnings,
                pre_filtered_uninstalled,
                rows,
                sidebar_kind: "server",
                status_tone,
            });
        }
        let github_direct: Vec<Row> = self
            .record_rows(
                |m| m.source.is_github_direct() && self.source_by_url(&m.source.url).is_none(),
                "Installed",
                &idx,
            )
            .into_iter()
            .map(|mut r| {
                r.tone = Tone::Ok;
                r.action = "Reinstall".into();
                r
            })
            .collect();
        let mut push_simple_section =
            |key: &str, name: &str, note: &str, rows: Vec<Row>, sidebar_kind: &'static str| {
                if !rows.is_empty() {
                    let total_count = rows.len();
                    sections.push(SectionEntry {
                        heading: SourceHeading {
                            note: note.into(),
                            ..SourceHeading::new(key, name)
                        },
                        rows,
                        total_count,
                        skipped_count: 0,
                        skipped_warnings: 0,
                        pre_filtered_uninstalled: false,
                        sidebar_kind,
                        status_tone: "",
                    });
                }
            };
        push_simple_section(
            GITHUB_SECTION,
            "GitHub",
            "Installed directly from GitHub URLs. Press Reinstall to pull the latest archive.",
            github_direct,
            "github",
        );
        let others = self.record_rows(
            |m| {
                m.source.local_path().is_none()
                    && !m.source.is_github_direct()
                    && self.source_by_url(&m.source.url).is_none()
            },
            "",
            &idx,
        );
        push_simple_section(
            OTHER_SECTION,
            "Other installed addons",
            "Their source was removed from Settings.",
            others,
            "other",
        );
        // Local zip installs and unmanaged addon-folder detections come last, after addon sources.
        push_simple_section(
            LOCAL_SECTION,
            "This computer",
            "Installed from zip files. When a zip changes, it shows up as an update.",
            self.local_rows(&idx),
            "local",
        );
        push_simple_section(
            DETECTED_SECTION,
            "Installed in addon folder",
            "Detected in your addon folder (manual installs or Classic Addon Manager).",
            self.unmatched_detected_rows(&idx),
            "local",
        );

        // Compute global totals, deduplicated installed rows for Dashboard, and sidebar entries
        // (ordered: Dashboard -> All -> Servers -> GitHub -> Other -> Local).
        let effective_selected = match self.settings.selected_source.as_deref() {
            Some(DASHBOARD_KEY) => DASHBOARD_KEY.to_string(),
            Some(ALL_SOURCES_KEY) => ALL_SOURCES_KEY.to_string(),
            Some(k) if sections.iter().any(|s| s.heading.key == k) => k.to_string(),
            _ => ALL_SOURCES_KEY.to_string(),
        };
        // If `selected_hint` pointed to a removed source, fall back and rebuild full rows for expanded sections.
        if is_narrow_selection && effective_selected == ALL_SOURCES_KEY {
            for s in &mut sections {
                let needs_full = expand_all || filtering || self.expanded_sections.contains(&s.heading.key);
                if s.sidebar_kind == "server" && needs_full && s.skipped_count > 0 {
                    if let Some(source) = self.source_by_url(&s.heading.key) {
                        if let Some(Ok(list)) = self.remote.get(&source.url) {
                            let res = self.source_rows(source, list, &idx, false, &query_tokens);
                            s.rows = res.rows;
                            s.total_count = res.total_count;
                            s.skipped_count = res.skipped_count;
                            s.skipped_warnings = res.skipped_warnings;
                            s.pre_filtered_uninstalled = !query_tokens.is_empty();
                            s.heading.key_mismatch_count = res.key_mismatch_count;
                        }
                    }
                }
            }
        }
        // Single map of `lowercased_installed_id -> has_update` replaces both `dashboard_by_id` and `dashboard_count_updates`.
        let mut dashboard_installed: HashMap<String, bool> = HashMap::new();
        let mut all_total_count = 0usize;
        let mut total_skipped = 0usize;
        for s in &sections {
            all_total_count += s.total_count;
            total_skipped += s.skipped_count;
        }
        let need_seen_total = sections.len() > 1
            && total_skipped == 0
            && query_tokens.is_empty()
            && !(is_narrow_selection && effective_selected != ALL_SOURCES_KEY);
        let mut seen_total_addons: HashSet<(&str, &str)> = if need_seen_total {
            HashSet::with_capacity(all_total_count)
        } else {
            HashSet::new()
        };
        let mut seen_total_updates: HashSet<(&str, &str)> = HashSet::new();
        for s in &sections {
            for r in &s.rows {
                if need_seen_total {
                    seen_total_addons.insert((r.source_url.as_str(), r.id.as_str()));
                }
                let is_update = FilterBy::Updates.matches(r);
                if is_update && seen_total_updates.insert((r.source_url.as_str(), r.id.as_str())) {
                    total_updates += 1;
                }
                if r.installed {
                    let key = r.id.to_ascii_lowercase();
                    dashboard_installed
                        .entry(key)
                        .and_modify(|upd| *upd |= is_update)
                        .or_insert(is_update);
                }
            }
        }
        let dashboard_total = dashboard_installed.len();
        let dashboard_updates = dashboard_installed.values().filter(|&&upd| upd).count();
        drop(dashboard_installed);
        let all_sources_count = if need_seen_total {
            seen_total_addons.len()
        } else {
            all_total_count
        };
        drop(seen_total_addons);
        drop(seen_total_updates);

        let mut sidebar_sources: Vec<SidebarSource> = Vec::with_capacity(sections.len() + 2);
        sidebar_sources.push(SidebarSource {
            key: DASHBOARD_KEY.into(),
            name: "Dashboard".into(),
            kind: "dashboard",
            initial: "D".into(),
            count: dashboard_total,
            updates: dashboard_updates,
            ..SidebarSource::default()
        });
        sidebar_sources.push(SidebarSource {
            key: ALL_SOURCES_KEY.into(),
            name: "All sources".into(),
            kind: "all",
            initial: "*".into(),
            count: all_sources_count,
            updates: total_updates,
            ..SidebarSource::default()
        });
        let make_sidebar_entry = |s: &SectionEntry| {
            let updates = s.rows.iter().filter(|r| FilterBy::Updates.matches(r)).count();
            let initial = first_alnum_upper(&s.heading.name);
            let display_name = if s.heading.key == DETECTED_SECTION {
                "Addon folder".to_string()
            } else if s.heading.key == OTHER_SECTION {
                "Other installed".to_string()
            } else {
                s.heading.name.clone()
            };
            SidebarSource {
                key: s.heading.key.clone(),
                name: display_name,
                kind: s.sidebar_kind,
                initial,
                count: s.total_count,
                updates,
                status_tone: s.status_tone,
                selected: false,
                is_classic: s.heading.is_classic,
                icon: s.heading.icon.clone(),
                icon_source: s.heading.icon_source.clone(),
            }
        };
        for group_kind in ["server", "github", "other", "local"] {
            for s in sections.iter().filter(|s| s.sidebar_kind == group_kind) {
                sidebar_sources.push(make_sidebar_entry(s));
            }
        }

        for s in &mut sidebar_sources {
            s.selected = s.key == effective_selected;
        }
        let total_addon_count = sidebar_sources
            .iter()
            .find(|s| s.selected)
            .map_or(all_sources_count, |s| s.count);
        let single_source = effective_selected != ALL_SOURCES_KEY;

        let dedup_rows = !single_source && sections.len() > 1;
        let single_section_only = single_source || sections.len() == 1;
        let top_tags;
        let mut discovery_items = Vec::new();
        let mut state = SectionBuildState {
            items: &mut items,
            query_tokens: &query_tokens,
            filtering,
            force_expanded: single_source || expand_all,
            dedup_rows,
            counts: &mut counts,
            seen_for_counts: &mut seen_for_counts,
            seen_installed_ids: &mut seen_installed_ids,
            seen_disabled_ids: &mut seen_disabled_ids,
            shown_count: &mut shown_count,
        };
        if effective_selected == DASHBOARD_KEY {
            // Move winning installed rows directly without cloning.
            let dashboard_rank = |r: &Row| -> u8 {
                if FilterBy::Updates.matches(r) {
                    3
                } else if !r.status.starts_with("From ") {
                    2
                } else {
                    1
                }
            };
            let mut winners: HashMap<String, (u8, usize)> = HashMap::with_capacity(dashboard_total);
            let mut dashboard_candidates: Vec<Row> = Vec::with_capacity(dashboard_total);
            for s in sections {
                for r in s.rows {
                    if !r.installed {
                        continue;
                    }
                    let key = r.id.to_ascii_lowercase();
                    let rank = dashboard_rank(&r);
                    match winners.entry(key) {
                        std::collections::hash_map::Entry::Occupied(mut e) => {
                            let (prev_rank, slot) = *e.get();
                            if rank > prev_rank {
                                dashboard_candidates[slot] = r;
                                e.insert((rank, slot));
                            }
                        }
                        std::collections::hash_map::Entry::Vacant(e) => {
                            let slot = dashboard_candidates.len();
                            dashboard_candidates.push(r);
                            e.insert((rank, slot));
                        }
                    }
                }
            }
            top_tags = finalize_top_tags(tally_row_tags(&dashboard_candidates), self.query.contains('#'));
            if !dashboard_candidates.is_empty() {
                let heading = SourceHeading {
                    note: "Installed addons across all configured servers and your addon folder.".into(),
                    ..SourceHeading::new(DASHBOARD_KEY, "Dashboard")
                };
                self.push_section(heading, dashboard_candidates, 0, 0, false, &mut state);
            }
        } else {
            let has_active_tag_query = self.query.contains('#');
            let mut direct_top_tags: Option<Vec<(String, usize)>> = None;
            let mut tag_counts: HashMap<String, usize> = HashMap::new();
            for s in sections {
                if single_source && s.heading.key != effective_selected {
                    continue;
                }
                if s.sidebar_kind == "server" {
                    if let Some(Ok(list)) = self.remote.get(&s.heading.key) {
                        let cached = self.cached_remote_tags(&s.heading.key, list, compute_remote_tag_counts);
                        let has_orphaned_tags = s
                            .rows
                            .iter()
                            .any(|r| r.status == "No longer offered" && !r.tags.is_empty());
                        if single_section_only && !has_orphaned_tags {
                            let min_tags = if has_active_tag_query { 1 } else { 2 };
                            direct_top_tags = Some(if cached.len() >= min_tags {
                                cached.iter().take(MAX_TOP_TAGS).cloned().collect()
                            } else {
                                Vec::new()
                            });
                        } else {
                            for (tag, count) in cached.iter() {
                                if let Some(c) = tag_counts.get_mut(tag.as_str()) {
                                    *c += *count;
                                } else {
                                    tag_counts.insert(tag.clone(), *count);
                                }
                            }
                            if has_orphaned_tags {
                                for r in &s.rows {
                                    if r.status == "No longer offered" {
                                        tally_tags_slice(&mut tag_counts, &r.tags);
                                    }
                                }
                            }
                        }
                    } else {
                        tally_row_tags_into(&mut tag_counts, &s.rows);
                    }
                } else {
                    tally_row_tags_into(&mut tag_counts, &s.rows);
                }
                if single_source && !filtering && s.sidebar_kind == "server" && s.total_count >= 4 {
                    discovery_items = build_discovery_items(&s.rows);
                }
                self.push_section(
                    s.heading,
                    s.rows,
                    s.skipped_count,
                    s.skipped_warnings,
                    s.pre_filtered_uninstalled,
                    &mut state,
                );
            }
            top_tags = direct_top_tags.unwrap_or_else(|| finalize_top_tags(tag_counts, has_active_tag_query));
        }

        ItemsSummary {
            items,
            filter_counts: counts,
            top_tags,
            discovery_items,
            shown_addon_count: shown_count,
            total_addon_count,
            pending_update_count: total_updates,
            selected_source: effective_selected,
            sidebar_sources,
        }
    }

    /// Just the addon rows of [`App::items`], in order (expanding all sections for test inspection).
    #[cfg(test)]
    pub fn rows(&self) -> Vec<Row> {
        self.items_with_counts_inner(true)
            .items
            .into_iter()
            .filter_map(|i| match i {
                Item::Addon(r) => Some(Arc::unwrap_or_clone(r)),
                _ => None,
            })
            .collect()
    }

    fn push_section(
        &self,
        mut heading: SourceHeading,
        rows: Vec<Row>,
        skipped_count: usize,
        skipped_warnings: usize,
        pre_filtered_uninstalled: bool,
        state: &mut SectionBuildState<'_>,
    ) {
        let query_matched: Vec<Row> = if state.query_tokens.is_empty() {
            rows
        } else {
            rows.into_iter()
                .filter(|r| (pre_filtered_uninstalled && !r.installed) || matches_query_tokens(r, state.query_tokens))
                .collect()
        };
        if state.dedup_rows {
            state.seen_for_counts.reserve(query_matched.len());
        }
        let mut unique_shown_in_section = 0usize;
        for r in &query_matched {
            if !state.dedup_rows || state.seen_for_counts.insert(row_key_hash(&r.source_url, &r.id)) {
                state.counts.all += 1;
                if FilterBy::Installed.matches(r) && state.seen_installed_ids.insert(r.id.to_ascii_lowercase()) {
                    state.counts.installed += 1;
                }
                if FilterBy::Updates.matches(r) {
                    state.counts.updates += 1;
                }
                if FilterBy::Disabled.matches(r) && state.seen_disabled_ids.insert(r.id.to_ascii_lowercase()) {
                    state.counts.disabled += 1;
                }
                if FilterBy::Warnings.matches(r) {
                    state.counts.warnings += 1;
                }
                if self.filter.matches(r) {
                    unique_shown_in_section += 1;
                }
            }
        }
        let mut rows: Vec<Row> = if self.filter == FilterBy::All {
            query_matched
        } else {
            query_matched.into_iter().filter(|r| self.filter.matches(r)).collect()
        };
        if state.filtering && rows.is_empty() {
            return; // hide sections with no matches while searching or filtering
        }
        heading.collapsed = !state.force_expanded && !state.filtering && !self.expanded_sections.contains(&heading.key);
        if heading.collapsed && skipped_count > 0 {
            state.counts.all += skipped_count;
            state.counts.warnings += skipped_warnings;
            unique_shown_in_section += skipped_count;
        }
        *state.shown_count += unique_shown_in_section;
        heading.count = rows.len() + if heading.collapsed { skipped_count } else { 0 };
        heading.installed = rows.iter().filter(|r| r.installed).count();
        heading.updates = rows.iter().filter(|r| FilterBy::Updates.matches(r)).count();
        let collapsed = heading.collapsed;
        state.items.push(Item::Source(Box::new(heading)));
        if collapsed {
            return;
        }
        let (sort, descending, installed_first) = (
            self.settings.sort,
            self.settings.descending,
            self.settings.installed_first,
        );
        if sort != SortBy::Tag {
            sort_rows(&mut rows, sort, descending, installed_first);
            state.items.reserve(rows.len());
            state.items.extend(rows.into_iter().map(Arc::new).map(Item::Addon));
            return;
        }
        // Pre-sort once by Name so every tag bucket is already in final display order (zero per-group sorts).
        // Wrap each Row in `Arc` once so multi-tag addons share the row without deep-cloning.
        sort_rows(&mut rows, SortBy::Name, false, installed_first);
        let arc_rows: Vec<Arc<Row>> = rows.into_iter().map(Arc::new).collect();
        let mut by_tag: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut untagged_indices: Vec<usize> = Vec::new();
        let push_tag = |by_tag: &mut BTreeMap<String, Vec<usize>>, raw: &str, idx: usize| {
            if raw.bytes().all(|b| !b.is_ascii_uppercase()) && raw.is_ascii() {
                if let Some(list) = by_tag.get_mut(raw) {
                    if list.last() != Some(&idx) {
                        list.push(idx);
                    }
                } else {
                    by_tag.insert(raw.to_string(), vec![idx]);
                }
            } else {
                let list = by_tag.entry(raw.to_lowercase()).or_default();
                if list.last() != Some(&idx) {
                    list.push(idx);
                }
            }
        };
        for (i, r) in arc_rows.iter().enumerate() {
            match r.tags.as_slice() {
                [] => untagged_indices.push(i),
                [t] => push_tag(&mut by_tag, t, i),
                [t1, t2] => {
                    push_tag(&mut by_tag, t1, i);
                    push_tag(&mut by_tag, t2, i);
                }
                many => {
                    let mut row_tags: Vec<String> = many.iter().map(|t| t.to_lowercase()).collect();
                    row_tags.sort();
                    row_tags.dedup();
                    for tag in row_tags {
                        by_tag.entry(tag).or_default().push(i);
                    }
                }
            }
        }
        let tag_groups: Vec<(String, Vec<usize>)> = if descending {
            by_tag.into_iter().rev().collect()
        } else {
            by_tag.into_iter().collect()
        };
        for (tag, indices) in tag_groups {
            state.items.push(Item::Tag {
                name: tag,
                count: indices.len(),
            });
            state.items.reserve(indices.len());
            state
                .items
                .extend(indices.into_iter().map(|i| Item::Addon(Arc::clone(&arc_rows[i]))));
        }
        if !untagged_indices.is_empty() {
            state.items.push(Item::Tag {
                name: String::new(),
                count: untagged_indices.len(),
            });
            state.items.reserve(untagged_indices.len());
            state.items.extend(
                untagged_indices
                    .into_iter()
                    .map(|i| Item::Addon(Arc::clone(&arc_rows[i]))),
            );
        }
    }

    /// Rows for installed addons chosen by `which`, from the settings only
    pub fn last_refreshed_label(&self) -> String {
        match self.last_refreshed {
            None => String::new(),
            Some(t) => {
                let secs = t.elapsed().as_secs();
                if secs < 60 {
                    "Checked just now".into()
                } else if secs < 3600 {
                    format!("Checked {}m ago", secs / 60)
                } else {
                    format!("Checked {}h ago", secs / 3600)
                }
            }
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let ItemsSummary {
            items,
            filter_counts,
            top_tags,
            discovery_items,
            shown_addon_count,
            total_addon_count,
            pending_update_count,
            selected_source,
            sidebar_sources,
        } = self.items_with_counts();
        let mut icon_targets = Vec::new();
        let mut seen_icons: HashSet<&ImageSource> = HashSet::new();
        let mut source_icons: HashMap<String, Arc<DecodedImage>> = HashMap::new();
        let media = self.media.read_or_recover();
        for s in &sidebar_sources {
            if let Some(img) = s.icon.as_ref() {
                source_icons.insert(s.key.clone(), img.clone());
            }
            if let Some(src) = s.icon_source.as_ref() {
                if !media.images.contains_key(src) && seen_icons.insert(src) {
                    icon_targets.push(src.clone());
                }
            }
        }
        for d in &discovery_items {
            if let Some(src) = d.icon_source.as_ref() {
                if !media.images.contains_key(src) && seen_icons.insert(src) {
                    icon_targets.push(src.clone());
                }
            }
        }
        // Cap eager icon fetches below `MAX_CACHED_IMAGES` (256) so huge catalogs don't thrash
        // the image cache by evicting earlier visible icons while loading thousands of off-screen rows.
        const MAX_EAGER_ICON_TARGETS: usize = 192;
        for item in &items {
            if icon_targets.len() >= MAX_EAGER_ICON_TARGETS {
                break;
            }
            if let Item::Addon(r) = item {
                if let Some(src) = r.icon_source.as_ref() {
                    if !media.images.contains_key(src) && seen_icons.insert(src) {
                        icon_targets.push(src.clone());
                    }
                }
            }
        }
        drop(media);
        let autostart_supported = crate::autostart::is_supported();
        let autostart_enabled = autostart_supported && self.autostart_enabled_cached;
        let bundled_prompt = self.active_bundled_prompt(autostart_supported);
        let bundled_discord_prompt = self.active_bundled_discord_prompt();
        if let Some(src) = bundled_discord_prompt.as_ref().and_then(|dp| dp.icon_source.as_ref()) {
            if !self.media.read_or_recover().images.contains_key(src)
                && !icon_targets.iter().any(|existing| existing == src)
            {
                icon_targets.push(src.clone());
            }
        }
        let bundled_install_banner = self.active_bundled_install_banner(
            &selected_source,
            !self.query.trim().is_empty() || self.filter != FilterBy::All,
            &items,
        );
        // Autostart prompt must appear only after bundled config consent and Discord onboarding.
        let show_autostart_prompt = autostart_supported
            && !self.settings.autostart_prompted
            && self.pending_bundled.is_none()
            && self.bundled_auth_check_urls.is_empty()
            && bundled_discord_prompt.is_none();
        let last_refreshed_label = self.last_refreshed_label();
        Snapshot {
            sources: self.settings.sources.clone(),
            source_auth: self.source_auth.clone(),
            source_icons,
            settings_path: self.settings_path.display().to_string(),
            install_dir: self.install_dir_display(),
            auto_detect_install_dir: self.settings.auto_detect_install_dir,
            items,
            busy: self.busy,
            auto_update: self.settings.auto_update,
            update_interval_minutes: self.settings.update_interval_minutes,
            tray_notifications: self.settings.tray_notifications,
            accent: self.settings.accent.clone(),
            theme: self.settings.theme,
            custom_theme: self.settings.custom_theme.clone(),
            theme_export_code: self.export_theme_code(),
            renderer: self.settings.renderer,
            allow_http: self.settings.allow_http,
            allow_unsigned: self.settings.allow_unsigned,
            check_aac_api: self.settings.check_aac_api,
            aac_api_spec_path: self
                .settings
                .aac_api_spec_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            aac_api_spec_status: self.aac_api_spec_status(),
            sort: self.settings.sort,
            descending: self.settings.descending,
            installed_first: self.settings.installed_first,
            view_mode: self.settings.view_mode,
            sidebar_open: self.settings.sidebar_open,
            selected_source,
            sidebar_sources,
            filter: self.filter,
            filter_counts,
            top_tags,
            discovery_items,
            query: self.query.clone(),
            shown_addon_count,
            total_addon_count,
            icon_targets,
            pending_update_count,
            autostart_supported,
            autostart_enabled,
            show_autostart_prompt,
            app_version: CURRENT_VERSION.into(),
            self_update_enabled: self.settings.self_update.enabled,
            self_update_url: self.settings.self_update.url.clone().unwrap_or_default(),
            self_update_key: self.effective_self_update_keys().join(", "),
            app_update_key_locked: self.self_update_key_locked(),
            app_update_status: self.app_update_status.clone(),
            app_update_version: self
                .available_app_update
                .as_ref()
                .map(|u| u.version.trim().trim_start_matches(['v', 'V']).to_string())
                .unwrap_or_default(),
            app_update_notes: self
                .available_app_update
                .as_ref()
                .map(|u| u.notes.clone())
                .unwrap_or_default(),
            app_update_banner: self.available_app_update.is_some() && !self.app_update_dismissed,
            bundled_prompt,
            bundled_discord_prompt,
            bundled_install_banner,
            last_refreshed_label,
        }
    }
}
