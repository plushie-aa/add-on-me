//! KDL parsers for `<id>.kdl`, `<id>.data.sig`, and `client/release.kdl`.

use anyhow::Context;
use kdl::{KdlDocument, KdlValue};

use crate::{clean_rel_path, is_safe_live_data_path, is_valid_discord_snowflake, is_valid_git_branch, is_valid_github_repo, parse_public_key};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConfigEntry {
    pub path: String,
    pub target: String,
    /// Signed separately by `data.key` so data updates don't require re-signing the addon.
    pub live: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSignatureFile {
    pub release: u64,
    pub signature: String,
}

/// Parsed and validated `<id>.kdl` configuration.
#[derive(Debug, Default, PartialEq)]
pub struct Config {
    pub name: Option<String>,
    pub alias: Option<String>,
    pub version: Option<String>,
    pub release: Option<u64>,
    pub description: Option<String>,
    pub long_description: Option<String>,
    pub release_notes: Option<String>,
    pub path: String,
    pub tags: Vec<String>,
    pub author: Option<String>,
    pub repo: Option<String>,
    pub branch: Option<String>,
    pub icon: Option<String>,
    pub dependencies: Vec<String>,
    pub keywords: Vec<String>,
    pub warning: Option<String>,
    pub library: bool,
    pub kofi: Option<String>,
    pub added_at: Option<String>,
    pub published_at: Option<String>,
    pub commit: Option<String>,
    pub downloads: Option<u64>,
    pub like_percentage: Option<u8>,
    pub votes: Option<u64>,
    /// Authorized Ed25519 key for `live=#true` files (defaults to `dir/data.pub` when signing).
    pub data_key: Option<String>,
    pub require_auth: bool,
    /// Allowed Discord role IDs (implies `require_auth = true`).
    pub require_roles: Vec<String>,
    pub sync: Vec<SyncConfigEntry>,
}

const MAX_TAG_LEN: usize = 32;
const MAX_KEYWORD_LEN: usize = 64;

/// Parses `<id>.kdl` (empty text yields defaults).
pub fn parse_config(text: &str, id: &str) -> anyhow::Result<Config> {
    let doc: KdlDocument = text.parse().map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let field = |key: &str| -> anyhow::Result<Option<String>> {
        match doc.get(key) {
            None => Ok(None),
            Some(node) => node
                .get(0)
                .and_then(value_to_string)
                .map(Some)
                .with_context(|| format!("{key} needs a quoted value, like: {key} \"...\"")),
        }
    };
    let non_empty_trimmed = |key: &str| -> anyhow::Result<Option<String>> {
        Ok(field(key)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()))
    };
    let u64_field = |key: &str, example: &str| -> anyhow::Result<Option<u64>> {
        match doc.get(key) {
            None => Ok(None),
            Some(node) => {
                let value = node.get(0);
                Ok(Some(
                    value
                        .and_then(KdlValue::as_integer)
                        .and_then(|n| u64::try_from(n).ok())
                        .with_context(|| {
                            format!(
                                "{key} must be a whole number, like: {key} {example} (found {})",
                                value.map_or("nothing".to_string(), |v| v.to_string())
                            )
                        })?,
                ))
            }
        }
    };

    if let Some(config_id) = field("id")? {
        if config_id != id {
            anyhow::bail!(
                "the config says id {config_id:?}, but the zip is named {id}.zip; the id must match the zip's file name"
            );
        }
    }

    let release = u64_field("release", "3")?;

    let path = match field("path")? {
        Some(raw) => clean_rel_path(&raw)
            .with_context(|| format!("path {raw:?} is not a safe relative folder path"))?,
        None => clean_rel_path(id).with_context(|| format!("{id:?} can't be used as the addon's folder; set path"))?,
    };

    let mut tags = Vec::new();
    for node in doc.nodes().iter().filter(|n| n.name().value() == "tags") {
        for entry in node.entries() {
            let raw = entry
                .value()
                .as_string()
                .filter(|_| entry.name().is_none())
                .with_context(|| format!("tags are quoted words, like: tags \"ui\" \"combat\" (found {entry})"))?;
            let tag = raw.trim().to_lowercase();
            if tag.is_empty()
                || tag.len() > MAX_TAG_LEN
                || !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                anyhow::bail!(
                    "tag {raw:?} is not allowed: tags are 1 to {MAX_TAG_LEN} letters, digits, '-' or '_'"
                );
            }
            tags.push(tag);
        }
    }
    tags.sort();
    tags.dedup();

    let author = non_empty_trimmed("author")?;

    let repo = match non_empty_trimmed("repo")? {
        Some(raw) => {
            let cleaned = raw.trim_matches('/');
            if !is_valid_github_repo(cleaned) {
                anyhow::bail!("repo {raw:?} must have the form \"owner/name\"");
            }
            Some(cleaned.to_string())
        }
        None => None,
    };

    let branch = match non_empty_trimmed("branch")? {
        Some(raw) => {
            if !is_valid_git_branch(&raw) {
                anyhow::bail!("branch {raw:?} is not a valid git branch name");
            }
            Some(raw)
        }
        None => None,
    };

    let icon = match non_empty_trimmed("icon")? {
        Some(raw) => {
            if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
                anyhow::bail!("icon {raw:?} must not contain whitespace or control characters");
            }
            let lower = raw.to_ascii_lowercase();
            if lower.starts_with("https://") || lower.starts_with("http://") {
                Some(raw)
            } else {
                let cleaned = clean_rel_path(&raw)
                    .with_context(|| format!("icon {raw:?} must be an https:// URL or a safe relative path"))?;
                Some(cleaned)
            }
        }
        None => None,
    };

    let mut dependencies = Vec::new();
    for node in doc.nodes().iter().filter(|n| n.name().value() == "dependencies") {
        for entry in node.entries() {
            let raw = entry
                .value()
                .as_string()
                .filter(|_| entry.name().is_none())
                .with_context(|| {
                    format!("dependencies are quoted addon folder names, like: dependencies \"CoreLib\" (found {entry})")
                })?;
            let dep = raw.trim();
            if dep.is_empty()
                || dep.len() > 100
                || dep.starts_with('.')
                || dep.ends_with('.')
                || dep.ends_with(' ')
                || dep.contains('/')
                || clean_rel_path(dep).as_deref() != Some(dep)
            {
                anyhow::bail!("dependency {raw:?} is not a safe addon folder name");
            }
            if !dependencies.iter().any(|existing| existing == dep) {
                dependencies.push(dep.to_string());
            }
        }
    }

    let mut keywords = Vec::new();
    for node in doc.nodes().iter().filter(|n| n.name().value() == "keywords") {
        for entry in node.entries() {
            let raw = entry
                .value()
                .as_string()
                .filter(|_| entry.name().is_none())
                .with_context(|| format!("keywords are quoted words, like: keywords \"dps\" \"raid\" (found {entry})"))?;
            let kw = raw.trim().to_lowercase();
            if kw.is_empty() || kw.len() > MAX_KEYWORD_LEN || kw.chars().any(char::is_control) {
                anyhow::bail!(
                    "keyword {raw:?} is not allowed: keywords are 1 to {MAX_KEYWORD_LEN} characters with no control characters"
                );
            }
            keywords.push(kw);
        }
    }
    keywords.sort();
    keywords.dedup();

    let warning = non_empty_trimmed("warning")?;

    let library = match doc.get("library") {
        None => false,
        Some(node) => node
            .get(0)
            .and_then(KdlValue::as_bool)
            .context("library needs #true or #false, like: library #true")?,
    };

    let kofi = match non_empty_trimmed("kofi")? {
        Some(raw) => {
            if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
                anyhow::bail!("kofi {raw:?} must not contain whitespace or control characters");
            }
            Some(raw)
        }
        None => None,
    };

    let added_at = non_empty_trimmed("added-at")?;
    let published_at = non_empty_trimmed("published-at")?;

    let commit = match non_empty_trimmed("commit")? {
        Some(raw) => {
            if !(4..=64).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
                anyhow::bail!("commit {raw:?} must be 4 to 64 hexadecimal characters");
            }
            Some(raw.to_ascii_lowercase())
        }
        None => None,
    };

    let downloads = u64_field("downloads", "100")?;
    let like_percentage = match doc.get("like-percentage") {
        None => None,
        Some(node) => {
            let value = node.get(0);
            let pct = value
                .and_then(KdlValue::as_integer)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|&n| n <= 100)
                .with_context(|| {
                    format!(
                        "like-percentage must be a whole number from 0 to 100 (found {})",
                        value.map_or("nothing".to_string(), |v| v.to_string())
                    )
                })?;
            Some(pct)
        }
    };
    let votes = u64_field("votes", "42")?;

    let data_key = match non_empty_trimmed("data-key")? {
        Some(raw) => {
            if parse_public_key(&raw).is_none() {
                anyhow::bail!("data-key {raw:?} is not a valid public key (expected ed25519:<base64>)");
            }
            Some(raw)
        }
        None => None,
    };

    let mut require_auth = match doc.get("require-auth") {
        None => false,
        Some(node) => node
            .get(0)
            .and_then(KdlValue::as_bool)
            .context("require-auth needs #true or #false, like: require-auth #true")?,
    };

    let mut require_roles = Vec::new();
    for node in doc.nodes().iter().filter(|n| n.name().value() == "require-roles") {
        for entry in node.entries() {
            let raw = entry
                .value()
                .as_string()
                .filter(|_| entry.name().is_none())
                .with_context(|| {
                    format!(
                        "require-roles takes quoted Discord role IDs, like: require-roles \"123456789012345678\" (found {entry})"
                    )
                })?;
            let role = raw.trim();
            if !is_valid_discord_snowflake(role) {
                anyhow::bail!("require-roles entry {raw:?} is not a valid Discord role ID (15-22 digits)");
            }
            if !require_roles.iter().any(|existing| existing == role) {
                require_roles.push(role.to_string());
            }
        }
    }
    if !require_roles.is_empty() {
        require_auth = true;
    }

    let mut sync: Vec<SyncConfigEntry> = Vec::new();
    for block in doc.nodes().iter().filter(|n| n.name().value() == "sync") {
        for node in block.children().map(|c| c.nodes()).unwrap_or_default() {
            if node.name().value() != "file" {
                anyhow::bail!("sync may only contain file entries, found {:?}", node.name().value());
            }
            let raw = node
                .get(0)
                .and_then(|v| v.as_string())
                .context("a sync file entry needs a path, like: file \"Addon/data.txt\"")?;
            let file = clean_rel_path(raw).with_context(|| format!("sync file {raw:?} is not a safe relative path"))?;
            let target = match node.get("to") {
                None => file.clone(),
                Some(v) => {
                    let raw_to = v.as_string().context("to= needs a quoted path")?;
                    clean_rel_path(raw_to).with_context(|| format!("to={raw_to:?} is not a safe relative path"))?
                }
            };
            let live = match node.get("live") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .context("live= must be #true or #false, like: file \"prices.json\" live=#true")?,
            };
            if !target.starts_with(&format!("{path}/")) {
                anyhow::bail!(
                    "sync target {target:?} is not inside the addon's folder {path:?}; synced files must go inside it"
                );
            }
            if live && (!is_safe_live_data_path(&file) || !is_safe_live_data_path(&target)) {
                anyhow::bail!(
                    "live synced file {target:?} cannot use a code or executable file extension (.lua, .dll, .exe, etc.); only data files may use live=#true"
                );
            }
            if let Some(other) = sync.iter().find(|e| {
                e.target == target
                    || e.target.starts_with(&format!("{target}/"))
                    || target.starts_with(&format!("{}/", e.target))
            }) {
                anyhow::bail!(
                    "sync entries {} and {target} overlap (the same file, or one inside the other)",
                    other.target
                );
            }
            sync.push(SyncConfigEntry {
                path: file,
                target,
                live,
            });
        }
    }
    Ok(Config {
        name: field("name")?,
        alias: field("alias")?,
        version: field("version")?,
        release,
        description: field("description")?,
        long_description: field("long-description")?,
        release_notes: non_empty_trimmed("release-notes")?,
        path,
        tags,
        author,
        repo,
        branch,
        icon,
        dependencies,
        keywords,
        warning,
        library,
        kofi,
        added_at,
        published_at,
        commit,
        downloads,
        like_percentage,
        votes,
        data_key,
        require_auth,
        require_roles,
        sync,
    })
}

pub fn parse_data_signature_file(text: &str) -> anyhow::Result<DataSignatureFile> {
    let doc: KdlDocument = text.parse().map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let release = doc
        .get("release")
        .and_then(|n| n.get(0))
        .and_then(KdlValue::as_integer)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|&n| n > 0)
        .context("data signature file must include a positive release number (e.g. release 1)")?;
    let signature = doc
        .get("signature")
        .and_then(|n| n.get(0))
        .and_then(KdlValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("data signature file must include signature \"<base64>\"")?
        .to_string();
    Ok(DataSignatureFile { release, signature })
}

pub fn format_data_signature_file(release: u64, signature: &str) -> String {
    format!("release {release}\nsignature \"{signature}\"\n")
}

fn value_to_string(v: &KdlValue) -> Option<String> {
    match v {
        KdlValue::String(s) => Some(s.clone()),
        KdlValue::Integer(i) => Some(i.to_string()),
        KdlValue::Float(f) => Some(f.to_string()),
        _ => None,
    }
}

/// Parsed `client/release.kdl` with targets sorted by platform.
#[derive(Debug, PartialEq, Eq)]
pub struct ClientReleaseConfig {
    pub version: String,
    pub release: u64,
    pub notes: String,
    pub expires_at: Option<String>,
    pub targets: Vec<(String, String)>,
}

pub fn parse_client_release_config(text: &str) -> anyhow::Result<ClientReleaseConfig> {
    let doc: KdlDocument = text.parse().map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let field = |key: &str| -> anyhow::Result<Option<String>> {
        match doc.get(key) {
            None => Ok(None),
            Some(node) => node
                .get(0)
                .and_then(value_to_string)
                .map(Some)
                .with_context(|| format!("{key} needs a quoted value, like: {key} \"...\"")),
        }
    };

    let version = field("version")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .context("version is required, like: version \"0.2.0\"")?;
    if crate::compare_versions(&version, &version).is_none() {
        anyhow::bail!("version {version:?} is not a valid SemVer version (e.g. \"0.2.0\")");
    }

    let release = doc
        .get("release")
        .context("release is required, like: release 1")?
        .get(0)
        .and_then(KdlValue::as_integer)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|&n| n >= 1)
        .context("release must be a positive whole number (>= 1), like: release 2")?;

    let notes = field("notes")?.unwrap_or_default();
    let expires_at = match field("expires-at")?.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(ts) => {
            if crate::parse_utc_timestamp_secs(&ts).is_none() {
                anyhow::bail!(
                    "expires-at {ts:?} must be a UTC ISO-8601 timestamp like \"2027-01-01T00:00:00Z\""
                );
            }
            Some(ts)
        }
        None => None,
    };

    let mut targets: Vec<(String, String)> = Vec::new();
    for node in doc.nodes().iter().filter(|n| n.name().value() == "target") {
        let target = node
            .get(0)
            .and_then(|v| v.as_string())
            .context("target needs a platform and file path, like: target \"windows-x86_64\" \"add-on-me.exe\"")?;
        if !crate::is_valid_target(target) {
            anyhow::bail!(
                "target {target:?} is not valid (use lower-case os-arch like \"linux-x86_64\" or \"windows-x86_64\")"
            );
        }
        let raw_file = node
            .get(1)
            .and_then(|v| v.as_string())
            .with_context(|| format!("target {target:?} needs a file path as its second argument"))?;
        let file = clean_rel_path(raw_file)
            .with_context(|| format!("target {target:?} file {raw_file:?} is not a safe relative path"))?;
        if targets.iter().any(|(t, _)| t == target) {
            anyhow::bail!("duplicate target {target:?}");
        }
        targets.push((target.to_string(), file));
    }
    if targets.is_empty() {
        anyhow::bail!("at least one target is required, like: target \"windows-x86_64\" \"add-on-me.exe\"");
    }
    targets.sort_by(|a, b| a.0.cmp(&b.0));

    Ok(ClientReleaseConfig {
        version,
        release,
        notes,
        expires_at,
        targets,
    })
}
