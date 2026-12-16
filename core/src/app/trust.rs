//! Ed25519 trust verification and per-source trust/tag caching for [`App`].

use std::sync::Arc;

use addon_shared::{parse_public_key, verify, AddonInfo, SignatureProblem};

use crate::{
    api::RemoteAddon,
    settings::{Source, SourceKind},
    MutexExt,
};

use super::{App, Trust};

const MAX_TRUST_CACHE_PER_SOURCE: usize = 16_384;

/// Whole-source cached trust slice so warm `App::snapshot()` calls resolve all addons
/// without re-running Ed25519 signature verification or allocating a `Vec<Trust>`.
pub(super) struct CachedSourceTrusts {
    list_len: usize,
    content_fp: (u64, u64),
    source_name: String,
    source_key: Option<String>,
    source_kind: SourceKind,
    allow_unsigned: bool,
    earliest_expiry: Option<i64>,
    trusts: Arc<[Trust]>,
}

/// Whole-source cached sorted `(tag, count)` slice so warm `App::snapshot()` calls skip re-tallying remote tags.
pub(super) struct CachedRemoteTags {
    list_len: usize,
    content_hash: u64,
    counts: Arc<[(String, usize)]>,
}

/// Exact-match cached result of [`App::trust_uncached`] for one signed source addon.
/// Stores a 128-bit per-process randomly keyed SipHash fingerprint instead of cloning `AddonInfo`.
/// (Install and update paths always bypass this cache and call [`App::trust_uncached`] directly.)
pub(super) struct CachedTrust {
    fingerprint: (u64, u64),
    trust: Trust,
}

fn remote_tags_list_hash(list: &[RemoteAddon]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    list.len().hash(&mut h);
    for remote in list {
        remote.info.id.hash(&mut h);
        remote.info.tags.len().hash(&mut h);
        for tag in &remote.info.tags {
            tag.hash(&mut h);
        }
    }
    h.finish()
}

fn trust_hash_seeds() -> &'static (
    std::collections::hash_map::RandomState,
    std::collections::hash_map::RandomState,
) {
    use std::collections::hash_map::RandomState;
    use std::sync::OnceLock;

    static SEEDS: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    SEEDS.get_or_init(|| (RandomState::new(), RandomState::new()))
}

fn trust_cache_fingerprint(source_name: &str, source_key: &str, info: &AddonInfo) -> (u64, u64) {
    use std::hash::{BuildHasher, Hash, Hasher};

    let (s1, s2) = trust_hash_seeds();

    let mut h1 = s1.build_hasher();
    source_name.hash(&mut h1);
    source_key.hash(&mut h1);
    info.hash(&mut h1);

    let mut h2 = s2.build_hasher();
    source_name.hash(&mut h2);
    source_key.hash(&mut h2);
    info.hash(&mut h2);

    (h1.finish(), h2.finish())
}

fn trust_list_fingerprint(list: &[RemoteAddon]) -> (u64, u64) {
    use std::hash::{BuildHasher, Hash, Hasher};

    let (s1, s2) = trust_hash_seeds();

    let mut h1 = s1.build_hasher();
    list.len().hash(&mut h1);
    for remote in list {
        remote.info.hash(&mut h1);
    }

    let mut h2 = s2.build_hasher();
    list.len().hash(&mut h2);
    for remote in list {
        remote.info.hash(&mut h2);
    }

    (h1.finish(), h2.finish())
}

fn trust_with_parsed_key(
    source: &Source,
    info: &AddonInfo,
    key: Option<&ed25519_dalek::VerifyingKey>,
    now_unix: i64,
) -> Trust {
    let Some(key) = key else {
        return Trust::Rejected(format!("the publisher key saved for {} is unreadable", source.name));
    };
    match verify(info, key) {
        Ok(()) if info.path.is_empty() => Trust::Rejected("not trusted: it has no folder (path)".into()),
        Ok(()) => {
            if addon_shared::has_live_sync(info) {
                let Some(dk_text) = info.data_key.as_deref() else {
                    return Trust::Rejected("not trusted: live synced data has no publisher-approved data key".into());
                };
                let Some(dk) = parse_public_key(dk_text) else {
                    return Trust::Rejected("not trusted: live data key is unreadable".into());
                };
                if let Err(problem) = addon_shared::verify_data_at(info, &dk, now_unix) {
                    return Trust::Rejected(format!("not trusted: live data ({problem})"));
                }
            }
            Trust::Signed
        }
        Err(SignatureProblem::Missing) => Trust::Rejected(format!(
            "not trusted: {} (and {} has a publisher key)",
            SignatureProblem::Missing,
            source.name
        )),
        Err(problem) => Trust::Rejected(format!("not trusted: {problem}")),
    }
}

impl App {
    fn trust_classic(info: &AddonInfo) -> Trust {
        if info.path.is_empty() {
            Trust::Rejected("not trusted: it has no folder (path)".into())
        } else {
            Trust::Catalog
        }
    }

    fn trust_unsigned(&self, source: &Source) -> Trust {
        if self.settings.allow_unsigned {
            Trust::Unsigned
        } else {
            Trust::Rejected(format!(
                "{} has no publisher key, so its addons can't be checked",
                source.name
            ))
        }
    }

    fn cached_trust_valid(hit: &CachedTrust, fingerprint: (u64, u64), info: &AddonInfo, now_unix: i64) -> bool {
        let expired = info
            .data_expires_at
            .as_deref()
            .and_then(addon_shared::parse_utc_timestamp_secs)
            .is_some_and(|exp| now_unix >= exp);
        (!expired || matches!(hit.trust, Trust::Rejected(_))) && hit.fingerprint == fingerprint
    }

    /// Cached trust check for UI snapshots; installs/updates call [`App::trust_uncached`] directly.
    pub fn trust(&self, source: &Source, info: &AddonInfo) -> Trust {
        if source.kind == SourceKind::Classic {
            return Self::trust_classic(info);
        }
        let Some(key_text) = source.key.as_deref() else {
            return self.trust_unsigned(source);
        };
        let fingerprint = trust_cache_fingerprint(&source.name, key_text, info);
        {
            let cache = self.trust_cache.lock_or_recover();
            if let Some(hit) = cache.get(&source.url).and_then(|m| m.get(&info.id)) {
                if Self::cached_trust_valid(hit, fingerprint, info, addon_shared::now_unix_secs()) {
                    return hit.trust.clone();
                }
            }
        }
        let computed = self.trust_uncached(source, info);
        let mut cache = self.trust_cache.lock_or_recover();
        let entry = cache.entry(source.url.clone()).or_default();
        if entry.len() >= MAX_TRUST_CACHE_PER_SOURCE {
            entry.clear();
        }
        entry.insert(
            info.id.clone(),
            CachedTrust {
                fingerprint,
                trust: computed.clone(),
            },
        );
        computed
    }

    /// Batched cached trust check for a whole source catalog.
    /// Warm calls return a shared `Arc<[Trust]>` without re-running Ed25519 signature verification.
    pub(in crate::app) fn trust_for_list(&self, source: &Source, list: &[RemoteAddon]) -> Arc<[Trust]> {
        if list.is_empty() {
            return Arc::from([]);
        }
        let now_unix = addon_shared::now_unix_secs();
        let list_len = list.len();
        let content_fp = trust_list_fingerprint(list);
        {
            let sc = self.source_trust_cache.lock_or_recover();
            if let Some(hit) = sc.get(&source.url) {
                if hit.list_len == list_len
                    && hit.content_fp == content_fp
                    && hit.source_kind == source.kind
                    && hit.allow_unsigned == self.settings.allow_unsigned
                    && hit.source_name == source.name
                    && hit.source_key == source.key
                    && hit.earliest_expiry.is_none_or(|exp| now_unix < exp)
                {
                    return Arc::clone(&hit.trusts);
                }
            }
        }

        let trusts: Arc<[Trust]> = if source.kind == SourceKind::Classic {
            list.iter()
                .map(|r| Self::trust_classic(&r.info))
                .collect::<Vec<_>>()
                .into()
        } else if let Some(key_text) = source.key.as_deref() {
            let mut results: Vec<Option<Trust>> = Vec::with_capacity(list.len());
            let mut misses: Vec<(usize, (u64, u64))> = Vec::new();
            {
                let cache = self.trust_cache.lock_or_recover();
                let source_map = cache.get(&source.url);
                for (idx, remote) in list.iter().enumerate() {
                    let info = &remote.info;
                    let fp = trust_cache_fingerprint(&source.name, key_text, info);
                    let hit = source_map
                        .and_then(|m| m.get(&info.id))
                        .filter(|h| Self::cached_trust_valid(h, fp, info, now_unix));
                    if let Some(h) = hit {
                        results.push(Some(h.trust.clone()));
                    } else {
                        results.push(None);
                        misses.push((idx, fp));
                    }
                }
            }
            if !misses.is_empty() {
                let parsed_key = parse_public_key(key_text);
                let compute_one = |&(idx, fp): &(usize, (u64, u64))| -> (usize, (u64, u64), Trust) {
                    (
                        idx,
                        fp,
                        trust_with_parsed_key(source, &list[idx].info, parsed_key.as_ref(), now_unix),
                    )
                };
                let computed: Vec<(usize, (u64, u64), Trust)> = if misses.len() >= 32 && parsed_key.is_some() {
                    let workers = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
                    let chunk_size = misses.len().div_ceil(workers);
                    std::thread::scope(|s| {
                        let handles: Vec<_> = misses
                            .chunks(chunk_size)
                            .map(|chunk| s.spawn(|| chunk.iter().map(compute_one).collect::<Vec<_>>()))
                            .collect();
                        let mut out = Vec::with_capacity(misses.len());
                        for h in handles {
                            out.extend(h.join().expect("trust verify worker panicked"));
                        }
                        out
                    })
                } else {
                    misses.iter().map(compute_one).collect()
                };
                let mut cache = self.trust_cache.lock_or_recover();
                let entry = cache.entry(source.url.clone()).or_default();
                if entry.len().saturating_add(computed.len()) > MAX_TRUST_CACHE_PER_SOURCE {
                    entry.clear();
                }
                for (idx, fp, trust) in computed {
                    if entry.len() < MAX_TRUST_CACHE_PER_SOURCE {
                        entry.insert(
                            list[idx].info.id.clone(),
                            CachedTrust {
                                fingerprint: fp,
                                trust: trust.clone(),
                            },
                        );
                    }
                    results[idx] = Some(trust);
                }
            }
            results
                .into_iter()
                .map(|t| t.unwrap_or_else(|| Trust::Rejected("trust verification result missing".into())))
                .collect::<Vec<_>>()
                .into()
        } else {
            vec![self.trust_unsigned(source); list.len()].into()
        };

        let earliest_expiry = list
            .iter()
            .filter_map(|r| {
                r.info
                    .data_expires_at
                    .as_deref()
                    .and_then(addon_shared::parse_utc_timestamp_secs)
            })
            .filter(|&exp| exp > now_unix)
            .min();
        self.source_trust_cache.lock_or_recover().insert(
            source.url.clone(),
            CachedSourceTrusts {
                list_len,
                content_fp,
                source_name: source.name.clone(),
                source_key: source.key.clone(),
                source_kind: source.kind,
                allow_unsigned: self.settings.allow_unsigned,
                earliest_expiry,
                trusts: Arc::clone(&trusts),
            },
        );
        trusts
    }

    /// Live, uncached Ed25519 trust verification used at install/update time.
    pub fn trust_uncached(&self, source: &Source, info: &AddonInfo) -> Trust {
        if source.kind == SourceKind::Classic {
            return Self::trust_classic(info);
        }
        let Some(key_text) = source.key.as_deref() else {
            return self.trust_unsigned(source);
        };
        let parsed_key = parse_public_key(key_text);
        trust_with_parsed_key(source, info, parsed_key.as_ref(), addon_shared::now_unix_secs())
    }

    /// Returns cached sorted `(tag, count)` pairs for a source's remote catalog,
    /// recomputing only when the remote slice length or addon ids/tags change.
    pub(in crate::app) fn cached_remote_tags(
        &self,
        source_url: &str,
        list: &[RemoteAddon],
        compute: impl FnOnce(&[RemoteAddon]) -> Vec<(String, usize)>,
    ) -> Arc<[(String, usize)]> {
        if list.is_empty() {
            return Arc::from([]);
        }
        let list_len = list.len();
        let content_hash = remote_tags_list_hash(list);
        {
            let cache = self.remote_tag_cache.lock_or_recover();
            if let Some(hit) = cache.get(source_url) {
                if hit.list_len == list_len && hit.content_hash == content_hash {
                    return Arc::clone(&hit.counts);
                }
            }
        }
        let counts: Arc<[(String, usize)]> = compute(list).into();
        self.remote_tag_cache.lock_or_recover().insert(
            source_url.to_string(),
            CachedRemoteTags {
                list_len,
                content_hash,
                counts: Arc::clone(&counts),
            },
        );
        counts
    }
}
