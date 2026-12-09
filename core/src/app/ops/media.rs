use super::*;

/// Normalizes a GitHub `(repo, branch)` cache key (empty branch defaults to `"main"`).
pub(crate) fn readme_cache_key(repo: &str, branch: &str) -> (String, String) {
    let repo = repo.trim().trim_matches('/').to_string();
    let branch = match branch.trim() {
        "" => "main".to_string(),
        b => b.to_string(),
    };
    (repo, branch)
}

pub fn begin_readme_fetch(shared: &Shared, repo: &str, branch: &str) -> Option<(String, String, String)> {
    let repo = repo.trim().trim_matches('/');
    if !is_valid_github_repo(repo) {
        return None;
    }
    let key = readme_cache_key(repo, branch);
    let (media, raw_url) = {
        let app = shared.read_or_recover();
        (Arc::clone(&app.media), app.github_raw_url.clone())
    };
    let mut cache = media.write_or_recover();
    if cache.readmes.contains_key(&key) {
        return None;
    }
    cache.readmes.insert(key.clone(), ReadmeState::Loading);
    Some((raw_url, key.0, key.1))
}

pub async fn finish_readme_fetch(shared: &Shared, api: &Api, raw_base: &str, repo: &str, branch: &str) {
    let key = readme_cache_key(repo, branch);
    let media = Arc::clone(&shared.read_or_recover().media);
    let fetched = api.github_readme_from(raw_base, &key.0, &key.1).await.ok().flatten();
    media
        .write_or_recover()
        .readmes
        .insert(key, ReadmeState::Loaded(fetched));
}

pub fn readme_targets_for(
    shared: &Shared,
    source_url: &str,
    id: &str,
) -> (String, String, Option<ImageSource>, Vec<ImageSource>) {
    shared.read_or_recover().single_card_readme_targets(source_url, id)
}

#[cfg(test)]
pub fn icon_targets(shared: &Shared) -> Vec<ImageSource> {
    let app = shared.read_or_recover();
    let media = app.media.read_or_recover();
    let mut seen: std::collections::HashSet<ImageSource> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for item in app.items() {
        if let Item::Addon(r) = item {
            if let Some(src) = r.icon_source {
                if !media.images.contains_key(&src) && seen.insert(src.clone()) {
                    out.push(src);
                }
            }
        }
    }
    out
}

pub fn begin_image_fetches(shared: &Shared, sources: Vec<ImageSource>) -> Vec<ImageSource> {
    let media = Arc::clone(&shared.read_or_recover().media);
    let mut cache = media.write_or_recover();
    let mut to_fetch = Vec::new();
    for src in sources {
        if cache.images.contains_key(&src) {
            continue;
        }
        if cache.images.len() >= MAX_CACHED_IMAGES {
            // Evict failed fetches first, then at most 25% of loaded entries so active icons stay cached.
            cache.images.retain(|_, v| !matches!(v, ImageState::Loaded(None)));
            if cache.images.len() >= MAX_CACHED_IMAGES {
                let target_drop = (MAX_CACHED_IMAGES / 4).max(1);
                let to_drop: Vec<ImageSource> = cache
                    .images
                    .iter()
                    .filter(|(_, v)| matches!(v, ImageState::Loaded(_)))
                    .map(|(k, _)| k.clone())
                    .take(target_drop)
                    .collect();
                for k in to_drop {
                    cache.images.remove(&k);
                }
            }
        }
        if cache.images.len() >= MAX_CACHED_IMAGES {
            break;
        }
        cache.images.insert(src.clone(), ImageState::Loading);
        to_fetch.push(src);
    }
    to_fetch
}

pub async fn finish_image_fetch(shared: &Shared, api: &Api, source: ImageSource) {
    finish_image_fetch_inner(shared, api, source, false).await;
}

pub async fn finish_icon_fetch(shared: &Shared, api: &Api, source: ImageSource) {
    finish_image_fetch_inner(shared, api, source, true).await;
}

async fn finish_image_fetch_inner(shared: &Shared, api: &Api, source: ImageSource, is_icon: bool) {
    let media = Arc::clone(&shared.read_or_recover().media);
    let decoded = match &source {
        ImageSource::Local { base_dir, rel } => {
            let base = base_dir.clone();
            let rel = rel.clone();
            tokio::task::spawn_blocking(move || {
                if is_icon {
                    markdown::load_local_icon(&base, &rel)
                } else {
                    markdown::load_local_image(&base, &rel)
                }
            })
            .await
            .ok()
            .flatten()
        }
        ImageSource::SourceIcon { source_url, url } => {
            let (allowed_origins, allow_http, auth_token) = {
                let app = shared.read_or_recover();
                // Attach a source's Discord Bearer token ONLY for icon fetches resolved from that
                // specific configured source and matching its exact origin + `/api/addons/<id>/icon`.
                let tok = if is_icon {
                    reqwest::Url::parse(url).ok().and_then(|img_u| {
                        let src = app.source_by_url(source_url)?;
                        let src_u = reqwest::Url::parse(&src.url).ok()?;
                        let base_path = src_u.path().trim_end_matches('/');
                        let icon_prefix = format!("{base_path}/api/addons/");
                        let valid_icon_id = img_u
                            .path()
                            .strip_prefix(&icon_prefix)
                            .and_then(|rest| rest.strip_suffix("/icon"))
                            .is_some_and(|id| !id.contains('/') && addon_shared::is_valid_id(id));
                        if src_u.scheme() == img_u.scheme()
                            && src_u
                                .host_str()
                                .zip(img_u.host_str())
                                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                            && src_u.port_or_known_default() == img_u.port_or_known_default()
                            && valid_icon_id
                        {
                            app.credentials.get(&src.url)
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                (app.allowed_image_origins(), app.allow_http_images(), tok)
            };
            match api
                .fetch_image(url, &allowed_origins, allow_http, auth_token.as_deref())
                .await
            {
                Ok(bytes) => tokio::task::spawn_blocking(move || {
                    if is_icon {
                        markdown::decode_icon(&bytes)
                    } else {
                        markdown::decode_image(&bytes)
                    }
                })
                .await
                .ok()
                .flatten(),
                Err(_) => None,
            }
        }
        ImageSource::Remote(url) => {
            let (allowed_origins, allow_http) = {
                let app = shared.read_or_recover();
                (app.allowed_image_origins(), app.allow_http_images())
            };
            match api.fetch_image(url, &allowed_origins, allow_http, None).await {
                Ok(bytes) => tokio::task::spawn_blocking(move || {
                    if is_icon {
                        markdown::decode_icon(&bytes)
                    } else {
                        markdown::decode_image(&bytes)
                    }
                })
                .await
                .ok()
                .flatten(),
                Err(_) => None,
            }
        }
    };
    media
        .write_or_recover()
        .images
        .insert(source, ImageState::Loaded(decoded.map(Arc::new)));
}
