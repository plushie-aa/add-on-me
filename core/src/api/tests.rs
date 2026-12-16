use super::*;
use crate::test_support::{spawn_router, ClassicMockRelease, ClassicMockServer};

#[test]
fn urls() {
    for (raw, expected) in [
        (" localhost:3000/ ", "https://localhost:3000"),
        ("HTTP://Example.org", "http://example.org"),
        ("https://a.example/addons/", "https://a.example/addons"),
    ] {
        assert_eq!(normalize_url(raw).unwrap(), expected, "{raw:?}");
    }
    for bad in ["ftp://x", "http://me:secret@host", ""] {
        assert!(normalize_url(bad).is_err(), "{bad:?}");
    }
}

fn addon(size: u64) -> AddonInfo {
    AddonInfo {
        id: "x".into(),
        name: "X".into(),
        version: "1".into(),
        size,
        sha256: hex::encode(Sha256::digest(b"hello")),
        ..AddonInfo::default()
    }
}

#[tokio::test]
async fn refuses_redirects_oversized_bodies_and_odd_ids() {
    use axum::{http::header, response::IntoResponse, routing::get};
    let (base, _task) = spawn_router(
        axum::Router::new()
            .route(
                "/api/addons",
                get(|| async {
                    axum::Json(serde_json::json!([
                        {"id": "ok", "name": "Ok", "version": "1", "size": 1, "sha256": "00"},
                        {"id": "../evil", "name": "Evil", "version": "1", "size": 1, "sha256": "00"}
                    ]))
                }),
            )
            .route("/api/addons/x/download", get(|| async { vec![b'a'; 100_000] }))
            .route(
                "/moved/api/addons",
                get(|| async {
                    (
                        axum::http::StatusCode::FOUND,
                        [(header::LOCATION, "http://example.org/")],
                    )
                        .into_response()
                }),
            ),
    )
    .await;
    let api = Api::new().unwrap();

    let list = api.list(&base).await.unwrap();
    assert_eq!(list.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), vec!["ok"]);

    let err = format!("{:#}", api.list(&format!("{base}/moved")).await.unwrap_err());
    assert!(err.contains("redirect"), "{err}");

    for sz in [5, MAX_ZIP_BYTES + 1] {
        let err = format!("{:#}", api.download(&base, &addon(sz)).await.unwrap_err());
        assert!(err.contains("larger than"), "{err}");
    }
}

#[tokio::test]
async fn classic_catalog_list_release_and_redirected_download() {
    let payload = b"classic-zip-bytes".to_vec();
    let mock = ClassicMockServer::start(
        serde_json::json!([
            {
                "name": "OpenAddon",
                "alias": "Open Addon",
                "dependencies": ["CoreLib"],
                "author": "dev",
                "description": "Example addon.",
                "repo": "example/OpenAddon",
                "branch": "main",
                "icon": "https://cdn.example.org/openaddon.png",
                "tags": ["UI"],
                "keywords": "HUD, overlay, ,HUD",
                "downloads": 4200,
                "like_percentage": 96,
                "votes": 50,
                "kofi": "devuser",
                "added_at": "2026-09-21T10:00:00Z",
                "warning": "Requires CoreLib",
                "library": false
            },
            {
                "name": "CoreLib",
                "alias": null,
                "dependencies": null,
                "author": null,
                "description": null,
                "repo": null,
                "tags": null,
                "keywords": ["core", "utils"],
                "like_percentage": 89.6,
                "library": true
            }
        ]),
        vec![(
            "OpenAddon",
            ClassicMockRelease::new("v1.2.0", "2026-10-01T12:00:00Z", payload.clone())
                .with_meta("Initial release", "A1B2C3D4"),
        )],
        None,
    )
    .await;

    let api = Api::new().unwrap();
    assert!(api.probe_classic(&mock.url).await.unwrap());

    let list = api.list_classic(&mock.url).await.unwrap();
    assert_eq!(list.len(), 2);
    let open = &list[0].info;
    assert_eq!(
        (
            open.id.as_str(),
            open.name.as_str(),
            open.version.as_str(),
            open.author.as_str(),
            open.repo.as_str(),
            open.branch.as_str()
        ),
        ("OpenAddon", "Open Addon", "v1.2.0", "dev", "example/OpenAddon", "main")
    );
    assert_eq!(open.icon.as_deref(), Some("https://cdn.example.org/openaddon.png"));
    assert_eq!(open.dependencies, vec!["CoreLib"]);
    assert_eq!(open.keywords, vec!["hud", "overlay"]);
    assert_eq!(
        (open.downloads, open.like_percentage, open.votes),
        (Some(4200), Some(96), Some(50))
    );
    assert_eq!(
        (
            open.kofi.as_deref(),
            open.added_at.as_deref(),
            open.published_at.as_deref(),
            open.commit.as_deref(),
            open.warning.as_deref()
        ),
        (
            Some("devuser"),
            Some("2026-09-21T10:00:00Z"),
            Some("2026-10-01T12:00:00Z"),
            Some("a1b2c3d4"),
            Some("Requires CoreLib")
        )
    );
    assert!(!open.library && list[0].has_release);

    let core = &list[1].info;
    assert_eq!(core.id, "CoreLib");
    assert_eq!(core.tags, vec!["library"]);
    assert_eq!(core.keywords, vec!["core", "utils"]);
    assert_eq!(core.like_percentage, Some(90));
    assert!(core.library && !list[1].has_release);

    let rel = api.classic_release(&mock.url, "OpenAddon", "latest").await.unwrap();
    assert_eq!(rel.tag_name, "v1.2.0");
    assert!(api.download_classic(&mock.url, "OpenAddon", &rel, false).await.is_err());
    assert_eq!(
        api.download_classic(&mock.url, "OpenAddon", &rel, true).await.unwrap(),
        payload
    );
}

#[tokio::test]
async fn certificate_size_symlink_and_image_host_restrictions() {
    let tmp = tempfile::tempdir().unwrap();
    let huge = tmp.path().join("huge.pem");
    std::fs::write(&huge, vec![b'a'; (MAX_CA_CERT_BYTES + 1) as usize]).unwrap();
    assert!(Api::with_certificate(Some(&huge)).is_err());

    #[cfg(unix)]
    {
        let real = tmp.path().join("real.pem");
        std::fs::write(&real, b"not-a-cert").unwrap();
        let link = tmp.path().join("link.pem");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(Api::with_certificate(Some(&link))
            .err()
            .unwrap()
            .to_string()
            .contains("symlink"));
    }

    let api = Api::new().unwrap();
    let err = api
        .fetch_image("https://evil.example/tracker.png", &[], false, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("untrusted origin"), "{err}");

    use axum::{
        http::{header, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    let (redir_srv, _t1) = spawn_router(
        Router::new()
            .route(
                "/img.png",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "https://evil.example/track.png")],
                    )
                        .into_response()
                }),
            )
            .route(
                "/api/addons/foo/icon",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/other")]).into_response() }),
            ),
    )
    .await;
    let redir_origin = crate::markdown::AllowedOrigin::from_url(&redir_srv).unwrap();
    let other_port_url = format!(
        "http://127.0.0.1:{}/img.png",
        redir_origin.port.wrapping_add(1).max(1024)
    );

    for (url, token, expected) in [
        (format!("{redir_srv}/img.png"), None, "untrusted origin"),
        (
            format!("{redir_srv}/api/addons/foo/icon"),
            Some("secret-token"),
            "refusing redirect on authenticated",
        ),
        (other_port_url, None, "untrusted origin"),
    ] {
        let err = api
            .fetch_image(&url, std::slice::from_ref(&redir_origin), true, token)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{url}: {err}");
    }
}

#[tokio::test]
async fn streaming_sha256_progress_and_github_url_parsing() {
    let t = parse_github_url("https://github.com/Plushie/MyAddon.git/", "").unwrap();
    assert_eq!(
        (t.repo.as_str(), t.repo_name.as_str(), t.canonical_url().as_str()),
        ("Plushie/MyAddon", "MyAddon", "https://github.com/Plushie/MyAddon")
    );
    assert_eq!(t.git_ref, GitHubRef::Head);

    for (raw, branch_override, expected_ref) in [
        (
            "https://github.com/Plushie/MyAddon/tree/feat/ui",
            "",
            GitHubRef::Branch("feat/ui".into()),
        ),
        (
            "https://github.com/Plushie/MyAddon/releases/tag/v2.1.0",
            "",
            GitHubRef::Tag("v2.1.0".into()),
        ),
        (
            "https://github.com/Plushie/MyAddon/archive/refs/heads/dev.zip",
            "",
            GitHubRef::Branch("dev".into()),
        ),
        ("Plushie/MyAddon@beta", "", GitHubRef::Branch("beta".into())),
        ("Plushie/MyAddon", "release-2", GitHubRef::Branch("release-2".into())),
    ] {
        let parsed = parse_github_url(raw, branch_override).unwrap();
        assert_eq!(parsed.git_ref, expected_ref, "{raw}");
    }
    assert_eq!(
        parse_github_url("https://github.com/Plushie/MyAddon/tree/feat/ui", "")
            .unwrap()
            .branch_hint(),
        "feat/ui"
    );
    assert_eq!(
        parse_github_url("https://github.com/Plushie/MyAddon/releases/tag/v2.1.0", "")
            .unwrap()
            .version_hint(),
        Some("v2.1.0")
    );

    for bad in [
        "",
        "http://github.com/Plushie/MyAddon",
        "https://evil.example/Plushie/MyAddon",
        "https://user:pass@github.com/Plushie/MyAddon",
        "https://github.com/Plushie",
        "https://github.com/Plushie/MyAddon/issues/1",
        "https://github.com/Plushie/MyAddon/tree/../etc",
    ] {
        assert!(parse_github_url(bad, "").is_err(), "should reject {bad:?}");
    }

    use axum::{
        http::{header, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    let payload = vec![b'Z'; 96 * 1024];
    let good_sha = hex::encode(Sha256::digest(&payload));
    let mut tampered = payload.clone();
    tampered[2048] ^= 0xff;
    let (payload_ok, payload_gh) = (payload.clone(), payload.clone());
    let (srv, _task) = spawn_router(
        Router::new()
            .route(
                "/api/addons/ok/download",
                get(move || async move { payload_ok.clone() }),
            )
            .route("/api/addons/bad/download", get(move || async move { tampered.clone() }))
            .route(
                "/Plushie/MyAddon/archive/HEAD.zip",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/codeload/head.zip")]).into_response() }),
            )
            .route("/codeload/head.zip", get(move || async move { payload_gh.clone() }))
            .route(
                "/Plushie/BadRedir/archive/HEAD.zip",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "https://evil.example/payload.zip")],
                    )
                        .into_response()
                }),
            ),
    )
    .await;

    let events = Arc::new(std::sync::Mutex::new(Vec::<(u64, Option<u64>)>::new()));
    let events_cb = events.clone();
    let api = Api::new().unwrap().with_progress(Arc::new(move |_what, done, total| {
        events_cb.lock().unwrap().push((done, total));
    }));

    let mk = |id: &str| AddonInfo {
        id: id.into(),
        size: payload.len() as u64,
        sha256: good_sha.clone(),
        ..AddonInfo::default()
    };
    assert_eq!(api.download_authed(&srv, &mk("ok"), None, true).await.unwrap(), payload);
    let recorded = events.lock().unwrap().clone();
    assert!(!recorded.is_empty() && recorded.last().unwrap().0 == payload.len() as u64);

    let err = api
        .download_authed(&srv, &mk("bad"), None, true)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("checksum"), "{err}");

    let target = parse_github_url("https://github.com/Plushie/MyAddon", "").unwrap();
    assert_eq!(api.download_github_archive(&srv, &target).await.unwrap(), payload);

    let evil_target = parse_github_url("https://github.com/Plushie/BadRedir", "").unwrap();
    let err = api
        .download_github_archive(&srv, &evil_target)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("off-origin"), "{err}");

    for (raw, expected) in [
        ("https://github.com/plushie-aa/add-on-me", Some("plushie-aa/add-on-me")),
        (
            "https://www.github.com/plushie-aa/add-on-me.git/",
            Some("plushie-aa/add-on-me"),
        ),
        (
            "https://github.com/plushie-aa/add-on-me/releases",
            Some("plushie-aa/add-on-me"),
        ),
        (
            "https://github.com/plushie-aa/add-on-me/releases/latest",
            Some("plushie-aa/add-on-me"),
        ),
        ("http://github.com/plushie-aa/add-on-me", None),
        ("https://user:pass@github.com/plushie-aa/add-on-me", None),
        ("https://github.com/plushie-aa/add-on-me/issues", None),
        ("https://addons.example.org/owner/repo", None),
    ] {
        assert_eq!(parse_github_release_repo(raw).as_deref(), expected, "{raw}");
    }
    assert_eq!(
        github_client_asset_name("windows-x86_64"),
        "add-on-me-windows-x86_64.exe"
    );
    assert_eq!(github_client_asset_name("linux-x86_64"), "add-on-me-linux-x86_64");
}

#[tokio::test]
async fn conditional_etag_304_caching_and_retry_after_backoff() {
    use axum::{
        http::{header, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::{get, post},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (addons_200, addons_304, gh_304) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (a200, a304, g304) = (addons_200.clone(), addons_304.clone(), gh_304.clone());

    let (rate_srv, _t1) = spawn_router(axum::Router::new().route(
        "/addons",
        get(|| async {
            (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, "90")],
                "slow down",
            )
                .into_response()
        }),
    ))
    .await;

    let (srv, _t2) = spawn_router(
        axum::Router::new()
            .route(
                "/addons",
                get(move |headers: HeaderMap| {
                    let (a200, a304) = (a200.clone(), a304.clone());
                    async move {
                        if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some("\"cat-v1\"") {
                            a304.fetch_add(1, Ordering::SeqCst);
                            return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"cat-v1\"")]).into_response();
                        }
                        a200.fetch_add(1, Ordering::SeqCst);
                        (
                            [(header::ETAG, "\"cat-v1\"")],
                            axum::Json(serde_json::json!([{ "name": "CachedAddon", "author": "dev" }])),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/latest_releases",
                post(|| async { axum::Json(serde_json::json!({ "status": true, "data": {} })) }),
            )
            .route(
                "/owner/repo/releases/latest/download/client-release.json",
                get(move |headers: HeaderMap| {
                    let g304 = g304.clone();
                    async move {
                        if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some("\"rel-v1\"") {
                            g304.fetch_add(1, Ordering::SeqCst);
                            return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"rel-v1\"")]).into_response();
                        }
                        let rel = ClientRelease {
                            version: "0.2.0".into(),
                            release: 2,
                            notes: String::new(),
                            expires_at: None,
                            targets: vec![],
                            signature: None,
                        };
                        ([(header::ETAG, "\"rel-v1\"")], axum::Json(rel)).into_response()
                    }
                }),
            ),
    )
    .await;

    let api = Api::new().unwrap();
    let first = api.list_classic(&srv).await.unwrap();
    assert_eq!((first.len(), first[0].info.id.as_str()), (1, "CachedAddon"));
    assert_eq!(api.list_classic(&srv).await.unwrap().len(), 1);
    assert_eq!(
        (addons_200.load(Ordering::SeqCst), addons_304.load(Ordering::SeqCst)),
        (1, 1)
    );

    assert_eq!(
        api.github_client_release(&srv, "owner/repo")
            .await
            .unwrap()
            .unwrap()
            .version,
        "0.2.0"
    );
    assert_eq!(
        api.github_client_release(&srv, "owner/repo")
            .await
            .unwrap()
            .unwrap()
            .version,
        "0.2.0"
    );
    assert_eq!(gh_304.load(Ordering::SeqCst), 1);

    assert!(api.backoff_remaining(&rate_srv).is_none());
    assert!(api
        .list_classic(&rate_srv)
        .await
        .unwrap_err()
        .to_string()
        .contains("429"));
    let rem = api.backoff_remaining(&rate_srv).expect("expected origin backoff");
    assert!(rem.as_secs() >= 80 && rem.as_secs() <= 90, "{rem:?}");
}

#[tokio::test]
async fn github_releases_fetches_filters_drafts_and_caches_etag() {
    use axum::{
        http::{header, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits_304 = Arc::new(AtomicUsize::new(0));
    let h304 = hits_304.clone();
    let (srv, _task) = spawn_router(Router::new().route(
        "/repos/owner/repo/releases",
        get(move |headers: HeaderMap| {
            let h304 = h304.clone();
            async move {
                if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some("\"chg-v1\"") {
                    h304.fetch_add(1, Ordering::SeqCst);
                    return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"chg-v1\"")]).into_response();
                }
                (
                    [(header::ETAG, "\"chg-v1\"")],
                    axum::Json(serde_json::json!([
                        { "tag_name": "v0.2.0", "name": "v0.2.0", "body": "## Added\n- Changelog tab", "html_url": "https://github.com/owner/repo/releases/tag/v0.2.0", "published_at": "2026-12-05T02:00:00Z", "draft": false, "prerelease": false },
                        { "tag_name": "v0.3.0-draft", "name": "Draft", "body": "secret", "html_url": "https://github.com/owner/repo/releases/tag/v0.3.0-draft", "published_at": "2026-12-05T03:00:00Z", "draft": true, "prerelease": false }
                    ])),
                )
                    .into_response()
            }
        }),
    ))
    .await;

    let api = Api::new().unwrap();
    let first = api.github_releases(&srv, "owner/repo").await.unwrap();
    assert_eq!(
        (first.len(), first[0].tag.as_str(), first[0].date.as_str()),
        (1, "v0.2.0", "2026-12-05")
    );
    assert!(first[0].body.contains("Changelog tab"));
    assert_eq!(api.github_releases(&srv, "owner/repo").await.unwrap(), first);
    assert_eq!(hits_304.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn github_redirect_cache_skips_intermediate_validators_and_evicts_on_404() {
    use axum::{
        http::{header, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let hop0_saw_if_none_match = Arc::new(AtomicUsize::new(0));
    let cdn_304_hits = Arc::new(AtomicUsize::new(0));
    let cdn_saw_inm_after_404 = Arc::new(AtomicUsize::new(0));
    let return_404 = Arc::new(AtomicBool::new(false));
    let phase_after_404 = Arc::new(AtomicBool::new(false));

    let hop0_flag = hop0_saw_if_none_match.clone();
    let cdn_304 = cdn_304_hits.clone();
    let cdn_after = cdn_saw_inm_after_404.clone();
    let ret_404 = return_404.clone();
    let after_404 = phase_after_404.clone();

    let (srv, _task) = spawn_router(
        Router::new()
            .route(
                "/owner/repo/releases/latest/download/client-release.json",
                get(move |headers: HeaderMap| {
                    let hop0_flag = hop0_flag.clone();
                    async move {
                        if headers.contains_key(header::IF_NONE_MATCH)
                            || headers.contains_key(header::IF_MODIFIED_SINCE)
                        {
                            hop0_flag.fetch_add(1, Ordering::SeqCst);
                        }
                        (StatusCode::FOUND, [(header::LOCATION, "/cdn/client-release.json")]).into_response()
                    }
                }),
            )
            .route(
                "/cdn/client-release.json",
                get(move |headers: HeaderMap| {
                    let cdn_304 = cdn_304.clone();
                    let cdn_after = cdn_after.clone();
                    let ret_404 = ret_404.clone();
                    let after_404 = after_404.clone();
                    async move {
                        if ret_404.load(Ordering::SeqCst) {
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        if after_404.load(Ordering::SeqCst) && headers.contains_key(header::IF_NONE_MATCH) {
                            cdn_after.fetch_add(1, Ordering::SeqCst);
                        }
                        if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some("\"cdn-v1\"") {
                            cdn_304.fetch_add(1, Ordering::SeqCst);
                            return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"cdn-v1\"")]).into_response();
                        }
                        let rel = ClientRelease {
                            version: "0.3.0".into(),
                            release: 3,
                            notes: String::new(),
                            expires_at: None,
                            targets: vec![],
                            signature: None,
                        };
                        ([(header::ETAG, "\"cdn-v1\"")], axum::Json(rel)).into_response()
                    }
                }),
            ),
    )
    .await;

    let api = Api::new().unwrap();
    // 1. Initial fetch follows redirect and caches under final CDN URL.
    let rel = api.github_client_release(&srv, "owner/repo").await.unwrap().unwrap();
    assert_eq!(rel.version, "0.3.0");
    // 2. Second fetch must NOT send conditional headers to hop 0, and hits 304 on final CDN URL.
    let rel2 = api.github_client_release(&srv, "owner/repo").await.unwrap().unwrap();
    assert_eq!(rel2.version, "0.3.0");
    assert_eq!(hop0_saw_if_none_match.load(Ordering::SeqCst), 0);
    assert_eq!(cdn_304_hits.load(Ordering::SeqCst), 1);
    // 3. Asset returns 404: returns Ok(None) and evicts the cached CDN entry.
    return_404.store(true, Ordering::SeqCst);
    assert!(api.github_client_release(&srv, "owner/repo").await.unwrap().is_none());
    // 4. Subsequent fetch must not send the evicted ETag.
    return_404.store(false, Ordering::SeqCst);
    phase_after_404.store(true, Ordering::SeqCst);
    let rel3 = api.github_client_release(&srv, "owner/repo").await.unwrap().unwrap();
    assert_eq!(rel3.version, "0.3.0");
    assert_eq!(cdn_saw_inm_after_404.load(Ordering::SeqCst), 0);
}
