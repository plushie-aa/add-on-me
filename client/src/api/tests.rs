use super::*;

    #[test]
    fn urls() {
        assert_eq!(normalize_url(" localhost:3000/ ").unwrap(), "https://localhost:3000");
        assert_eq!(normalize_url("HTTP://Example.org").unwrap(), "http://example.org");
        assert_eq!(normalize_url("https://a.example/addons/").unwrap(), "https://a.example/addons");
        assert!(normalize_url("ftp://x").is_err());
        assert!(normalize_url("http://me:secret@host").is_err());
        assert!(normalize_url("").is_err());
    }

    async fn start(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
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
        let base = start(
            axum::Router::new()
                .route("/api/addons", get(|| async {
                    axum::Json(serde_json::json!([
                        {"id": "ok", "name": "Ok", "version": "1", "size": 1, "sha256": "00"},
                        {"id": "../evil", "name": "Evil", "version": "1", "size": 1, "sha256": "00"}
                    ]))
                }))
                .route("/api/addons/x/download", get(|| async { vec![b'a'; 100_000] }))
                .route("/moved/api/addons", get(|| async {
                    (axum::http::StatusCode::FOUND, [(header::LOCATION, "http://example.org/")]).into_response()
                })),
        )
        .await;
        let api = Api::new().unwrap();

        let list = api.list(&base).await.unwrap();
        assert_eq!(list.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), vec!["ok"]);

        let err = format!("{:#}", api.list(&format!("{base}/moved")).await.unwrap_err());
        assert!(err.contains("redirect"), "{err}");

        let err = format!("{:#}", api.download(&base, &addon(5)).await.unwrap_err());
        assert!(err.contains("larger than"), "{err}");
        let err = format!("{:#}", api.download(&base, &addon(MAX_ZIP_BYTES + 1)).await.unwrap_err());
        assert!(err.contains("larger than"), "{err}");
    }

    #[tokio::test]
    async fn classic_catalog_list_release_and_redirected_download() {
        use axum::{
            http::{header, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::{get, post},
        };
        let payload = b"classic-zip-bytes".to_vec();
        let sha = hex::encode(Sha256::digest(&payload));
        let size = payload.len() as u64;

        let asset_body = payload.clone();
        let asset_base = start(axum::Router::new().route(
            "/assets/OpenAddon.zip",
            get(move |headers: HeaderMap| {
                let body = asset_body.clone();
                async move {
                    assert!(headers.get("x-client").is_none(), "x-client leaked to asset host");
                    body
                }
            }),
        ))
        .await;

        let redirect_target = format!("{asset_base}/assets/OpenAddon.zip");
        let sha_for_latest = sha.clone();
        let sha_for_rel = sha.clone();
        let base = start(
            axum::Router::new()
                .route(
                    "/addons",
                    get(|| async {
                        axum::Json(serde_json::json!([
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
                        ]))
                    }),
                )
                .route(
                    "/latest_releases",
                    post(move || {
                        let sha = sha_for_latest.clone();
                        async move {
                            axum::Json(serde_json::json!({
                                "status": true,
                                "data": {
                                    "OpenAddon": {
                                        "release": {
                                            "tag_name": "v1.2.0",
                                            "body": "Initial release",
                                            "published_at": "2026-10-01T12:00:00Z",
                                            "tag": { "sha": "A1B2C3D4" },
                                            "sha256": sha,
                                            "size_bytes": size
                                        }
                                    }
                                }
                            }))
                        }
                    }),
                )
                .route(
                    "/addon/OpenAddon/release/latest",
                    get(move || {
                        let sha = sha_for_rel.clone();
                        async move {
                            axum::Json(serde_json::json!({
                                "status": true,
                                "data": {
                                    "release": {
                                        "tag_name": "v1.2.0",
                                        "published_at": "2026-10-01T12:00:00Z",
                                        "sha256": sha,
                                        "size_bytes": size
                                    }
                                }
                            }))
                        }
                    }),
                )
                .route(
                    "/addon/OpenAddon/download",
                    get(move || {
                        let loc = redirect_target.clone();
                        async move { (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response() }
                    }),
                ),
        )
        .await;

        let api = Api::new().unwrap();
        assert!(api.probe_classic(&base).await.unwrap());

        let list = api.list_classic(&base).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].info.id, "OpenAddon");
        assert_eq!(list[0].info.name, "Open Addon");
        assert_eq!(list[0].info.version, "v1.2.0");
        assert_eq!(list[0].info.author, "dev");
        assert_eq!(list[0].info.repo, "example/OpenAddon");
        assert_eq!(list[0].info.branch, "main");
        assert_eq!(list[0].info.icon.as_deref(), Some("https://cdn.example.org/openaddon.png"));
        assert_eq!(list[0].info.dependencies, vec!["CoreLib"]);
        assert_eq!(list[0].info.keywords, vec!["hud", "overlay"]);
        assert_eq!(list[0].info.downloads, Some(4200));
        assert_eq!(list[0].info.like_percentage, Some(96));
        assert_eq!(list[0].info.votes, Some(50));
        assert_eq!(list[0].info.kofi.as_deref(), Some("devuser"));
        assert_eq!(list[0].info.added_at.as_deref(), Some("2026-09-21T10:00:00Z"));
        assert_eq!(list[0].info.published_at.as_deref(), Some("2026-10-01T12:00:00Z"));
        assert_eq!(list[0].info.commit.as_deref(), Some("a1b2c3d4"));
        assert_eq!(list[0].info.warning.as_deref(), Some("Requires CoreLib"));
        assert!(!list[0].info.library);
        assert!(list[0].has_release);
        assert_eq!(list[1].info.id, "CoreLib");
        assert_eq!(list[1].info.tags, vec!["library"]);
        assert_eq!(list[1].info.keywords, vec!["core", "utils"]);
        assert_eq!(list[1].info.like_percentage, Some(90));
        assert!(list[1].info.library);
        assert!(!list[1].has_release);

        let rel = api.classic_release(&base, "OpenAddon", "latest").await.unwrap();
        assert_eq!(rel.tag_name, "v1.2.0");
        assert!(api.download_classic(&base, "OpenAddon", &rel, false).await.is_err());
        let got = api.download_classic(&base, "OpenAddon", &rel, true).await.unwrap();
        assert_eq!(got, payload);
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
            let err = Api::with_certificate(Some(&link)).err().unwrap().to_string();
            assert!(err.contains("symlink"), "{err}");
        }

        let api = Api::new().unwrap();
        let err = api
            .fetch_image("https://evil.example/tracker.png", &[], false, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("untrusted host"), "{err}");

        use axum::{
            http::{header, StatusCode},
            response::IntoResponse,
            routing::get,
            Router,
        };
        let redir_srv = start(
            Router::new().route(
                "/img.png",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "https://evil.example/track.png")],
                    )
                        .into_response()
                }),
            ),
        )
        .await;
        let err = api
            .fetch_image(&format!("{redir_srv}/img.png"), &["127.0.0.1".into()], true, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("untrusted host"), "{err}");
    }

    #[tokio::test]
    async fn streaming_sha256_progress_and_github_url_parsing() {
        let t = parse_github_url("https://github.com/Plushie/MyAddon.git/", "").unwrap();
        assert_eq!(t.repo, "Plushie/MyAddon");
        assert_eq!(t.repo_name, "MyAddon");
        assert_eq!(t.git_ref, GitHubRef::Head);
        assert_eq!(t.canonical_url(), "https://github.com/Plushie/MyAddon");

        let t = parse_github_url("https://github.com/Plushie/MyAddon/tree/feat/ui", "").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Branch("feat/ui".into()));
        assert_eq!(t.branch_hint(), "feat/ui");

        let t = parse_github_url("https://github.com/Plushie/MyAddon/releases/tag/v2.1.0", "").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Tag("v2.1.0".into()));
        assert_eq!(t.version_hint(), Some("v2.1.0"));

        let t = parse_github_url("https://github.com/Plushie/MyAddon/archive/refs/heads/dev.zip", "").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Branch("dev".into()));

        let t = parse_github_url("Plushie/MyAddon@beta", "").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Branch("beta".into()));

        let t = parse_github_url("Plushie/MyAddon", "release-2").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Branch("release-2".into()));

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
        let payload_ok = payload.clone();
        let payload_gh = payload.clone();
        let srv = start(
            Router::new()
                .route("/api/addons/ok/download", get(move || async move { payload_ok.clone() }))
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

        let ok_info = AddonInfo {
            id: "ok".into(),
            size: payload.len() as u64,
            sha256: good_sha.clone(),
            ..AddonInfo::default()
        };
        let got = api.download_authed(&srv, &ok_info, None, true).await.unwrap();
        assert_eq!(got, payload);
        let recorded = events.lock().unwrap().clone();
        assert!(!recorded.is_empty(), "expected progress callback to fire");
        assert_eq!(recorded.last().unwrap().0, payload.len() as u64);

        let bad_info = AddonInfo {
            id: "bad".into(),
            size: payload.len() as u64,
            sha256: good_sha,
            ..AddonInfo::default()
        };
        let err = api.download_authed(&srv, &bad_info, None, true).await.unwrap_err().to_string();
        assert!(err.contains("checksum"), "{err}");

        let target = parse_github_url("https://github.com/Plushie/MyAddon", "").unwrap();
        let gh_bytes = api.download_github_archive(&srv, &target).await.unwrap();
        assert_eq!(gh_bytes, payload);

        let evil_target = parse_github_url("https://github.com/Plushie/BadRedir", "").unwrap();
        let err = api
            .download_github_archive(&srv, &evil_target)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("off-origin"), "{err}");

        assert_eq!(
            parse_github_release_repo("https://github.com/plushie-aa/add-on-me").as_deref(),
            Some("plushie-aa/add-on-me")
        );
        assert_eq!(
            parse_github_release_repo("https://www.github.com/plushie-aa/add-on-me.git/").as_deref(),
            Some("plushie-aa/add-on-me")
        );
        assert_eq!(
            parse_github_release_repo("https://github.com/plushie-aa/add-on-me/releases").as_deref(),
            Some("plushie-aa/add-on-me")
        );
        assert_eq!(
            parse_github_release_repo("https://github.com/plushie-aa/add-on-me/releases/latest").as_deref(),
            Some("plushie-aa/add-on-me")
        );
        assert!(parse_github_release_repo("http://github.com/plushie-aa/add-on-me").is_none());
        assert!(parse_github_release_repo("https://user:pass@github.com/plushie-aa/add-on-me").is_none());
        assert!(parse_github_release_repo("https://github.com/plushie-aa/add-on-me/issues").is_none());
        assert!(parse_github_release_repo("https://addons.example.org/owner/repo").is_none());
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

        let addons_200 = Arc::new(AtomicUsize::new(0));
        let addons_304 = Arc::new(AtomicUsize::new(0));
        let a200 = addons_200.clone();
        let a304 = addons_304.clone();

        let gh_304 = Arc::new(AtomicUsize::new(0));
        let g304 = gh_304.clone();

        let rate_srv = start(axum::Router::new().route(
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

        let srv = start(
            axum::Router::new()
                .route(
                    "/addons",
                    get(move |headers: HeaderMap| {
                        let a200 = a200.clone();
                        let a304 = a304.clone();
                        async move {
                            if headers
                                .get(header::IF_NONE_MATCH)
                                .and_then(|v| v.to_str().ok())
                                == Some("\"cat-v1\"")
                            {
                                a304.fetch_add(1, Ordering::SeqCst);
                                return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"cat-v1\"")]).into_response();
                            }
                            a200.fetch_add(1, Ordering::SeqCst);
                            (
                                [(header::ETAG, "\"cat-v1\"")],
                                axum::Json(serde_json::json!([
                                    { "name": "CachedAddon", "author": "dev" }
                                ])),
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
                            if headers
                                .get(header::IF_NONE_MATCH)
                                .and_then(|v| v.to_str().ok())
                                == Some("\"rel-v1\"")
                            {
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
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].info.id, "CachedAddon");
        let second = api.list_classic(&srv).await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(addons_200.load(Ordering::SeqCst), 1);
        assert_eq!(addons_304.load(Ordering::SeqCst), 1);

        let r1 = api.github_client_release(&srv, "owner/repo").await.unwrap().unwrap();
        let r2 = api.github_client_release(&srv, "owner/repo").await.unwrap().unwrap();
        assert_eq!(r1.version, "0.2.0");
        assert_eq!(r2.version, "0.2.0");
        assert_eq!(gh_304.load(Ordering::SeqCst), 1);

        assert!(api.backoff_remaining(&rate_srv).is_none());
        let err = api.list_classic(&rate_srv).await.unwrap_err().to_string();
        assert!(err.contains("429"), "{err}");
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
        let srv = start(Router::new().route(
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
                            {
                                "tag_name": "v0.2.0",
                                "name": "v0.2.0",
                                "body": "## Added\n- Changelog tab",
                                "html_url": "https://github.com/owner/repo/releases/tag/v0.2.0",
                                "published_at": "2026-12-05T02:00:00Z",
                                "draft": false,
                                "prerelease": false
                            },
                            {
                                "tag_name": "v0.3.0-draft",
                                "name": "Draft",
                                "body": "secret",
                                "html_url": "https://github.com/owner/repo/releases/tag/v0.3.0-draft",
                                "published_at": "2026-12-05T03:00:00Z",
                                "draft": true,
                                "prerelease": false
                            }
                        ])),
                    )
                        .into_response()
                }
            }),
        ))
        .await;

        let api = Api::new().unwrap();
        let first = api.github_releases(&srv, "owner/repo").await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].tag, "v0.2.0");
        assert_eq!(first[0].date, "2026-12-05");
        assert!(first[0].body.contains("Changelog tab"));

        let second = api.github_releases(&srv, "owner/repo").await.unwrap();
        assert_eq!(second, first);
        assert_eq!(hits_304.load(Ordering::SeqCst), 1);
    }
