use super::*;

struct GithubFetchOpts<'a> {
    what: &'a str,
    accept: &'a str,
    limit: u64,
    deadline: Duration,
    report_progress: bool,
    expected_sha256: Option<&'a str>,
    allow_not_found: bool,
    use_cache: bool,
}

enum GithubFetchOutcome {
    NotFound,
    Cached(Arc<[u8]>),
    Response {
        response: reqwest::Response,
        cache_key: Option<String>,
    },
}

const GITHUB_ASSET_ACCEPT: &str = "application/octet-stream, application/json, */*";

impl Api {
    /// Redirect-following GET for GitHub release assets and repo archives, restricting redirects
    /// to GitHub's HTTPS download hosts (or same-origin loopback in tests).
    async fn send_github_get(
        &self,
        github_base: &str,
        repo: &str,
        path_segments: &[&str],
        opts: &GithubFetchOpts<'_>,
    ) -> Result<GithubFetchOutcome> {
        let repo = repo.trim().trim_matches('/');
        if !is_valid_github_repo(repo) {
            bail!("{repo:?} is not a valid GitHub owner/repository");
        }
        let base = parse_base(github_base)?;
        let is_test_loopback = cfg!(test) && base.host_str().is_some_and(is_loopback_host);
        if base.scheme() != "https" && !(base.scheme() == "http" && is_test_loopback) {
            bail!("GitHub downloads require https://");
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{github_base:?} cannot be used as a GitHub base URL"))?;
            segs.pop_if_empty();
            segs.extend(repo.split('/'));
            segs.extend(path_segments.iter().copied());
        }

        let can_cache = opts.use_cache && !opts.report_progress && opts.expected_sha256.is_none();
        let end = Instant::now() + opts.deadline;
        let policy = RedirectPolicy::GitHubDownload {
            base: &base,
            is_test_loopback,
        };
        for _ in 0..=MAX_CLASSIC_REDIRECTS {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("downloading {} from GitHub timed out", opts.what);
            }
            let hop_cache_key = can_cache.then(|| conditional_cache_key(&url, None));
            let mut req = self
                .http
                .get(url.clone())
                .header("Accept", opts.accept)
                .timeout(remaining);
            let cached_body = if let Some(ref key) = hop_cache_key {
                let (r, body) = self.apply_conditional_headers(req, key);
                req = r;
                body
            } else {
                None
            };
            let response = req
                .send()
                .await
                .with_context(|| format!("could not reach {github_base}/{repo}"))?;
            if hop_cache_key.is_some() && response.status() == reqwest::StatusCode::NOT_MODIFIED {
                if let Some(body) = cached_body {
                    return Ok(GithubFetchOutcome::Cached(body));
                }
                bail!("GitHub returned 304 Not Modified without a cached {}", opts.what);
            }
            if response.status().is_redirection() {
                if let Some(ref key) = hop_cache_key {
                    self.evict_cached_response(key);
                }
                url = resolve_redirect(&url, response.headers(), opts.what, &policy)?;
                continue;
            }
            if let Some(delay) = self.record_backoff_if_rate_limited(&base, &response) {
                bail!(
                    "GitHub asked us to slow down (HTTP {}); waiting {} before checking again",
                    response.status().as_u16(),
                    format_backoff(delay)
                );
            }
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                if let Some(ref key) = hop_cache_key {
                    self.evict_cached_response(key);
                }
                if opts.allow_not_found {
                    return Ok(GithubFetchOutcome::NotFound);
                }
            }
            return Ok(GithubFetchOutcome::Response {
                response,
                cache_key: hop_cache_key,
            });
        }
        bail!("too many redirects while downloading {} from GitHub", opts.what)
    }

    /// Fetches a GitHub Releases asset into memory (with conditional caching when eligible).
    async fn fetch_github_release_asset(
        &self,
        github_base: &str,
        repo: &str,
        tail_segments: &[&str],
        opts: &GithubFetchOpts<'_>,
    ) -> Result<Option<Vec<u8>>> {
        match self.send_github_get(github_base, repo, tail_segments, opts).await? {
            GithubFetchOutcome::NotFound => Ok(None),
            GithubFetchOutcome::Cached(body) => Ok(Some(body.to_vec())),
            GithubFetchOutcome::Response { response, cache_key } => {
                let resp_headers = cache_key.is_some().then(|| response.headers().clone());
                let cb = self.progress.as_deref().filter(|_| opts.report_progress);
                let bytes =
                    read_bounded_with_progress(response, github_base, opts.what, opts.limit, cb, opts.expected_sha256)
                        .await?;
                if let (Some(key), Some(headers)) = (cache_key, resp_headers) {
                    self.store_cached_response(key, &headers, &bytes);
                }
                Ok(Some(bytes))
            }
        }
    }

    async fn fetch_github_release_asset_spool(
        &self,
        github_base: &str,
        repo: &str,
        path_segments: &[&str],
        opts: &GithubFetchOpts<'_>,
    ) -> Result<Option<crate::spool::Spool>> {
        match self.send_github_get(github_base, repo, path_segments, opts).await? {
            GithubFetchOutcome::NotFound => Ok(None),
            GithubFetchOutcome::Cached(_) => unreachable!("spooled fetch disables conditional cache"),
            GithubFetchOutcome::Response { response, .. } => {
                let cb = self.progress.as_deref().filter(|_| opts.report_progress);
                let spool = read_bounded_spool_with_progress(
                    response,
                    github_base,
                    opts.what,
                    opts.limit,
                    cb,
                    opts.expected_sha256,
                )
                .await?;
                Ok(Some(spool))
            }
        }
    }

    pub async fn github_client_publisher_key(&self, github_base: &str, repo: &str) -> Result<String> {
        let Some(body) = self
            .fetch_github_release_asset(
                github_base,
                repo,
                &["releases", "latest", "download", GITHUB_CLIENT_KEY_ASSET],
                &GithubFetchOpts {
                    what: "the app update publisher key",
                    accept: GITHUB_ASSET_ACCEPT,
                    limit: 1024,
                    deadline: Duration::from_secs(30),
                    report_progress: false,
                    expected_sha256: None,
                    allow_not_found: true,
                    use_cache: true,
                },
            )
            .await?
        else {
            bail!(
                "no {GITHUB_CLIENT_KEY_ASSET} asset was found on the latest GitHub release of {repo}; \
                 paste the ed25519:… publisher key instead"
            );
        };
        let text = String::from_utf8(body).context("the GitHub release publisher key is not valid text")?;
        let trimmed = text.trim().to_string();
        if parse_public_key(&trimmed).is_none() {
            bail!("GitHub release {repo} did not send a valid publisher key");
        }
        Ok(trimmed)
    }

    pub async fn github_client_release(&self, github_base: &str, repo: &str) -> Result<Option<ClientRelease>> {
        let Some(body) = self
            .fetch_github_release_asset(
                github_base,
                repo,
                &["releases", "latest", "download", GITHUB_CLIENT_RELEASE_ASSET],
                &GithubFetchOpts {
                    what: "the app release manifest",
                    accept: GITHUB_ASSET_ACCEPT,
                    limit: crate::self_update::MAX_CLIENT_RELEASE_BYTES,
                    deadline: Duration::from_secs(30),
                    report_progress: false,
                    expected_sha256: None,
                    allow_not_found: true,
                    use_cache: true,
                },
            )
            .await?
        else {
            return Ok(None);
        };
        let release: ClientRelease = serde_json::from_slice(&body)
            .with_context(|| format!("GitHub release {repo} did not send a valid app release manifest"))?;
        Ok(Some(release))
    }

    pub async fn github_releases(&self, api_base: &str, repo: &str) -> Result<Vec<ChangelogRelease>> {
        if !is_valid_github_repo(repo) {
            bail!("{repo:?} is not a valid GitHub owner/repository");
        }
        let base = parse_base(api_base)?;
        let is_test_loopback = cfg!(test) && base.host_str().is_some_and(is_loopback_host);
        if base.scheme() != "https" && !(base.scheme() == "http" && is_test_loopback) {
            bail!("GitHub releases require https://");
        }
        if let Some(wait) = self.backoff_remaining(api_base) {
            bail!(
                "GitHub rate limit active; wait {} before refreshing.",
                format_backoff(wait)
            );
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{api_base:?} cannot be used as an API base URL"))?;
            segs.pop_if_empty();
            segs.push("repos");
            for part in repo.split('/') {
                segs.push(part);
            }
            segs.push("releases");
        }
        url.set_query(Some("per_page=15"));

        let cache_key = url.as_str().to_string();
        let (req, cached_body) = self.apply_conditional_headers(
            self.http
                .get(url)
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .timeout(Duration::from_secs(15)),
            &cache_key,
        );
        let response = req
            .send()
            .await
            .with_context(|| format!("could not fetch releases for {repo}"))?;
        let body = if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            match cached_body {
                Some(bytes) => bytes,
                None => bail!("GitHub returned 304 without cached release data"),
            }
        } else {
            if response.status().is_redirection() {
                bail!("GitHub API redirected unexpectedly; refusing");
            }
            if let Some(delay) = self.record_backoff_if_rate_limited(&base, &response) {
                bail!(
                    "GitHub rate limit hit; wait {} before checking again.",
                    format_backoff(delay)
                );
            }
            let headers = response.headers().clone();
            let bytes = read_bounded(response, api_base, "the changelog", 512 * 1024).await?;
            self.store_cached_response(cache_key, &headers, &bytes);
            Arc::from(bytes)
        };

        #[derive(Deserialize)]
        struct GhRelease {
            #[serde(default)]
            tag_name: String,
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            body: Option<String>,
            #[serde(default)]
            html_url: String,
            #[serde(default)]
            published_at: Option<String>,
            #[serde(default)]
            draft: bool,
            #[serde(default)]
            prerelease: bool,
        }
        let raw: Vec<GhRelease> =
            serde_json::from_slice(&body).with_context(|| format!("invalid GitHub releases JSON for {repo}"))?;
        let mut out = Vec::new();
        for r in raw {
            if r.draft || r.tag_name.trim().is_empty() {
                continue;
            }
            let tag = r.tag_name.trim().to_string();
            let title = r
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&tag)
                .to_string();
            let date = r
                .published_at
                .as_deref()
                .and_then(|s| s.get(..10))
                .unwrap_or("")
                .to_string();
            let url = if r.html_url.starts_with("https://github.com/") {
                r.html_url
            } else {
                format!("{GITHUB_WEB_URL}/{repo}/releases/tag/{tag}")
            };
            out.push(ChangelogRelease {
                tag,
                title,
                date,
                body: r.body.unwrap_or_default(),
                url,
                prerelease: r.prerelease,
            });
        }
        Ok(out)
    }

    /// Downloads a platform binary into a [`crate::spool::Spool`] from tag `v{version}` (falling back to `{version}` on 404).
    pub async fn github_download_client_binary_spool(
        &self,
        github_base: &str,
        repo: &str,
        version: &str,
        target: &ClientTarget,
    ) -> Result<crate::spool::Spool> {
        if !is_valid_target(&target.target) {
            bail!("invalid client update target {:?}", target.target);
        }
        let ver = version.trim();
        if ver.is_empty()
            || ver.len() > 128
            || ver.contains("..")
            || !ver
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        {
            bail!("invalid client update version {version:?}");
        }
        if target.size == 0 || target.size > crate::self_update::MAX_CLIENT_BINARY_BYTES {
            bail!(
                "the app update binary is larger than the {} allowed",
                human_limit(crate::self_update::MAX_CLIENT_BINARY_BYTES)
            );
        }
        let asset = github_client_asset_name(&target.target);
        let what = format!("add on me ({})", target.target);
        let primary_tag = if ver.starts_with('v') {
            ver.to_string()
        } else {
            format!("v{ver}")
        };
        let fallback_tag = ver.strip_prefix('v').unwrap_or(ver).to_string();

        let asset_opts = GithubFetchOpts {
            what: &what,
            accept: GITHUB_ASSET_ACCEPT,
            limit: target.size,
            deadline: Duration::from_secs(30 * 60),
            report_progress: true,
            expected_sha256: Some(&target.sha256),
            allow_not_found: true,
            use_cache: false,
        };
        let spool = match self
            .fetch_github_release_asset_spool(
                github_base,
                repo,
                &["releases", "download", &primary_tag, &asset],
                &asset_opts,
            )
            .await?
        {
            Some(spool) => spool,
            None if fallback_tag != primary_tag => self
                .fetch_github_release_asset_spool(
                    github_base,
                    repo,
                    &["releases", "download", &fallback_tag, &asset],
                    &asset_opts,
                )
                .await?
                .with_context(|| format!("GitHub release {repo} {primary_tag} is missing asset {asset}"))?,
            None => bail!("GitHub release {repo} {primary_tag} is missing asset {asset}"),
        };
        if spool.len() != target.size {
            bail!(
                "{what} had {} bytes instead of the {} listed in the signed release",
                spool.len(),
                target.size
            );
        }
        Ok(spool)
    }

    /// Downloads a GitHub archive zip into a [`crate::spool::Spool`], restricting redirects to GitHub's HTTPS hosts.
    #[cfg(test)]
    pub async fn download_github_archive(&self, github_base: &str, target: &GitHubTarget) -> Result<Vec<u8>> {
        self.download_github_archive_spool(github_base, target)
            .await?
            .into_vec()
            .map_err(Into::into)
    }

    pub async fn download_github_archive_spool(
        &self,
        github_base: &str,
        target: &GitHubTarget,
    ) -> Result<crate::spool::Spool> {
        let mut tail_owned: Vec<String> = vec!["archive".into()];
        match &target.git_ref {
            GitHubRef::Head => tail_owned.push("HEAD.zip".into()),
            GitHubRef::Branch(ref_name) | GitHubRef::Tag(ref_name) => {
                tail_owned.push("refs".into());
                tail_owned.push(match target.git_ref {
                    GitHubRef::Branch(_) => "heads".into(),
                    GitHubRef::Tag(_) => "tags".into(),
                    GitHubRef::Head => unreachable!(),
                });
                let mut parts = ref_name.split('/').peekable();
                while let Some(part) = parts.next() {
                    if parts.peek().is_none() {
                        tail_owned.push(format!("{part}.zip"));
                    } else {
                        tail_owned.push(part.into());
                    }
                }
            }
        }
        let tail_refs: Vec<&str> = tail_owned.iter().map(String::as_str).collect();
        let opts = GithubFetchOpts {
            what: &target.repo,
            accept: "application/zip, application/octet-stream, */*",
            limit: MAX_ZIP_BYTES,
            deadline: Duration::from_secs(30 * 60),
            report_progress: true,
            expected_sha256: None,
            allow_not_found: false,
            use_cache: false,
        };
        let Some(spool) = self
            .fetch_github_release_asset_spool(github_base, &target.repo, &tail_refs, &opts)
            .await?
        else {
            unreachable!("archive fetch sets allow_not_found=false")
        };
        Ok(spool)
    }

    /// Fetches `{raw_base}/{repo}/refs/heads/{branch}/README.md` (`Ok(None)` on 404).
    pub async fn github_readme_from(&self, raw_base: &str, repo: &str, branch: &str) -> Result<Option<String>> {
        let repo = repo.trim().trim_matches('/');
        if !is_valid_github_repo(repo) {
            return Ok(None);
        }
        let branch = match branch.trim() {
            "" => "main",
            b => b,
        };
        if !is_valid_git_branch(branch) {
            return Ok(None);
        }

        let mut url = parse_base(raw_base)?;
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{raw_base:?} cannot be used as a README base URL"))?;
            segs.pop_if_empty();
            segs.extend(repo.split('/'));
            segs.extend(["refs", "heads"]);
            segs.extend(branch.split('/'));
            segs.push("README.md");
        }

        let base_origin = url.clone();
        let policy = RedirectPolicy::GitHubReadme { base: &base_origin };
        for _ in 0..=3 {
            let response = self
                .http
                .get(url.clone())
                .timeout(Duration::from_secs(15))
                .send()
                .await
                .with_context(|| format!("could not fetch README.md for {repo}"))?;
            if response.status().is_redirection() {
                url = resolve_redirect(&url, response.headers(), &format!("README.md for {repo}"), &policy)?;
                continue;
            }
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let body = read_bounded(
                response,
                raw_base,
                "README.md",
                crate::markdown::MAX_README_BYTES as u64,
            )
            .await?;
            let text = String::from_utf8_lossy(&body).into_owned();
            return Ok(if text.trim().is_empty() { None } else { Some(text) });
        }
        bail!("too many redirects while fetching README.md for {repo}")
    }

    /// Fetches an image from an allowed origin (validating every redirect hop); refuses redirects when `auth_token` is set.
    pub async fn fetch_image(
        &self,
        url: &str,
        allowed_origins: &[crate::markdown::AllowedOrigin],
        allow_http: bool,
        auth_token: Option<&str>,
    ) -> Result<Vec<u8>> {
        let initial = reqwest::Url::parse(url).context("invalid image URL")?;
        if !crate::markdown::is_safe_image_url(&initial, allowed_origins, allow_http) {
            bail!("refusing to fetch image from untrusted origin or scheme: {initial}");
        }
        let mut current = initial.clone();
        let base_scheme = current.scheme().to_string();
        let policy = RedirectPolicy::Image {
            base_scheme: &base_scheme,
            allowed_origins,
            allow_http,
        };
        for _ in 0..=5 {
            let mut req = self.http.get(current.clone()).timeout(Duration::from_secs(15));
            if let Some(tok) = auth_token {
                if same_origin(&current, &initial) && ensure_auth_transport_safe(&current, allow_http).is_ok() {
                    req = req.bearer_auth(tok);
                }
            }
            let response = req
                .send()
                .await
                .with_context(|| format!("could not fetch image {current}"))?;
            if response.status().is_redirection() {
                if auth_token.is_some() {
                    bail!("refusing redirect on authenticated image fetch");
                }
                current = resolve_redirect(&current, response.headers(), "image", &policy)?;
                continue;
            }
            return read_bounded(
                response,
                current.host_str().unwrap_or("image host"),
                "README image",
                crate::markdown::MAX_IMAGE_BYTES,
            )
            .await;
        }
        bail!("too many redirects while fetching image")
    }
}
