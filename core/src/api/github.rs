use super::*;

struct GithubAssetOpts<'a> {
    what: &'a str,
    limit: u64,
    deadline: Duration,
    report_progress: bool,
    expected_sha256: Option<&'a str>,
}

impl Api {
    /// Fetches a GitHub Releases asset, restricting redirects to GitHub's HTTPS hosts (or loopback in tests).
    async fn fetch_github_release_asset(
        &self,
        github_base: &str,
        repo: &str,
        tail_segments: &[&str],
        opts: &GithubAssetOpts<'_>,
    ) -> Result<Option<Vec<u8>>> {
        let (what, limit, deadline, report_progress, expected_sha256) = (
            opts.what,
            opts.limit,
            opts.deadline,
            opts.report_progress,
            opts.expected_sha256,
        );
        if !is_valid_github_repo(repo) {
            bail!("{repo:?} is not a valid GitHub owner/repository");
        }
        let base = parse_base(github_base)?;
        let is_test_loopback = cfg!(test) && base.host_str().is_some_and(is_loopback_host);
        if base.scheme() != "https" && !(base.scheme() == "http" && is_test_loopback) {
            bail!("GitHub release downloads require https://");
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{github_base:?} cannot be used as a GitHub base URL"))?;
            segs.pop_if_empty();
            for part in repo.split('/') {
                segs.push(part);
            }
            for part in tail_segments {
                segs.push(part);
            }
        }

        let cache_key = (!report_progress && expected_sha256.is_none()).then(|| conditional_cache_key(&url, None));
        let end = Instant::now() + deadline;
        for _ in 0..=MAX_CLASSIC_REDIRECTS {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("downloading {what} from GitHub timed out");
            }
            let mut req = self
                .http
                .get(url.clone())
                .header("Accept", "application/octet-stream, application/json, */*")
                .timeout(remaining);
            let cached_body = if let Some(ref key) = cache_key {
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
            if response.status() == reqwest::StatusCode::NOT_MODIFIED {
                if let Some(body) = cached_body {
                    return Ok(Some(body.to_vec()));
                }
                bail!("GitHub returned 304 Not Modified without a cached {what}");
            }
            if response.status().is_redirection() {
                let Some(loc) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    bail!("GitHub returned a redirect without a Location header for {what}");
                };
                let next = url
                    .join(loc)
                    .with_context(|| format!("invalid redirect {loc:?} while downloading {what}"))?;
                if !next.username().is_empty() || next.password().is_some() {
                    bail!("GitHub release download for {what} redirected to a URL with embedded credentials");
                }
                let next_host = next.host_str().unwrap_or_default();
                if is_test_loopback {
                    if !same_origin(&next, &base) {
                        bail!("test GitHub release download redirected off-origin to {next}");
                    }
                } else {
                    if next.scheme() != "https" {
                        bail!("GitHub release download for {what} redirected to non-https URL ({next})");
                    }
                    if !is_allowed_github_download_host(next_host) {
                        bail!("GitHub release download for {what} redirected to disallowed host {next_host:?}");
                    }
                }
                url = next;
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
                return Ok(None);
            }
            let resp_headers = cache_key.is_some().then(|| response.headers().clone());
            let bytes = read_bounded_with_progress(
                response,
                github_base,
                what,
                limit,
                if report_progress {
                    self.progress.as_deref()
                } else {
                    None
                },
                expected_sha256,
            )
            .await?;
            if let (Some(key), Some(headers)) = (cache_key, resp_headers) {
                self.store_cached_response(key, &headers, &bytes);
            }
            return Ok(Some(bytes));
        }
        bail!("too many redirects while downloading {what} from GitHub")
    }

    async fn fetch_github_release_asset_spool(
        &self,
        github_base: &str,
        repo: &str,
        path_segments: &[&str],
        opts: &GithubAssetOpts<'_>,
    ) -> Result<Option<crate::spool::Spool>> {
        let GithubAssetOpts {
            what,
            limit,
            deadline,
            report_progress,
            expected_sha256,
        } = *opts;
        let repo = repo.trim().trim_matches('/');
        if !is_valid_github_repo(repo) {
            bail!("invalid GitHub repository {repo:?}");
        }
        let base = parse_base(github_base)?;
        let is_test_loopback = cfg!(test) && base.scheme() == "http" && base.host_str().is_some_and(is_loopback_host);
        if base.scheme() != "https" && !is_test_loopback {
            bail!("GitHub release downloads require https://");
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{github_base:?} cannot be used as a base address"))?;
            segs.pop_if_empty();
            for part in repo.split('/') {
                segs.push(part);
            }
            for part in path_segments {
                segs.push(part);
            }
        }

        let end = Instant::now() + deadline;
        for _ in 0..=MAX_CLASSIC_REDIRECTS {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("downloading {what} from GitHub timed out");
            }
            let response = self
                .http
                .get(url.clone())
                .header("Accept", "application/octet-stream, application/json, */*")
                .timeout(remaining)
                .send()
                .await
                .with_context(|| format!("could not reach {github_base}/{repo}"))?;
            if response.status().is_redirection() {
                let Some(loc) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    bail!("GitHub returned a redirect without a Location header for {what}");
                };
                let next = url
                    .join(loc)
                    .with_context(|| format!("invalid redirect {loc:?} while downloading {what}"))?;
                if !next.username().is_empty() || next.password().is_some() {
                    bail!("GitHub release download for {what} redirected to a URL with embedded credentials");
                }
                let next_host = next.host_str().unwrap_or_default();
                if is_test_loopback {
                    if !same_origin(&next, &base) {
                        bail!("test GitHub release download redirected off-origin to {next}");
                    }
                } else {
                    if next.scheme() != "https" {
                        bail!("GitHub release download for {what} redirected to non-https URL ({next})");
                    }
                    if !is_allowed_github_download_host(next_host) {
                        bail!("GitHub release download for {what} redirected to disallowed host {next_host:?}");
                    }
                }
                url = next;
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
                return Ok(None);
            }
            let spool = read_bounded_spool_with_progress(
                response,
                github_base,
                what,
                limit,
                if report_progress {
                    self.progress.as_deref()
                } else {
                    None
                },
                expected_sha256,
            )
            .await?;
            return Ok(Some(spool));
        }
        bail!("too many redirects while downloading {what} from GitHub")
    }

    pub async fn github_client_publisher_key(&self, github_base: &str, repo: &str) -> Result<String> {
        let Some(body) = self
            .fetch_github_release_asset(
                github_base,
                repo,
                &["releases", "latest", "download", GITHUB_CLIENT_KEY_ASSET],
                &GithubAssetOpts {
                    what: "the app update publisher key",
                    limit: 1024,
                    deadline: Duration::from_secs(30),
                    report_progress: false,
                    expected_sha256: None,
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
                &GithubAssetOpts {
                    what: "the app release manifest",
                    limit: crate::self_update::MAX_CLIENT_RELEASE_BYTES,
                    deadline: Duration::from_secs(30),
                    report_progress: false,
                    expected_sha256: None,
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

        let asset_opts = GithubAssetOpts {
            what: &what,
            limit: target.size,
            deadline: Duration::from_secs(30 * 60),
            report_progress: true,
            expected_sha256: Some(&target.sha256),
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
        let base = parse_base(github_base)?;
        let is_test_loopback = cfg!(test) && base.scheme() == "http" && base.host_str().is_some_and(is_loopback_host);
        if base.scheme() != "https" && !is_test_loopback {
            bail!("GitHub archive downloads require https://");
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{github_base:?} cannot be used as a base address"))?;
            segs.pop_if_empty();
            for part in target.repo.split('/') {
                segs.push(part);
            }
            segs.push("archive");
            match &target.git_ref {
                GitHubRef::Head => {
                    segs.push("HEAD.zip");
                }
                GitHubRef::Branch(branch) => {
                    segs.push("refs");
                    segs.push("heads");
                    let mut parts = branch.split('/').peekable();
                    while let Some(part) = parts.next() {
                        if parts.peek().is_none() {
                            segs.push(&format!("{part}.zip"));
                        } else {
                            segs.push(part);
                        }
                    }
                }
                GitHubRef::Tag(tag) => {
                    segs.push("refs");
                    segs.push("tags");
                    let mut parts = tag.split('/').peekable();
                    while let Some(part) = parts.next() {
                        if parts.peek().is_none() {
                            segs.push(&format!("{part}.zip"));
                        } else {
                            segs.push(part);
                        }
                    }
                }
            }
        }

        let what = &target.repo;
        let deadline = Instant::now() + Duration::from_secs(30 * 60);
        for _ in 0..=MAX_CLASSIC_REDIRECTS {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("downloading {what} from GitHub timed out");
            }
            let response = self
                .http
                .get(url.clone())
                .header("Accept", "application/zip, application/octet-stream, */*")
                .timeout(remaining)
                .send()
                .await
                .with_context(|| format!("downloading {what} from GitHub"))?;
            if response.status().is_redirection() {
                let Some(loc) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    bail!("GitHub returned a redirect without a Location header for {what}");
                };
                let next = url
                    .join(loc)
                    .with_context(|| format!("invalid redirect {loc:?} while downloading {what}"))?;
                if !next.username().is_empty() || next.password().is_some() {
                    bail!("GitHub release download for {what} redirected to a URL with embedded credentials");
                }
                let next_host = next.host_str().unwrap_or_default();
                if is_test_loopback {
                    if !same_origin(&next, &base) {
                        bail!("test GitHub download redirected off-origin to {next}");
                    }
                } else {
                    if next.scheme() != "https" {
                        bail!("GitHub download for {what} redirected to non-https URL ({next})");
                    }
                    if !is_allowed_github_download_host(next_host) {
                        bail!("GitHub download for {what} redirected to disallowed host {next_host:?}");
                    }
                }
                url = next;
                continue;
            }
            return read_bounded_spool_with_progress(
                response,
                github_base,
                what,
                MAX_ZIP_BYTES,
                self.progress.as_deref(),
                None,
            )
            .await;
        }
        bail!("too many redirects while downloading {what} from GitHub")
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
            for part in repo.split('/') {
                segs.push(part);
            }
            segs.push("refs");
            segs.push("heads");
            for part in branch.split('/') {
                segs.push(part);
            }
            segs.push("README.md");
        }

        let base_origin = url.clone();
        let base_scheme = url.scheme().to_string();
        for _ in 0..=3 {
            let response = self
                .http
                .get(url.clone())
                .timeout(Duration::from_secs(15))
                .send()
                .await
                .with_context(|| format!("could not fetch README.md for {repo}"))?;
            if response.status().is_redirection() {
                let Some(loc) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    bail!("README redirect for {repo} had no Location header");
                };
                let next = url.join(loc).context("invalid redirect while fetching README.md")?;
                if !next.username().is_empty() || next.password().is_some() {
                    bail!("README redirect for {repo} contained embedded credentials");
                }
                if base_scheme == "https" && next.scheme() != "https" {
                    bail!("refusing insecure redirect while fetching README.md for {repo}");
                }
                let host = next.host_str().unwrap_or("").to_ascii_lowercase();
                let allowed = same_origin(&next, &base_origin)
                    || matches!(
                        host.as_str(),
                        "raw.githubusercontent.com" | "github.com" | "www.github.com"
                    );
                if !allowed {
                    bail!("refusing README redirect for {repo} to disallowed host {host:?}");
                }
                url = next;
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
                let Some(loc) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    bail!("image redirect had no Location header");
                };
                let next = current.join(loc).context("invalid image redirect")?;
                if base_scheme == "https" && next.scheme() != "https" {
                    bail!("refusing insecure redirect while fetching image");
                }
                if !crate::markdown::is_safe_image_url(&next, allowed_origins, allow_http) {
                    bail!("refusing image redirect to untrusted origin: {next}");
                }
                current = next;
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
