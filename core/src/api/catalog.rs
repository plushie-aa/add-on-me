use super::*;

impl Api {
    /// The publisher key a server offers (`ed25519:…`), checked for shape.
    pub async fn publisher_key(&self, base_url: &str) -> Result<String> {
        let url = parse_base(base_url)?
            .join(PUBLISHER_KEY_PATH.trim_start_matches('/'))
            .context("building the key address")?;
        let body = self
            .fetch(url, base_url, "the publisher key", 4096, Duration::from_secs(30))
            .await?;
        let text = String::from_utf8_lossy(&body).trim().to_string();
        if parse_public_key(&text).is_none() {
            bail!("{base_url} did not send a valid publisher key");
        }
        Ok(text)
    }

    /// Dedicated `/api/client/publisher-key`, falling back to `/api/publisher-key`.
    pub async fn client_publisher_key(&self, base_url: &str) -> Result<String> {
        let url = parse_base(base_url)?
            .join(CLIENT_PUBLISHER_KEY_PATH.trim_start_matches('/'))
            .context("building the client key address")?;
        let response = self
            .http
            .get(url)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected when fetching the client update key; update servers must not redirect");
        }
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return self.publisher_key(base_url).await;
        }
        let body = read_bounded(response, base_url, "the client publisher key", 4096).await?;
        let text = String::from_utf8_lossy(&body).trim().to_string();
        if parse_public_key(&text).is_none() {
            bail!("{base_url} did not send a valid client publisher key");
        }
        Ok(text)
    }

    /// The addons a signed `addon-server` offers.
    #[cfg(test)]
    pub async fn list(&self, base_url: &str) -> Result<Vec<AddonInfo>> {
        self.list_authed(base_url, None, false).await
    }

    pub async fn list_authed(&self, base_url: &str, token: Option<&str>, allow_http: bool) -> Result<Vec<AddonInfo>> {
        let url = parse_base(base_url)?
            .join(LIST_PATH.trim_start_matches('/'))
            .context("building the list address")?;
        let body = self
            .fetch_authed(
                url,
                &FetchOpts {
                    base_url,
                    what: "the addon list",
                    limit: MAX_LIST_BYTES,
                    deadline: Duration::from_secs(30),
                    token,
                    allow_http,
                    report_progress: false,
                    expected_sha256: None,
                },
            )
            .await?;
        let addons: Vec<AddonInfo> =
            serde_json::from_slice(&body).with_context(|| format!("{base_url} did not answer like an addon server"))?;
        // Ids end up in addresses and file names; skip any that aren't plain.
        Ok(addons.into_iter().filter(|a| is_valid_id(&a.id)).collect())
    }

    /// Downloads an addon's zip from a signed `addon-server` and checks its size and SHA-256.
    #[cfg(test)]
    pub async fn download(&self, base_url: &str, addon: &AddonInfo) -> Result<Vec<u8>> {
        self.download_authed(base_url, addon, None, false).await
    }

    #[cfg(test)]
    pub async fn download_authed(
        &self,
        base_url: &str,
        addon: &AddonInfo,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<Vec<u8>> {
        self.download_authed_spool(base_url, addon, token, allow_http)
            .await?
            .into_vec()
            .map_err(Into::into)
    }

    pub async fn download_authed_spool(
        &self,
        base_url: &str,
        addon: &AddonInfo,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<crate::spool::Spool> {
        if addon.size > MAX_ZIP_BYTES {
            bail!(
                "{} is larger than the {} allowed for an addon",
                addon.name,
                human_limit(MAX_ZIP_BYTES)
            );
        }
        let url = parse_base(base_url)?
            .join(download_path(&addon.id).trim_start_matches('/'))
            .context("building the download address")?;
        self.fetch_authed_spool(
            url,
            &FetchOpts {
                base_url,
                what: &addon.name,
                limit: addon.size,
                deadline: Duration::from_secs(30 * 60),
                token,
                allow_http,
                report_progress: true,
                expected_sha256: Some(&addon.sha256),
            },
        )
        .await
    }

    /// Downloads one of an addon's synced files and checks its size and SHA-256.
    pub async fn download_synced_authed(
        &self,
        base_url: &str,
        id: &str,
        file: &SyncFile,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<Vec<u8>> {
        let max_bytes = if file.live { MAX_LIVE_SYNC_BYTES } else { MAX_SYNC_BYTES };
        if file.size > max_bytes {
            bail!(
                "{} is larger than the {} allowed for a {}synced file",
                file.path,
                human_limit(max_bytes),
                if file.live { "live " } else { "" }
            );
        }
        let mut url = parse_base(base_url)?;
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("{base_url:?} cannot be used as a base address"))?
            .pop_if_empty()
            .extend(file_path_segments(id, &file.path));
        let bytes = self
            .fetch_authed(
                url,
                &FetchOpts {
                    base_url,
                    what: &file.path,
                    limit: file.size,
                    deadline: Duration::from_secs(10 * 60),
                    token,
                    allow_http,
                    report_progress: true,
                    expected_sha256: Some(&file.sha256),
                },
            )
            .await?;
        Ok(bytes)
    }

    /// `GET /api/client/release` (`Ok(None)` on 404).
    pub async fn client_release_authed(
        &self,
        base_url: &str,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<Option<ClientRelease>> {
        let url = parse_base(base_url)?
            .join(CLIENT_RELEASE_PATH.trim_start_matches('/'))
            .context("building the app-update address")?;
        let cache_key = conditional_cache_key(&url, token);
        let mut req = self.http.get(url.clone()).timeout(Duration::from_secs(30));
        if let Some(tok) = token {
            req = apply_bearer(req, &url, tok, allow_http)?;
        }
        let (req, cached_body) = self.apply_conditional_headers(req, &cache_key);
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(body) = cached_body {
                let release: ClientRelease = serde_json::from_slice(&body)
                    .with_context(|| format!("{base_url} did not send a valid app release manifest"))?;
                return Ok(Some(release));
            }
            bail!("{base_url} returned 304 Not Modified without a cached app release manifest");
        }
        if response.status().is_redirection() {
            let to = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("another address");
            bail!("{base_url} redirected to {to}; update servers must not redirect");
        }
        if let Some(delay) = self.record_backoff_if_rate_limited(&url, &response) {
            bail!(
                "{base_url} asked us to slow down (HTTP {}); waiting {} before polling again",
                response.status().as_u16(),
                format_backoff(delay)
            );
        }
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            self.evict_cached_response(&cache_key);
            return Ok(None);
        }
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            bail!("Sign in with Discord to check app updates from {base_url}.");
        }
        let resp_headers = response.headers().clone();
        let body = read_bounded(
            response,
            base_url,
            "the app release manifest",
            crate::self_update::MAX_CLIENT_RELEASE_BYTES,
        )
        .await?;
        self.store_cached_response(cache_key, &resp_headers, &body);
        let release: ClientRelease = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} did not send a valid app release manifest"))?;
        Ok(Some(release))
    }

    /// Downloads a client self-update binary into a [`crate::spool::Spool`] and checks its exact size and SHA-256.
    pub async fn download_client_binary_authed_spool(
        &self,
        base_url: &str,
        target: &ClientTarget,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<crate::spool::Spool> {
        if !is_valid_target(&target.target) {
            bail!("invalid client update target {:?}", target.target);
        }
        if target.size == 0 || target.size > crate::self_update::MAX_CLIENT_BINARY_BYTES {
            bail!(
                "the app update binary is larger than the {} allowed",
                human_limit(crate::self_update::MAX_CLIENT_BINARY_BYTES)
            );
        }
        let url = parse_base(base_url)?
            .join(client_download_path(&target.target).trim_start_matches('/'))
            .context("building the app-update download address")?;
        let what = format!("add on me ({})", target.target);
        let spool = self
            .fetch_authed_spool(
                url,
                &FetchOpts {
                    base_url,
                    what: &what,
                    limit: target.size,
                    deadline: Duration::from_secs(30 * 60),
                    token,
                    allow_http,
                    report_progress: true,
                    expected_sha256: Some(&target.sha256),
                },
            )
            .await?;
        if spool.len() != target.size {
            bail!(
                "{what} had {} bytes instead of the {} listed in the signed release",
                spool.len(),
                target.size
            );
        }
        Ok(spool)
    }
}
