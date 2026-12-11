use super::*;

impl Api {
    // ---- Classic Addon Manager catalog protocol (`https://aac.gaijin.dev`)

    /// True when `base_url` answers `GET /addons` like a `classic-addon-manager` catalog.
    pub async fn probe_classic(&self, base_url: &str) -> Result<bool> {
        let url = parse_base(base_url)?
            .join("addons")
            .context("building the catalog address")?;
        let response = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .header("X-Client", classic_client_header())
            .header("X-Client-OS", std::env::consts::OS)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if !response.status().is_success() {
            return Ok(false);
        }
        let body = read_bounded(response, base_url, "the addon catalog", MAX_LIST_BYTES).await?;
        let parsed: Option<Vec<ClassicManifest>> = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };
        Ok(parsed.is_some_and(|list| list.is_empty() || list.iter().any(|m| is_valid_classic_name(&m.name))))
    }

    pub async fn list_classic(&self, base_url: &str) -> Result<Vec<RemoteAddon>> {
        let catalog_url = parse_base(base_url)?
            .join("addons")
            .context("building the catalog address")?;
        let cache_key = conditional_cache_key(&catalog_url, None);
        let req = self
            .http
            .get(catalog_url.clone())
            .header("Accept", "application/json")
            .header("X-Client", classic_client_header())
            .header("X-Client-OS", std::env::consts::OS)
            .timeout(Duration::from_secs(30));
        let (req, cached_body) = self.apply_conditional_headers(req, &cache_key);
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        let body = if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            cached_body
                .ok_or_else(|| anyhow::anyhow!("{base_url} returned 304 Not Modified without a cached catalog"))?
        } else {
            if response.status().is_redirection() {
                bail!("{base_url} redirected on /addons; use the final address as the source");
            }
            if let Some(delay) = self.record_backoff_if_rate_limited(&catalog_url, &response) {
                bail!(
                    "{base_url} asked us to slow down (HTTP {}); waiting {} before polling again",
                    response.status().as_u16(),
                    format_backoff(delay)
                );
            }
            let resp_headers = response.headers().clone();
            let body = read_bounded(response, base_url, "the addon catalog", MAX_LIST_BYTES).await?;
            self.store_cached_response(cache_key, &resp_headers, &body);
            Arc::from(body)
        };
        let manifests: Vec<ClassicManifest> = serde_json::from_slice::<Option<Vec<ClassicManifest>>>(&body)
            .with_context(|| format!("{base_url} did not answer like a Classic catalog server"))?
            .unwrap_or_default()
            .into_iter()
            .filter(|m| is_valid_classic_name(&m.name))
            .collect();

        let releases = if manifests.is_empty() {
            HashMap::new()
        } else {
            let names: Vec<&str> = manifests.iter().map(|m| m.name.as_str()).collect();
            self.classic_latest_releases(base_url, &names).await?
        };

        Ok(manifests
            .into_iter()
            .map(|m| {
                let rel = releases.get(&m.name);
                classic_to_remote(m, rel)
            })
            .collect())
    }

    async fn classic_latest_releases(&self, base_url: &str, names: &[&str]) -> Result<HashMap<String, ClassicRelease>> {
        let url = parse_base(base_url)?
            .join("latest_releases")
            .context("building the latest_releases address")?;
        let payload = serde_json::json!({ "addons": names });
        let response = self
            .http
            .post(url.clone())
            .header("Accept", "application/json")
            .header("X-Client", classic_client_header())
            .header("X-Client-OS", std::env::consts::OS)
            .json(&payload)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on /latest_releases; use the final address as the source");
        }
        if let Some(delay) = self.record_backoff_if_rate_limited(&url, &response) {
            bail!(
                "{base_url} asked us to slow down (HTTP {}); waiting {} before polling again",
                response.status().as_u16(),
                format_backoff(delay)
            );
        }
        let body = read_bounded(response, base_url, "the release list", MAX_LIST_BYTES).await?;
        let map: HashMap<String, ClassicReleaseWithTag> = decode_classic_envelope(&body, base_url)?;
        Ok(map.into_iter().map(|(k, v)| (k, v.release)).collect())
    }

    /// Looks up one release (`GET /addon/{name}/release/{version}`) on a Classic catalog server.
    pub async fn classic_release(&self, base_url: &str, name: &str, version: &str) -> Result<ClassicReleaseInfo> {
        let mut url = parse_base(base_url)?;
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("{base_url:?} cannot be used as a base address"))?
            .pop_if_empty()
            .extend([
                "addon",
                name,
                "release",
                if version.is_empty() { "latest" } else { version },
            ]);
        let response = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .header("X-Client", classic_client_header())
            .header("X-Client-OS", std::env::consts::OS)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on release lookup for {name}");
        }
        let body = read_bounded(response, base_url, &format!("release info for {name}"), MAX_LIST_BYTES).await?;
        let wrapped: ClassicReleaseWithTag = decode_classic_envelope(&body, base_url)?;
        let r = wrapped.release;
        if r.tag_name.is_empty() || r.sha256.trim().is_empty() || r.size_bytes == 0 {
            bail!("{name} has no downloadable release with a published checksum on {base_url}");
        }
        Ok(ClassicReleaseInfo {
            tag_name: r.tag_name,
            sha256: r.sha256.trim().to_ascii_lowercase(),
            size_bytes: r.size_bytes,
            published_at: normalize_go_time(r.published_at.as_deref()),
            commit: non_empty_trimmed(Some(&r.tag.sha)).map(|s| s.to_ascii_lowercase()),
        })
    }

    /// Downloads a Classic release tag, checking redirect schemes/headers and exact size + SHA-256.
    #[cfg(test)]
    pub async fn download_classic(
        &self,
        base_url: &str,
        name: &str,
        release: &ClassicReleaseInfo,
        allow_http: bool,
    ) -> Result<Vec<u8>> {
        self.download_classic_spool(base_url, name, release, allow_http)
            .await?
            .into_vec()
            .map_err(Into::into)
    }

    pub async fn download_classic_spool(
        &self,
        base_url: &str,
        name: &str,
        release: &ClassicReleaseInfo,
        allow_http: bool,
    ) -> Result<crate::spool::Spool> {
        if release.size_bytes == 0 || release.sha256.is_empty() {
            bail!("{name} {} has no published checksum", release.tag_name);
        }
        if release.size_bytes > MAX_ZIP_BYTES {
            bail!(
                "{name} is larger than the {} allowed for an addon",
                human_limit(MAX_ZIP_BYTES)
            );
        }
        let base = parse_base(base_url)?;
        let mut url = base.clone();
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("{base_url:?} cannot be used as a base address"))?
            .pop_if_empty()
            .extend(["addon", name, "download"]);
        url.query_pairs_mut().append_pair("version", &release.tag_name);

        let deadline = std::time::Instant::now() + Duration::from_secs(30 * 60);
        for _ in 0..=MAX_CLASSIC_REDIRECTS {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                bail!("downloading {name} timed out");
            }
            let mut req = self
                .http
                .get(url.clone())
                .header("Accept", "application/octet-stream, */*")
                .timeout(remaining);
            if same_origin(&url, &base) {
                req = req
                    .header("X-Client", classic_client_header())
                    .header("X-Client-OS", std::env::consts::OS);
            }
            let response = req
                .send()
                .await
                .with_context(|| format!("downloading {name} from {base_url}"))?;
            if response.status().is_redirection() {
                let Some(loc) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    bail!("{base_url} returned a redirect without a Location header for {name}");
                };
                let next = url
                    .join(loc)
                    .with_context(|| format!("invalid redirect {loc:?} while downloading {name}"))?;
                if !next.username().is_empty() || next.password().is_some() {
                    bail!("download for {name} redirected to a URL with embedded credentials");
                }
                match next.scheme() {
                    "https" => {}
                    "http" if allow_http && url.scheme() != "https" => {}
                    "http" => bail!("download for {name} redirected to plain http:// ({next}), which is not allowed"),
                    other => bail!("download for {name} redirected to unsupported scheme {other:?}"),
                }
                let next_host = next.host_str().unwrap_or("");
                let base_host = base.host_str().unwrap_or("");
                let is_test_loopback = cfg!(test) && is_loopback_host(base_host) && is_loopback_host(next_host);
                if !same_origin(&next, &base)
                    && !is_allowed_github_download_host(next_host)
                    && !is_allowed_classic_asset_host(base_host, next_host)
                    && !is_test_loopback
                {
                    bail!("download for {name} redirected to disallowed host {next_host:?}");
                }
                url = next;
                continue;
            }
            let spool = read_bounded_spool_with_progress(
                response,
                base_url,
                name,
                release.size_bytes,
                self.progress.as_deref(),
                Some(&release.sha256),
            )
            .await?;
            if spool.len() != release.size_bytes {
                bail!(
                    "the download of {name} was {} bytes, expected {}",
                    spool.len(),
                    release.size_bytes
                );
            }
            return Ok(spool);
        }
        bail!("too many redirects while downloading {name}")
    }
}

/// Companion CDN/asset hosts used by known Classic Addon Manager catalogs for zip downloads.
pub(crate) fn is_allowed_classic_asset_host(base_host: &str, next_host: &str) -> bool {
    base_host.eq_ignore_ascii_case("aac.gaijin.dev")
        && matches!(
            next_host.to_ascii_lowercase().as_str(),
            "assets.gaijin.dev" | "cdn.gaijin.dev"
        )
}

#[cfg(test)]
mod classic_redirect_tests {
    use super::is_allowed_classic_asset_host;

    #[test]
    fn allows_gaijin_asset_hosts_only_for_aac_catalog() {
        assert!(is_allowed_classic_asset_host("aac.gaijin.dev", "assets.gaijin.dev"));
        assert!(is_allowed_classic_asset_host("AAC.GAIJIN.DEV", "ASSETS.GAIJIN.DEV"));
        assert!(is_allowed_classic_asset_host("aac.gaijin.dev", "cdn.gaijin.dev"));
        assert!(!is_allowed_classic_asset_host("aac.gaijin.dev", "evil.example"));
        assert!(!is_allowed_classic_asset_host("other.example", "assets.gaijin.dev"));
    }
}
