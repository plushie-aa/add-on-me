use super::*;

impl Api {
    /// `GET /api/auth/info` (returns `enabled: false` on 404 for legacy servers).
    pub async fn auth_info(&self, base_url: &str, token: Option<&str>, allow_http: bool) -> Result<AuthInfo> {
        let url = parse_base(base_url)?
            .join(AUTH_INFO_PATH.trim_start_matches('/'))
            .context("building the auth info address")?;
        let mut req = self.http.get(url.clone()).timeout(Duration::from_secs(15));
        if let Some(tok) = token {
            req = apply_bearer(req, &url, tok, allow_http)?;
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(AuthInfo::default());
        }
        if response.status().is_redirection() {
            bail!("{base_url} redirected on auth info; addon servers must not redirect");
        }
        let body = read_bounded(response, base_url, "auth info", 8192).await?;
        let info: AuthInfo = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} sent invalid auth info"))?;
        Ok(info)
    }

    /// Starts PKCE Discord login (`POST /api/auth/discord/start`) and validates the returned Discord OAuth2 URL.
    pub async fn start_discord_login(
        &self,
        base_url: &str,
        code_challenge: &str,
        allow_http: bool,
    ) -> Result<DiscordStartResponse> {
        let url = parse_base(base_url)?
            .join(AUTH_DISCORD_START_PATH.trim_start_matches('/'))
            .context("building the Discord login address")?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let response = self
            .http
            .post(url)
            .json(&DiscordStartRequest {
                code_challenge: code_challenge.to_string(),
            })
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected during sign-in; refusing");
        }
        let body = read_bounded(response, base_url, "Discord login start", 16 * 1024).await?;
        let start: DiscordStartResponse = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} sent invalid Discord login data"))?;
        validate_discord_auth_url(&start.auth_url)?;
        Ok(start)
    }

    /// Polls a pending PKCE Discord login (`POST /api/auth/discord/poll`).
    pub async fn poll_discord_login(
        &self,
        base_url: &str,
        login_id: &str,
        code_verifier: &str,
        allow_http: bool,
    ) -> Result<DiscordPollResponse> {
        let url = parse_base(base_url)?
            .join(AUTH_DISCORD_POLL_PATH.trim_start_matches('/'))
            .context("building the Discord poll address")?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let response = self
            .http
            .post(url)
            .json(&DiscordPollRequest {
                login_id: login_id.to_string(),
                code_verifier: code_verifier.to_string(),
            })
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected during sign-in poll; refusing");
        }
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Ok(DiscordPollResponse {
                status: "pending".into(),
                token: None,
                user: None,
                message: None,
            });
        }
        let body = read_bounded(response, base_url, "Discord login poll", 16 * 1024).await?;
        let poll: DiscordPollResponse = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} sent invalid Discord poll data"))?;
        Ok(poll)
    }
}
