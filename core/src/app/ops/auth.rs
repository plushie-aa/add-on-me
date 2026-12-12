use super::*;

/// Generates a CSPRNG PKCE `(code_verifier, code_challenge)` pair (S256).
pub fn generate_pkce_pair() -> Result<(String, String)> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| anyhow!("generating PKCE random bytes: {e}"))?;
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

pub async fn begin_discord_login(shared: &Shared, api: &Api, source_url: &str) -> Result<(String, String, String)> {
    let allow_http = {
        let app = shared.read_or_recover();
        app.check_url_allowed(source_url)?;
        app.settings.allow_http
    };
    let (verifier, challenge) = generate_pkce_pair()?;
    let start = api.start_discord_login(source_url, &challenge, allow_http).await?;
    Ok((start.login_id, verifier, start.auth_url))
}

/// Polls a pending PKCE Discord login once without committing credentials yet.
/// Returns `Ok(None)` while pending, or `Ok(Some((token, user)))` when complete so callers can
/// check cancellation / source-still-exists before calling [`commit_discord_login`].
pub async fn poll_discord_login_raw(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    login_id: &str,
    code_verifier: &str,
) -> Result<Option<(String, addon_shared::AuthUser)>> {
    let allow_http = shared.read_or_recover().settings.allow_http;
    let resp = api
        .poll_discord_login(source_url, login_id, code_verifier, allow_http)
        .await?;
    match resp.status.as_str() {
        "pending" => Ok(None),
        "ok" => {
            let token = resp.token.context("server returned ok without a session token")?;
            let user = resp.user.context("server returned ok without a user profile")?;
            Ok(Some((token, user)))
        }
        "error" => bail!("{}", resp.message.unwrap_or_else(|| "Discord sign-in failed.".into())),
        other => bail!("unexpected Discord login status {other:?}"),
    }
}

/// Commits a completed Discord login only if `source_url` is still configured on this app.
pub fn commit_discord_login(
    shared: &Shared,
    source_url: &str,
    token: &str,
    user: &addon_shared::AuthUser,
) -> Result<bool> {
    let mut app = shared.write_or_recover();
    if app.source_by_url(source_url).is_none() {
        return Ok(false);
    }
    app.credentials.set(source_url, token)?;
    let entry = app
        .source_auth
        .entry(source_url.to_string())
        .or_insert(addon_shared::AuthInfo {
            enabled: true,
            provider: Some("discord".into()),
            status: Some("ok".into()),
            ..addon_shared::AuthInfo::default()
        });
    entry.enabled = true;
    entry.user = Some(user.clone());
    entry.status = Some("ok".into());
    entry.message = None;
    Ok(true)
}

/// Polls a pending PKCE Discord login once (`Ok(None)` pending, `Ok(Some(user))` signed in).
pub async fn poll_discord_login_once(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    login_id: &str,
    code_verifier: &str,
) -> Result<Option<addon_shared::AuthUser>> {
    let Some((token, user)) = poll_discord_login_raw(shared, api, source_url, login_id, code_verifier).await? else {
        return Ok(None);
    };
    let mut app = shared.write_or_recover();
    if app.source_by_url(source_url).is_none() {
        return Ok(None);
    }
    app.credentials.set(source_url, &token)?;
    let entry = app
        .source_auth
        .entry(source_url.to_string())
        .or_insert(addon_shared::AuthInfo {
            enabled: true,
            provider: Some("discord".into()),
            status: Some("ok".into()),
            ..addon_shared::AuthInfo::default()
        });
    entry.enabled = true;
    entry.user = Some(user.clone());
    entry.status = Some("ok".into());
    entry.message = None;
    Ok(Some(user))
}

pub(crate) fn collect_sources(app: &App, include_orphans: bool) -> Vec<Source> {
    let mut sources: Vec<Source> = app.settings.sources.clone();
    if include_orphans {
        for m in app
            .settings
            .addons
            .iter()
            .filter(|m| m.source.local_path().is_none() && !m.source.is_github_direct())
        {
            if !sources.iter().any(|s| s.url == m.source.url) {
                sources.push(m.source.clone());
            }
        }
    }
    sources
}
