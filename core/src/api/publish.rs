use super::*;
use addon_shared::publish;
use anyhow::anyhow;

struct PublishCall<'a> {
    base_url: &'a str,
    auth_token: &'a str,
    allow_http: bool,
    what: &'a str,
    timeout_secs: u64,
    max_bytes: u64,
}

macro_rules! publish_post_methods {
    ($(
        $(#[$meta:meta])*
        $fn_name:ident ($path:expr, $what:expr, $timeout:expr, $req_ty:ty => $resp_ty:ty);
    )*) => {
        $(
            $(#[$meta])*
            pub async fn $fn_name(
                &self,
                base_url: &str,
                auth_token: &str,
                allow_http: bool,
                req: &$req_ty,
            ) -> Result<$resp_ty> {
                self.publish_post_json(
                    $path,
                    &PublishCall {
                        base_url,
                        auth_token,
                        allow_http,
                        what: $what,
                        timeout_secs: $timeout,
                        max_bytes: 1024 * 1024,
                    },
                    req,
                )
                .await
            }
        )*
    };
}

impl Api {
    pub async fn publish_status(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
    ) -> Result<publish::PublishStatus> {
        let url = parse_base(base_url)?
            .join(publish::PUBLISH_STATUS_PATH.trim_start_matches('/'))
            .context("building the publish status address")?;
        let call = PublishCall {
            base_url,
            auth_token,
            allow_http,
            what: "publish status",
            timeout_secs: 20,
            max_bytes: 2 * 1024 * 1024,
        };
        let Some(body) = self.publish_get_bytes(url, &call, true).await? else {
            return Ok(publish::PublishStatus::default());
        };
        serde_json::from_slice(&body).with_context(|| format!("{base_url} sent invalid publish status"))
    }

    pub async fn publish_key_challenge(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
    ) -> Result<publish::KeyChallengeResponse> {
        self.publish_post_json(
            publish::PUBLISH_KEY_CHALLENGE_PATH,
            &PublishCall {
                base_url,
                auth_token,
                allow_http,
                what: "key challenge",
                timeout_secs: 20,
                max_bytes: 1024 * 1024,
            },
            &serde_json::json!({}),
        )
        .await
    }

    publish_post_methods! {
        /// Registers a signed Ed25519 author public key (`POST /api/publish/key/register`).
        publish_key_register(publish::PUBLISH_KEY_REGISTER_PATH, "key registration", 20, publish::RegisterKeyRequest => publish::RegisterKeyResponse);
        /// Uploads a signed addon zip for review or direct update (`POST /api/publish/submit`).
        publish_submit(publish::PUBLISH_SUBMIT_PATH, "addon submission", 120, publish::PublishSubmitRequest => publish::PublishSubmitResponse);
        /// Requests adding a collaborator to an owned addon (`POST /api/publish/collaborators/request`).
        publish_request_collaborator(publish::PUBLISH_COLLAB_REQUEST_PATH, "collaborator request", 20, publish::CollaboratorActionRequest => publish::CollaboratorActionResponse);
        /// Removes a collaborator or cancels a pending request (`POST /api/publish/collaborators/remove`).
        publish_remove_collaborator(publish::PUBLISH_COLLAB_REMOVE_PATH, "collaborator removal", 20, publish::CollaboratorActionRequest => publish::CollaboratorActionResponse);
        /// Approves or rejects a pending addon submission (`POST /api/publish/review/submission`).
        publish_review_submission(publish::PUBLISH_REVIEW_SUBMISSION_PATH, "submission review", 60, publish::ReviewDecisionRequest => publish::ReviewDecisionResponse);
        /// Approves or rejects a pending collaborator request (`POST /api/publish/review/collaborator`).
        publish_review_collaborator(publish::PUBLISH_REVIEW_COLLAB_PATH, "collaborator review", 20, publish::ReviewDecisionRequest => publish::ReviewDecisionResponse);
        /// Unpublishes (yanks) a live addon (`POST /api/publish/addon/unpublish`).
        publish_unpublish_addon(publish::PUBLISH_UNPUBLISH_PATH, "addon unpublish", 30, publish::UnpublishAddonRequest => publish::AddonManageResponse);
        /// Transfers addon ownership (`POST /api/publish/addon/transfer`).
        publish_transfer_owner(publish::PUBLISH_TRANSFER_PATH, "ownership transfer", 20, publish::TransferOwnerRequest => publish::AddonManageResponse);
        /// Rolls back an addon to a prior archived release (`POST /api/publish/addon/rollback`).
        publish_rollback_addon(publish::PUBLISH_ROLLBACK_PATH, "addon rollback", 30, publish::RollbackAddonRequest => publish::AddonManageResponse);
        /// Updates per-addon access gating and warning policy (`POST /api/publish/addon/policy`).
        publish_update_addon_policy(publish::PUBLISH_POLICY_PATH, "addon access & policy", 30, publish::UpdateAddonPolicyRequest => publish::AddonManageResponse);
        publish_sync_file_upsert(publish::PUBLISH_SYNC_UPSERT_PATH, "synced file upload", 60, publish::PublishSyncFileUpsertRequest => publish::AddonManageResponse);
        publish_sync_file_remove(publish::PUBLISH_SYNC_REMOVE_PATH, "synced file removal", 30, publish::PublishSyncFileRemoveRequest => publish::AddonManageResponse);
    }

    /// Lists files and text previews of a pending submission (`GET /api/publish/review/submission/{id}/files`).
    pub async fn publish_inspect_submission_files(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        submission_id: &str,
    ) -> Result<publish::SubmissionFilesResponse> {
        let sub_id = validate_url_id_segment(submission_id, "submission ID")?;
        let url = publish_segments_url(base_url, &["api", "publish", "review", "submission", sub_id, "files"])?;
        let call = PublishCall {
            base_url,
            auth_token,
            allow_http,
            what: "submission inspection",
            timeout_secs: 30,
            max_bytes: 4 * 1024 * 1024,
        };
        let bytes = self.publish_get_bytes(url, &call, false).await?.unwrap_or_default();
        serde_json::from_slice(&bytes)
            .with_context(|| format!("{base_url} sent invalid submission inspection response"))
    }

    /// Downloads the staged zip of a pending submission (`GET /api/publish/review/submission/{id}/download`).
    pub async fn publish_download_submission_zip(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        submission_id: &str,
    ) -> Result<Vec<u8>> {
        let sub_id = validate_url_id_segment(submission_id, "submission ID")?;
        let url = publish_segments_url(
            base_url,
            &["api", "publish", "review", "submission", sub_id, "download"],
        )?;
        let call = PublishCall {
            base_url,
            auth_token,
            allow_http,
            what: "submission download",
            timeout_secs: 60,
            max_bytes: publish::MAX_PUBLISH_ZIP_BYTES as u64,
        };
        Ok(self.publish_get_bytes(url, &call, false).await?.unwrap_or_default())
    }

    /// Lists archived releases available for rollback (`GET /api/publish/addon/{id}/history`).
    pub async fn publish_addon_history(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        addon_id: &str,
    ) -> Result<publish::AddonHistoryResponse> {
        let aid = validate_url_id_segment(addon_id, "addon ID")?;
        let url = publish_segments_url(base_url, &["api", "publish", "addon", aid, "history"])?;
        let call = PublishCall {
            base_url,
            auth_token,
            allow_http,
            what: "addon history",
            timeout_secs: 20,
            max_bytes: 1024 * 1024,
        };
        let bytes = self.publish_get_bytes(url, &call, false).await?.unwrap_or_default();
        serde_json::from_slice(&bytes).with_context(|| format!("{base_url} sent invalid addon history response"))
    }

    async fn publish_send(
        &self,
        url: &reqwest::Url,
        mut req: reqwest::RequestBuilder,
        call: &PublishCall<'_>,
        allow_not_found: bool,
    ) -> Result<Option<Vec<u8>>> {
        ensure_auth_transport_safe(url, call.allow_http)?;
        req = req.timeout(Duration::from_secs(call.timeout_secs));
        if !call.auth_token.is_empty() {
            req = req.bearer_auth(call.auth_token);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {}", call.base_url))?;
        if response.status().is_redirection() {
            bail!("{} redirected on {}; refusing", call.base_url, call.what);
        }
        if allow_not_found && response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(
            read_publish_response(response, call.base_url, call.what, call.max_bytes).await?,
        ))
    }

    async fn publish_get_bytes(
        &self,
        url: reqwest::Url,
        call: &PublishCall<'_>,
        allow_not_found: bool,
    ) -> Result<Option<Vec<u8>>> {
        let req = self.http.get(url.clone());
        self.publish_send(&url, req, call, allow_not_found).await
    }

    async fn publish_post_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        call: &PublishCall<'_>,
        body_req: &Req,
    ) -> Result<Resp> {
        let url = parse_base(call.base_url)?
            .join(path.trim_start_matches('/'))
            .with_context(|| format!("building {} address", call.what))?;
        let req = self.http.post(url.clone()).json(body_req);
        let bytes = self.publish_send(&url, req, call, false).await?.unwrap_or_default();
        serde_json::from_slice(&bytes).with_context(|| format!("{} sent invalid {} response", call.base_url, call.what))
    }
}

fn publish_segments_url(base_url: &str, segments: &[&str]) -> Result<reqwest::Url> {
    let mut url = parse_base(base_url)?;
    url.path_segments_mut()
        .map_err(|_| anyhow!("base URL {base_url:?} cannot be a base"))?
        .pop_if_empty()
        .extend(segments.iter().copied());
    Ok(url)
}

fn validate_url_id_segment<'a>(raw: &'a str, label: &str) -> Result<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_control)
    {
        bail!("invalid {label} {raw:?}");
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use addon_shared::publish::PublishStatus;
    use axum::{http::StatusCode, response::IntoResponse, routing::get, Json, Router};

    #[test]
    fn subpath_urls_and_id_segment_validation() {
        let root_url = publish_segments_url(
            "https://addons.example.com",
            &["api", "publish", "review", "sub_1", "files"],
        )
        .unwrap();
        assert_eq!(
            root_url.as_str(),
            "https://addons.example.com/api/publish/review/sub_1/files"
        );

        // Subpath-hosted servers must NOT get a double slash (`//api/publish/...`).
        let sub_url = publish_segments_url(
            "https://addons.example.com/guild/addons",
            &["api", "publish", "addon", "my-mod", "history"],
        )
        .unwrap();
        assert_eq!(
            sub_url.as_str(),
            "https://addons.example.com/guild/addons/api/publish/addon/my-mod/history"
        );
        assert!(!sub_url.path().contains("//"), "{}", sub_url.path());

        assert_eq!(validate_url_id_segment("  sub_123  ", "id").unwrap(), "sub_123");
        for bad in ["", "   ", ".", "..", "a/b", r"a\b", "a?b", "a#b", "a\nb", "a\0b"] {
            assert!(validate_url_id_segment(bad, "id").is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn subpath_publish_status_404_fallback_and_redirect_refusal() {
        let app = Router::new()
            .route(
                "/guild/addons/api/publish/status",
                get(|| async {
                    Json(PublishStatus {
                        enabled: true,
                        is_reviewer: true,
                        ..PublishStatus::default()
                    })
                }),
            )
            .route("/disabled/api/publish/status", get(|| async { StatusCode::NOT_FOUND }))
            .route(
                "/redir/api/publish/status",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "https://evil.example/")],
                    )
                        .into_response()
                }),
            );
        let (base, _task) = crate::test_support::spawn_router(app).await;

        let api = Api::new().unwrap();
        let ok = api
            .publish_status(&format!("{base}/guild/addons"), "tok", true)
            .await
            .unwrap();
        assert!(ok.enabled && ok.is_reviewer);

        // 404 maps cleanly to disabled default status.
        assert!(
            !api.publish_status(&format!("{base}/disabled"), "tok", true)
                .await
                .unwrap()
                .enabled
        );

        // Redirects are refused.
        let err = api
            .publish_status(&format!("{base}/redir"), "tok", true)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("redirected"), "{err}");
    }
}
