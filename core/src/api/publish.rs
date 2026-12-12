use super::*;
use anyhow::anyhow;

struct PublishPost<'a> {
    base_url: &'a str,
    path: &'a str,
    auth_token: &'a str,
    allow_http: bool,
    what: &'a str,
    timeout: Duration,
}

struct PublishGet<'a> {
    base_url: &'a str,
    auth_token: &'a str,
    allow_http: bool,
    what: &'a str,
    timeout: Duration,
    max_bytes: u64,
}

impl Api {
    pub async fn publish_status(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
    ) -> Result<addon_shared::publish::PublishStatus> {
        let url = parse_base(base_url)?
            .join(addon_shared::publish::PUBLISH_STATUS_PATH.trim_start_matches('/'))
            .context("building the publish status address")?;
        let Some(body) = self
            .publish_get_bytes(
                url,
                &PublishGet {
                    base_url,
                    auth_token,
                    allow_http,
                    what: "publish status",
                    timeout: Duration::from_secs(20),
                    max_bytes: 2 * 1024 * 1024,
                },
                true,
            )
            .await?
        else {
            return Ok(addon_shared::publish::PublishStatus::default());
        };
        serde_json::from_slice(&body).with_context(|| format!("{base_url} sent invalid publish status"))
    }

    pub async fn publish_key_challenge(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
    ) -> Result<addon_shared::publish::KeyChallengeResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_KEY_CHALLENGE_PATH,
                auth_token,
                allow_http,
                what: "key challenge",
                timeout: Duration::from_secs(20),
            },
            &serde_json::json!({}),
        )
        .await
    }

    /// Registers a signed Ed25519 author public key (`POST /api/publish/key/register`).
    pub async fn publish_key_register(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::RegisterKeyRequest,
    ) -> Result<addon_shared::publish::RegisterKeyResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_KEY_REGISTER_PATH,
                auth_token,
                allow_http,
                what: "key registration",
                timeout: Duration::from_secs(20),
            },
            req,
        )
        .await
    }

    /// Uploads a signed addon zip for review or direct update (`POST /api/publish/submit`).
    pub async fn publish_submit(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::PublishSubmitRequest,
    ) -> Result<addon_shared::publish::PublishSubmitResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_SUBMIT_PATH,
                auth_token,
                allow_http,
                what: "addon submission",
                timeout: Duration::from_secs(120),
            },
            req,
        )
        .await
    }

    /// Requests adding a collaborator to an owned addon (`POST /api/publish/collaborators/request`).
    pub async fn publish_request_collaborator(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::CollaboratorActionRequest,
    ) -> Result<addon_shared::publish::CollaboratorActionResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_COLLAB_REQUEST_PATH,
                auth_token,
                allow_http,
                what: "collaborator request",
                timeout: Duration::from_secs(20),
            },
            req,
        )
        .await
    }

    /// Removes a collaborator or cancels a pending request (`POST /api/publish/collaborators/remove`).
    pub async fn publish_remove_collaborator(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::CollaboratorActionRequest,
    ) -> Result<addon_shared::publish::CollaboratorActionResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_COLLAB_REMOVE_PATH,
                auth_token,
                allow_http,
                what: "collaborator removal",
                timeout: Duration::from_secs(20),
            },
            req,
        )
        .await
    }

    /// Approves or rejects a pending addon submission (`POST /api/publish/review/submission`).
    pub async fn publish_review_submission(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::ReviewDecisionRequest,
    ) -> Result<addon_shared::publish::ReviewDecisionResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_REVIEW_SUBMISSION_PATH,
                auth_token,
                allow_http,
                what: "submission review",
                timeout: Duration::from_secs(60),
            },
            req,
        )
        .await
    }

    /// Approves or rejects a pending collaborator request (`POST /api/publish/review/collaborator`).
    pub async fn publish_review_collaborator(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::ReviewDecisionRequest,
    ) -> Result<addon_shared::publish::ReviewDecisionResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_REVIEW_COLLAB_PATH,
                auth_token,
                allow_http,
                what: "collaborator review",
                timeout: Duration::from_secs(20),
            },
            req,
        )
        .await
    }

    /// Lists files and text previews of a pending submission (`GET /api/publish/review/submission/{id}/files`).
    pub async fn publish_inspect_submission_files(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        submission_id: &str,
    ) -> Result<addon_shared::publish::SubmissionFilesResponse> {
        let sub_id = validate_url_id_segment(submission_id, "submission ID")?;
        let url = publish_segments_url(base_url, &["api", "publish", "review", "submission", sub_id, "files"])?;
        let bytes = self
            .publish_get_bytes(
                url,
                &PublishGet {
                    base_url,
                    auth_token,
                    allow_http,
                    what: "submission inspection",
                    timeout: Duration::from_secs(30),
                    max_bytes: 4 * 1024 * 1024,
                },
                false,
            )
            .await?
            .unwrap_or_default();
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
        Ok(self
            .publish_get_bytes(
                url,
                &PublishGet {
                    base_url,
                    auth_token,
                    allow_http,
                    what: "submission download",
                    timeout: Duration::from_secs(60),
                    max_bytes: addon_shared::publish::MAX_PUBLISH_ZIP_BYTES as u64,
                },
                false,
            )
            .await?
            .unwrap_or_default())
    }

    /// Unpublishes (yanks) a live addon (`POST /api/publish/addon/unpublish`).
    pub async fn publish_unpublish_addon(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::UnpublishAddonRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_UNPUBLISH_PATH,
                auth_token,
                allow_http,
                what: "addon unpublish",
                timeout: Duration::from_secs(30),
            },
            req,
        )
        .await
    }

    /// Transfers addon ownership (`POST /api/publish/addon/transfer`).
    pub async fn publish_transfer_owner(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::TransferOwnerRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_TRANSFER_PATH,
                auth_token,
                allow_http,
                what: "ownership transfer",
                timeout: Duration::from_secs(20),
            },
            req,
        )
        .await
    }

    /// Lists archived releases available for rollback (`GET /api/publish/addon/{id}/history`).
    pub async fn publish_addon_history(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        addon_id: &str,
    ) -> Result<addon_shared::publish::AddonHistoryResponse> {
        let aid = validate_url_id_segment(addon_id, "addon ID")?;
        let url = publish_segments_url(base_url, &["api", "publish", "addon", aid, "history"])?;
        let bytes = self
            .publish_get_bytes(
                url,
                &PublishGet {
                    base_url,
                    auth_token,
                    allow_http,
                    what: "addon history",
                    timeout: Duration::from_secs(20),
                    max_bytes: 1024 * 1024,
                },
                false,
            )
            .await?
            .unwrap_or_default();
        serde_json::from_slice(&bytes).with_context(|| format!("{base_url} sent invalid addon history response"))
    }

    /// Rolls back an addon to a prior archived release (`POST /api/publish/addon/rollback`).
    pub async fn publish_rollback_addon(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::RollbackAddonRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_ROLLBACK_PATH,
                auth_token,
                allow_http,
                what: "addon rollback",
                timeout: Duration::from_secs(30),
            },
            req,
        )
        .await
    }

    /// Updates per-addon access gating and warning policy (`POST /api/publish/addon/policy`).
    pub async fn publish_update_addon_policy(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::UpdateAddonPolicyRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_POLICY_PATH,
                auth_token,
                allow_http,
                what: "addon access & policy",
                timeout: Duration::from_secs(30),
            },
            req,
        )
        .await
    }

    pub async fn publish_sync_file_upsert(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::PublishSyncFileUpsertRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_SYNC_UPSERT_PATH,
                auth_token,
                allow_http,
                what: "synced file upload",
                timeout: Duration::from_secs(60),
            },
            req,
        )
        .await
    }

    pub async fn publish_sync_file_remove(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::PublishSyncFileRemoveRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            &PublishPost {
                base_url,
                path: addon_shared::publish::PUBLISH_SYNC_REMOVE_PATH,
                auth_token,
                allow_http,
                what: "synced file removal",
                timeout: Duration::from_secs(30),
            },
            req,
        )
        .await
    }

    async fn publish_get_bytes(
        &self,
        url: reqwest::Url,
        get: &PublishGet<'_>,
        allow_not_found: bool,
    ) -> Result<Option<Vec<u8>>> {
        ensure_auth_transport_safe(&url, get.allow_http)?;
        let mut req = self.http.get(url).timeout(get.timeout);
        if !get.auth_token.is_empty() {
            req = req.bearer_auth(get.auth_token);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {}", get.base_url))?;
        if response.status().is_redirection() {
            bail!("{} redirected on {}; refusing", get.base_url, get.what);
        }
        if allow_not_found && response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(
            read_publish_response(response, get.base_url, get.what, get.max_bytes).await?,
        ))
    }

    async fn publish_post_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        post: &PublishPost<'_>,
        body_req: &Req,
    ) -> Result<Resp> {
        let url = parse_base(post.base_url)?
            .join(post.path.trim_start_matches('/'))
            .with_context(|| format!("building {} address", post.what))?;
        ensure_auth_transport_safe(&url, post.allow_http)?;
        let mut req = self.http.post(url).json(body_req).timeout(post.timeout);
        if !post.auth_token.is_empty() {
            req = req.bearer_auth(post.auth_token);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {}", post.base_url))?;
        if response.status().is_redirection() {
            bail!("{} redirected on {}; refusing", post.base_url, post.what);
        }
        let bytes = read_publish_response(response, post.base_url, post.what, 1024 * 1024).await?;
        serde_json::from_slice(&bytes).with_context(|| format!("{} sent invalid {} response", post.base_url, post.what))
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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let api = Api::new().unwrap();
        let ok = api
            .publish_status(&format!("http://{addr}/guild/addons"), "tok", true)
            .await
            .unwrap();
        assert!(ok.enabled && ok.is_reviewer);

        // 404 maps cleanly to disabled default status.
        let disabled = api
            .publish_status(&format!("http://{addr}/disabled"), "tok", true)
            .await
            .unwrap();
        assert!(!disabled.enabled);

        // Redirects are refused.
        let err = api
            .publish_status(&format!("http://{addr}/redir"), "tok", true)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("redirected"), "{err}");
    }
}
