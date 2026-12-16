//! Author Ed25519 key challenges, registration/rotation, replay protection, and signed-action verification.

use super::*;

impl PublishService {
    pub(super) fn check_timestamp_and_not_replayed(
        st: &PersistedState,
        user_id: &str,
        timestamp: i64,
        sig: &str,
    ) -> Result<String, PublishError> {
        let now = now_unix_secs();
        if now.abs_diff(timestamp) > PUBLISH_TIMESTAMP_WINDOW_SECS as u64 {
            return Err(PublishError::bad_request(
                "Signed request timestamp is too far from server clock (check your system clock and retry).",
            ));
        }
        let key = canonical_sig_key(user_id, sig)?;
        let cutoff = now.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2);
        if let Some(&seen_at) = st.recent_sigs.get(&key) {
            if seen_at >= cutoff {
                return Err(PublishError::conflict("This signed request was already processed."));
            }
        }
        Ok(key)
    }

    pub(super) fn record_processed_sig(st: &mut PersistedState, sig_key: String) {
        let now = now_unix_secs();
        let cutoff = now.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2);
        st.recent_sigs.retain(|_, seen_at| *seen_at >= cutoff);
        if st.recent_sigs.len() >= MAX_REPLAY_ENTRIES {
            if let Some(oldest_key) = st
                .recent_sigs
                .iter()
                .min_by_key(|(_, seen_at)| *seen_at)
                .map(|(k, _)| k.clone())
            {
                st.recent_sigs.remove(&oldest_key);
            }
        }
        st.recent_sigs.insert(sig_key, now);
    }

    pub fn issue_key_challenge(&self, member: &VerifiedMember) -> Result<KeyChallengeResponse, PublishError> {
        self.check_can_submit(member)?;
        self.check_user_rate_limit("challenge", &member.user.id, 10, Duration::from_secs(300))?;
        let challenge_id = random_hex(16).map_err(PublishError::internal)?;
        let nonce = random_hex(24).map_err(PublishError::internal)?;
        let mut map = self.challenges.lock().unwrap();
        map.retain(|_, c| c.created_at.elapsed() < CHALLENGE_TTL);
        let user_pending = map.values().filter(|c| c.user_id == member.user.id).count();
        if user_pending >= MAX_CHALLENGES_PER_USER {
            return Err(PublishError::too_many_requests(
                "Too many pending key challenges for your account; please retry in a moment.",
            ));
        }
        if map.len() >= MAX_CHALLENGES {
            return Err(PublishError::too_many_requests(
                "Too many pending key challenges; please retry in a moment.",
            ));
        }
        map.insert(
            challenge_id.clone(),
            PendingChallenge {
                user_id: member.user.id.clone(),
                nonce: nonce.clone(),
                created_at: Instant::now(),
            },
        );
        Ok(KeyChallengeResponse {
            challenge_id,
            nonce,
            expires_in_secs: CHALLENGE_TTL.as_secs(),
        })
    }

    pub async fn register_key(
        &self,
        member: &VerifiedMember,
        req: RegisterKeyRequest,
    ) -> Result<RegisterKeyResponse, PublishError> {
        self.check_can_submit(member)?;
        self.check_user_rate_limit("register", &member.user.id, 20, Duration::from_secs(300))?;
        let challenge = {
            let mut map = self.challenges.lock().unwrap();
            map.retain(|_, c| c.created_at.elapsed() < CHALLENGE_TTL);
            let Some(found) = map.get(&req.challenge_id) else {
                return Err(PublishError::bad_request(
                    "Key registration challenge expired or invalid.",
                ));
            };
            // Verify ownership BEFORE consuming the challenge so another user cannot invalidate it.
            if found.user_id != member.user.id {
                return Err(PublishError::forbidden(
                    "Key registration challenge belongs to a different Discord account.",
                ));
            }
            map.remove(&req.challenge_id).expect("checked above")
        };

        let vk = parse_public_key(&req.public_key)
            .ok_or_else(|| PublishError::bad_request("Invalid Ed25519 public key (expected ed25519:<base64>)."))?;
        let canonical_pub = addon_shared::format_public_key(&vk);
        verify_key_registration(&member.user.id, &challenge.nonce, &canonical_pub, &req.signature, &vk)
            .map_err(|p| PublishError::bad_request(format!("Key challenge signature failed: {p}.")))?;

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let mut force_review_next =
            !self.is_reviewer(member) && st.keys.get(&member.user.id).is_some_and(|k| k.force_review_next);
        let mut audit_action: &'static str = "key_register";
        let mut audit_detail = String::new();
        if let Some(existing) = st.keys.get(&member.user.id) {
            if existing.public_key != canonical_pub {
                if !req.replace {
                    return Err(PublishError::conflict(
                        "Your Discord account already has a different signing key linked. Use Replace Key to rotate it.",
                    ));
                }
                if let Some(old_sig) = req
                    .old_key_signature
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let old_vk = parse_public_key(&existing.public_key)
                        .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
                    verify_key_registration(&member.user.id, &challenge.nonce, &canonical_pub, old_sig, &old_vk)
                        .map_err(|p| {
                            PublishError::forbidden(format!("Previous key continuity signature failed: {p}."))
                        })?;
                    audit_action = "key_rotate";
                    audit_detail = "verified_continuity".into();
                } else {
                    // Key recovery without proving possession of the old key: force moderator review
                    // on the next submission (even when review_updates is false) unless caller is a reviewer.
                    force_review_next = !self.is_reviewer(member);
                    audit_action = "key_recover";
                    audit_detail = if force_review_next {
                        "unverified_recovery_review_required".into()
                    } else {
                        "reviewer_recovery".into()
                    };
                }
            }
        }
        let key_record = RegisteredAuthorKey {
            public_key: canonical_pub.clone(),
            username: member.user.username.clone(),
            registered_at: format_utc_timestamp_secs(now_unix_secs()),
            force_review_next,
        };
        st.keys.insert(member.user.id.clone(), key_record.clone());
        let uid_db = member.user.id.clone();
        self.commit_tx(st, move |tx| tx.upsert_key(&uid_db, &key_record))
            .await
            .map_err(PublishError::internal)?;
        self.audit(audit_action, member, None, None, "ok", audit_detail).await;
        let message = if force_review_next {
            format!(
                "Replaced author signing key for {} (recovery mode: your next update will require moderator review).",
                member.user.username
            )
        } else {
            format!("Linked author signing key to Discord account {}.", member.user.username)
        };
        Ok(RegisterKeyResponse {
            public_key: canonical_pub,
            message,
        })
    }

    pub(super) fn require_author_verifying_key(
        &self,
        st: &PersistedState,
        member: &VerifiedMember,
        action_desc: &str,
    ) -> Result<ed25519_dalek::VerifyingKey, PublishError> {
        let reg = st
            .keys
            .get(&member.user.id)
            .ok_or_else(|| PublishError::forbidden(format!("Link an author signing key before {action_desc}.")))?;
        if !self.is_reviewer(member) && reg.force_review_next {
            return Err(PublishError::forbidden(format!(
                "Your author key was recently rotated and requires a moderator-approved submission before {action_desc}."
            )));
        }
        parse_public_key(&reg.public_key)
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))
    }

    pub(super) fn verify_owner_collab_signature(
        &self,
        st: &PersistedState,
        member: &VerifiedMember,
        act: &SignedAction<'_>,
    ) -> Result<String, PublishError> {
        let vk = self.require_author_verifying_key(st, member, "managing collaborators")?;
        verify_collaborator_action(
            act.action,
            &member.user.id,
            act.addon_id,
            act.target,
            act.timestamp,
            act.signature,
            &vk,
        )
        .map_err(|p| PublishError::forbidden(format!("Owner signature verification failed: {p}.")))?;
        Self::check_timestamp_and_not_replayed(st, &member.user.id, act.timestamp, act.signature)
    }

    pub(super) fn verify_owner_or_reviewer_manage_action(
        &self,
        st: &PersistedState,
        member: &VerifiedMember,
        addon: &PublishedAddonRecord,
        act: &SignedAction<'_>,
    ) -> Result<Option<String>, PublishError> {
        let is_owner = addon.owner_id == member.user.id;
        let is_reviewer = self.is_reviewer(member);
        if !is_owner && !is_reviewer {
            return Err(PublishError::forbidden(
                "Only the addon owner or a server reviewer can perform this action.",
            ));
        }
        // Moderators with a reviewer role may act with fresh Discord auth alone when no author signature is supplied.
        if is_reviewer && act.signature.trim().is_empty() {
            return Ok(None);
        }
        let vk = self.require_author_verifying_key(st, member, "managing published addons")?;
        verify_addon_manage_action(
            act.action,
            &member.user.id,
            act.addon_id,
            act.target,
            act.timestamp,
            act.signature,
            &vk,
        )
        .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
        let key = Self::check_timestamp_and_not_replayed(st, &member.user.id, act.timestamp, act.signature)?;
        Ok(Some(key))
    }
}
