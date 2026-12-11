use super::*;

impl PublishService {
    pub async fn request_collaborator(
        &self,
        auth: Option<&DiscordAuth>,
        member: &VerifiedMember,
        req: CollaboratorActionRequest,
    ) -> Result<CollaboratorActionResponse, PublishError> {
        self.check_can_submit(member)?;
        self.check_user_rate_limit("collab", &member.user.id, 30, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let collab_id = req.collaborator_id.trim().to_string();
        if !is_valid_discord_snowflake(&collab_id) {
            return Err(PublishError::bad_request(
                "Collaborator must be a valid 15–22 digit Discord user ID.",
            ));
        }
        if collab_id == member.user.id {
            return Err(PublishError::bad_request("You are already the owner of this addon."));
        }

        // Pre-verify ownership, limits, and author signature BEFORE calling Discord Bot API.
        {
            let st_pre = self.state.read().await;
            self.verify_owner_collab_signature(
                &st_pre,
                member,
                &SignedAction {
                    action: "request",
                    addon_id: &addon_id,
                    target: &collab_id,
                    timestamp: req.timestamp,
                    signature: &req.signature,
                },
            )?;
            let addon = st_pre
                .addons
                .get(&addon_id)
                .ok_or_else(|| PublishError::not_found(format!("Published addon {addon_id:?} not found.")))?;
            if addon.owner_id != member.user.id {
                return Err(PublishError::forbidden(
                    "Only the addon owner can request or remove collaborators.",
                ));
            }
            let addon_pending = st_pre
                .collaborator_requests
                .iter()
                .filter(|r| r.addon_id == addon_id && r.status == "pending")
                .count();
            if addon.collaborators.len().saturating_add(addon_pending) >= MAX_COLLABORATORS_PER_ADDON {
                return Err(PublishError::bad_request(format!(
                    "An addon can have at most {MAX_COLLABORATORS_PER_ADDON} collaborators (including pending requests)."
                )));
            }
            if addon.collaborators.iter().any(|c| c.discord_id == collab_id) {
                return Err(PublishError::conflict(
                    "That Discord user is already an approved collaborator on this addon.",
                ));
            }
            if st_pre
                .collaborator_requests
                .iter()
                .any(|r| r.addon_id == addon_id && r.collaborator_id == collab_id && r.status == "pending")
            {
                return Err(PublishError::conflict(
                    "A collaborator request for that Discord user is already pending review.",
                ));
            }
            let owner_pending = st_pre
                .collaborator_requests
                .iter()
                .filter(|r| r.owner_id == member.user.id && r.status == "pending")
                .count();
            if owner_pending >= MAX_PENDING_COLLAB_PER_OWNER {
                return Err(PublishError::too_many_requests(format!(
                    "You already have {MAX_PENDING_COLLAB_PER_OWNER} pending collaborator requests."
                )));
            }
        }

        let verified_name = if let Some(auth) = auth {
            match auth.lookup_guild_member_username(&collab_id).await {
                Ok(Some(name)) => Some(name),
                Ok(None) => {
                    return Err(PublishError::bad_request(
                        "That Discord user is not a member of this server's Discord guild.",
                    ));
                }
                Err(_) => {
                    return Err(PublishError::service_unavailable(
                        "Could not verify Discord guild membership right now; please retry shortly.",
                    ));
                }
            }
        } else {
            None
        };

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let sig_key = self.verify_owner_collab_signature(
            &st,
            member,
            &SignedAction {
                action: "request",
                addon_id: &addon_id,
                target: &collab_id,
                timestamp: req.timestamp,
                signature: &req.signature,
            },
        )?;

        let addon = st
            .addons
            .get(&addon_id)
            .ok_or_else(|| PublishError::not_found(format!("Published addon {addon_id:?} not found.")))?;
        if addon.owner_id != member.user.id {
            return Err(PublishError::forbidden(
                "Only the addon owner can request or remove collaborators.",
            ));
        }
        let addon_pending = st
            .collaborator_requests
            .iter()
            .filter(|r| r.addon_id == addon_id && r.status == "pending")
            .count();
        if addon.collaborators.len().saturating_add(addon_pending) >= MAX_COLLABORATORS_PER_ADDON {
            return Err(PublishError::bad_request(format!(
                "An addon can have at most {MAX_COLLABORATORS_PER_ADDON} collaborators (including pending requests)."
            )));
        }
        if addon.collaborators.iter().any(|c| c.discord_id == collab_id) {
            return Err(PublishError::conflict(
                "That Discord user is already an approved collaborator on this addon.",
            ));
        }
        if st
            .collaborator_requests
            .iter()
            .any(|r| r.addon_id == addon_id && r.collaborator_id == collab_id && r.status == "pending")
        {
            return Err(PublishError::conflict(
                "A collaborator request for that Discord user is already pending review.",
            ));
        }
        let owner_pending = st
            .collaborator_requests
            .iter()
            .filter(|r| r.owner_id == member.user.id && r.status == "pending")
            .count();
        if owner_pending >= MAX_PENDING_COLLAB_PER_OWNER {
            return Err(PublishError::too_many_requests(format!(
                "You already have {MAX_PENDING_COLLAB_PER_OWNER} pending collaborator requests."
            )));
        }

        let request_id = random_hex(12).map_err(PublishError::internal)?;
        let collab_name = verified_name
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| sanitize_single_line(&req.collaborator_name, 64));
        let addon_name = addon.name.clone();
        let new_req = CollaboratorRequestInfo {
            request_id: request_id.clone(),
            addon_id: addon_id.clone(),
            addon_name: addon_name.clone(),
            owner_id: member.user.id.clone(),
            owner_name: member.user.username.clone(),
            collaborator_id: collab_id.clone(),
            collaborator_name: collab_name,
            status: "pending".into(),
            created_at: format_utc_timestamp_secs(now_unix_secs()),
            review_note: String::new(),
        };
        st.collaborator_requests.push(new_req.clone());
        let dropped_ids: Vec<String> = prune_history(&mut st.collaborator_requests, MAX_COLLAB_HISTORY, |r| {
            r.status != "pending"
        })
        .into_iter()
        .map(|r| r.request_id)
        .collect();
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        Self::record_processed_sig(&mut st, sig_key);
        self.commit_tx(st, move |tx| {
            tx.upsert_collab_request(&new_req)?;
            for old_id in &dropped_ids {
                tx.delete_collab_request(old_id)?;
            }
            record_replay_sig(tx, &sig_for_db, now_ts)
        })
        .await
        .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "collab_requested",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id),
            target_id: Some(collab_id.clone()),
            outcome: "pending_review",
            detail: format!("request_id={request_id}"),
        })
        .await;

        Ok(CollaboratorActionResponse {
            status: "pending_review".into(),
            request_id: Some(request_id),
            message: format!("Requested collaborator {collab_id} for {addon_name} (awaiting moderator approval)."),
        })
    }

    pub async fn remove_collaborator(
        &self,
        member: &VerifiedMember,
        req: CollaboratorActionRequest,
    ) -> Result<CollaboratorActionResponse, PublishError> {
        self.check_user_rate_limit("collab", &member.user.id, 30, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let collab_id = req.collaborator_id.trim().to_string();
        if !is_valid_discord_snowflake(&collab_id) {
            return Err(PublishError::bad_request("Invalid collaborator Discord user ID."));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let sig_key = self.verify_owner_collab_signature(
            &st,
            member,
            &SignedAction {
                action: "remove",
                addon_id: &addon_id,
                target: &collab_id,
                timestamp: req.timestamp,
                signature: &req.signature,
            },
        )?;

        let addon = st
            .addons
            .get_mut(&addon_id)
            .ok_or_else(|| PublishError::not_found(format!("Published addon {addon_id:?} not found.")))?;
        if addon.owner_id != member.user.id {
            return Err(PublishError::forbidden(
                "Only the addon owner can remove collaborators.",
            ));
        }
        let before = addon.collaborators.len();
        addon.collaborators.retain(|c| c.discord_id != collab_id);
        let removed_active = addon.collaborators.len() != before;
        let addon_name = addon.name.clone();

        let addon_for_db = addon.clone();
        let mut cancelled_pending = false;
        let mut updated_reqs: Vec<CollaboratorRequestInfo> = Vec::new();
        for r in &mut st.collaborator_requests {
            if r.addon_id == addon_id && r.collaborator_id == collab_id && r.status == "pending" {
                r.status = "cancelled".into();
                updated_reqs.push(r.clone());
                cancelled_pending = true;
            }
        }
        let mut cleanup_paths: Vec<PathBuf> = Vec::new();
        let mut updated_subs: Vec<StoredSubmission> = Vec::new();
        // Cancel revoked collaborator's pending updates so they cannot be approved later.
        if removed_active {
            for s in &mut st.submissions {
                if s.addon_id == addon_id && s.is_update && s.submitter_id == collab_id && s.status == "pending" {
                    s.mark_terminal("cancelled");
                    s.review_note = "Cancelled: collaborator access was revoked by the addon owner.".into();
                    updated_subs.push(s.clone());
                    self.collect_staged_cleanup_paths(s, &mut cleanup_paths);
                }
            }
        }
        if !removed_active && !cancelled_pending {
            return Err(PublishError::not_found(
                "No matching collaborator or pending request found on this addon.",
            ));
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        Self::record_processed_sig(&mut st, sig_key);
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&addon_for_db)?;
            for r in &updated_reqs {
                tx.upsert_collab_request(r)?;
            }
            for s in &updated_subs {
                tx.upsert_submission(s)?;
            }
            record_replay_sig(tx, &sig_for_db, now_ts)
        })
        .await
        .map_err(PublishError::internal)?;
        remove_files_best_effort(cleanup_paths).await;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "collab_removed",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id),
            target_id: Some(collab_id.clone()),
            outcome: "removed",
            detail: String::new(),
        })
        .await;

        Ok(CollaboratorActionResponse {
            status: "removed".into(),
            request_id: None,
            message: format!("Removed collaborator {collab_id} from {addon_name}."),
        })
    }

    pub async fn review_collaborator(
        &self,
        member: &VerifiedMember,
        req: ReviewDecisionRequest,
    ) -> Result<ReviewDecisionResponse, PublishError> {
        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can review collaborator requests.",
            ));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let idx = st
            .collaborator_requests
            .iter()
            .position(|r| r.request_id == req.id && r.status == "pending")
            .ok_or_else(|| PublishError::not_found("Pending collaborator request not found."))?;
        let cr = st.collaborator_requests[idx].clone();
        let note = sanitize_multiline(&req.note, 500);

        if !req.approve {
            st.collaborator_requests[idx].status = "rejected".into();
            st.collaborator_requests[idx].review_note = note.clone();
            let cr_for_db = st.collaborator_requests[idx].clone();
            self.commit_tx(st, move |tx| tx.upsert_collab_request(&cr_for_db))
                .await
                .map_err(PublishError::internal)?;
            self.append_audit_log(AuditEntry {
                timestamp: format_utc_timestamp_secs(now_unix_secs()),
                action: "review_collab_rejected",
                actor_id: member.user.id.clone(),
                actor_name: member.user.username.clone(),
                addon_id: Some(cr.addon_id.clone()),
                target_id: Some(cr.collaborator_id.clone()),
                outcome: "rejected",
                detail: note,
            })
            .await;
            return Ok(ReviewDecisionResponse {
                status: "rejected".into(),
                release: None,
                message: format!("Rejected collaborator {} for {}.", cr.collaborator_id, cr.addon_name),
            });
        }

        let owner_matches = st
            .addons
            .get(&cr.addon_id)
            .ok_or_else(|| PublishError::not_found(format!("Addon {:?} no longer exists.", cr.addon_id)))?
            .owner_id
            == cr.owner_id;
        if !owner_matches {
            st.collaborator_requests[idx].status = "cancelled".into();
            st.collaborator_requests[idx].review_note = "Cancelled: addon ownership changed before review.".into();
            let cr_for_db = st.collaborator_requests[idx].clone();
            self.commit_tx(st, move |tx| tx.upsert_collab_request(&cr_for_db))
                .await
                .map_err(PublishError::internal)?;
            return Err(PublishError::conflict(
                "Addon ownership changed since this collaborator request was submitted; request cancelled.",
            ));
        }

        let addon = st.addons.get_mut(&cr.addon_id).expect("checked above");
        if !addon.collaborators.iter().any(|c| c.discord_id == cr.collaborator_id) {
            if addon.collaborators.len() >= MAX_COLLABORATORS_PER_ADDON {
                return Err(PublishError::conflict(format!(
                    "Addon {:?} already has the maximum of {MAX_COLLABORATORS_PER_ADDON} collaborators.",
                    cr.addon_id
                )));
            }
            let username = if !cr.collaborator_name.is_empty() {
                cr.collaborator_name.clone()
            } else {
                st.keys
                    .get(&cr.collaborator_id)
                    .map(|k| k.username.clone())
                    .unwrap_or_default()
            };
            addon.collaborators.push(CollaboratorInfo {
                discord_id: cr.collaborator_id.clone(),
                username,
                approved_at: format_utc_timestamp_secs(now_unix_secs()),
            });
        }
        let addon_for_db = addon.clone();
        st.collaborator_requests[idx].status = "approved".into();
        st.collaborator_requests[idx].review_note = note.clone();
        let cr_for_db = st.collaborator_requests[idx].clone();
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&addon_for_db)?;
            tx.upsert_collab_request(&cr_for_db)
        })
        .await
        .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "review_collab_approved",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(cr.addon_id.clone()),
            target_id: Some(cr.collaborator_id.clone()),
            outcome: "approved",
            detail: note,
        })
        .await;

        Ok(ReviewDecisionResponse {
            status: "approved".into(),
            release: None,
            message: format!("Approved collaborator {} on {}.", cr.collaborator_id, cr.addon_name),
        })
    }
}
