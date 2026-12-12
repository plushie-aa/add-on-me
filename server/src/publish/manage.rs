use super::*;

impl PublishService {
    /// Unpublishes (yanks) a live addon from the catalog. Allowed for the addon owner (signed) or a reviewer.
    pub(crate) async fn unpublish_addon(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: UnpublishAddonRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        self.check_user_rate_limit("manage", &member.user.id, 20, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let reason = sanitize_multiline(&req.reason, 500);

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let tracked = require_exact_tracked_addon(&st, &addon_id)?;
        let (addon_name, fallback_rel, sig_key) = match tracked {
            Some(addon) => {
                let sig_key = self.verify_owner_or_reviewer_manage_action(
                    &st,
                    member,
                    &addon,
                    &SignedAction {
                        action: "unpublish",
                        addon_id: &addon_id,
                        target: "",
                        timestamp: req.timestamp,
                        signature: &req.signature,
                    },
                )?;
                (addon.name, addon.release, sig_key)
            }
            None => {
                if !self.is_reviewer(member) {
                    return Err(PublishError::not_found(format!(
                        "Published addon {addon_id:?} not found."
                    )));
                }
                require_exact_disk_addon_async((*app_state.dir).clone(), &addon_id).await?;
                let kdl_path = app_state.dir.join(format!("{addon_id}.kdl"));
                let (name, rel) = match read_no_symlink(&kdl_path)
                    .ok()
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|t| addon_shared::config::parse_config(&t, &addon_id).ok())
                {
                    Some(cfg) => (cfg.name.unwrap_or_else(|| addon_id.clone()), cfg.release.unwrap_or(0)),
                    None => (addon_id.clone(), 0),
                };
                (name, rel, None)
            }
        };

        let _listing_guard = app_state.listing_build.lock().await;
        let dir = (*app_state.dir).clone();
        let history_dir = self.history_addon_dir(&addon_id);
        let unpublished_root = self.unpublished_quarantine_dir();
        let id_io = addon_id.clone();
        let ts_quarantine = now_unix_secs();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let _ = archive_live_release(&dir, &history_dir, &id_io, fallback_rel);
            // Move archived history out of `history/<id>` so a future owner of the same ID
            // cannot inherit or roll back into the previous owner's releases.
            if let Ok(meta) = std::fs::symlink_metadata(&history_dir) {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    let _ = std::fs::create_dir_all(&unpublished_root);
                    let dest = unpublished_root.join(format!("{id_io}-{ts_quarantine}"));
                    if std::fs::rename(&history_dir, &dest).is_err() {
                        let _ = std::fs::remove_dir_all(&history_dir);
                    }
                }
            }
            for suffix in ["zip", "kdl", "sig", "data.sig", "md"] {
                let p = dir.join(format!("{id_io}.{suffix}"));
                let _ = remove_no_symlink(&p);
            }
            for ext in ICON_EXTENSIONS {
                let p = dir.join(format!("{id_io}.{ext}"));
                let _ = remove_no_symlink(&p);
            }
            // Quarantine or safely remove `<catalog>/<id>/` (synced files, README, icon) without following symlinks.
            let files_subdir = dir.join(&id_io);
            if let Ok(meta) = std::fs::symlink_metadata(&files_subdir) {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    let _ = remove_dir_no_symlink(&files_subdir);
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)?;

        st.addons.remove(&addon_id);
        let mut cleanup_paths = Vec::new();
        let mut updated_subs = Vec::new();
        for s in &mut st.submissions {
            if s.addon_id.eq_ignore_ascii_case(&addon_id) && s.status == "pending" {
                s.mark_terminal("cancelled");
                s.review_note = "Cancelled: addon was unpublished.".into();
                updated_subs.push(s.clone());
                self.collect_staged_cleanup_paths(s, &mut cleanup_paths);
            }
        }
        let mut updated_reqs = Vec::new();
        for r in &mut st.collaborator_requests {
            if r.addon_id.eq_ignore_ascii_case(&addon_id) && r.status == "pending" {
                r.status = "cancelled".into();
                updated_reqs.push(r.clone());
            }
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        let addon_id_db = addon_id.clone();
        self.commit_tx(st, move |tx| {
            tx.delete_addon(&addon_id_db)?;
            for s in &updated_subs {
                tx.upsert_submission(s)?;
            }
            for r in &updated_reqs {
                tx.upsert_collab_request(r)?;
            }
            if let Some(ref sk) = sig_for_db {
                record_replay_sig(tx, sk, now_ts)?;
            }
            Ok(())
        })
        .await
        .map_err(PublishError::internal)?;
        let invalidated = vec![app_state.dir.join(format!("{addon_id}.zip"))];
        let sync_prefix = app_state.dir.join(&addon_id);
        app_state.invalidate_catalog_cache_with_prefix(&invalidated, Some(&sync_prefix));
        drop(_listing_guard);
        remove_files_best_effort(cleanup_paths).await;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "addon_unpublished",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: None,
            outcome: "unpublished",
            detail: reason,
        })
        .await;

        Ok(AddonManageResponse {
            status: "unpublished".into(),
            release: None,
            message: format!("Unpublished addon {addon_name} ({addon_id})."),
        })
    }

    /// Transfers addon ownership to another guild member (owner or reviewer), or lets a reviewer
    /// adopt an existing disk-only catalog addon into in-app publishing with an assigned owner.
    pub(crate) async fn transfer_owner(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: TransferOwnerRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        let auth = app_state.auth.as_deref();
        if !self.is_reviewer(member) {
            self.check_can_submit(member)?;
        }
        self.check_user_rate_limit("manage", &member.user.id, 20, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) || is_reserved_addon_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let new_owner_id = req.new_owner_id.trim().to_string();
        if !is_valid_discord_snowflake(&new_owner_id) {
            return Err(PublishError::bad_request(
                "New owner must be a valid 15–22 digit Discord user ID.",
            ));
        }

        // Pre-verify canonical addon existence, caller authorization, and author signature BEFORE
        // querying Discord Bot API so unauthenticated/unauthorized callers cannot exhaust bot quota.
        {
            let st_pre = self.state.read().await;
            match require_exact_tracked_addon(&st_pre, &addon_id)? {
                Some(addon_snapshot) => {
                    if addon_snapshot.owner_id == new_owner_id {
                        return Err(PublishError::bad_request("That user already owns this addon."));
                    }
                    self.verify_owner_or_reviewer_manage_action(
                        &st_pre,
                        member,
                        &addon_snapshot,
                        &SignedAction {
                            action: "transfer",
                            addon_id: &addon_id,
                            target: &new_owner_id,
                            timestamp: req.timestamp,
                            signature: &req.signature,
                        },
                    )?;
                }
                None => {
                    if !self.is_reviewer(member) {
                        return Err(PublishError::not_found(format!(
                            "Published addon {addon_id:?} not found."
                        )));
                    }
                    require_exact_disk_addon_async((*app_state.dir).clone(), &addon_id).await?;
                }
            }
        }

        let verified_name = if let Some(auth) = auth {
            match auth.lookup_guild_member_username(&new_owner_id).await {
                Ok(Some(name)) => Some(name),
                Ok(None) => {
                    return Err(PublishError::bad_request(
                        "Target Discord user is not a member of this server's Discord guild.",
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
        let new_owner_name = verified_name
            .filter(|n| !n.is_empty())
            .or_else(|| st.keys.get(&new_owner_id).map(|k| k.username.clone()))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| new_owner_id.clone());

        let tracked_snapshot = require_exact_tracked_addon(&st, &addon_id)?;
        let (addon_name, prev_owner, adopted, addon_for_db, sig_key) = match tracked_snapshot {
            Some(addon_snapshot) => {
                if addon_snapshot.owner_id == new_owner_id {
                    return Err(PublishError::bad_request("That user already owns this addon."));
                }
                let sig_key = self.verify_owner_or_reviewer_manage_action(
                    &st,
                    member,
                    &addon_snapshot,
                    &SignedAction {
                        action: "transfer",
                        addon_id: &addon_id,
                        target: &new_owner_id,
                        timestamp: req.timestamp,
                        signature: &req.signature,
                    },
                )?;
                let addon_mut = st.addons.get_mut(&addon_id).expect("checked above");
                let prev_owner = addon_mut.owner_id.clone();
                addon_mut.owner_id = new_owner_id.clone();
                addon_mut.owner_name = new_owner_name;
                addon_mut.collaborators.retain(|c| c.discord_id != new_owner_id);
                (addon_mut.name.clone(), prev_owner, false, addon_mut.clone(), sig_key)
            }
            None => {
                if !self.is_reviewer(member) {
                    return Err(PublishError::not_found(format!(
                        "Published addon {addon_id:?} not found."
                    )));
                }
                let dir = (*app_state.dir).clone();
                let id_io = addon_id.clone();
                let (cfg, detected_root) = tokio::task::spawn_blocking(move || -> Result<_, PublishError> {
                    require_exact_disk_addon(&dir, &id_io)?;
                    let zip_path = dir.join(format!("{id_io}.zip"));
                    let zip_exists = open_regular_no_symlink(&zip_path)
                        .map_err(PublishError::internal)?
                        .is_some();
                    if !zip_exists {
                        return Err(PublishError::not_found(format!("Catalog addon {id_io:?} not found.")));
                    }
                    let kdl_path = dir.join(format!("{id_io}.kdl"));
                    let kdl_text = match read_no_symlink(&kdl_path).map_err(PublishError::internal)? {
                        Some(b) if b.len() <= crate::MAX_KDL_BYTES as usize => String::from_utf8(b).unwrap_or_default(),
                        _ => String::new(),
                    };
                    let cfg = addon_shared::config::parse_config(&kdl_text, &id_io)
                        .map_err(|e| PublishError::not_found(format!("{e:#}")))?;
                    let root = if cfg.path.is_empty() {
                        let zip_bytes = read_no_symlink(&zip_path)
                            .map_err(PublishError::internal)?
                            .ok_or_else(|| PublishError::not_found(format!("Catalog addon {id_io:?} not found.")))?;
                        validate_publish_zip(&zip_bytes)
                            .map(|v| v.root_name)
                            .unwrap_or_else(|_| id_io.clone())
                    } else {
                        cfg.path.clone()
                    };
                    Ok((cfg, root))
                })
                .await
                .map_err(|e| PublishError::internal(e.into()))??;

                let release = cfg.release.filter(|&r| r > 0).ok_or_else(|| {
                    PublishError::bad_request(format!(
                        "Cannot adopt disk-only addon {addon_id:?}: its {addon_id}.kdl has no release number. Sign it with a release first."
                    ))
                })?;
                let record = PublishedAddonRecord {
                    id: addon_id.clone(),
                    name: cfg.name.unwrap_or_else(|| addon_id.clone()),
                    version: cfg.version.unwrap_or_else(|| "0.0.0".into()),
                    release,
                    path: detected_root,
                    description: cfg.description.unwrap_or_default(),
                    long_description: cfg.long_description.unwrap_or_default(),
                    release_notes: cfg.release_notes.unwrap_or_default(),
                    author: cfg.author.unwrap_or_else(|| new_owner_name.clone()),
                    repo: cfg.repo.unwrap_or_default(),
                    branch: cfg.branch.unwrap_or_default(),
                    tags: cfg.tags,
                    dependencies: cfg.dependencies,
                    keywords: cfg.keywords,
                    library: cfg.library,
                    kofi: cfg.kofi,
                    owner_id: new_owner_id.clone(),
                    owner_name: new_owner_name,
                    collaborators: Vec::new(),
                };
                let name = record.name.clone();
                st.addons.insert(addon_id.clone(), record.clone());
                (name, String::new(), true, record, None)
            }
        };
        let mut updated_reqs = Vec::new();
        for r in &mut st.collaborator_requests {
            if r.addon_id == addon_id && r.status == "pending" {
                r.status = "cancelled".into();
                r.review_note = "Cancelled: addon ownership was transferred.".into();
                updated_reqs.push(r.clone());
            }
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        let owner_label = addon_for_db.owner_name.clone();
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&addon_for_db)?;
            for r in &updated_reqs {
                tx.upsert_collab_request(r)?;
            }
            if let Some(ref sk) = sig_for_db {
                record_replay_sig(tx, sk, now_ts)?;
            }
            Ok(())
        })
        .await
        .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: if adopted { "addon_adopted" } else { "addon_transferred" },
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id),
            target_id: Some(new_owner_id.clone()),
            outcome: if adopted { "adopted" } else { "transferred" },
            detail: format!("from={prev_owner}"),
        })
        .await;

        Ok(AddonManageResponse {
            status: if adopted { "adopted" } else { "transferred" }.into(),
            release: None,
            message: if adopted {
                format!("Adopted {addon_name} into in-app publishing with owner {owner_label} ({new_owner_id}).")
            } else {
                format!("Transferred ownership of {addon_name} to {owner_label} ({new_owner_id}).")
            },
        })
    }

    /// Reviewer-only update of per-addon access gating (`require-auth`, `require-roles`) and
    /// operator `warning` in `<id>.kdl`. Works for both in-app published and disk-only catalog addons.
    pub(crate) async fn update_addon_policy(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: UpdateAddonPolicyRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can change addon access & policy settings.",
            ));
        }
        self.check_user_rate_limit("policy", &member.user.id, 30, Duration::from_secs(60))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) || is_reserved_addon_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let mut roles: Vec<String> = Vec::new();
        for raw in req.require_roles {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !is_valid_discord_snowflake(trimmed) {
                return Err(PublishError::bad_request(format!(
                    "Discord role ID {trimmed:?} must be a 15–22 digit numeric ID."
                )));
            }
            if !roles.iter().any(|r| r == trimmed) {
                roles.push(trimmed.to_string());
            }
        }
        if roles.len() > 32 {
            return Err(PublishError::bad_request(
                "At most 32 required Discord role IDs are allowed.",
            ));
        }
        let require_auth = req.require_auth || !roles.is_empty();
        let warning = sanitize_single_line(&req.warning, 500);

        let _guard = self.write_lock.lock().await;
        let _listing_guard = app_state.listing_build.lock().await;
        let dir = (*app_state.dir).clone();
        let id_io = addon_id.clone();
        let roles_io = roles.clone();
        let warning_io = warning.clone();
        let expected_vk = self.config.signing_key.verifying_key();
        let (warning_changed, snapshot) =
            tokio::task::spawn_blocking(move || -> Result<(bool, CatalogRollbackSnapshot), PublishError> {
                require_exact_disk_addon(&dir, &id_io)?;
                let kdl_path = dir.join(format!("{id_io}.kdl"));
                let sig_path = dir.join(format!("{id_io}.sig"));
                let existing_kdl = match read_no_symlink(&kdl_path).map_err(PublishError::internal)? {
                    Some(b) if b.len() <= crate::MAX_KDL_BYTES as usize => String::from_utf8(b)
                        .map_err(|_| PublishError::bad_request("Addon .kdl file is not valid UTF-8."))?,
                    Some(_) => {
                        return Err(PublishError::bad_request("Addon .kdl file exceeds maximum size."));
                    }
                    None => String::new(),
                };
                let prev_cfg = addon_shared::config::parse_config(&existing_kdl, &id_io)
                    .map_err(|e| PublishError::internal(e.context("parsing existing addon .kdl")))?;
                let prev_warning = prev_cfg.warning.unwrap_or_default();
                let warning_changed = prev_warning != warning_io;
                if warning_changed && sig_path.is_file() {
                    verify_publisher_key_matches(&dir, expected_vk)?;
                }

                let mut updated = addon_shared::config::remove_kdl_top_level_nodes(&existing_kdl, "require-auth");
                updated = addon_shared::config::remove_kdl_top_level_nodes(&updated, "require-roles");
                updated = addon_shared::config::remove_kdl_top_level_nodes(&updated, "warning");

                if require_auth {
                    updated = set_top_level_kdl_node(&updated, "require-auth", "require-auth #true");
                }
                if !roles_io.is_empty() {
                    let role_args = roles_io.iter().map(|r| kdl_quote(r)).collect::<Vec<_>>().join(" ");
                    updated = set_top_level_kdl_node(&updated, "require-roles", &format!("require-roles {role_args}"));
                }
                if !warning_io.is_empty() {
                    updated =
                        set_top_level_kdl_node(&updated, "warning", &format!("warning {}", kdl_quote(&warning_io)));
                }

                addon_shared::config::parse_config(&updated, &id_io)
                    .map_err(|e| PublishError::internal(e.context("validating updated addon .kdl")))?;
                let snapshot = CatalogRollbackSnapshot::capture(&[kdl_path.clone(), sig_path], dir.join(&id_io), &[])
                    .map_err(PublishError::internal)?;
                crate::signing::write_replacing(&kdl_path, updated.as_bytes()).map_err(PublishError::internal)?;
                Ok((warning_changed, snapshot))
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))??;

        let dir_sign = (*app_state.dir).clone();
        let invalidated = vec![
            dir_sign.join(format!("{addon_id}.kdl")),
            dir_sign.join(format!("{addon_id}.sig")),
        ];
        if warning_changed && dir_sign.join(format!("{addon_id}.sig")).is_file() {
            let ids = vec![addon_id.clone()];
            if let Err(e) =
                sign_addons_with_options(&dir_sign, &self.config.signing_key, &ids, &SignOptions::default()).await
            {
                let _ = tokio::task::spawn_blocking(move || snapshot.restore()).await;
                app_state.invalidate_catalog_cache(&invalidated);
                return Err(PublishError::internal(
                    e.context("re-signing addon after updating warning"),
                ));
            }
        }
        app_state.invalidate_catalog_cache(&invalidated);
        drop(_listing_guard);

        let access_desc = if !roles.is_empty() {
            format!("{} role(s)", roles.len())
        } else if require_auth {
            "Discord sign-in required".into()
        } else {
            "Public".into()
        };
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "addon_policy_updated",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: None,
            outcome: "ok",
            detail: format!(
                "require_auth={require_auth} roles={} warning_set={}",
                roles.len(),
                !warning.is_empty()
            ),
        })
        .await;

        Ok(AddonManageResponse {
            status: "policy_updated".into(),
            release: None,
            message: format!("Updated access & policy for {addon_id} ({access_desc})."),
        })
    }

    /// Lists archived prior releases available for rollback.
    pub async fn addon_history(
        &self,
        member: &VerifiedMember,
        addon_id: &str,
    ) -> Result<AddonHistoryResponse, PublishError> {
        self.check_user_rate_limit("status", &member.user.id, 60, Duration::from_secs(60))?;
        let id = addon_id.trim();
        if !is_valid_id(id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let current_release = {
            let st = self.state.read().await;
            match st.addons.get(id) {
                Some(addon) => {
                    let allowed = self.is_reviewer(member)
                        || addon.owner_id == member.user.id
                        || addon.collaborators.iter().any(|c| c.discord_id == member.user.id);
                    if !allowed {
                        return Err(PublishError::forbidden(
                            "Only the addon owner, a collaborator, or a reviewer can view release history.",
                        ));
                    }
                    addon.release
                }
                None if self.is_reviewer(member) => 0,
                None => {
                    return Err(PublishError::not_found(format!("Published addon {id:?} not found.")));
                }
            }
        };
        let hist_dir = self.history_addon_dir(id);
        let id_owned = id.to_string();
        let entries = tokio::task::spawn_blocking(move || read_history_entries(&hist_dir, &id_owned))
            .await
            .map_err(|e| PublishError::internal(e.into()))?
            .map_err(PublishError::internal)?;

        Ok(AddonHistoryResponse {
            addon_id: id.to_string(),
            current_release,
            history: entries,
        })
    }

    /// Rolls back a published addon to an archived release by re-publishing it at `release = current + 1`.
    pub(crate) async fn rollback_addon(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: RollbackAddonRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        self.check_user_rate_limit("manage", &member.user.id, 20, Duration::from_secs(600))?;
        if !self.is_reviewer(member) {
            self.check_can_submit(member)?;
        }
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        if req.target_release == 0 {
            return Err(PublishError::bad_request("Target release must be >= 1."));
        }
        let reason = sanitize_multiline(&req.reason, 500);

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let Some(addon) = require_exact_tracked_addon(&st, &addon_id)? else {
            return Err(PublishError::not_found(format!(
                "Published addon {addon_id:?} not found."
            )));
        };
        if req.target_release >= addon.release {
            return Err(PublishError::bad_request(format!(
                "Target release {} must be older than current release {}.",
                req.target_release, addon.release
            )));
        }
        let target_str = req.target_release.to_string();
        let sig_key = self.verify_owner_or_reviewer_manage_action(
            &st,
            member,
            &addon,
            &SignedAction {
                action: "rollback",
                addon_id: &addon_id,
                target: &target_str,
                timestamp: req.timestamp,
                signature: &req.signature,
            },
        )?;

        let hist_dir = self.history_addon_dir(&addon_id);
        let target_rel = req.target_release;
        let id_io = addon_id.clone();
        let (archived_zip, archived_cfg) = tokio::task::spawn_blocking(move || -> Result<_, PublishError> {
            let zip_path = hist_dir.join(format!("r{target_rel}.zip"));
            let kdl_path = hist_dir.join(format!("r{target_rel}.kdl"));
            let zip_bytes = read_no_symlink(&zip_path)
                .map_err(PublishError::internal)?
                .ok_or_else(|| {
                    PublishError::not_found(format!("Archived release {target_rel} not found for addon {id_io:?}."))
                })?;
            let kdl_cfg = match read_no_symlink(&kdl_path).map_err(PublishError::internal)? {
                Some(b) => {
                    let text = std::str::from_utf8(&b)
                        .map_err(|_| PublishError::internal(anyhow::anyhow!("archived KDL is not UTF-8")))?;
                    Some(addon_shared::config::parse_config(text, &id_io).map_err(PublishError::internal)?)
                }
                None => None,
            };
            Ok((Arc::new(zip_bytes), kdl_cfg))
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))??;

        let mut rolled = addon.clone();
        if let Some(cfg) = archived_cfg {
            if !cfg.path.is_empty() && cfg.path != addon.path {
                return Err(PublishError::bad_request(format!(
                    "Archived release folder ({:?}) does not match current addon folder ({:?}).",
                    cfg.path, addon.path
                )));
            }
            if let Some(n) = cfg.name {
                rolled.name = n;
            }
            if let Some(v) = cfg.version {
                rolled.version = v;
            }
            rolled.description = cfg.description.unwrap_or_default();
            rolled.long_description = cfg.long_description.unwrap_or_default();
            rolled.author = cfg.author.unwrap_or(rolled.author);
            rolled.repo = cfg.repo.unwrap_or_default();
            rolled.branch = cfg.branch.unwrap_or_default();
            rolled.tags = cfg.tags;
            rolled.dependencies = cfg.dependencies;
            rolled.keywords = cfg.keywords;
            rolled.library = cfg.library;
            rolled.kofi = cfg.kofi;
        }
        rolled.release_notes = if reason.is_empty() {
            format!("Rolled back to release {target_rel}.")
        } else {
            format!("Rolled back to release {target_rel}: {reason}")
        };

        let next_release = self
            .publish_into_catalog(app_state, &mut rolled, archived_zip, None, Vec::new())
            .await?;

        let rolled_for_db = rolled.clone();
        st.addons.insert(addon_id.clone(), rolled.clone());
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&rolled_for_db)?;
            if let Some(ref sk) = sig_for_db {
                record_replay_sig(tx, sk, now_ts)?;
            }
            Ok(())
        })
        .await
        .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "addon_rolled_back",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: Some(target_str),
            outcome: "rolled_back",
            detail: format!("new_release={next_release} reason={reason}"),
        })
        .await;

        Ok(AddonManageResponse {
            status: "rolled_back".into(),
            release: Some(next_release),
            message: format!(
                "Rolled back {} to release {target_rel} (published as release {next_release}).",
                rolled.name
            ),
        })
    }
}
