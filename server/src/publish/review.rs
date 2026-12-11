use super::*;

impl PublishService {
    pub(crate) async fn review_submission(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: ReviewDecisionRequest,
    ) -> Result<ReviewDecisionResponse, PublishError> {
        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can review submissions.",
            ));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let idx = st
            .submissions
            .iter()
            .position(|s| s.submission_id == req.id && s.status == "pending")
            .ok_or_else(|| PublishError::not_found("Pending submission not found."))?;
        let sub = st.submissions[idx].clone();
        let note = sanitize_multiline(&req.note, 500);

        let mut cleanup_paths = Vec::new();
        self.collect_staged_cleanup_paths(&sub, &mut cleanup_paths);

        if !req.approve {
            st.submissions[idx].mark_terminal("rejected");
            st.submissions[idx].review_note = note.clone();
            let sub_for_db = st.submissions[idx].clone();
            self.commit_tx(st, move |tx| tx.upsert_submission(&sub_for_db))
                .await
                .map_err(PublishError::internal)?;
            remove_files_best_effort(cleanup_paths).await;
            self.append_audit_log(AuditEntry {
                timestamp: format_utc_timestamp_secs(now_unix_secs()),
                action: "review_submission_rejected",
                actor_id: member.user.id.clone(),
                actor_name: member.user.username.clone(),
                addon_id: Some(sub.addon_id.clone()),
                target_id: Some(sub.submission_id.clone()),
                outcome: "rejected",
                detail: note,
            })
            .await;
            return Ok(ReviewDecisionResponse {
                status: "rejected".into(),
                release: None,
                message: format!("Rejected submission {} ({}).", sub.name, sub.addon_id),
            });
        }

        let zip_path = self.staged_zip_path(&sub.submission_id);
        let expected_sha = sub.zip_sha256.clone();
        let icon_req = sub
            .icon_ext
            .as_ref()
            .map(|ext| (ext.clone(), self.staged_icon_path(&sub.submission_id, ext)));
        let sync_dir = self.staged_sync_dir(&sub.submission_id);
        let sync_reqs = sub.sync_files.clone();
        let sub_id_for_err = sub.submission_id.clone();
        let (zip_bytes, icon_data, staged_sync_files) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let zip_bytes = read_no_symlink(&zip_path)?
                .ok_or_else(|| anyhow::anyhow!("staged zip {} missing", zip_path.display()))?;
            let actual_sha256 = hex::encode(Sha256::digest(&zip_bytes));
            if !actual_sha256.eq_ignore_ascii_case(&expected_sha) {
                bail!("staged zip hash mismatch for submission {sub_id_for_err}");
            }
            let icon_data = match icon_req {
                Some((ext, icon_path)) => {
                    let bytes = read_no_symlink_bounded(&icon_path, MAX_PUBLISH_ICON_BYTES as u64)?
                        .ok_or_else(|| anyhow::anyhow!("staged icon {} missing", icon_path.display()))?;
                    if bytes.is_empty() || !has_valid_image_magic(&ext, &bytes) {
                        bail!("staged icon {} failed image magic verification", icon_path.display());
                    }
                    Some((ext, bytes))
                }
                None => None,
            };
            let mut staged_sync = Vec::with_capacity(sync_reqs.len());
            for sf in sync_reqs {
                let sf_path = sync_dir.join(&sf.staged_name);
                let bytes = read_no_symlink(&sf_path)?
                    .ok_or_else(|| anyhow::anyhow!("staged sync file {} missing", sf_path.display()))?;
                let actual_sf_sha = hex::encode(Sha256::digest(&bytes));
                if !actual_sf_sha.eq_ignore_ascii_case(&sf.sha256) {
                    bail!("staged sync file hash mismatch for {:?}", sf.target);
                }
                staged_sync.push((sf.target, sf.live, bytes));
            }
            Ok((Arc::new(zip_bytes), icon_data, staged_sync))
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)?;

        let existing = st.addons.get(&sub.addon_id).cloned();
        if sub.is_update {
            let Some(ref addon) = existing else {
                return Err(PublishError::conflict(format!(
                    "Addon {:?} no longer exists to update.",
                    sub.addon_id
                )));
            };
            let still_authorized = addon.owner_id == sub.submitter_id
                || addon.collaborators.iter().any(|c| c.discord_id == sub.submitter_id);
            if !still_authorized {
                return Err(PublishError::forbidden(format!(
                    "Submitter {} is no longer the owner or an approved collaborator on {:?}.",
                    sub.submitter_name, sub.addon_id
                )));
            }
        } else {
            if is_reserved_addon_id(&sub.addon_id) {
                return Err(PublishError::bad_request("Addon ID is reserved."));
            }
            if self.quotas.max_total_addons > 0 && st.addons.len() >= self.quotas.max_total_addons {
                return Err(PublishError::too_many_requests(format!(
                    "Server addon quota reached ({} published addons).",
                    self.quotas.max_total_addons
                )));
            }
            if self.quotas.max_addons_per_user > 0 {
                let owned_count = st.addons.values().filter(|a| a.owner_id == sub.submitter_id).count();
                if owned_count >= self.quotas.max_addons_per_user {
                    return Err(PublishError::too_many_requests(format!(
                        "Submitter has reached the per-account limit of {} published addons.",
                        self.quotas.max_addons_per_user
                    )));
                }
            }
            if existing.is_some() || st.addons.keys().any(|k| k.eq_ignore_ascii_case(&sub.addon_id)) {
                return Err(PublishError::conflict(format!(
                    "Addon ID {:?} already exists in the catalog.",
                    sub.addon_id
                )));
            }
            if st.addons.values().any(|a| a.path.eq_ignore_ascii_case(&sub.path)) {
                return Err(PublishError::conflict(format!(
                    "In-game folder {:?} is already used by another published addon.",
                    sub.path
                )));
            }
            let dir_check = (*app_state.dir).clone();
            let id_check = sub.addon_id.clone();
            let path_check = sub.path.clone();
            let collision = tokio::task::spawn_blocking(move || {
                catalog_has_id_or_path_collision(&dir_check, &id_check, &path_check)
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))?
            .map_err(PublishError::internal)?;
            if let Some(reason) = collision {
                return Err(PublishError::conflict(reason));
            }
        }
        let base_release = existing.as_ref().map_or(0, |a| a.release);
        let (owner_id, owner_name, collaborators, effective_path) = match existing {
            Some(a) => (a.owner_id, a.owner_name, a.collaborators, a.path),
            None => (
                sub.submitter_id.clone(),
                sub.submitter_name.clone(),
                Vec::new(),
                sub.path.clone(),
            ),
        };
        let mut record = PublishedAddonRecord {
            id: sub.addon_id.clone(),
            name: sub.name.clone(),
            version: sub.version.clone(),
            release: base_release,
            path: effective_path,
            description: sub.description.clone(),
            long_description: sub.long_description.clone(),
            release_notes: sub.notes.clone(),
            author: sub.author.clone(),
            repo: sub.repo.clone(),
            branch: sub.branch.clone(),
            tags: sub.tags.clone(),
            dependencies: sub.dependencies.clone(),
            keywords: sub.keywords.clone(),
            library: sub.library,
            kofi: sub.kofi.clone(),
            owner_id,
            owner_name,
            collaborators,
        };

        let next_release = self
            .publish_into_catalog(app_state, &mut record, zip_bytes, icon_data, staged_sync_files)
            .await?;

        let record_for_db = record.clone();
        st.addons.insert(sub.addon_id.clone(), record);
        st.submissions[idx].mark_terminal("approved");
        st.submissions[idx].review_note = note.clone();
        let sub_for_db = st.submissions[idx].clone();
        // Clear recovery-mode forced review only if this submission was signed by the author's
        // current key (or a legacy pre-field submission), so pre-rotation submissions cannot clear recovery mode.
        let updated_key = if let Some(key_rec) = st.keys.get_mut(&sub.submitter_id) {
            if key_rec.force_review_next && (sub.submitter_key.is_empty() || key_rec.public_key == sub.submitter_key) {
                key_rec.force_review_next = false;
                Some((sub.submitter_id.clone(), key_rec.clone()))
            } else {
                None
            }
        } else {
            None
        };
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&record_for_db)?;
            tx.upsert_submission(&sub_for_db)?;
            if let Some((uid, key)) = &updated_key {
                tx.upsert_key(uid, key)?;
            }
            Ok(())
        })
        .await
        .map_err(PublishError::internal)?;
        remove_files_best_effort(cleanup_paths).await;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "review_submission_approved",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(sub.addon_id.clone()),
            target_id: Some(sub.submission_id.clone()),
            outcome: "approved",
            detail: format!("version={} release={next_release} note={note}", sub.version),
        })
        .await;

        Ok(ReviewDecisionResponse {
            status: "approved".into(),
            release: Some(next_release),
            message: format!(
                "Approved and published {} {} (release {next_release}).",
                sub.name, sub.version
            ),
        })
    }

    /// Reviewer-only inspection of a pending submission's staged zip contents, previews, and live diff.
    pub(crate) async fn inspect_submission_files(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        submission_id: &str,
    ) -> Result<SubmissionFilesResponse, PublishError> {
        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can inspect pending submissions.",
            ));
        }
        self.check_user_rate_limit("inspect", &member.user.id, 60, Duration::from_secs(60))?;
        let sub_id = submission_id.trim();
        if !is_safe_hex_id(sub_id) {
            return Err(PublishError::bad_request("Invalid submission ID."));
        }
        let (sub, existing_addon) = {
            let st = self.state.read().await;
            let sub = st
                .submissions
                .iter()
                .find(|s| s.submission_id == sub_id && s.status == "pending")
                .cloned()
                .ok_or_else(|| PublishError::not_found("Pending submission not found."))?;
            let existing = st.addons.get(&sub.addon_id).cloned();
            (sub, existing)
        };
        let _inspect_permit = self
            .inspect_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| PublishError::internal(anyhow::anyhow!("inspect semaphore closed: {e}")))?;
        let zip_path = self.staged_zip_path(&sub.submission_id);
        let expected_sha = sub.zip_sha256.clone();
        let is_update = sub.is_update || existing_addon.is_some();
        let live_zip_path = is_update.then(|| app_state.dir.join(format!("{}.zip", sub.addon_id)));
        let live_catalog_dir = is_update.then(|| ((*app_state.dir).clone(), sub.addon_id.clone()));
        let sync_dir = self.staged_sync_dir(&sub.submission_id);
        let sync_meta = sub.sync_files.clone();
        let (files, diff_summary) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let live_cat_ref = live_catalog_dir.as_ref().map(|(d, id)| (d.as_path(), id.as_str()));
            inspect_submission_files_with_diff(
                &zip_path,
                &expected_sha,
                live_zip_path.as_deref(),
                (!sync_meta.is_empty()).then_some(sync_dir.as_path()),
                &sync_meta,
                live_cat_ref,
            )
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)?;

        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "submission_inspected",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(sub.addon_id.clone()),
            target_id: Some(sub.submission_id.clone()),
            outcome: "ok",
            detail: format!("files={}", files.len()),
        })
        .await;

        Ok(SubmissionFilesResponse {
            submission_id: sub.submission_id,
            addon_id: sub.addon_id,
            zip_sha256: sub.zip_sha256,
            files,
            is_update,
            previous_version: existing_addon.as_ref().map(|a| a.version.clone()),
            previous_release: existing_addon.as_ref().map(|a| a.release),
            diff_summary,
        })
    }

    /// Reviewer-only streaming download of a pending submission's verified staged zip.
    pub async fn staged_submission_zip_file(
        &self,
        member: &VerifiedMember,
        submission_id: &str,
    ) -> Result<(String, tokio::fs::File, u64), PublishError> {
        use std::io::{Seek, SeekFrom};

        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can download pending submissions.",
            ));
        }
        self.check_user_rate_limit("inspect", &member.user.id, 60, Duration::from_secs(60))?;
        let sub_id = submission_id.trim();
        if !is_safe_hex_id(sub_id) {
            return Err(PublishError::bad_request("Invalid submission ID."));
        }
        let sub = {
            let st = self.state.read().await;
            st.submissions
                .iter()
                .find(|s| s.submission_id == sub_id && s.status == "pending")
                .cloned()
                .ok_or_else(|| PublishError::not_found("Pending submission not found."))?
        };
        let zip_path = self.staged_zip_path(&sub.submission_id);
        let expected_sha = sub.zip_sha256.clone();
        let expected_size = sub.zip_size;
        let (file, len) = tokio::task::spawn_blocking(move || -> anyhow::Result<(std::fs::File, u64)> {
            let (mut file, len) = open_regular_no_symlink(&zip_path)?
                .ok_or_else(|| anyhow::anyhow!("staged zip {} missing", zip_path.display()))?;
            if len != expected_size || len > MAX_PUBLISH_READ_BYTES {
                bail!("staged zip size mismatch or exceeds limit");
            }
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            let mut hashed: u64 = 0;
            loop {
                let n = file
                    .read(&mut buf)
                    .with_context(|| format!("hashing {}", zip_path.display()))?;
                if n == 0 {
                    break;
                }
                hashed = hashed.saturating_add(n as u64);
                if hashed > len {
                    bail!("staged zip size changed during hash verification");
                }
                hasher.update(&buf[..n]);
            }
            if hashed != len {
                bail!("staged zip size changed during hash verification");
            }
            let actual = hex::encode(hasher.finalize());
            if !actual.eq_ignore_ascii_case(&expected_sha) {
                bail!("staged zip hash mismatch");
            }
            file.seek(SeekFrom::Start(0))
                .with_context(|| format!("rewinding {}", zip_path.display()))?;
            Ok((file, len))
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)?;

        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "submission_downloaded",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(sub.addon_id.clone()),
            target_id: Some(sub.submission_id.clone()),
            outcome: "ok",
            detail: format!("bytes={len}"),
        })
        .await;

        let filename = format!("{}-{}.zip", sub.addon_id, sub.submission_id);
        Ok((filename, tokio::fs::File::from_std(file), len))
    }
}
