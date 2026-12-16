use super::*;

type VerifiedStagedArtifacts = (Arc<Vec<u8>>, Option<(String, Vec<u8>)>, Vec<(String, bool, Vec<u8>)>);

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
        let st = self.snapshot_state().await;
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
            return self.reject_submission(member, st, idx, sub, note, cleanup_paths).await;
        }
        self.approve_submission(app_state, member, st, idx, sub, note, cleanup_paths)
            .await
    }

    async fn reject_submission(
        &self,
        member: &VerifiedMember,
        mut st: PersistedState,
        idx: usize,
        sub: StoredSubmission,
        note: String,
        cleanup_paths: Vec<PathBuf>,
    ) -> Result<ReviewDecisionResponse, PublishError> {
        st.submissions[idx].mark_terminal("rejected");
        st.submissions[idx].review_note = note.clone();
        let sub_for_db = st.submissions[idx].clone();
        self.commit_tx(st, move |tx| tx.upsert_submission(&sub_for_db))
            .await
            .map_err(PublishError::internal)?;
        remove_files_best_effort(cleanup_paths).await;
        self.audit(
            "review_submission_rejected",
            member,
            Some(&sub.addon_id),
            Some(&sub.submission_id),
            "rejected",
            note,
        )
        .await;
        Ok(ReviewDecisionResponse {
            status: "rejected".into(),
            release: None,
            message: format!("Rejected submission {} ({}).", sub.name, sub.addon_id),
        })
    }

    async fn load_verified_staged_submission_artifacts(
        &self,
        sub: &StoredSubmission,
    ) -> Result<VerifiedStagedArtifacts, PublishError> {
        let zip_path = self.staged_zip_path(&sub.submission_id);
        let expected_sha = sub.zip_sha256.clone();
        let icon_req = sub
            .icon_ext
            .as_ref()
            .map(|ext| (ext.clone(), self.staged_icon_path(&sub.submission_id, ext)));
        let sync_dir = self.staged_sync_dir(&sub.submission_id);
        let sync_reqs = sub.sync_files.clone();
        let sub_id_for_err = sub.submission_id.clone();
        run_blocking_io(move || {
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
    }

    async fn validate_submission_approval(
        &self,
        app_state: &AppState,
        st: &PersistedState,
        sub: &StoredSubmission,
        existing: Option<&PublishedAddonRecord>,
    ) -> Result<(), PublishError> {
        if sub.is_update {
            let Some(addon) = existing else {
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
            return Ok(());
        }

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
        if let Some(reason) =
            run_blocking_io(move || catalog_has_id_or_path_collision(&dir_check, &id_check, &path_check)).await?
        {
            return Err(PublishError::conflict(reason));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn approve_submission(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        mut st: PersistedState,
        idx: usize,
        sub: StoredSubmission,
        note: String,
        cleanup_paths: Vec<PathBuf>,
    ) -> Result<ReviewDecisionResponse, PublishError> {
        let (zip_bytes, icon_data, staged_sync_files) = self.load_verified_staged_submission_artifacts(&sub).await?;

        let existing = st.addons.get(&sub.addon_id).cloned();
        self.validate_submission_approval(app_state, &st, &sub, existing.as_ref())
            .await?;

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
        let mut meta = sub.meta.clone();
        if meta.release_notes.is_empty() {
            meta.release_notes = sub.notes.clone();
        }
        let mut record = PublishedAddonRecord {
            id: sub.addon_id.clone(),
            name: sub.name.clone(),
            version: sub.version.clone(),
            release: base_release,
            path: effective_path,
            meta,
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
        self.audit(
            "review_submission_approved",
            member,
            Some(&sub.addon_id),
            Some(&sub.submission_id),
            "approved",
            format!("version={} release={next_release} note={note}", sub.version),
        )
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
        let (files, diff_summary) = run_blocking_io(move || {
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
        .await?;

        self.audit(
            "submission_inspected",
            member,
            Some(&sub.addon_id),
            Some(&sub.submission_id),
            "ok",
            format!("files={}", files.len()),
        )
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
        let (file, len) =
            run_blocking_io(move || open_verified_staged_zip(&zip_path, &expected_sha, Some(expected_size))).await?;

        self.audit(
            "submission_downloaded",
            member,
            Some(&sub.addon_id),
            Some(&sub.submission_id),
            "ok",
            format!("bytes={len}"),
        )
        .await;

        let filename = format!("{}-{}.zip", sub.addon_id, sub.submission_id);
        Ok((filename, tokio::fs::File::from_std(file), len))
    }
}
