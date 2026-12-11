use super::*;

impl PublishService {
    /// Validates and queues a signed upload, or publishes updates directly unless `review_updates` is set.
    #[cfg(test)]
    pub(crate) async fn submit(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: PublishSubmitRequest,
    ) -> Result<PublishSubmitResponse, PublishError> {
        let permit = self.acquire_submit_precheck(member).await?;
        self.submit_with_permit(app_state, member, req, permit).await
    }

    pub(crate) async fn submit_with_permit(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        mut req: PublishSubmitRequest,
        _submit_permit: UploadPermit,
    ) -> Result<PublishSubmitResponse, PublishError> {
        let id = req.id.trim().to_string();
        if !is_valid_id(&id) || is_reserved_addon_id(&id) {
            return Err(PublishError::bad_request(
                "Addon ID must be 1–64 safe characters (letters, digits, hyphens, underscores) and not a reserved name.",
            ));
        }
        let path = clean_rel_path(req.path.trim())
            .filter(|p| !p.is_empty() && !p.contains('/') && path_segment_problem(p).is_none())
            .ok_or_else(|| PublishError::bad_request("Addon folder (path) must be a single safe folder name."))?;
        let name = sanitize_single_line(&req.name, 120);
        if name.is_empty() {
            return Err(PublishError::bad_request("Addon name must be 1–120 characters."));
        }
        let version = sanitize_single_line(&req.version, 64);
        if version.is_empty() {
            return Err(PublishError::bad_request("Addon version must be 1–64 characters."));
        }
        let repo = req.repo.trim().trim_matches('/').to_string();
        if !repo.is_empty() && !is_valid_repo(&repo) {
            return Err(PublishError::bad_request("Repository must be in 'owner/repo' format."));
        }
        let branch = req.branch.trim().to_string();
        if !branch.is_empty() && !is_valid_branch(&branch) {
            return Err(PublishError::bad_request("Invalid git branch name."));
        }
        let kofi = match req.kofi.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(handle) if is_valid_kofi(handle) => Some(handle.to_string()),
            Some(_) => {
                return Err(PublishError::bad_request(
                    "Ko-fi handle must be 1–64 letters, digits, hyphens, or underscores.",
                ));
            }
            None => None,
        };
        let tags = validate_tags(&req.tags)?;
        let keywords = clean_keywords(&req.keywords, 24, 64);
        let long_description = sanitize_multiline(&req.long_description, MAX_LONG_DESCRIPTION_BYTES);
        let dependencies: Vec<String> = clean_string_list(&req.dependencies, 32, 64)
            .into_iter()
            .filter(|d| is_valid_id(d))
            .collect();

        // Pre-verify author key, timestamp/replay, and update ownership BEFORE decoding or parsing zip/Lua.
        let pre_vk = {
            let st_read = self.state.read().await;
            let reg = st_read.keys.get(&member.user.id).ok_or_else(|| {
                PublishError::forbidden(
                    "No author signing key is linked to your Discord account on this server. Link a key first.",
                )
            })?;
            Self::check_timestamp_and_not_replayed(&st_read, &member.user.id, req.timestamp, &req.signature)?;
            if let Some(addon) = st_read.addons.get(&id) {
                let is_owner = addon.owner_id == member.user.id;
                let is_collab = addon.collaborators.iter().any(|c| c.discord_id == member.user.id);
                if !is_owner && !is_collab {
                    return Err(PublishError::forbidden(format!(
                        "You are not the owner or an approved collaborator on addon {id:?}."
                    )));
                }
                if addon.path != path {
                    return Err(PublishError::bad_request(format!(
                        "Updates cannot rename an addon's install folder (expected {:?}, got {:?}).",
                        addon.path, path
                    )));
                }
            }
            parse_public_key(&reg.public_key)
                .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?
        };

        let zip_b64 = std::mem::take(&mut req.zip_base64);
        let icon_b64 = req.icon_base64.take();
        let icon_ext_raw = req.icon_ext.take();
        let raw_sync_files = std::mem::take(&mut req.sync_files);
        if raw_sync_files.len() > MAX_SYNC_FILES_PER_ADDON {
            return Err(PublishError::bad_request(format!(
                "A submission can include at most {MAX_SYNC_FILES_PER_ADDON} synced files."
            )));
        }

        // Phase 1: Bounded base64 decode + SHA-256 hashing ONLY, then verify the author's Ed25519
        // signature BEFORE decompressing the zip or running the Lua AST parser.
        let path_for_sync = path.clone();
        let (raw_zip, zip_sha256, decoded_sync_files) =
            tokio::task::spawn_blocking(move || -> Result<_, PublishError> {
                let max_zip_b64_len = (MAX_PUBLISH_ZIP_BYTES / 3 + 2) * 4 + 64;
                if zip_b64.trim().len() > max_zip_b64_len {
                    return Err(PublishError::bad_request(format!(
                        "Addon zip must be between 1 byte and {} MiB.",
                        MAX_PUBLISH_ZIP_BYTES / (1024 * 1024)
                    )));
                }
                let raw_zip = B64
                    .decode(zip_b64.trim())
                    .map_err(|_| PublishError::bad_request("zip_base64 is not valid base64."))?;
                drop(zip_b64);
                if raw_zip.is_empty() || raw_zip.len() > MAX_PUBLISH_ZIP_BYTES {
                    return Err(PublishError::bad_request(format!(
                        "Addon zip must be between 1 byte and {} MiB.",
                        MAX_PUBLISH_ZIP_BYTES / (1024 * 1024)
                    )));
                }
                let zip_sha256 = hex::encode(Sha256::digest(&raw_zip));

                let mut decoded_sync: Vec<(String, bool, String, Vec<u8>)> = Vec::with_capacity(raw_sync_files.len());
                let max_sync_b64_len = (MAX_PUBLISH_SYNC_FILE_BYTES / 3 + 2) * 4 + 64;
                let required_prefix = format!("{path_for_sync}/");
                for sf in raw_sync_files {
                    let target = clean_rel_path(sf.target.trim())
                        .filter(|p| !p.is_empty())
                        .ok_or_else(|| PublishError::bad_request("Synced file target must be a safe relative path."))?;
                    for seg in target.split('/') {
                        if let Some(why) = path_segment_problem(seg) {
                            return Err(PublishError::bad_request(format!(
                                "Synced file path {target:?} contains a disallowed segment: {why}"
                            )));
                        }
                        if seg.eq_ignore_ascii_case(".git") || seg.eq_ignore_ascii_case("__macosx") {
                            return Err(PublishError::bad_request(format!(
                                "Synced file path {target:?} cannot use reserved directory {seg:?}."
                            )));
                        }
                    }
                    if !target.starts_with(&required_prefix) {
                        return Err(PublishError::bad_request(format!(
                            "Synced file target {target:?} must be inside addon folder {path_for_sync:?}."
                        )));
                    }
                    if is_disallowed_native_executable(&target) {
                        return Err(PublishError::bad_request(format!(
                            "Synced file {target:?} uses a disallowed executable/script extension."
                        )));
                    }
                    if sf.live && !is_safe_live_data_path(&target) {
                        return Err(PublishError::bad_request(format!(
                            "Live synced file {target:?} must use an allowed data extension."
                        )));
                    }
                    let t_low = target.to_ascii_lowercase();
                    let t_prefix = format!("{t_low}/");
                    if decoded_sync.iter().any(|(existing_target, _, _, _)| {
                        let ol = existing_target.to_ascii_lowercase();
                        ol == t_low || ol.starts_with(&t_prefix) || t_low.starts_with(&format!("{ol}/"))
                    }) {
                        return Err(PublishError::bad_request(format!(
                            "Synced file target {target:?} duplicates or overlaps another synced file."
                        )));
                    }
                    if sf.content_base64.trim().len() > max_sync_b64_len {
                        return Err(PublishError::bad_request(format!(
                            "Synced file {target:?} exceeds the {} MiB limit.",
                            MAX_PUBLISH_SYNC_FILE_BYTES / (1024 * 1024)
                        )));
                    }
                    let bytes = B64.decode(sf.content_base64.trim()).map_err(|_| {
                        PublishError::bad_request(format!("Synced file {target:?} content_base64 is not valid base64."))
                    })?;
                    if bytes.len() > MAX_PUBLISH_SYNC_FILE_BYTES {
                        return Err(PublishError::bad_request(format!(
                            "Synced file {target:?} exceeds the {} MiB limit.",
                            MAX_PUBLISH_SYNC_FILE_BYTES / (1024 * 1024)
                        )));
                    }
                    let sha256 = hex::encode(Sha256::digest(&bytes));
                    decoded_sync.push((target, sf.live, sha256, bytes));
                }
                Ok((Arc::new(raw_zip), zip_sha256, decoded_sync))
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))??;

        let pre_sync_digests: Vec<SubmitSyncDigestEntry<'_>> = decoded_sync_files
            .iter()
            .map(|(target, live, sha256, _)| SubmitSyncDigestEntry {
                target: target.as_str(),
                live: *live,
                sha256: sha256.as_str(),
            })
            .collect();
        verify_submit_with_sync(
            &SubmitVerifyInput {
                discord_user_id: &member.user.id,
                addon_id: &id,
                version: &version,
                path: &path,
                zip_sha256: &zip_sha256,
                timestamp: req.timestamp,
            },
            &pre_sync_digests,
            &req.signature,
            &pre_vk,
        )
        .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;

        // Phase 2: Signature verified — now run zip decompression, icon validation, and Lua/sync checks.
        let zip_bytes = Arc::clone(&raw_zip);
        let (icon_data, validated, decoded_sync_files) =
            tokio::task::spawn_blocking(move || -> Result<_, PublishError> {
                let icon_data = match (icon_b64.as_deref(), icon_ext_raw.as_deref()) {
                    (Some(b64), Some(ext)) if !b64.trim().is_empty() => {
                        let ext_low = ext.trim().trim_start_matches('.').to_ascii_lowercase();
                        if !ICON_EXTENSIONS.contains(&ext_low.as_str()) {
                            return Err(PublishError::bad_request(
                                "Icon extension must be one of: png, webp, jpg, jpeg.",
                            ));
                        }
                        let bytes = B64
                            .decode(b64.trim())
                            .map_err(|_| PublishError::bad_request("icon_base64 is not valid base64."))?;
                        if bytes.is_empty() || bytes.len() > MAX_PUBLISH_ICON_BYTES {
                            return Err(PublishError::bad_request("Icon must be between 1 byte and 2 MiB."));
                        }
                        if !has_valid_image_magic(&ext_low, &bytes) {
                            return Err(PublishError::bad_request(format!(
                                "Uploaded icon bytes do not match a valid .{ext_low} image header."
                            )));
                        }
                        Some((ext_low, bytes))
                    }
                    _ => None,
                };
                let validated =
                    validate_publish_zip(&raw_zip).map_err(|e| PublishError::bad_request(format!("{e:#}")))?;

                let mut sync_entries_check: Vec<SyncConfigEntry> = Vec::with_capacity(decoded_sync_files.len());
                for (target, live, _, bytes) in &decoded_sync_files {
                    if *live {
                        addon_shared::validate_live_data_bytes(target, bytes).map_err(|why| {
                            PublishError::bad_request(format!("Live synced file {target:?} rejected: {why}"))
                        })?;
                    } else if main_lua::is_lua_rel_path(target) {
                        main_lua::validate_lua_syntax(bytes).map_err(|why| {
                            PublishError::bad_request(format!("Synced Lua file {target:?} failed validation: {why}"))
                        })?;
                    }
                    sync_entries_check.push(SyncConfigEntry {
                        path: target.clone(),
                        target: target.clone(),
                        live: *live,
                    });
                }
                if !sync_entries_check.is_empty() {
                    if let Some((zip_entry, sync_target)) =
                        zip_bytes_conflicts_with_sync(&raw_zip, &sync_entries_check).map_err(PublishError::internal)?
                    {
                        return Err(PublishError::bad_request(format!(
                            "Archive entry {zip_entry:?} conflicts with synced file {sync_target:?}; omit it from the zip."
                        )));
                    }
                }
                Ok((icon_data, validated, decoded_sync_files))
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))??;

        if validated.root_name != path {
            return Err(PublishError::bad_request(format!(
                "Zip top-level folder ({:?}) must match the addon folder path ({:?}).",
                validated.root_name, path
            )));
        }

        let mut author = sanitize_single_line(&req.author, MAX_AUTHOR_CHARS);
        let mut version_eff = version.clone();
        let mut description = sanitize_single_line(&req.description, MAX_DESCRIPTION_CHARS);
        addon_shared::apply_lua_fallbacks(&mut author, &mut version_eff, &mut description, &validated.main_lua);
        author = sanitize_single_line(&author, MAX_AUTHOR_CHARS);
        description = sanitize_single_line(&description, MAX_DESCRIPTION_CHARS);
        if author.is_empty() {
            author = member.user.username.clone();
        }
        let notes = sanitize_multiline(&req.notes, 1000);
        let lua_warnings: Vec<String> = validated
            .main_lua
            .warnings_for(req.library)
            .into_iter()
            .map(str::to_string)
            .collect();

        // Dry-run KDL generation so bad metadata always returns 400 immediately.
        let preview_record = PublishedAddonRecord {
            id: id.clone(),
            name: name.clone(),
            version: version_eff.clone(),
            release: 1,
            path: path.clone(),
            description: description.clone(),
            long_description: long_description.clone(),
            release_notes: notes.clone(),
            author: author.clone(),
            repo: repo.clone(),
            branch: branch.clone(),
            tags: tags.clone(),
            dependencies: dependencies.clone(),
            keywords: keywords.clone(),
            library: req.library,
            kofi: kofi.clone(),
            owner_id: member.user.id.clone(),
            owner_name: member.user.username.clone(),
            collaborators: Vec::new(),
        };
        let preview_kdl = build_addon_kdl(
            &preview_record,
            &BuildKdlOptions {
                existing: None,
                new_icon_uploaded: icon_data.is_some(),
                min_data_release: None,
                sync_override: None,
                data_key_override: None,
            },
        );
        addon_shared::config::parse_config(&preview_kdl, &id)
            .map_err(|e| PublishError::bad_request(format!("Invalid addon metadata: {e}")))?;

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;

        let reg = st.keys.get(&member.user.id).cloned().ok_or_else(|| {
            PublishError::forbidden(
                "No author signing key is linked to your Discord account on this server. Link a key first.",
            )
        })?;
        let vk = parse_public_key(&reg.public_key)
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
        let sync_digest_entries: Vec<SubmitSyncDigestEntry<'_>> = decoded_sync_files
            .iter()
            .map(|(target, live, sha256, _)| SubmitSyncDigestEntry {
                target: target.as_str(),
                live: *live,
                sha256: sha256.as_str(),
            })
            .collect();
        verify_submit_with_sync(
            &SubmitVerifyInput {
                discord_user_id: &member.user.id,
                addon_id: &id,
                version: &version,
                path: &path,
                zip_sha256: &zip_sha256,
                timestamp: req.timestamp,
            },
            &sync_digest_entries,
            &req.signature,
            &vk,
        )
        .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
        let sig_key = Self::check_timestamp_and_not_replayed(&st, &member.user.id, req.timestamp, &req.signature)?;

        // Lazily expire stale pending submissions before checking collisions and quotas.
        let (expired_subs, expired_paths) = self.expire_stale_pending_in_state(&mut st);
        if !expired_subs.is_empty() {
            let count = expired_subs.len();
            let subs_for_db = expired_subs.clone();
            self.commit_tx(st.clone(), move |tx| {
                for sub in &subs_for_db {
                    tx.upsert_submission(sub)?;
                }
                Ok(())
            })
            .await
            .map_err(PublishError::internal)?;
            self.expired_submissions_total
                .fetch_add(count as u64, Ordering::Relaxed);
            remove_files_best_effort(expired_paths).await;
        }

        let existing_addon = st.addons.get(&id).cloned();
        let is_update = existing_addon.is_some();

        if let Some(ref addon) = existing_addon {
            let is_owner = addon.owner_id == member.user.id;
            let is_collab = addon.collaborators.iter().any(|c| c.discord_id == member.user.id);
            if !is_owner && !is_collab {
                return Err(PublishError::forbidden(format!(
                    "You are not the owner or an approved collaborator on addon {id:?}."
                )));
            }
            if addon.path != path {
                return Err(PublishError::bad_request(format!(
                    "Updates cannot rename an addon's install folder (expected {:?}, got {:?}).",
                    addon.path, path
                )));
            }
        } else {
            if self.quotas.max_total_addons > 0 {
                let pending_new_total = st
                    .submissions
                    .iter()
                    .filter(|s| {
                        s.status == "pending"
                            && !s.is_update
                            && !(s.submitter_id == member.user.id && s.addon_id.eq_ignore_ascii_case(&id))
                    })
                    .count();
                if st.addons.len().saturating_add(pending_new_total) >= self.quotas.max_total_addons {
                    return Err(PublishError::too_many_requests(format!(
                        "Server addon quota reached ({} published/pending addons).",
                        self.quotas.max_total_addons
                    )));
                }
            }
            if self.quotas.max_addons_per_user > 0 {
                let owned_count = st.addons.values().filter(|a| a.owner_id == member.user.id).count();
                let pending_new_user = st
                    .submissions
                    .iter()
                    .filter(|s| {
                        s.status == "pending"
                            && !s.is_update
                            && s.submitter_id == member.user.id
                            && !s.addon_id.eq_ignore_ascii_case(&id)
                    })
                    .count();
                if owned_count.saturating_add(pending_new_user) >= self.quotas.max_addons_per_user {
                    return Err(PublishError::too_many_requests(format!(
                        "You have reached the per-account limit of {} published/pending addons.",
                        self.quotas.max_addons_per_user
                    )));
                }
            }
            if st.addons.keys().any(|k| k.eq_ignore_ascii_case(&id)) {
                return Err(PublishError::conflict(format!(
                    "Addon ID {id:?} is already taken on this server."
                )));
            }
            if st.addons.values().any(|a| a.path.eq_ignore_ascii_case(&path)) {
                return Err(PublishError::conflict(format!(
                    "In-game folder name {path:?} is already used by another published addon."
                )));
            }
            if st.submissions.iter().any(|s| {
                s.status == "pending"
                    && s.submitter_id != member.user.id
                    && (s.addon_id.eq_ignore_ascii_case(&id) || s.path.eq_ignore_ascii_case(&path))
            }) {
                return Err(PublishError::conflict(format!(
                    "Addon ID {id:?} or folder {path:?} already has a pending submission from another author."
                )));
            }
            let dir_check = (*app_state.dir).clone();
            let id_check = id.clone();
            let path_check = path.clone();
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

        // Validate sync-file merge compatibility, zip conflicts, and live data-key policy BEFORE
        // staging files or superseding any existing pending submission.
        if is_update || !decoded_sync_files.is_empty() {
            let dir_check = (*app_state.dir).clone();
            let id_check = id.clone();
            let incoming_sync_meta: Vec<(String, bool)> = decoded_sync_files
                .iter()
                .map(|(t, live, _, _)| (t.clone(), *live))
                .collect();
            let zip_check = Arc::clone(&zip_bytes);
            let expected_data_vk = self.config.effective_data_signing_key().verifying_key();
            tokio::task::spawn_blocking(move || -> Result<(), PublishError> {
                let kdl_check = dir_check.join(format!("{id_check}.kdl"));
                let existing_cfg = match read_no_symlink(&kdl_check).map_err(PublishError::internal)? {
                    Some(bytes) if bytes.len() <= crate::MAX_KDL_BYTES as usize => {
                        let text = std::str::from_utf8(&bytes).map_err(|e| {
                            PublishError::internal(anyhow::anyhow!("{} is not valid UTF-8: {e}", kdl_check.display()))
                        })?;
                        Some(
                            addon_shared::config::parse_config(text, &id_check)
                                .map_err(PublishError::internal)?,
                        )
                    }
                    Some(_) => {
                        return Err(PublishError::internal(anyhow::anyhow!(
                            "{} exceeds maximum KDL size",
                            kdl_check.display()
                        )));
                    }
                    None => None,
                };
                let existing_sync = existing_cfg
                    .as_ref()
                    .map(|c| c.sync.as_slice())
                    .unwrap_or(&[]);
                let plan = plan_sync_merge(existing_sync, &incoming_sync_meta)?;
                let any_live_after = plan.merged_sync.iter().any(|e| e.live);
                let has_existing_data_sig = read_no_symlink(&dir_check.join(format!("{id_check}.data.sig")))
                    .map_err(PublishError::internal)?
                    .is_some();
                let need_data_key_check =
                    plan.touched_live || (!incoming_sync_meta.is_empty() && any_live_after && !has_existing_data_sig);
                if need_data_key_check {
                    if let Some(ref cfg) = existing_cfg {
                        verify_live_data_key_compatible(&dir_check, cfg, expected_data_vk)?;
                    } else {
                        let dummy_cfg = Config::default();
                        verify_live_data_key_compatible(&dir_check, &dummy_cfg, expected_data_vk)?;
                    }
                }
                if !plan.merged_sync.is_empty() {
                    if let Some((zip_entry, sync_target)) =
                        zip_bytes_conflicts_with_sync(&zip_check, &plan.merged_sync).map_err(PublishError::internal)?
                    {
                        return Err(PublishError::conflict(format!(
                            "Archive entry {zip_entry:?} conflicts with synced file {sync_target:?}; remove the synced file or omit it from the zip."
                        )));
                    }
                }
                Ok(())
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))??;
        }

        // Enforce per-user and global storage quotas before writing anything to disk.
        let sync_incoming_bytes: u64 = decoded_sync_files.iter().map(|(_, _, _, b)| b.len() as u64).sum();
        let incoming_bytes =
            zip_bytes.len() as u64 + icon_data.as_ref().map_or(0, |(_, b)| b.len() as u64) + sync_incoming_bytes;
        if self.quotas.max_user_storage_bytes > 0 || self.quotas.max_total_storage_bytes > 0 {
            let quota_owner_id = existing_addon
                .as_ref()
                .map_or(member.user.id.as_str(), |a| a.owner_id.as_str());
            let owned_ids: Vec<String> = st
                .addons
                .values()
                .filter(|a| a.owner_id == quota_owner_id && a.id != id)
                .map(|a| a.id.clone())
                .collect();
            let user_pending_bytes: u64 = st
                .submissions
                .iter()
                .filter(|s| {
                    if s.status != "pending" || s.addon_id.eq_ignore_ascii_case(&id) {
                        return false;
                    }
                    let sub_owner = st
                        .addons
                        .get(&s.addon_id)
                        .map_or(s.submitter_id.as_str(), |a| a.owner_id.as_str());
                    sub_owner == quota_owner_id
                })
                .map(|s| {
                    s.zip_size
                        .saturating_add(s.sync_files.iter().map(|f| f.size).sum::<u64>())
                })
                .sum();
            let catalog_dir = (*app_state.dir).clone();
            let state_dir = self.config.state_dir.clone();
            let staged_dir = self.config.state_dir.join("staged");
            let history_dir = self.config.state_dir.join("history");
            let current_id_for_quota = is_update.then(|| id.clone());
            let replacing_sync_targets: Vec<String> = decoded_sync_files.iter().map(|(t, _, _, _)| t.clone()).collect();
            let (user_live_bytes, total_bytes) = tokio::task::spawn_blocking(move || {
                let mut user_live = 0u64;
                for aid in &owned_ids {
                    if let Ok(m) = std::fs::symlink_metadata(catalog_dir.join(format!("{aid}.zip"))) {
                        user_live = user_live.saturating_add(m.len());
                    }
                    user_live = user_live.saturating_add(dir_total_bytes(&catalog_dir.join(aid), None));
                }
                if let Some(ref cur_id) = current_id_for_quota {
                    let sync_root = catalog_dir.join(cur_id);
                    let mut retained_sync = dir_total_bytes(&sync_root, None);
                    for target in &replacing_sync_targets {
                        if let Ok(m) = std::fs::symlink_metadata(sync_root.join(target)) {
                            if !m.file_type().is_symlink() && m.is_file() {
                                retained_sync = retained_sync.saturating_sub(m.len());
                            }
                        }
                    }
                    user_live = user_live.saturating_add(retained_sync);
                }
                let total = dir_total_bytes(&catalog_dir, Some(&state_dir))
                    .saturating_add(dir_total_bytes(&staged_dir, None))
                    .saturating_add(dir_total_bytes(&history_dir, None));
                (user_live, total)
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))?;

            let user_projected = user_live_bytes
                .saturating_add(user_pending_bytes)
                .saturating_add(incoming_bytes);
            if self.quotas.max_user_storage_bytes > 0 && user_projected > self.quotas.max_user_storage_bytes {
                return Err(PublishError::too_many_requests(format!(
                    "Upload would exceed your per-account storage quota of {} MiB.",
                    self.quotas.max_user_storage_bytes / (1024 * 1024)
                )));
            }
            let total_projected = total_bytes.saturating_add(incoming_bytes);
            if self.quotas.max_total_storage_bytes > 0 && total_projected > self.quotas.max_total_storage_bytes {
                return Err(PublishError::too_many_requests(format!(
                    "Upload would exceed the server's storage quota of {} MiB.",
                    self.quotas.max_total_storage_bytes / (1024 * 1024)
                )));
            }
        }

        if is_update && !self.config.review_updates && !reg.force_review_next {
            let addon = existing_addon.expect("checked above");
            let mut updated = PublishedAddonRecord {
                id: id.clone(),
                name: name.clone(),
                version: version_eff.clone(),
                release: addon.release,
                path: addon.path,
                description,
                long_description,
                release_notes: notes,
                author,
                repo,
                branch,
                tags,
                dependencies,
                keywords,
                library: req.library,
                kofi,
                owner_id: addon.owner_id,
                owner_name: addon.owner_name,
                collaborators: addon.collaborators,
            };
            let sync_for_publish: Vec<(String, bool, Vec<u8>)> = decoded_sync_files
                .into_iter()
                .map(|(t, live, _, b)| (t, live, b))
                .collect();
            let sync_count = sync_for_publish.len();
            let next_release = self
                .publish_into_catalog(
                    app_state,
                    &mut updated,
                    Arc::clone(&zip_bytes),
                    icon_data,
                    sync_for_publish,
                )
                .await?;
            let updated_for_db = updated.clone();
            st.addons.insert(id.clone(), updated);
            let now_ts = now_unix_secs();
            let sig_for_db = sig_key.clone();
            Self::record_processed_sig(&mut st, sig_key);
            self.commit_tx(st, move |tx| {
                tx.upsert_addon(&updated_for_db)?;
                record_replay_sig(tx, &sig_for_db, now_ts)
            })
            .await
            .map_err(PublishError::internal)?;
            self.append_audit_log(AuditEntry {
                timestamp: format_utc_timestamp_secs(now_unix_secs()),
                action: "submit_published",
                actor_id: member.user.id.clone(),
                actor_name: member.user.username.clone(),
                addon_id: Some(id),
                target_id: None,
                outcome: "published",
                detail: format!("version={version_eff} release={next_release}"),
            })
            .await;
            return Ok(PublishSubmitResponse {
                status: "published".into(),
                submission_id: None,
                release: Some(next_release),
                message: if sync_count > 0 {
                    format!("Published {name} {version_eff} (release {next_release}) with {sync_count} synced file(s).")
                } else {
                    format!("Published {name} {version_eff} (release {next_release}).")
                },
            });
        }

        // Exclude the submitter's own pending submission for this addon since it will be superseded.
        let total_pending = st
            .submissions
            .iter()
            .filter(|s| {
                s.status == "pending" && !(s.addon_id.eq_ignore_ascii_case(&id) && s.submitter_id == member.user.id)
            })
            .count();
        if total_pending >= MAX_PENDING_SUBMISSIONS_TOTAL {
            return Err(PublishError::too_many_requests(
                "The server's review queue is currently full; please try again later.",
            ));
        }
        let user_pending = st
            .submissions
            .iter()
            .filter(|s| {
                s.status == "pending" && s.submitter_id == member.user.id && !s.addon_id.eq_ignore_ascii_case(&id)
            })
            .count();
        if user_pending >= MAX_PENDING_SUBMISSIONS_PER_USER {
            return Err(PublishError::too_many_requests(format!(
                "You already have {MAX_PENDING_SUBMISSIONS_PER_USER} pending submissions waiting for review."
            )));
        }

        let submission_id = random_hex(12).map_err(PublishError::internal)?;
        let staged_zip = self.staged_zip_path(&submission_id);
        let zip_len = zip_bytes.len() as u64;
        let zip_write = Arc::clone(&zip_bytes);
        let staged_icon_info = icon_data
            .as_ref()
            .map(|(ext, _)| (ext.clone(), self.staged_icon_path(&submission_id, ext)));
        let icon_ext = staged_icon_info.as_ref().map(|(ext, _)| ext.clone());
        let icon_write = icon_data.map(|(_, b)| b);
        let staged_sync_dir = self.staged_sync_dir(&submission_id);
        let mut staged_sync_meta: Vec<StagedSyncFile> = Vec::with_capacity(decoded_sync_files.len());
        let mut sync_writes: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(decoded_sync_files.len());
        for (idx, (target, live, sha256, bytes)) in decoded_sync_files.into_iter().enumerate() {
            let staged_name = format!("{idx}.bin");
            let size = bytes.len() as u64;
            sync_writes.push((staged_sync_dir.join(&staged_name), bytes));
            staged_sync_meta.push(StagedSyncFile {
                target,
                live,
                size,
                sha256,
                staged_name,
            });
        }
        let sync_count_queued = staged_sync_meta.len();
        let mut new_staged_cleanup: Vec<PathBuf> = vec![staged_zip.clone()];
        if let Some((_, ref icon_path)) = staged_icon_info {
            new_staged_cleanup.push(icon_path.clone());
        }
        if !staged_sync_meta.is_empty() {
            new_staged_cleanup.push(staged_sync_dir.clone());
        }
        let stage_res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            write_atomic_file(&staged_zip, &zip_write, true)?;
            if let (Some((_, icon_path)), Some(bytes)) = (staged_icon_info, icon_write) {
                write_atomic_file(&icon_path, &bytes, true)?;
            }
            for (dest, bytes) in sync_writes {
                write_atomic_file(&dest, &bytes, true)?;
            }
            Ok(())
        })
        .await;
        match stage_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                remove_files_best_effort(new_staged_cleanup).await;
                return Err(PublishError::internal(e));
            }
            Err(e) => {
                remove_files_best_effort(new_staged_cleanup).await;
                return Err(PublishError::internal(e.into()));
            }
        }

        let mut superseded_paths: Vec<PathBuf> = Vec::new();
        let mut superseded_subs: Vec<StoredSubmission> = Vec::new();
        for prev in &mut st.submissions {
            if prev.addon_id.eq_ignore_ascii_case(&id)
                && prev.submitter_id == member.user.id
                && prev.status == "pending"
            {
                prev.mark_terminal("superseded");
                superseded_subs.push(prev.clone());
                self.collect_staged_cleanup_paths(prev, &mut superseded_paths);
            }
        }

        let new_sub = StoredSubmission {
            submission_id: submission_id.clone(),
            addon_id: id.clone(),
            name: name.clone(),
            version: version_eff.clone(),
            path,
            description,
            long_description,
            author,
            repo,
            branch,
            tags,
            dependencies,
            keywords,
            library: req.library,
            kofi,
            notes,
            submitter_id: member.user.id.clone(),
            submitter_name: member.user.username.clone(),
            submitter_key: reg.public_key.clone(),
            is_update,
            status: "pending".into(),
            zip_size: zip_len,
            zip_sha256,
            icon_ext,
            lua_warnings,
            sync_files: staged_sync_meta,
            created_at: format_utc_timestamp_secs(now_unix_secs()),
            review_note: String::new(),
        };
        st.submissions.push(new_sub.clone());
        let dropped_ids: Vec<String> =
            prune_history(&mut st.submissions, MAX_SUBMISSIONS_HISTORY, |s| s.status != "pending")
                .into_iter()
                .map(|s| s.submission_id)
                .collect();
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        Self::record_processed_sig(&mut st, sig_key);
        // Always persist state BEFORE removing superseded staged files so a crash never leaves dangling refs.
        if let Err(e) = self
            .commit_tx(st, move |tx| {
                for prev in &superseded_subs {
                    tx.upsert_submission(prev)?;
                }
                tx.upsert_submission(&new_sub)?;
                for old_id in &dropped_ids {
                    tx.delete_submission(old_id)?;
                }
                record_replay_sig(tx, &sig_for_db, now_ts)
            })
            .await
        {
            remove_files_best_effort(new_staged_cleanup).await;
            return Err(PublishError::internal(e));
        }
        remove_files_best_effort(superseded_paths).await;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "submit_queued",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(id),
            target_id: Some(submission_id.clone()),
            outcome: "pending_review",
            detail: format!("version={version_eff} is_update={is_update}"),
        })
        .await;

        Ok(PublishSubmitResponse {
            status: "pending_review".into(),
            submission_id: Some(submission_id),
            release: None,
            message: if sync_count_queued > 0 {
                format!("Submitted {name} {version_eff} with {sync_count_queued} synced file(s) for moderator review.")
            } else {
                format!("Submitted {name} {version_eff} for moderator review.")
            },
        })
    }
}
