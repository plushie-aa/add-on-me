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
                tx.put_replay_sig(&sig_for_db, now_ts)?;
                tx.prune_replay_sigs(
                    now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                    MAX_REPLAY_ENTRIES,
                )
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
                tx.put_replay_sig(&sig_for_db, now_ts)?;
                tx.prune_replay_sigs(
                    now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                    MAX_REPLAY_ENTRIES,
                )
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
            tx.put_replay_sig(&sig_for_db, now_ts)?;
            tx.prune_replay_sigs(
                now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                MAX_REPLAY_ENTRIES,
            )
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
            tx.put_replay_sig(&sig_for_db, now_ts)?;
            tx.prune_replay_sigs(
                now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                MAX_REPLAY_ENTRIES,
            )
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
        let tracked_pair = find_tracked_addon_ci(&st, &addon_id);
        let tracked = match tracked_pair {
            Some((canon, addon)) => {
                if canon != addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                Some(addon)
            }
            None => None,
        };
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
                let dir_scan = (*app_state.dir).clone();
                let raw_scan = addon_id.clone();
                let disk_id = tokio::task::spawn_blocking(move || resolve_disk_addon_id(&dir_scan, &raw_scan))
                    .await
                    .map_err(|e| PublishError::internal(e.into()))?;
                let Some(canon) = disk_id else {
                    return Err(PublishError::not_found(format!(
                        "Catalog addon {addon_id:?} not found."
                    )));
                };
                if canon != addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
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
                tx.put_replay_sig(sk, now_ts)?;
                tx.prune_replay_sigs(
                    now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                    MAX_REPLAY_ENTRIES,
                )?;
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
            match find_tracked_addon_ci(&st_pre, &addon_id) {
                Some((canon, addon_snapshot)) => {
                    if canon != addon_id {
                        return Err(PublishError::bad_request(format!(
                            "Addon ID casing ({addon_id:?}) must match canonical ID ({canon:?})."
                        )));
                    }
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
                    let dir_scan = (*app_state.dir).clone();
                    let raw_scan = addon_id.clone();
                    let disk_id = tokio::task::spawn_blocking(move || resolve_disk_addon_id(&dir_scan, &raw_scan))
                        .await
                        .map_err(|e| PublishError::internal(e.into()))?;
                    let Some(canon) = disk_id else {
                        return Err(PublishError::not_found(format!(
                            "Catalog addon {addon_id:?} not found."
                        )));
                    };
                    if canon != addon_id {
                        return Err(PublishError::bad_request(format!(
                            "Addon ID casing ({addon_id:?}) must match canonical ID ({canon:?})."
                        )));
                    }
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

        let tracked_pair = find_tracked_addon_ci(&st, &addon_id);
        let tracked_snapshot = match tracked_pair {
            Some((canon, addon)) => {
                if canon != addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                Some(addon)
            }
            None => None,
        };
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
                    let Some(canon) = resolve_disk_addon_id(&dir, &id_io) else {
                        return Err(PublishError::not_found(format!("Catalog addon {id_io:?} not found.")));
                    };
                    if canon != id_io {
                        return Err(PublishError::bad_request(format!(
                            "Addon ID casing ({id_io:?}) must match canonical ID ({canon:?})."
                        )));
                    }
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
                tx.put_replay_sig(sk, now_ts)?;
                tx.prune_replay_sigs(
                    now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                    MAX_REPLAY_ENTRIES,
                )?;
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
                let Some(canon) = resolve_disk_addon_id(&dir, &id_io) else {
                    return Err(PublishError::not_found(format!("Catalog addon {id_io:?} not found.")));
                };
                if canon != id_io {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({id_io:?}) must match canonical ID ({canon:?})."
                    )));
                }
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
        let addon = match find_tracked_addon_ci(&st, &addon_id) {
            Some((canon, addon)) => {
                if canon != addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                addon
            }
            None => {
                return Err(PublishError::not_found(format!(
                    "Published addon {addon_id:?} not found."
                )));
            }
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
                tx.put_replay_sig(sk, now_ts)?;
                tx.prune_replay_sigs(
                    now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                    MAX_REPLAY_ENTRIES,
                )?;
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
