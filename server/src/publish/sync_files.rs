use super::*;

impl PublishService {
    /// Adds or updates a server-synced file for an existing catalog addon, updates `<id>.kdl`,
    /// and counter-signs `<id>.sig` / `<id>.data.sig`.
    pub(crate) async fn upsert_sync_file_with_permit(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: PublishSyncFileUpsertRequest,
        _permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<AddonManageResponse, PublishError> {
        let raw_addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&raw_addon_id) || is_reserved_addon_id(&raw_addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let target = clean_rel_path(req.target.trim())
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
        if is_disallowed_native_executable(&target) {
            return Err(PublishError::bad_request(format!(
                "Synced file {target:?} uses a disallowed executable/script extension."
            )));
        }
        if req.live && !is_safe_live_data_path(&target) {
            return Err(PublishError::bad_request(format!(
                "Live synced file {target:?} must use an allowed data extension (.json, .txt, .csv, .xml, .toml, .yaml, .ini, .cfg, .dat, .md, .png/.jpg/.webp, or a pure-data .lua table other than main.lua); disable Live for code files."
            )));
        }
        let max_b64_len = (MAX_PUBLISH_SYNC_FILE_BYTES / 3 + 2) * 4 + 64;
        if req.content_base64.trim().len() > max_b64_len {
            return Err(PublishError::bad_request(format!(
                "Synced file exceeds the {} MiB limit.",
                MAX_PUBLISH_SYNC_FILE_BYTES / (1024 * 1024)
            )));
        }

        let is_reviewer = self.is_reviewer(member);
        if !is_reviewer && self.config.review_updates {
            return Err(PublishError::forbidden(
                "This server requires moderator review for addon updates; ask a server reviewer to manage synced files.",
            ));
        }

        // Pre-authorize & check replay/key-recovery BEFORE decoding base64 or parsing Lua (prevents pre-auth DoS).
        let canonical_dir = (*app_state.dir).clone();
        let raw_id_pre = raw_addon_id.clone();
        {
            let st_read = self.state.read().await;
            let tracked = find_tracked_addon_ci(&st_read, &raw_id_pre);
            let authorized = match tracked.as_ref() {
                Some((_, addon)) => {
                    addon.owner_id == member.user.id
                        || addon.collaborators.iter().any(|c| c.discord_id == member.user.id)
                        || is_reviewer
                }
                None => is_reviewer,
            };
            if !authorized {
                return Err(PublishError::forbidden(
                    "Only the addon owner, an approved collaborator, or a server reviewer can manage synced files.",
                ));
            }
            if let Some((canon, _)) = tracked.as_ref() {
                if canon != &raw_id_pre {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_id_pre:?}) must match canonical ID ({canon:?})."
                    )));
                }
            }
            if !(is_reviewer && req.signature.trim().is_empty()) {
                let reg = st_read.keys.get(&member.user.id).ok_or_else(|| {
                    PublishError::forbidden("Link an author signing key before managing synced files.")
                })?;
                if !is_reviewer && reg.force_review_next {
                    return Err(PublishError::forbidden(
                        "Your author key was recently rotated and requires a moderator-approved submission before managing synced files.",
                    ));
                }
                Self::check_timestamp_and_not_replayed(&st_read, &member.user.id, req.timestamp, &req.signature)?;
            }
        }

        let b64_raw = req.content_base64;
        let is_live = req.live;
        let (content_bytes, content_sha256) = tokio::task::spawn_blocking(move || -> Result<_, PublishError> {
            let bytes = B64
                .decode(b64_raw.trim())
                .map_err(|_| PublishError::bad_request("content_base64 is not valid base64."))?;
            if bytes.len() > MAX_PUBLISH_SYNC_FILE_BYTES {
                return Err(PublishError::bad_request(format!(
                    "Synced file exceeds the {} MiB limit.",
                    MAX_PUBLISH_SYNC_FILE_BYTES / (1024 * 1024)
                )));
            }
            let sha = hex::encode(Sha256::digest(&bytes));
            Ok((bytes, sha))
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))??;

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;

        let tracked_pair = find_tracked_addon_ci(&st, &raw_addon_id);
        let addon_id = match tracked_pair.as_ref() {
            Some((canon, _)) => {
                if canon != &raw_addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                canon.clone()
            }
            None => {
                let dir_scan = canonical_dir.clone();
                let raw_scan = raw_addon_id.clone();
                let disk_id = tokio::task::spawn_blocking(move || resolve_disk_addon_id(&dir_scan, &raw_scan))
                    .await
                    .map_err(|e| PublishError::internal(e.into()))?;
                let Some(canon) = disk_id else {
                    return Err(PublishError::not_found(format!(
                        "Addon {raw_addon_id:?} was not found in the catalog."
                    )));
                };
                if canon != raw_addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                canon
            }
        };
        let tracked = tracked_pair.map(|(_, r)| r);

        let authorized = match tracked.as_ref() {
            Some(addon) => {
                addon.owner_id == member.user.id
                    || addon.collaborators.iter().any(|c| c.discord_id == member.user.id)
                    || is_reviewer
            }
            None => is_reviewer,
        };
        if !authorized {
            return Err(PublishError::forbidden(
                "Only the addon owner, an approved collaborator, or a server reviewer can manage synced files.",
            ));
        }

        let sig_key = if is_reviewer && req.signature.trim().is_empty() {
            None
        } else {
            let reg = st
                .keys
                .get(&member.user.id)
                .ok_or_else(|| PublishError::forbidden("Link an author signing key before managing synced files."))?;
            if !is_reviewer && reg.force_review_next {
                return Err(PublishError::forbidden(
                    "Your author key was recently rotated and requires a moderator-approved submission before managing synced files.",
                ));
            }
            let vk = parse_public_key(&reg.public_key)
                .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
            verify_sync_file_upsert(
                &SyncFileUpsertVerifyInput {
                    discord_user_id: &member.user.id,
                    addon_id: &addon_id,
                    target: &target,
                    live: is_live,
                    content_sha256: &content_sha256,
                    timestamp: req.timestamp,
                },
                &req.signature,
                &vk,
            )
            .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
            Some(Self::check_timestamp_and_not_replayed(
                &st,
                &member.user.id,
                req.timestamp,
                &req.signature,
            )?)
        };

        // Run heavier Lua / live-data parsing only after ownership and Ed25519 signature verification succeed.
        let target_for_validate = target.clone();
        let content_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, PublishError> {
            if is_live {
                addon_shared::validate_live_data_bytes(&target_for_validate, &content_bytes).map_err(|why| {
                    PublishError::bad_request(format!(
                        "Live synced file {target_for_validate:?} failed data validation: {why}"
                    ))
                })?;
            } else if main_lua::is_lua_rel_path(&target_for_validate) {
                main_lua::lint_lua_script(&content_bytes).map_err(|why| {
                    PublishError::bad_request(format!("Invalid Lua in synced file {target_for_validate:?}: {why}"))
                })?;
            }
            Ok(content_bytes)
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))??;

        // Enforce per-user and server-wide storage quotas.
        if !is_reviewer && (self.quotas.max_user_storage_bytes > 0 || self.quotas.max_total_storage_bytes > 0) {
            let quota_owner_id = tracked
                .as_ref()
                .map_or(member.user.id.as_str(), |a| a.owner_id.as_str());
            let owned_ids: Vec<String> = st
                .addons
                .values()
                .filter(|a| a.owner_id == quota_owner_id)
                .map(|a| a.id.clone())
                .collect();
            let user_pending_bytes: u64 = st
                .submissions
                .iter()
                .filter(|s| {
                    if s.status != "pending" {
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
            let replacing_path = catalog_dir.join(&addon_id).join(&target);
            let incoming_bytes = content_bytes.len() as u64;
            let (user_live_bytes, total_bytes, existing_bytes) = tokio::task::spawn_blocking(move || {
                let mut user_live = 0u64;
                for aid in &owned_ids {
                    if let Ok(m) = std::fs::symlink_metadata(catalog_dir.join(format!("{aid}.zip"))) {
                        user_live = user_live.saturating_add(m.len());
                    }
                    user_live = user_live.saturating_add(dir_total_bytes(&catalog_dir.join(aid), None));
                }
                let existing = std::fs::symlink_metadata(&replacing_path)
                    .ok()
                    .filter(|m| !m.file_type().is_symlink() && m.is_file())
                    .map_or(0, |m| m.len());
                let total = dir_total_bytes(&catalog_dir, Some(&state_dir))
                    .saturating_add(dir_total_bytes(&staged_dir, None))
                    .saturating_add(dir_total_bytes(&history_dir, None));
                (user_live, total, existing)
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))?;

            let net_increase = incoming_bytes.saturating_sub(existing_bytes);
            let user_projected = user_live_bytes
                .saturating_add(user_pending_bytes)
                .saturating_add(net_increase);
            if self.quotas.max_user_storage_bytes > 0 && user_projected > self.quotas.max_user_storage_bytes {
                return Err(PublishError::too_many_requests(format!(
                    "Synced file would exceed your per-account storage quota of {} MiB.",
                    self.quotas.max_user_storage_bytes / (1024 * 1024)
                )));
            }
            let total_projected = total_bytes.saturating_add(net_increase);
            if self.quotas.max_total_storage_bytes > 0 && total_projected > self.quotas.max_total_storage_bytes {
                return Err(PublishError::too_many_requests(format!(
                    "Synced file would exceed the server's storage quota of {} MiB.",
                    self.quotas.max_total_storage_bytes / (1024 * 1024)
                )));
            }
        }

        let _listing_guard = app_state.listing_build.lock().await;
        let dir = (*app_state.dir).clone();
        let expected_vk = self.config.signing_key.verifying_key();
        let expected_data_vk = self.config.effective_data_signing_key().verifying_key();
        let our_data_pub = format_public_key(&expected_data_vk);
        let tracked_release = tracked.as_ref().map_or(0, |a| a.release);

        let dir_io = dir.clone();
        let addon_id_io = addon_id.clone();
        let target_io = target.clone();
        let our_data_pub_io = our_data_pub.clone();
        let outcome = tokio::task::spawn_blocking(move || -> Result<SyncUpsertDiskOutcome, PublishError> {
            let zip_path = dir_io.join(format!("{addon_id_io}.zip"));
            let zip_meta = std::fs::symlink_metadata(&zip_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    PublishError::not_found(format!("Addon {addon_id_io:?} was not found in the catalog."))
                } else {
                    PublishError::internal(anyhow::Error::new(e).context("inspecting addon zip"))
                }
            })?;
            if zip_meta.file_type().is_symlink() || !zip_meta.is_file() {
                return Err(PublishError::not_found(format!(
                    "Addon {addon_id_io:?} was not found in the catalog."
                )));
            }

            verify_publisher_key_matches(&dir_io, expected_vk)?;

            let kdl_path = dir_io.join(format!("{addon_id_io}.kdl"));
            let existing_kdl = match read_no_symlink(&kdl_path).map_err(PublishError::internal)? {
                Some(bytes) if bytes.len() <= crate::MAX_KDL_BYTES as usize => String::from_utf8(bytes)
                    .map_err(|e| PublishError::internal(anyhow::anyhow!("invalid KDL UTF-8: {e}")))?,
                Some(_) => {
                    return Err(PublishError::internal(anyhow::anyhow!(
                        "{} exceeds maximum KDL size",
                        kdl_path.display()
                    )));
                }
                None => String::new(),
            };
            let cfg = addon_shared::config::parse_config(&existing_kdl, &addon_id_io)
                .map_err(|e| PublishError::internal(e.context("parsing addon KDL")))?;

            if !target_io.starts_with(&format!("{}/", cfg.path)) {
                return Err(PublishError::bad_request(format!(
                    "Synced file target {target_io:?} must be inside the addon folder {:?}/.",
                    cfg.path
                )));
            }
            if let Some(conflict) =
                zip_file_conflicts_with_path(&zip_path, &target_io).map_err(PublishError::internal)?
            {
                return Err(PublishError::bad_request(format!(
                    "Synced file {target_io:?} conflicts with entry {conflict:?} inside {addon_id_io}.zip."
                )));
            }

            let had_live_before = cfg.sync.iter().any(|e| e.live);
            let mut sync_entries = cfg.sync.clone();
            let mut old_path_to_prune: Option<String> = None;
            let mut existed = false;
            let mut existed_identical_entry = false;
            let match_idx = sync_entries
                .iter()
                .position(|e| e.target.eq_ignore_ascii_case(&target_io));

            // Check collisions against all OTHER entries (both target and source path, including prefix overlaps).
            for (idx, other) in sync_entries.iter().enumerate() {
                if Some(idx) == match_idx {
                    continue;
                }
                if paths_overlap_ci(&other.target, &target_io) {
                    return Err(PublishError::bad_request(format!(
                        "Synced file {target_io:?} overlaps existing synced file {:?}.",
                        other.target
                    )));
                }
                if paths_overlap_ci(&other.path, &target_io) {
                    return Err(PublishError::bad_request(format!(
                        "Synced file {target_io:?} collides with the server source path {:?} of synced file {:?}.",
                        other.path, other.target
                    )));
                }
            }

            if let Some(idx) = match_idx {
                existed = true;
                let existing = &mut sync_entries[idx];
                if existing.path == target_io && existing.target == target_io && existing.live == is_live {
                    existed_identical_entry = true;
                } else if existing.path != target_io {
                    old_path_to_prune = Some(existing.path.clone());
                }
                existing.path = target_io.clone();
                existing.target = target_io.clone();
                existing.live = is_live;
            } else {
                if sync_entries.len() >= MAX_SYNC_FILES_PER_ADDON {
                    return Err(PublishError::bad_request(format!(
                        "Addon already has the maximum of {MAX_SYNC_FILES_PER_ADDON} synced files."
                    )));
                }
                sync_entries.push(SyncConfigEntry {
                    path: target_io.clone(),
                    target: target_io.clone(),
                    live: is_live,
                });
            }

            let any_live = sync_entries.iter().any(|e| e.live);
            // Check compatibility whenever live files existed BEFORE or exist AFTER this edit,
            // so an external `data-key` / `data.pub` cannot be bypassed by flipping `live: true -> false`.
            if had_live_before || any_live {
                verify_live_data_key_compatible(&dir_io, &cfg, expected_data_vk)?;
            }

            let current_data_rel = read_current_data_sig_release(&dir_io, &addon_id_io);
            let min_data_rel_floor = cfg.min_data_release.unwrap_or(0).max(current_data_rel);

            let sync_root = dir_io.join(&addon_id_io);
            let mut snap_sync_rels = vec![target_io.clone()];
            if let Some(ref old_rel) = old_path_to_prune {
                snap_sync_rels.push(old_rel.clone());
            }
            let snapshot = CatalogRollbackSnapshot::capture(
                &[
                    kdl_path.clone(),
                    dir_io.join(format!("{addon_id_io}.sig")),
                    dir_io.join(format!("{addon_id_io}.data.sig")),
                ],
                sync_root.clone(),
                &snap_sync_rels,
            )
            .map_err(PublishError::internal)?;

            let mut mutated_paths = snapshot.all_paths();
            let write_res = (|| -> Result<Option<u64>, PublishError> {
                // Handle case-only rename safely on case-insensitive filesystems (NTFS/APFS) before writing:
                // never prune `old_rel` after writing when `old_rel` matches `target_io` case-insensitively!
                if let Some(ref old_rel) = old_path_to_prune {
                    if old_rel.eq_ignore_ascii_case(&target_io) {
                        let old_full = sync_root.join(old_rel);
                        let new_full = sync_root.join(&target_io);
                        if old_full != new_full {
                            let _ = std::fs::rename(&old_full, &new_full);
                        }
                        mutated_paths.push(old_full);
                    }
                }
                write_sync_file_no_symlink(&sync_root, &target_io, &content_bytes).map_err(PublishError::internal)?;
                mutated_paths.push(sync_root.join(&target_io));

                if let Some(ref old_rel) = old_path_to_prune {
                    let still_referenced = sync_entries.iter().any(|e| e.path.eq_ignore_ascii_case(old_rel));
                    if !old_rel.eq_ignore_ascii_case(&target_io) && !still_referenced {
                        let _ = remove_sync_file_and_prune_dirs(&sync_root, old_rel);
                        mutated_paths.push(sync_root.join(old_rel));
                    } else if old_rel.eq_ignore_ascii_case(&target_io) {
                        // On case-sensitive filesystems (Linux), a case-only directory rename leaves `old_rel`
                        // at a distinct inode after `write_sync_file_no_symlink` creates the new path.
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            let old_full = sync_root.join(old_rel);
                            let new_full = sync_root.join(&target_io);
                            if old_full != new_full {
                                if let (Ok(om), Ok(nm)) = (
                                    std::fs::symlink_metadata(&old_full),
                                    std::fs::symlink_metadata(&new_full),
                                ) {
                                    if (om.dev(), om.ino()) != (nm.dev(), nm.ino()) {
                                        let _ = remove_sync_file_and_prune_dirs(&sync_root, old_rel);
                                        mutated_paths.push(old_full);
                                    }
                                }
                            }
                        }
                    }
                }

                let needs_data_key_node = any_live && cfg.data_key.as_deref() != Some(our_data_pub_io.as_str());
                let needs_main_resign = !existed_identical_entry || !is_live || needs_data_key_node;
                let new_release = if needs_main_resign {
                    let disk_rel = cfg.release.unwrap_or(0);
                    let next_rel = disk_rel.max(tracked_release).saturating_add(1).max(1);
                    let mut updated = set_top_level_kdl_sync_block(&existing_kdl, &sync_entries);
                    updated = set_top_level_kdl_node(&updated, "release", &format!("release {next_rel}"));
                    if needs_data_key_node {
                        updated = set_top_level_kdl_node(
                            &updated,
                            "data-key",
                            &format!("data-key {}", kdl_quote(&our_data_pub_io)),
                        );
                    }
                    if min_data_rel_floor > 0 {
                        updated = set_top_level_kdl_node(
                            &updated,
                            "min-data-release",
                            &format!("min-data-release {min_data_rel_floor}"),
                        );
                    }
                    addon_shared::config::parse_config(&updated, &addon_id_io)
                        .map_err(|e| PublishError::internal(e.context("validating updated KDL")))?;
                    write_atomic_file(&kdl_path, updated.as_bytes(), false).map_err(PublishError::internal)?;
                    Some(next_rel)
                } else {
                    None
                };

                if !any_live {
                    let _ = remove_no_symlink(&dir_io.join(format!("{addon_id_io}.data.sig")));
                }
                Ok(new_release)
            })();
            let new_release = match write_res {
                Ok(r) => r,
                Err(e) => {
                    snapshot.restore();
                    return Err(e);
                }
            };

            Ok(SyncUpsertDiskOutcome {
                new_release,
                any_live,
                existed,
                mutated_paths,
                snapshot,
            })
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))??;

        let ids = vec![addon_id.clone()];
        let sign_res: Result<(), PublishError> = async {
            if outcome.any_live {
                sign_data_addons(&dir, self.config.effective_data_signing_key(), &ids, false, true)
                    .await
                    .map_err(|e| PublishError::internal(e.context("signing live synced files")))?;
            }
            if outcome.new_release.is_some() {
                if outcome.any_live {
                    let dir_kdl = dir.clone();
                    let id_kdl = addon_id.clone();
                    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                        let signed_data_rel = read_current_data_sig_release(&dir_kdl, &id_kdl);
                        if signed_data_rel > 0 {
                            let kdl_p = dir_kdl.join(format!("{id_kdl}.kdl"));
                            if let Some(bytes) = read_no_symlink(&kdl_p)? {
                                let text = String::from_utf8(bytes)?;
                                let updated = set_top_level_kdl_node(
                                    &text,
                                    "min-data-release",
                                    &format!("min-data-release {signed_data_rel}"),
                                );
                                addon_shared::config::parse_config(&updated, &id_kdl)?;
                                write_atomic_file(&kdl_p, updated.as_bytes(), false)?;
                            }
                        }
                        Ok(())
                    })
                    .await
                    .map_err(|e| PublishError::internal(e.into()))?
                    .map_err(PublishError::internal)?;
                }
                sign_addons_with_options(&dir, &self.config.signing_key, &ids, &SignOptions::default())
                    .await
                    .map_err(|e| PublishError::internal(e.context("signing addon synced files")))?;
            }
            Ok(())
        }
        .await;
        if let Err(err) = sign_res {
            let snapshot = outcome.snapshot;
            let _ = tokio::task::spawn_blocking(move || snapshot.restore()).await;
            app_state.invalidate_catalog_cache(&outcome.mutated_paths);
            return Err(err);
        }
        app_state.invalidate_catalog_cache(&outcome.mutated_paths);

        let mut updated_addon_for_db: Option<PublishedAddonRecord> = None;
        if let Some(next_rel) = outcome.new_release {
            if let Some(addon) = st.addons.get_mut(&addon_id) {
                addon.release = next_rel;
                updated_addon_for_db = Some(addon.clone());
            }
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        if updated_addon_for_db.is_some() || sig_for_db.is_some() {
            self.commit_tx(st, move |tx| {
                if let Some(ref addon) = updated_addon_for_db {
                    tx.upsert_addon(addon)?;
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
        }

        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "sync_file_upserted",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: Some(target.clone()),
            outcome: if is_live { "live_synced" } else { "synced" },
            detail: format!("sha256={content_sha256} release={:?}", outcome.new_release),
        })
        .await;

        let verb = if outcome.existed { "Updated" } else { "Added" };
        let kind = if is_live { "live synced file" } else { "synced file" };
        Ok(AddonManageResponse {
            status: "synced".into(),
            release: outcome.new_release,
            message: format!("{verb} {kind} {target} for {addon_id}."),
        })
    }

    /// Removes a server-synced file from an addon's `<id>.kdl` and catalog files directory,
    /// bumping the release and re-signing `<id>.sig` (and `<id>.data.sig` if needed).
    pub(crate) async fn remove_sync_file(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: PublishSyncFileRemoveRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        self.check_user_rate_limit("sync_file", &member.user.id, 30, Duration::from_secs(60))?;
        self.check_can_submit(member)?;
        let raw_addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&raw_addon_id) || is_reserved_addon_id(&raw_addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let target = clean_rel_path(req.target.trim())
            .filter(|p| !p.is_empty())
            .ok_or_else(|| PublishError::bad_request("Invalid synced file target."))?;

        let is_reviewer = self.is_reviewer(member);
        if !is_reviewer && self.config.review_updates {
            return Err(PublishError::forbidden(
                "This server requires moderator review for addon updates; ask a server reviewer to manage synced files.",
            ));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;

        let tracked_pair = find_tracked_addon_ci(&st, &raw_addon_id);
        let addon_id = match tracked_pair.as_ref() {
            Some((canon, _)) => {
                if canon != &raw_addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                canon.clone()
            }
            None => {
                let dir_scan = (*app_state.dir).clone();
                let raw_scan = raw_addon_id.clone();
                let disk_id = tokio::task::spawn_blocking(move || resolve_disk_addon_id(&dir_scan, &raw_scan))
                    .await
                    .map_err(|e| PublishError::internal(e.into()))?;
                let Some(canon) = disk_id else {
                    return Err(PublishError::not_found(format!(
                        "Addon {raw_addon_id:?} was not found in the catalog."
                    )));
                };
                if canon != raw_addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                canon
            }
        };
        let tracked = tracked_pair.map(|(_, r)| r);

        let authorized = match tracked.as_ref() {
            Some(addon) => {
                addon.owner_id == member.user.id
                    || addon.collaborators.iter().any(|c| c.discord_id == member.user.id)
                    || is_reviewer
            }
            None => is_reviewer,
        };
        if !authorized {
            return Err(PublishError::forbidden(
                "Only the addon owner, an approved collaborator, or a server reviewer can manage synced files.",
            ));
        }

        let sig_key = if is_reviewer && req.signature.trim().is_empty() {
            None
        } else {
            let reg = st
                .keys
                .get(&member.user.id)
                .ok_or_else(|| PublishError::forbidden("Link an author signing key before managing synced files."))?;
            if !is_reviewer && reg.force_review_next {
                return Err(PublishError::forbidden(
                    "Your author key was recently rotated and requires a moderator-approved submission before managing synced files.",
                ));
            }
            let vk = parse_public_key(&reg.public_key)
                .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
            verify_sync_file_remove(&member.user.id, &addon_id, &target, req.timestamp, &req.signature, &vk)
                .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
            Some(Self::check_timestamp_and_not_replayed(
                &st,
                &member.user.id,
                req.timestamp,
                &req.signature,
            )?)
        };

        let _listing_guard = app_state.listing_build.lock().await;
        let dir = (*app_state.dir).clone();
        let expected_vk = self.config.signing_key.verifying_key();
        let expected_data_vk = self.config.effective_data_signing_key().verifying_key();
        let our_data_pub = format_public_key(&expected_data_vk);
        let tracked_release = tracked.as_ref().map_or(0, |a| a.release);

        let dir_io = dir.clone();
        let addon_id_io = addon_id.clone();
        let target_io = target.clone();
        let our_data_pub_io = our_data_pub.clone();
        let (next_release, resign_live, mutated_paths, snapshot) = tokio::task::spawn_blocking(
            move || -> Result<(u64, bool, Vec<PathBuf>, CatalogRollbackSnapshot), PublishError> {
                let zip_path = dir_io.join(format!("{addon_id_io}.zip"));
                let zip_meta = std::fs::symlink_metadata(&zip_path).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        PublishError::not_found(format!("Addon {addon_id_io:?} was not found in the catalog."))
                    } else {
                        PublishError::internal(anyhow::Error::new(e).context("inspecting addon zip"))
                    }
                })?;
                if zip_meta.file_type().is_symlink() || !zip_meta.is_file() {
                    return Err(PublishError::not_found(format!(
                        "Addon {addon_id_io:?} was not found in the catalog."
                    )));
                }

                // Validate publisher.pub BEFORE mutating any files on disk.
                verify_publisher_key_matches(&dir_io, expected_vk)?;

                let kdl_path = dir_io.join(format!("{addon_id_io}.kdl"));
                let existing_kdl = match read_no_symlink(&kdl_path).map_err(PublishError::internal)? {
                    Some(bytes) if bytes.len() <= crate::MAX_KDL_BYTES as usize => String::from_utf8(bytes)
                        .map_err(|e| PublishError::internal(anyhow::anyhow!("invalid KDL UTF-8: {e}")))?,
                    _ => {
                        return Err(PublishError::not_found(format!(
                            "Synced file {target_io:?} was not found on {addon_id_io:?}."
                        )));
                    }
                };
                let cfg = addon_shared::config::parse_config(&existing_kdl, &addon_id_io)
                    .map_err(|e| PublishError::internal(e.context("parsing addon KDL")))?;

                let had_live_before = cfg.sync.iter().any(|e| e.live);
                let mut sync_entries = cfg.sync.clone();
                let Some(pos) = sync_entries
                    .iter()
                    .position(|e| e.target.eq_ignore_ascii_case(&target_io))
                else {
                    return Err(PublishError::not_found(format!(
                        "Synced file {target_io:?} was not found on {addon_id_io:?}."
                    )));
                };
                let removed = sync_entries.remove(pos);

                // Validate live data key compatibility BEFORE mutating any files on disk (including removing the final live file).
                let any_live = sync_entries.iter().any(|e| e.live);
                if had_live_before || any_live {
                    verify_live_data_key_compatible(&dir_io, &cfg, expected_data_vk)?;
                }

                let current_data_rel = read_current_data_sig_release(&dir_io, &addon_id_io);
                let min_data_rel_floor = cfg.min_data_release.unwrap_or(0).max(current_data_rel);

                let disk_rel = cfg.release.unwrap_or(0);
                let next_rel = disk_rel.max(tracked_release).saturating_add(1).max(1);
                let mut updated = set_top_level_kdl_sync_block(&existing_kdl, &sync_entries);
                updated = set_top_level_kdl_node(&updated, "release", &format!("release {next_rel}"));
                if any_live && cfg.data_key.as_deref() != Some(our_data_pub_io.as_str()) {
                    updated = set_top_level_kdl_node(
                        &updated,
                        "data-key",
                        &format!("data-key {}", kdl_quote(&our_data_pub_io)),
                    );
                }
                if min_data_rel_floor > 0 {
                    updated = set_top_level_kdl_node(
                        &updated,
                        "min-data-release",
                        &format!("min-data-release {min_data_rel_floor}"),
                    );
                }
                addon_shared::config::parse_config(&updated, &addon_id_io)
                    .map_err(|e| PublishError::internal(e.context("validating updated KDL")))?;

                let sync_root = dir_io.join(&addon_id_io);
                let still_referenced = sync_entries.iter().any(|e| e.path.eq_ignore_ascii_case(&removed.path));
                let snap_sync = if still_referenced {
                    Vec::new()
                } else {
                    vec![removed.path.clone()]
                };
                let snapshot = CatalogRollbackSnapshot::capture(
                    &[
                        kdl_path.clone(),
                        dir_io.join(format!("{addon_id_io}.sig")),
                        dir_io.join(format!("{addon_id_io}.data.sig")),
                    ],
                    sync_root.clone(),
                    &snap_sync,
                )
                .map_err(PublishError::internal)?;
                let mutated_paths = snapshot.all_paths();

                let write_res = (|| -> Result<(), PublishError> {
                    if !still_referenced {
                        let _ = remove_sync_file_and_prune_dirs(&sync_root, &removed.path);
                    }
                    write_atomic_file(&kdl_path, updated.as_bytes(), false).map_err(PublishError::internal)?;
                    if !any_live {
                        let _ = remove_no_symlink(&dir_io.join(format!("{addon_id_io}.data.sig")));
                    }
                    Ok(())
                })();
                if let Err(e) = write_res {
                    snapshot.restore();
                    return Err(e);
                }
                Ok((next_rel, any_live, mutated_paths, snapshot))
            },
        )
        .await
        .map_err(|e| PublishError::internal(e.into()))??;

        let ids = vec![addon_id.clone()];
        let sign_res: Result<(), PublishError> = async {
            if resign_live {
                sign_data_addons(&dir, self.config.effective_data_signing_key(), &ids, false, true)
                    .await
                    .map_err(|e| PublishError::internal(e.context("re-signing remaining live synced files")))?;
            }
            sign_addons_with_options(&dir, &self.config.signing_key, &ids, &SignOptions::default())
                .await
                .map_err(|e| PublishError::internal(e.context("re-signing addon after removing synced file")))?;
            Ok(())
        }
        .await;
        if let Err(err) = sign_res {
            let _ = tokio::task::spawn_blocking(move || snapshot.restore()).await;
            app_state.invalidate_catalog_cache(&mutated_paths);
            return Err(err);
        }
        app_state.invalidate_catalog_cache(&mutated_paths);

        let mut updated_addon_for_db: Option<PublishedAddonRecord> = None;
        if let Some(addon) = st.addons.get_mut(&addon_id) {
            addon.release = next_release;
            updated_addon_for_db = Some(addon.clone());
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        if updated_addon_for_db.is_some() || sig_for_db.is_some() {
            self.commit_tx(st, move |tx| {
                if let Some(ref addon) = updated_addon_for_db {
                    tx.upsert_addon(addon)?;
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
        }

        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "sync_file_removed",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: Some(target.clone()),
            outcome: "removed",
            detail: format!("release={next_release}"),
        })
        .await;

        Ok(AddonManageResponse {
            status: "removed".into(),
            release: Some(next_release),
            message: format!("Removed synced file {target} from {addon_id}."),
        })
    }
}

struct SyncUpsertDiskOutcome {
    new_release: Option<u64>,
    any_live: bool,
    existed: bool,
    mutated_paths: Vec<PathBuf>,
    snapshot: CatalogRollbackSnapshot,
}

pub(super) fn read_current_data_sig_release(catalog_dir: &Path, addon_id: &str) -> u64 {
    let sig_path = catalog_dir.join(format!("{addon_id}.data.sig"));
    let Ok(Some(bytes)) = read_no_symlink(&sig_path) else {
        return 0;
    };
    if bytes.len() > crate::MAX_SIG_BYTES as usize {
        return 0;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return 0;
    };
    addon_shared::config::parse_data_signature_file(text).map_or(0, |d| d.release)
}

pub(super) fn verify_live_data_key_compatible(
    catalog_dir: &Path,
    cfg: &Config,
    expected_vk: ed25519_dalek::VerifyingKey,
) -> Result<(), PublishError> {
    if let Some(ref pinned_dk) = cfg.data_key {
        if parse_public_key(pinned_dk) != Some(expected_vk) {
            return Err(PublishError::bad_request(
                "This addon pins an external data-key; update its live files with that key or remove data-key from its KDL.",
            ));
        }
        return Ok(());
    }
    // If no per-addon `data-key` is pinned, check server-wide `data.pub` so we never silently override an external live key.
    let data_pub_path = catalog_dir.join(crate::DATA_KEY_FILE);
    if let Some(bytes) = read_no_symlink(&data_pub_path).map_err(PublishError::internal)? {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if let Some(existing_dk) = parse_public_key(text) {
                if existing_dk != expected_vk {
                    return Err(PublishError::bad_request(
                        "This server uses a dedicated external data.pub key for live synced files; manage live files with `addon-server sign-data` or pin this addon's data-key.",
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(super) fn paths_overlap_ci(a: &str, b: &str) -> bool {
    let al = a.trim_end_matches('/').to_ascii_lowercase();
    let bl = b.trim_end_matches('/').to_ascii_lowercase();
    al == bl || al.starts_with(&format!("{bl}/")) || bl.starts_with(&format!("{al}/"))
}

pub(super) struct SyncMergePlan {
    pub(super) merged_sync: Vec<SyncConfigEntry>,
    pub(super) case_rename_removals: Vec<String>,
    pub(super) old_paths_to_prune: Vec<String>,
    pub(super) touched_live: bool,
}

/// Merges incoming `(target, live)` synced file entries into an addon's existing `sync` config,
/// enforcing target/source overlap checks, the per-addon limit, case-only renames, and safe pruning.
pub(super) fn plan_sync_merge(
    existing_sync: &[SyncConfigEntry],
    incoming: &[(String, bool)],
) -> Result<SyncMergePlan, PublishError> {
    let mut merged = existing_sync.to_vec();
    let mut case_rename_removals: Vec<String> = Vec::new();
    let mut prune_candidates: Vec<String> = Vec::new();
    let mut touched_live = false;

    for (target, live) in incoming {
        let existing_pos = merged.iter().position(|e| e.target.eq_ignore_ascii_case(target));
        for (idx, other) in merged.iter().enumerate() {
            if Some(idx) == existing_pos {
                continue;
            }
            if paths_overlap_ci(target, &other.target) {
                return Err(PublishError::conflict(format!(
                    "Synced file target {target:?} overlaps with existing synced file {:?}.",
                    other.target
                )));
            }
            if paths_overlap_ci(target, &other.path) {
                return Err(PublishError::conflict(format!(
                    "Synced file target {target:?} overlaps with existing synced source path {:?}.",
                    other.path
                )));
            }
        }
        if let Some(pos) = existing_pos {
            let old = &merged[pos];
            if old.live || *live {
                touched_live = true;
            }
            if !old.path.eq_ignore_ascii_case(target) {
                prune_candidates.push(old.path.clone());
            } else if old.path != *target && !case_rename_removals.iter().any(|p| p == &old.path) {
                case_rename_removals.push(old.path.clone());
            }
            merged[pos] = SyncConfigEntry {
                path: target.clone(),
                target: target.clone(),
                live: *live,
            };
        } else {
            if *live {
                touched_live = true;
            }
            if merged.len() >= MAX_SYNC_FILES_PER_ADDON {
                return Err(PublishError::bad_request(format!(
                    "Addon exceeds the maximum of {MAX_SYNC_FILES_PER_ADDON} synced files."
                )));
            }
            merged.push(SyncConfigEntry {
                path: target.clone(),
                target: target.clone(),
                live: *live,
            });
        }
    }

    let mut old_paths_to_prune: Vec<String> = Vec::new();
    for old_rel in prune_candidates {
        if merged.iter().any(|e| e.path.eq_ignore_ascii_case(&old_rel)) {
            continue;
        }
        if !old_paths_to_prune.iter().any(|p| p.eq_ignore_ascii_case(&old_rel)) {
            old_paths_to_prune.push(old_rel);
        }
    }

    Ok(SyncMergePlan {
        merged_sync: merged,
        case_rename_removals,
        old_paths_to_prune,
        touched_live,
    })
}

pub(super) fn sync_summaries_from_config(
    catalog_dir: &Path,
    addon_id: &str,
    sync: &[SyncConfigEntry],
) -> Vec<PublishedSyncFileSummary> {
    let sync_root = catalog_dir.join(addon_id);
    sync.iter()
        .map(|entry| {
            let size = std::fs::symlink_metadata(sync_root.join(&entry.path))
                .ok()
                .filter(|m| !m.file_type().is_symlink() && m.is_file())
                .map_or(0, |m| m.len());
            PublishedSyncFileSummary {
                path: entry.path.clone(),
                target: entry.target.clone(),
                size,
                live: entry.live,
            }
        })
        .collect()
}

pub(super) fn write_sync_file_no_symlink(sync_root: &Path, rel: &str, bytes: &[u8]) -> anyhow::Result<()> {
    // Reject symlinks on sync_root and every path component down to the target file.
    if let Ok(m) = std::fs::symlink_metadata(sync_root) {
        if m.file_type().is_symlink() || !m.is_dir() {
            bail!("{} is a symlink or not a directory", sync_root.display());
        }
    } else {
        std::fs::create_dir_all(sync_root).with_context(|| format!("creating {}", sync_root.display()))?;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let mut cur = sync_root.to_path_buf();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!("refusing to write through symlink directory {}", cur.display());
            }
            Ok(m) if !m.is_dir() => {
                bail!("{} exists and is not a directory", cur.display());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur).with_context(|| format!("creating {}", cur.display()))?;
            }
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", cur.display())),
        }
    }
    let file_path = sync_root.join(rel);
    if let Ok(m) = std::fs::symlink_metadata(&file_path) {
        if m.file_type().is_symlink() || m.is_dir() {
            bail!("refusing to overwrite symlink or directory {}", file_path.display());
        }
    }
    write_atomic_file(&file_path, bytes, false)
}

pub(super) fn remove_sync_file_and_prune_dirs(sync_root: &Path, rel: &str) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(sync_root) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("refusing to remove through symlink {}", sync_root.display());
        }
        Ok(m) if !m.is_dir() => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", sync_root.display())),
    }
    let mut cur = sync_root.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        if let Ok(m) = std::fs::symlink_metadata(&cur) {
            if m.file_type().is_symlink() {
                bail!("refusing to remove through symlink {}", cur.display());
            }
        }
    }
    let target = sync_root.join(rel);
    remove_no_symlink(&target)?;
    // Prune empty parent folders inside sync_root (including sync_root itself if empty).
    let mut parent = target.parent();
    while let Some(dir) = parent {
        if !dir.starts_with(sync_root) {
            break;
        }
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
        if dir == sync_root {
            break;
        }
        parent = dir.parent();
    }
    Ok(())
}
