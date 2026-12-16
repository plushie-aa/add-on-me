use super::*;

fn load_addon_for_sync_mutation(
    dir: &Path,
    addon_id: &str,
    expected_vk: ed25519_dalek::VerifyingKey,
    missing_kdl_err: Option<PublishError>,
) -> Result<(PathBuf, PathBuf, String, Config), PublishError> {
    let zip_path = dir.join(format!("{addon_id}.zip"));
    let zip_meta = std::fs::symlink_metadata(&zip_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PublishError::not_found(format!("Addon {addon_id:?} was not found in the catalog."))
        } else {
            PublishError::internal(anyhow::Error::new(e).context("inspecting addon zip"))
        }
    })?;
    if zip_meta.file_type().is_symlink() || !zip_meta.is_file() {
        return Err(PublishError::not_found(format!(
            "Addon {addon_id:?} was not found in the catalog."
        )));
    }
    verify_publisher_key_matches(dir, expected_vk)?;
    let kdl_path = dir.join(format!("{addon_id}.kdl"));
    let (existing_kdl, cfg) = match read_kdl_file(&kdl_path, addon_id).map_err(PublishError::internal)? {
        Some(pair) => pair,
        None => match missing_kdl_err {
            Some(err) => return Err(err),
            None => (
                String::new(),
                addon_shared::config::parse_config("", addon_id)
                    .map_err(|e| PublishError::internal(e.context("parsing addon KDL")))?,
            ),
        },
    };
    Ok((zip_path, kdl_path, existing_kdl, cfg))
}

struct SyncMutationFinish<'a> {
    app_state: &'a AppState,
    member: &'a VerifiedMember,
    st: PersistedState,
    addon_id: &'a str,
    target: &'a str,
    new_release: Option<u64>,
    sign_live: bool,
    mutated_paths: Vec<PathBuf>,
    snapshot: CatalogRollbackSnapshot,
    sig_key: Option<String>,
    audit_action: &'static str,
    audit_outcome: &'static str,
    audit_detail: String,
}

impl PublishService {
    fn check_sync_manage_authorized(
        &self,
        member: &VerifiedMember,
        addon: Option<&PublishedAddonRecord>,
    ) -> Result<(), PublishError> {
        let is_reviewer = self.is_reviewer(member);
        let authorized = match addon {
            Some(a) => {
                a.owner_id == member.user.id
                    || a.collaborators.iter().any(|c| c.discord_id == member.user.id)
                    || is_reviewer
            }
            None => is_reviewer,
        };
        if !authorized {
            return Err(PublishError::forbidden(
                "Only the addon owner, an approved collaborator, or a server reviewer can manage synced files.",
            ));
        }
        Ok(())
    }

    fn verify_sync_author_sig(
        &self,
        st: &PersistedState,
        member: &VerifiedMember,
        timestamp: i64,
        signature: &str,
        verify_fn: impl FnOnce(&ed25519_dalek::VerifyingKey) -> Result<(), addon_shared::SignatureProblem>,
    ) -> Result<Option<String>, PublishError> {
        if self.is_reviewer(member) && signature.trim().is_empty() {
            return Ok(None);
        }
        let vk = self.require_author_verifying_key(st, member, "managing synced files")?;
        verify_fn(&vk).map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
        Ok(Some(Self::check_timestamp_and_not_replayed(
            st,
            &member.user.id,
            timestamp,
            signature,
        )?))
    }

    async fn finish_sync_mutation(&self, mut args: SyncMutationFinish<'_>) -> Result<(), PublishError> {
        let dir = (*args.app_state.dir).clone();
        let ids = vec![args.addon_id.to_string()];
        let sign_res: Result<(), PublishError> = async {
            if args.sign_live {
                self.sign_live_and_pin_min_data_release(&dir, args.addon_id, args.new_release.is_some())
                    .await?;
            }
            if args.new_release.is_some() {
                sign_addons_with_options(&dir, &self.config.signing_key, &ids, &SignOptions::default())
                    .await
                    .map_err(|e| PublishError::internal(e.context("signing addon synced files")))?;
            }
            Ok(())
        }
        .await;
        if let Err(err) = sign_res {
            let snapshot = args.snapshot;
            let _ = tokio::task::spawn_blocking(move || snapshot.restore()).await;
            args.app_state.invalidate_catalog_cache(&args.mutated_paths);
            return Err(err);
        }
        args.app_state.invalidate_catalog_cache(&args.mutated_paths);

        let mut updated_addon_for_db: Option<PublishedAddonRecord> = None;
        if let Some(next_rel) = args.new_release {
            if let Some(addon) = args.st.addons.get_mut(args.addon_id) {
                addon.release = next_rel;
                updated_addon_for_db = Some(addon.clone());
            }
        }
        let now_ts = now_unix_secs();
        let sig_for_db = args.sig_key.clone();
        if let Some(k) = args.sig_key {
            Self::record_processed_sig(&mut args.st, k);
        }
        if updated_addon_for_db.is_some() || sig_for_db.is_some() {
            self.commit_tx(args.st, move |tx| {
                if let Some(ref addon) = updated_addon_for_db {
                    tx.upsert_addon(addon)?;
                }
                if let Some(ref sk) = sig_for_db {
                    record_replay_sig(tx, sk, now_ts)?;
                }
                Ok(())
            })
            .await
            .map_err(PublishError::internal)?;
        }

        self.audit(
            args.audit_action,
            args.member,
            Some(args.addon_id),
            Some(args.target),
            args.audit_outcome,
            args.audit_detail,
        )
        .await;
        Ok(())
    }

    /// Pre-authorizes and checks replay/key-recovery before decoding base64 or parsing Lua.
    async fn precheck_sync_upsert_auth(
        &self,
        member: &VerifiedMember,
        raw_addon_id: &str,
        timestamp: i64,
        signature: &str,
    ) -> Result<bool, PublishError> {
        let is_reviewer = self.is_reviewer(member);
        if !is_reviewer && self.config.review_updates {
            return Err(PublishError::forbidden(
                "This server requires moderator review for addon updates; ask a server reviewer to manage synced files.",
            ));
        }
        let st_read = self.state.read().await;
        let tracked = find_tracked_addon_ci(&st_read, raw_addon_id);
        self.check_sync_manage_authorized(member, tracked.as_ref().map(|(_, a)| a))?;
        if let Some((canon, _)) = tracked.as_ref() {
            if canon != raw_addon_id {
                return Err(PublishError::bad_request(format!(
                    "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                )));
            }
        }
        if !(is_reviewer && signature.trim().is_empty()) {
            self.require_author_verifying_key(&st_read, member, "managing synced files")?;
            Self::check_timestamp_and_not_replayed(&st_read, &member.user.id, timestamp, signature)?;
        }
        Ok(is_reviewer)
    }

    /// Adds or updates a server-synced file for an existing catalog addon, updates `<id>.kdl`,
    /// and counter-signs `<id>.sig` / `<id>.data.sig`.
    pub(crate) async fn upsert_sync_file_with_permit(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: PublishSyncFileUpsertRequest,
        _permit: UploadPermit,
    ) -> Result<AddonManageResponse, PublishError> {
        let (raw_addon_id, target) = validate_sync_upsert_request(&req)?;
        let is_reviewer = self
            .precheck_sync_upsert_auth(member, &raw_addon_id, req.timestamp, &req.signature)
            .await?;

        let canonical_dir = (*app_state.dir).clone();
        let is_live = req.live;
        let (content_bytes, content_sha256) = decode_sync_content_base64(req.content_base64).await?;

        let _guard = self.write_lock.lock().await;
        let st = self.snapshot_state().await;

        let tracked = require_exact_tracked_addon(&st, &raw_addon_id)?;
        if tracked.is_none() {
            require_exact_disk_addon_async(canonical_dir, &raw_addon_id).await?;
        }
        let addon_id = raw_addon_id;

        self.check_sync_manage_authorized(member, tracked.as_ref())?;

        let sig_key = self.verify_sync_author_sig(&st, member, req.timestamp, &req.signature, |vk| {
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
                vk,
            )
        })?;

        // Run heavier Lua / live-data parsing only after ownership and Ed25519 signature verification succeed.
        let content_bytes = validate_sync_content_bytes(target.clone(), is_live, content_bytes).await?;

        // Enforce per-user and server-wide storage quotas.
        if !is_reviewer {
            let quota_owner_id = tracked
                .as_ref()
                .map_or(member.user.id.as_str(), |a| a.owner_id.as_str());
            self.check_storage_quotas(
                &st,
                StorageQuotaCheck {
                    catalog_dir: &app_state.dir,
                    owner_id: quota_owner_id,
                    replacing_addon_id: None,
                    replacing_sync_targets: Vec::new(),
                    replacing_single_file: Some(app_state.dir.join(&addon_id).join(&target)),
                    is_update: false,
                    incoming_bytes: content_bytes.len() as u64,
                    label: "Synced file",
                },
            )
            .await?;
        }

        let _listing_guard = app_state.listing_build.lock().await;
        let expected_data_vk = self.config.effective_data_signing_key().verifying_key();
        let disk_args = SyncUpsertDiskArgs {
            dir: (*app_state.dir).clone(),
            addon_id: addon_id.clone(),
            target: target.clone(),
            is_live,
            content_bytes,
            expected_vk: self.config.signing_key.verifying_key(),
            expected_data_vk,
            our_data_pub: format_public_key(&expected_data_vk),
            tracked_release: tracked.as_ref().map_or(0, |a| a.release),
        };
        let outcome = run_blocking(move || apply_sync_upsert_to_disk(disk_args)).await?;

        self.finish_sync_mutation(SyncMutationFinish {
            app_state,
            member,
            st,
            addon_id: &addon_id,
            target: &target,
            new_release: outcome.new_release,
            sign_live: outcome.any_live,
            mutated_paths: outcome.mutated_paths,
            snapshot: outcome.snapshot,
            sig_key,
            audit_action: "sync_file_upserted",
            audit_outcome: if is_live { "live_synced" } else { "synced" },
            audit_detail: format!("sha256={content_sha256} release={:?}", outcome.new_release),
        })
        .await?;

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

        if !self.is_reviewer(member) && self.config.review_updates {
            return Err(PublishError::forbidden(
                "This server requires moderator review for addon updates; ask a server reviewer to manage synced files.",
            ));
        }

        let _guard = self.write_lock.lock().await;
        let st = self.snapshot_state().await;

        let tracked = require_exact_tracked_addon(&st, &raw_addon_id)?;
        if tracked.is_none() {
            require_exact_disk_addon_async((*app_state.dir).clone(), &raw_addon_id).await?;
        }
        let addon_id = raw_addon_id;

        self.check_sync_manage_authorized(member, tracked.as_ref())?;

        let sig_key = self.verify_sync_author_sig(&st, member, req.timestamp, &req.signature, |vk| {
            verify_sync_file_remove(&member.user.id, &addon_id, &target, req.timestamp, &req.signature, vk)
        })?;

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
        let (next_release, resign_live, mutated_paths, snapshot) = run_blocking(move || {
            let not_found =
                PublishError::not_found(format!("Synced file {target_io:?} was not found on {addon_id_io:?}."));
            let (_, kdl_path, existing_kdl, cfg) =
                load_addon_for_sync_mutation(&dir_io, &addon_id_io, expected_vk, Some(not_found))?;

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
        })
        .await?;

        self.finish_sync_mutation(SyncMutationFinish {
            app_state,
            member,
            st,
            addon_id: &addon_id,
            target: &target,
            new_release: Some(next_release),
            sign_live: resign_live,
            mutated_paths,
            snapshot,
            sig_key,
            audit_action: "sync_file_removed",
            audit_outcome: "removed",
            audit_detail: format!("release={next_release}"),
        })
        .await?;

        Ok(AddonManageResponse {
            status: "removed".into(),
            release: Some(next_release),
            message: format!("Removed synced file {target} from {addon_id}."),
        })
    }
}

pub(super) struct PreparedCatalogSync {
    pub(super) existing_cfg: Option<Config>,
    pub(super) merged_sync: Vec<SyncConfigEntry>,
    pub(super) case_rename_removals: Vec<String>,
    pub(super) old_paths_to_prune: Vec<String>,
    pub(super) touched_live: bool,
    pub(super) has_existing_data_sig: bool,
    pub(super) disk_release: u64,
    pub(super) min_data_release_floor: u64,
}

/// Reads existing `<id>.kdl`, merges incoming synced files, validates live data-key compatibility,
/// and checks the incoming zip does not collide with any synced file.
pub(super) fn prepare_catalog_sync(
    dir: &Path,
    addon_id: &str,
    incoming_sync_meta: &[(String, bool)],
    zip_bytes: &[u8],
    expected_data_vk: ed25519_dalek::VerifyingKey,
) -> Result<PreparedCatalogSync, PublishError> {
    let existing_cfg = read_catalog_kdl(dir, addon_id)
        .map_err(PublishError::internal)?
        .map(|(_, cfg)| cfg);
    let existing_sync = existing_cfg.as_ref().map_or(&[][..], |c| c.sync.as_slice());
    let plan = plan_sync_merge(existing_sync, incoming_sync_meta)?;
    let any_live_after = plan.merged_sync.iter().any(|e| e.live);
    let has_existing_data_sig = read_no_symlink(&dir.join(format!("{addon_id}.data.sig")))
        .map_err(PublishError::internal)?
        .is_some();
    let need_data_key_check =
        plan.touched_live || (!incoming_sync_meta.is_empty() && any_live_after && !has_existing_data_sig);
    if need_data_key_check {
        let default_cfg;
        let cfg_ref = match existing_cfg.as_ref() {
            Some(c) => c,
            None => {
                default_cfg = Config::default();
                &default_cfg
            }
        };
        verify_live_data_key_compatible(dir, cfg_ref, expected_data_vk)?;
    }
    if !plan.merged_sync.is_empty() {
        if let Some((zip_entry, sync_target)) =
            zip_bytes_conflicts_with_sync(zip_bytes, &plan.merged_sync).map_err(PublishError::internal)?
        {
            return Err(PublishError::conflict(format!(
                "Archive entry {zip_entry:?} conflicts with synced file {sync_target:?}; remove the synced file or omit it from the zip."
            )));
        }
    }
    let disk_release = existing_cfg.as_ref().and_then(|c| c.release).unwrap_or(0);
    let current_data_rel = read_current_data_sig_release(dir, addon_id);
    let min_data_release_floor = existing_cfg
        .as_ref()
        .and_then(|c| c.min_data_release)
        .unwrap_or(0)
        .max(current_data_rel);
    Ok(PreparedCatalogSync {
        existing_cfg,
        merged_sync: plan.merged_sync,
        case_rename_removals: plan.case_rename_removals,
        old_paths_to_prune: plan.old_paths_to_prune,
        touched_live: plan.touched_live,
        has_existing_data_sig,
        disk_release,
        min_data_release_floor,
    })
}

struct SyncUpsertDiskArgs {
    dir: PathBuf,
    addon_id: String,
    target: String,
    is_live: bool,
    content_bytes: Vec<u8>,
    expected_vk: ed25519_dalek::VerifyingKey,
    expected_data_vk: ed25519_dalek::VerifyingKey,
    our_data_pub: String,
    tracked_release: u64,
}

struct SyncUpsertDiskOutcome {
    new_release: Option<u64>,
    any_live: bool,
    existed: bool,
    mutated_paths: Vec<PathBuf>,
    snapshot: CatalogRollbackSnapshot,
}

fn validate_sync_upsert_request(req: &PublishSyncFileUpsertRequest) -> Result<(String, String), PublishError> {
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
    Ok((raw_addon_id, target))
}

async fn decode_sync_content_base64(b64_raw: String) -> Result<(Vec<u8>, String), PublishError> {
    run_blocking(move || {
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
}

async fn validate_sync_content_bytes(
    target: String,
    is_live: bool,
    content_bytes: Vec<u8>,
) -> Result<Vec<u8>, PublishError> {
    run_blocking(move || {
        if is_live {
            addon_shared::validate_live_data_bytes(&target, &content_bytes).map_err(|why| {
                PublishError::bad_request(format!("Live synced file {target:?} failed data validation: {why}"))
            })?;
        } else if main_lua::is_lua_rel_path(&target) {
            main_lua::lint_lua_script(&content_bytes)
                .map_err(|why| PublishError::bad_request(format!("Invalid Lua in synced file {target:?}: {why}")))?;
        }
        Ok(content_bytes)
    })
    .await
}

fn apply_sync_upsert_to_disk(args: SyncUpsertDiskArgs) -> Result<SyncUpsertDiskOutcome, PublishError> {
    let SyncUpsertDiskArgs {
        dir: dir_io,
        addon_id: addon_id_io,
        target: target_io,
        is_live,
        content_bytes,
        expected_vk,
        expected_data_vk,
        our_data_pub: our_data_pub_io,
        tracked_release,
    } = args;

    let (zip_path, kdl_path, existing_kdl, cfg) =
        load_addon_for_sync_mutation(&dir_io, &addon_id_io, expected_vk, None)?;

    if !target_io.starts_with(&format!("{}/", cfg.path)) {
        return Err(PublishError::bad_request(format!(
            "Synced file target {target_io:?} must be inside the addon folder {:?}/.",
            cfg.path
        )));
    }
    if let Some(conflict) = zip_file_conflicts_with_path(&zip_path, &target_io).map_err(PublishError::internal)? {
        return Err(PublishError::bad_request(format!(
            "Synced file {target_io:?} conflicts with entry {conflict:?} inside {addon_id_io}.zip."
        )));
    }

    let had_live_before = cfg.sync.iter().any(|e| e.live);
    let prev_entry = cfg.sync.iter().find(|e| e.target.eq_ignore_ascii_case(&target_io));
    let existed = prev_entry.is_some();
    let existed_identical_entry =
        prev_entry.is_some_and(|e| e.path == target_io && e.target == target_io && e.live == is_live);

    let plan = plan_sync_merge(&cfg.sync, &[(target_io.clone(), is_live)])?;
    let sync_entries = plan.merged_sync;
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
    snap_sync_rels.extend(plan.case_rename_removals.iter().cloned());
    snap_sync_rels.extend(plan.old_paths_to_prune.iter().cloned());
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
        for old_rel in &plan.case_rename_removals {
            let old_full = sync_root.join(old_rel);
            let new_full = sync_root.join(&target_io);
            if old_full != new_full {
                let _ = std::fs::rename(&old_full, &new_full);
            }
            mutated_paths.push(old_full);
        }
        write_sync_file_no_symlink(&sync_root, &target_io, &content_bytes).map_err(PublishError::internal)?;
        mutated_paths.push(sync_root.join(&target_io));

        for old_rel in &plan.old_paths_to_prune {
            let _ = remove_sync_file_and_prune_dirs(&sync_root, old_rel);
            mutated_paths.push(sync_root.join(old_rel));
        }
        // On case-sensitive filesystems (Linux), a case-only directory rename leaves `old_rel`
        // at a distinct inode after `write_sync_file_no_symlink` creates the new path.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            for old_rel in &plan.case_rename_removals {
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
