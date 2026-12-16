//! Atomic catalog promotion, live data signing, rollback snapshots, and quarantine pruning.

use super::*;

impl PublishService {
    pub(super) async fn sign_live_and_pin_min_data_release(
        &self,
        dir: &Path,
        addon_id: &str,
        pin_in_kdl: bool,
    ) -> Result<(), PublishError> {
        let ids = [addon_id.to_string()];
        sign_data_addons(dir, self.config.effective_data_signing_key(), &ids, false, true)
            .await
            .with_context(|| format!("signing live synced files for {addon_id}"))
            .map_err(PublishError::internal)?;
        if pin_in_kdl {
            let dir_kdl = dir.to_path_buf();
            let id_kdl = addon_id.to_string();
            run_blocking_io(move || {
                let signed_data_rel = read_current_data_sig_release(&dir_kdl, &id_kdl);
                if signed_data_rel > 0 {
                    let kdl_p = dir_kdl.join(format!("{id_kdl}.kdl"));
                    if let Some((text, _)) = read_kdl_file(&kdl_p, &id_kdl)? {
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
            .await?;
        }
        Ok(())
    }

    /// Atomically publishes an addon under `listing_build`, preserves operator KDL directives,
    /// archives the previous live release into history, and returns the monotonic release number.
    pub(super) async fn publish_into_catalog(
        &self,
        app_state: &AppState,
        record: &mut PublishedAddonRecord,
        zip_bytes: Arc<Vec<u8>>,
        icon_data: Option<(String, Vec<u8>)>,
        staged_sync_files: Vec<(String, bool, Vec<u8>)>,
    ) -> Result<u64, PublishError> {
        let _listing_guard = app_state.listing_build.lock().await;
        let dir = app_state.dir.clone();
        let zip_path = dir.join(format!("{}.zip", record.id));
        let kdl_path = dir.join(format!("{}.kdl", record.id));
        let history_dir = self.history_addon_dir(&record.id);
        let expected_vk = self.config.signing_key.verifying_key();
        let expected_data_vk = self.config.effective_data_signing_key().verifying_key();
        let our_data_pub = format_public_key(&expected_data_vk);
        let id = record.id.clone();

        // Read existing KDL (to preserve operator policies and monotonic release), verify publisher.pub,
        // merge any incoming synced files, and verify the incoming zip does not collide with synced files.
        let incoming_sync_meta: Vec<(String, bool)> = staged_sync_files
            .iter()
            .map(|(t, live, _)| (t.clone(), *live))
            .collect();
        let prepared = {
            let dir_check = (*dir).clone();
            let id_check = id.clone();
            let zip_check = Arc::clone(&zip_bytes);
            run_blocking(move || {
                verify_publisher_key_matches(&dir_check, expected_vk)?;
                prepare_catalog_sync(&dir_check, &id_check, &incoming_sync_meta, &zip_check, expected_data_vk)
            })
            .await?
        };
        let PreparedCatalogSync {
            existing_cfg,
            merged_sync,
            case_rename_removals,
            old_paths_to_prune: old_sync_paths_to_prune,
            touched_live,
            has_existing_data_sig,
            disk_release,
            min_data_release_floor,
        } = prepared;

        let prev_release = record.release.max(disk_release);
        let next_release = prev_release.saturating_add(1).max(1);
        record.release = next_release;

        let any_live = merged_sync.iter().any(|e| e.live);
        let has_new_sync_files = !staged_sync_files.is_empty();
        let should_sign_data = any_live && (touched_live || (has_new_sync_files && !has_existing_data_sig));
        let data_key_override = should_sign_data.then_some(our_data_pub.as_str());
        let kdl_text = build_addon_kdl(
            record,
            &BuildKdlOptions {
                existing: existing_cfg.as_ref(),
                new_icon_uploaded: icon_data.is_some(),
                min_data_release: (min_data_release_floor > 0).then_some(min_data_release_floor),
                sync_override: has_new_sync_files.then_some(merged_sync.as_slice()),
                data_key_override,
            },
        );
        addon_shared::config::parse_config(&kdl_text, &record.id)
            .with_context(|| format!("generated invalid KDL for {}", record.id))
            .map_err(PublishError::internal)?;

        let dir_for_io = (*dir).clone();
        let id_for_io = id.clone();
        let has_new_icon = icon_data.is_some();
        let snapshot_res = run_blocking_io({
            let dir_snap = dir_for_io.clone();
            let id_snap = id_for_io.clone();
            let sync_targets_snap: Vec<String> = staged_sync_files.iter().map(|(t, _, _)| t.clone()).collect();
            let case_renames_snap = case_rename_removals.clone();
            let prune_snap = old_sync_paths_to_prune.clone();
            move || {
                let mut top_paths = vec![
                    dir_snap.join(format!("{id_snap}.zip")),
                    dir_snap.join(format!("{id_snap}.kdl")),
                    dir_snap.join(format!("{id_snap}.sig")),
                    dir_snap.join(format!("{id_snap}.data.sig")),
                ];
                for ext in ICON_EXTENSIONS {
                    top_paths.push(dir_snap.join(format!("{id_snap}.{ext}")));
                }
                let sync_root = dir_snap.join(&id_snap);
                let mut sync_rels: Vec<String> = sync_targets_snap
                    .into_iter()
                    .chain(case_renames_snap)
                    .chain(prune_snap)
                    .collect();
                if has_new_icon {
                    for ext in ICON_EXTENSIONS {
                        sync_rels.push(format!("icon.{ext}"));
                    }
                }
                CatalogRollbackSnapshot::capture(&top_paths, sync_root, &sync_rels)
            }
        })
        .await?;

        let invalidate_paths = snapshot_res.all_paths();
        let write_result = run_blocking_io(move || {
            if prev_release > 0 {
                let _ = archive_live_release(&dir_for_io, &history_dir, &id_for_io, prev_release);
            }
            write_atomic_file(&zip_path, &zip_bytes, false)?;
            write_atomic_file(&kdl_path, kdl_text.as_bytes(), false)?;
            if let Some((ext, bytes)) = icon_data {
                let sync_root = dir_for_io.join(&id_for_io);
                for old_ext in ICON_EXTENSIONS {
                    if *old_ext != ext.as_str() {
                        let _ = remove_no_symlink(&dir_for_io.join(format!("{id_for_io}.{old_ext}")));
                    }
                    // Remove any legacy `<id>/icon.<ext>` from adopted disk-only addons so it cannot shadow `<id>.<ext>`.
                    let _ = remove_no_symlink(&sync_root.join(format!("icon.{old_ext}")));
                }
                write_atomic_file(&dir_for_io.join(format!("{id_for_io}.{ext}")), &bytes, false)?;
            }
            if !staged_sync_files.is_empty() {
                let sync_root = dir_for_io.join(&id_for_io);
                for old_rel in &case_rename_removals {
                    remove_sync_file_and_prune_dirs(&sync_root, old_rel)?;
                }
                for (target, _, bytes) in &staged_sync_files {
                    write_sync_file_no_symlink(&sync_root, target, bytes)?;
                }
                for old_rel in &old_sync_paths_to_prune {
                    let _ = remove_sync_file_and_prune_dirs(&sync_root, old_rel);
                }
                if touched_live && !any_live {
                    let _ = remove_no_symlink(&dir_for_io.join(format!("{id_for_io}.data.sig")));
                }
            }
            Ok(())
        })
        .await;

        let ids = vec![record.id.clone()];
        let publish_result: Result<(), PublishError> = match write_result {
            Err(e) => Err(e),
            Ok(()) => {
                async {
                    if should_sign_data {
                        self.sign_live_and_pin_min_data_release(&dir, &record.id, true).await?;
                    }
                    sign_addons_with_options(&dir, &self.config.signing_key, &ids, &SignOptions::default())
                        .await
                        .with_context(|| format!("counter-signing published addon {}", record.id))
                        .map(|_| ())
                        .map_err(PublishError::internal)
                }
                .await
            }
        };

        if let Err(err) = publish_result {
            let _ = tokio::task::spawn_blocking(move || snapshot_res.restore()).await;
            app_state.invalidate_catalog_cache(&invalidate_paths);
            return Err(err);
        }

        app_state.invalidate_catalog_cache(&invalidate_paths);
        Ok(next_release)
    }
}

/// Snapshots live catalog files before mutation so a failed write or signing step can roll back cleanly.
pub(super) struct CatalogRollbackSnapshot {
    top_level: Vec<(PathBuf, Option<Vec<u8>>)>,
    sync_root: PathBuf,
    sync_entries: Vec<(String, Option<Vec<u8>>)>,
}

impl CatalogRollbackSnapshot {
    pub(super) fn capture(top_paths: &[PathBuf], sync_root: PathBuf, sync_rels: &[String]) -> anyhow::Result<Self> {
        let mut top_level = Vec::with_capacity(top_paths.len());
        for p in top_paths {
            let old = read_no_symlink(p)?;
            top_level.push((p.clone(), old));
        }
        let mut dedup_rels: Vec<String> = Vec::new();
        for rel in sync_rels {
            if !dedup_rels.iter().any(|existing| existing == rel) {
                dedup_rels.push(rel.clone());
            }
        }
        let mut sync_entries = Vec::with_capacity(dedup_rels.len());
        for rel in dedup_rels {
            let old = read_no_symlink(&sync_root.join(&rel))?;
            sync_entries.push((rel, old));
        }
        Ok(Self {
            top_level,
            sync_root,
            sync_entries,
        })
    }

    pub(super) fn all_paths(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self.top_level.iter().map(|(p, _)| p.clone()).collect();
        for (rel, _) in &self.sync_entries {
            out.push(self.sync_root.join(rel));
        }
        out
    }

    pub(super) fn restore(self) {
        for (path, old_bytes) in self.top_level {
            match old_bytes {
                Some(bytes) => {
                    let _ = write_atomic_file(&path, &bytes, false);
                }
                None => {
                    let _ = remove_no_symlink(&path);
                }
            }
        }
        for (rel, old_bytes) in self.sync_entries {
            match old_bytes {
                Some(bytes) => {
                    let _ = write_sync_file_no_symlink(&self.sync_root, &rel, &bytes);
                }
                None => {
                    let _ = remove_sync_file_and_prune_dirs(&self.sync_root, &rel);
                }
            }
        }
    }
}

/// Prunes quarantined unpublished history directories older than 30 days and caps total entries at 64.
pub(super) fn prune_unpublished_quarantine(unpublished_root: &Path) {
    const MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;
    const MAX_ENTRIES: usize = 64;
    let Ok(rd) = std::fs::read_dir(unpublished_root) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let mut kept: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&p);
            continue;
        }
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        let expired = now.duration_since(mtime).is_ok_and(|age| age.as_secs() > MAX_AGE_SECS);
        if expired {
            let _ = remove_dir_no_symlink(&p);
        } else {
            kept.push((mtime, p));
        }
    }
    if kept.len() > MAX_ENTRIES {
        kept.sort_by_key(|(mtime, _)| *mtime);
        let to_drop = kept.len() - MAX_ENTRIES;
        for (_, p) in kept.into_iter().take(to_drop) {
            let _ = remove_dir_no_symlink(&p);
        }
    }
}
