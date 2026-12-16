//! Per-account and server-wide publish storage quota calculations and enforcement.

use super::*;

fn user_pending_storage_bytes(st: &PersistedState, owner_id: &str, replacing_addon_id: Option<&str>) -> u64 {
    st.submissions
        .iter()
        .filter(|s| {
            if s.status != "pending" {
                return false;
            }
            if replacing_addon_id.is_some_and(|rid| s.addon_id.eq_ignore_ascii_case(rid)) {
                return false;
            }
            let sub_owner = st
                .addons
                .get(&s.addon_id)
                .map_or(s.submitter_id.as_str(), |a| a.owner_id.as_str());
            sub_owner == owner_id
        })
        .map(|s| {
            s.zip_size
                .saturating_add(s.sync_files.iter().map(|f| f.size).sum::<u64>())
        })
        .sum()
}

fn compute_disk_storage_usage(
    catalog_dir: &Path,
    state_dir: &Path,
    owned_ids: &[String],
    current_id: Option<&str>,
    replacing_targets: &[String],
    replacing_single: Option<&Path>,
) -> (u64, u64, u64) {
    let staged_dir = state_dir.join("staged");
    let history_dir = state_dir.join("history");
    let mut user_live = 0u64;
    for aid in owned_ids {
        if let Ok(m) = std::fs::symlink_metadata(catalog_dir.join(format!("{aid}.zip"))) {
            user_live = user_live.saturating_add(m.len());
        }
        user_live = user_live.saturating_add(dir_total_bytes(&catalog_dir.join(aid), None));
    }
    if let Some(cur_id) = current_id {
        let sync_root = catalog_dir.join(cur_id);
        let mut retained_sync = dir_total_bytes(&sync_root, None);
        for target in replacing_targets {
            if let Ok(m) = std::fs::symlink_metadata(sync_root.join(target)) {
                if !m.file_type().is_symlink() && m.is_file() {
                    retained_sync = retained_sync.saturating_sub(m.len());
                }
            }
        }
        user_live = user_live.saturating_add(retained_sync);
    }
    let existing = replacing_single
        .and_then(|p| std::fs::symlink_metadata(p).ok())
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .map_or(0, |m| m.len());
    let total = dir_total_bytes(catalog_dir, Some(state_dir))
        .saturating_add(dir_total_bytes(&staged_dir, None))
        .saturating_add(dir_total_bytes(&history_dir, None));
    (user_live, total, existing)
}

impl PublishService {
    pub(super) async fn check_storage_quotas(
        &self,
        st: &PersistedState,
        req: StorageQuotaCheck<'_>,
    ) -> Result<(), PublishError> {
        if self.quotas.max_user_storage_bytes == 0 && self.quotas.max_total_storage_bytes == 0 {
            return Ok(());
        }
        let owned_ids: Vec<String> = st
            .addons
            .values()
            .filter(|a| a.owner_id == req.owner_id && req.replacing_addon_id != Some(a.id.as_str()))
            .map(|a| a.id.clone())
            .collect();
        let user_pending_bytes = user_pending_storage_bytes(st, req.owner_id, req.replacing_addon_id);
        let catalog_dir = req.catalog_dir.to_path_buf();
        let state_dir = self.config.state_dir.clone();
        let current_id = req
            .is_update
            .then(|| req.replacing_addon_id.map(str::to_string))
            .flatten();
        let replacing_targets = req.replacing_sync_targets;
        let replacing_single = req.replacing_single_file;
        let (user_live_bytes, total_bytes, existing_bytes) = run_blocking(move || {
            Ok(compute_disk_storage_usage(
                &catalog_dir,
                &state_dir,
                &owned_ids,
                current_id.as_deref(),
                &replacing_targets,
                replacing_single.as_deref(),
            ))
        })
        .await?;

        let net_increase = req.incoming_bytes.saturating_sub(existing_bytes);
        let user_projected = user_live_bytes
            .saturating_add(user_pending_bytes)
            .saturating_add(net_increase);
        if self.quotas.max_user_storage_bytes > 0 && user_projected > self.quotas.max_user_storage_bytes {
            return Err(PublishError::too_many_requests(format!(
                "{} would exceed your per-account storage quota of {} MiB.",
                req.label,
                self.quotas.max_user_storage_bytes / (1024 * 1024)
            )));
        }
        let total_projected = total_bytes.saturating_add(net_increase);
        if self.quotas.max_total_storage_bytes > 0 && total_projected > self.quotas.max_total_storage_bytes {
            return Err(PublishError::too_many_requests(format!(
                "{} would exceed the server's storage quota of {} MiB.",
                req.label,
                self.quotas.max_total_storage_bytes / (1024 * 1024)
            )));
        }
        Ok(())
    }
}
