//! Publish Studio and Moderator Review Queue view-model mapping.

use std::{collections::HashSet, rc::Rc};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    app, AppWindow, PublishAddonItem, PublishCollabRequestItem, PublishCollaboratorItem, PublishGuildRoleItem,
    PublishState, PublishSubmissionItem, PublishSyncFileItem,
};

pub struct PublishViewData {
    pub server_url: String,
    pub server_name: String,
    pub server_publish_enabled: bool,
    pub server_review_updates: bool,
    pub signed_in: bool,
    pub auth_user: String,
    pub is_reviewer: bool,
    pub local_key: String,
    pub registered_key: String,
    pub status: Option<addon_shared::publish::PublishStatus>,
}

/// Pushes the per-server Publish Studio & Review Queue data into the Slint window.
pub fn apply_publish(ui: &AppWindow, data: PublishViewData) {
    let ps = ui.global::<PublishState>();
    let key_linked = !data.local_key.is_empty() && data.local_key == data.registered_key;
    let key_mismatch = !data.registered_key.is_empty() && data.local_key != data.registered_key;
    ps.set_selected_server_url(data.server_url.into());
    ps.set_selected_server_name(data.server_name.into());
    ps.set_server_publish_enabled(data.server_publish_enabled);
    ps.set_server_review_updates(data.server_review_updates);
    ps.set_server_signed_in(data.signed_in);
    ps.set_server_auth_user(data.auth_user.into());
    ps.set_is_reviewer(data.is_reviewer);
    if !data.is_reviewer && ps.get_publish_tab() == 3 {
        ps.set_publish_tab(0);
    }
    ps.set_local_author_key(data.local_key.into());
    ps.set_server_registered_key(data.registered_key.into());
    ps.set_author_key_linked(key_linked);
    ps.set_author_key_mismatch(key_mismatch);

    let st = data.status.unwrap_or_default();
    let my_addons: Vec<PublishAddonItem> = st
        .my_addons
        .into_iter()
        .map(|a| {
            let collaborators: Vec<PublishCollaboratorItem> = a
                .collaborators
                .into_iter()
                .map(|c| PublishCollaboratorItem {
                    discord_id: c.discord_id.into(),
                    username: c.username.into(),
                    approved_at: c.approved_at.into(),
                })
                .collect();
            let pending_collaborators: Vec<PublishCollabRequestItem> =
                a.pending_collaborators.into_iter().map(map_collab_req).collect();
            let sync_files: Vec<PublishSyncFileItem> = a
                .sync_files
                .into_iter()
                .map(|sf| PublishSyncFileItem {
                    target: sf.target.into(),
                    size: app::human_size(sf.size).into(),
                    live: sf.live,
                })
                .collect();
            let is_server_catalog = a.owner_id.is_empty();
            let require_roles_count = a.require_roles.len().min(i32::MAX as usize) as i32;
            let require_roles_csv = a.require_roles.join(", ");
            PublishAddonItem {
                id: a.id.into(),
                name: a.name.into(),
                version: a.version.into(),
                release: a.release as i32,
                path: a.path.into(),
                author: a.author.into(),
                description: a.description.into(),
                repo: a.repo.into(),
                branch: a.branch.into(),
                tags_csv: a.tags.join(", ").into(),
                keywords_csv: a.keywords.join(", ").into(),
                dependencies_csv: a.dependencies.join(", ").into(),
                library: a.library,
                kofi: a.kofi.into(),
                owner_name: a.owner_name.into(),
                is_owner: a.is_owner,
                is_collaborator: a.is_collaborator,
                is_server_catalog,
                require_auth: a.require_auth || require_roles_count > 0,
                require_roles_csv: require_roles_csv.into(),
                require_roles_count,
                warning: a.warning.into(),
                collaborators: ModelRc::from(Rc::new(VecModel::from(collaborators))),
                pending_collaborators: ModelRc::from(Rc::new(VecModel::from(pending_collaborators))),
                sync_files: ModelRc::from(Rc::new(VecModel::from(sync_files))),
            }
        })
        .collect();
    let my_submissions: Vec<PublishSubmissionItem> = st.my_submissions.into_iter().map(map_submission).collect();
    let pending_reviews: Vec<PublishSubmissionItem> = st.pending_reviews.into_iter().map(map_submission).collect();
    let pending_collabs: Vec<PublishCollabRequestItem> = st
        .pending_collaborator_reviews
        .into_iter()
        .map(map_collab_req)
        .collect();
    let total_reviews = (pending_reviews.len() + pending_collabs.len()) as i32;
    let active_policy_roles: HashSet<String> = ps
        .get_policy_roles_csv()
        .split([',', ' ', '\n', '\r', '\t'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let guild_roles: Vec<PublishGuildRoleItem> = st
        .guild_roles
        .into_iter()
        .map(|r| {
            let selected = active_policy_roles.contains(&r.id);
            PublishGuildRoleItem {
                id: r.id.into(),
                name: r.name.into(),
                selected,
            }
        })
        .collect();

    let my_updatable_labels: Vec<SharedString> = my_addons
        .iter()
        .filter(|a| a.is_owner || a.is_collaborator)
        .map(|a| format!("{} ({}) — v{}", a.name, a.id, a.version).into())
        .collect();
    ps.set_my_addons(ModelRc::from(Rc::new(VecModel::from(my_addons))));
    ps.set_my_updatable_addon_labels(ModelRc::from(Rc::new(VecModel::from(my_updatable_labels))));
    ps.set_my_submissions(ModelRc::from(Rc::new(VecModel::from(my_submissions))));
    ps.set_pending_reviews(ModelRc::from(Rc::new(VecModel::from(pending_reviews))));
    ps.set_pending_collab_reviews(ModelRc::from(Rc::new(VecModel::from(pending_collabs))));
    ps.set_pending_review_total(total_reviews);
    ps.set_guild_roles(ModelRc::from(Rc::new(VecModel::from(guild_roles))));
}

fn map_collab_req(r: addon_shared::publish::CollaboratorRequestInfo) -> PublishCollabRequestItem {
    PublishCollabRequestItem {
        request_id: r.request_id.into(),
        addon_id: r.addon_id.into(),
        addon_name: r.addon_name.into(),
        owner_name: r.owner_name.into(),
        collaborator_id: r.collaborator_id.into(),
        collaborator_name: r.collaborator_name.into(),
        status: r.status.into(),
        created_at: r.created_at.into(),
        review_note: r.review_note.into(),
    }
}

fn map_submission(s: addon_shared::publish::SubmissionSummary) -> PublishSubmissionItem {
    let warnings = s.lua_warnings.join(" • ");
    let warning_lines: Vec<SharedString> = s.lua_warnings.into_iter().map(SharedString::from).collect();
    PublishSubmissionItem {
        submission_id: s.submission_id.into(),
        addon_id: s.addon_id.into(),
        name: s.name.into(),
        version: s.version.into(),
        path: s.path.into(),
        description: s.description.into(),
        author: s.author.into(),
        submitter_name: s.submitter_name.into(),
        submitter_id: s.submitter_id.into(),
        is_update: s.is_update,
        status: s.status.into(),
        size: app::human_size(s.zip_size).into(),
        sync_count: s.sync_files.len() as i32,
        warnings: warnings.into(),
        warning_lines: ModelRc::from(Rc::new(VecModel::from(warning_lines))),
        notes: s.notes.into(),
        created_at: s.created_at.into(),
        review_note: s.review_note.into(),
    }
}
