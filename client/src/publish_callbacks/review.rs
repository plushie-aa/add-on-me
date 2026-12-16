//! Moderator Review Queue callbacks: submission/collaborator decisions, file diff inspection, zip download.

use std::sync::atomic::AtomicU64;

use slint::Model;

use super::{resolve_publish_server, run_publish_action};
use crate::*;

pub(super) static PUBLISH_INSPECT_SUB_GEN: AtomicU64 = AtomicU64::new(0);

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
    ui.global::<PublishState>().on_step_inspect_file({
        let weak = ui.as_weak();
        move |delta| {
            let Some(ui) = weak.upgrade() else { return };
            step_inspect_file(&ui, delta);
        }
    });

    ui.global::<PublishState>().on_review_submission({
        let ctx = ctx.clone();
        move |sub_id, approve, note| {
            let (sub_id, note) = (sub_id.to_string(), note.to_string());
            let label = if approve {
                "Approving and publishing submission…"
            } else {
                "Rejecting submission…"
            };
            run_publish_action(&ctx, label, move |c, url| async move {
                let msg = app::publish::review_submission(&c.shared, &c.api, &url, &sub_id, approve, &note).await?;
                c.with_ui(|ui| {
                    ui.global::<PublishState>().set_review_note("".into());
                    ui.global::<PublishState>().set_reject_confirm_id("".into());
                    clear_inspect_state(&ui);
                });
                Ok(msg)
            });
        }
    });

    ui.global::<PublishState>().on_review_collaborator({
        let ctx = ctx.clone();
        move |req_id, approve, note| {
            let (req_id, note) = (req_id.to_string(), note.to_string());
            let label = if approve {
                "Approving collaborator request…"
            } else {
                "Rejecting collaborator request…"
            };
            run_publish_action(&ctx, label, move |c, url| async move {
                let msg = app::publish::review_collaborator(&c.shared, &c.api, &url, &req_id, approve, &note).await?;
                c.with_ui(|ui| ui.global::<PublishState>().set_review_note("".into()));
                Ok(msg)
            });
        }
    });

    ui.global::<PublishState>().on_inspect_submission({
        let ctx = ctx.clone();
        move |sub_id| {
            let url = resolve_publish_server(&ctx);
            let sub_id = sub_id.to_string();
            if url.is_empty() || sub_id.is_empty() {
                return;
            }
            let gen = PUBLISH_INSPECT_SUB_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            ctx.with_ui(|ui| {
                let ps = ui.global::<PublishState>();
                ps.set_inspect_loading(true);
                ps.set_inspect_selected(0);
                ps.set_inspect_files(ModelRc::new(VecModel::<PublishSubmissionFileItem>::default()));
                ps.set_inspect_is_update(false);
                ps.set_inspect_diff_summary("".into());
                ps.set_inspect_changed_count(0);
                ps.set_inspect_changed_only(true);
                ps.set_inspect_show_diff(true);
            });
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn(async move {
                let res = app::publish::inspect_submission_files(&ctx.shared, &ctx.api, &url, &sub_id).await;
                let sub_id_check = sub_id.clone();
                let url_check = url.clone();
                match res {
                    Ok(resp) => {
                        ctx.with_ui(move |ui| {
                            let ps = ui.global::<PublishState>();
                            if PUBLISH_INSPECT_SUB_GEN.load(Ordering::SeqCst) == gen
                                && ps.get_selected_server_url() == url_check.as_str()
                                && ps.get_inspect_submission_id() == sub_id_check.as_str()
                            {
                                apply_submission_files_to_ui(&ui, resp);
                            }
                        });
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        ctx.with_ui(move |ui| {
                            let ps = ui.global::<PublishState>();
                            if PUBLISH_INSPECT_SUB_GEN.load(Ordering::SeqCst) == gen
                                && ps.get_selected_server_url() == url_check.as_str()
                                && ps.get_inspect_submission_id() == sub_id_check.as_str()
                            {
                                ps.set_inspect_loading(false);
                                set_status(&ui, &msg, true);
                            }
                        });
                    }
                }
            });
        }
    });

    ui.global::<PublishState>().on_download_submission({
        let ctx = ctx.clone();
        move |sub_id, addon_id, version| {
            let url = resolve_publish_server(&ctx);
            let sub_id = sub_id.to_string();
            if url.is_empty() || sub_id.is_empty() {
                return;
            }
            let Some(guard) = FileDialogGuard::try_acquire(&ctx.file_dialog_open) else {
                return;
            };
            let sanitize_ident = |raw: &str| -> String {
                raw.chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect()
            };
            let safe_id = sanitize_ident(&addon_id);
            let safe_sub_id = sanitize_ident(&sub_id);
            let safe_ver: String = version
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let trimmed_ver = safe_ver.trim_matches('-').trim_start_matches(['v', 'V']);
            let trimmed_sub = safe_sub_id.trim_matches('-');
            let default_name = match (safe_id.trim_matches('-'), trimmed_ver) {
                ("", _) if trimmed_sub.is_empty() => "submission.zip".to_string(),
                ("", _) => format!("submission-{trimmed_sub}.zip"),
                (id, "") => format!("{id}.zip"),
                (id, ver) => format!("{id}-v{ver}.zip"),
            };
            let ctx = ctx.clone();
            let _ = std::thread::Builder::new().spawn(move || {
                let _guard = guard;
                let picked = os_dialogs::choose_file(os_dialogs::FileDialogSpec {
                    title: "Save submission .zip for offline review",
                    filter_name: "Addon zips",
                    extensions: &["zip"],
                    default_name: &default_name,
                    save: true,
                });
                drop(_guard);
                let Some(dest_str) = picked else { return };
                let dest_path = std::path::PathBuf::from(dest_str);
                run(&ctx, "Downloading submission zip…".into(), move |c| async move {
                    app::publish::download_submission_zip(&c.shared, &c.api, &url, &sub_id, &dest_path).await
                });
            });
        }
    });
}

pub(crate) fn step_inspect_file(ui: &AppWindow, delta: i32) {
    let ps = ui.global::<PublishState>();
    let model = ps.get_inspect_files();
    let count = model.row_count();
    if count == 0 {
        return;
    }
    let only_changed = ps.get_inspect_is_update() && ps.get_inspect_changed_only();
    let visible: Vec<usize> = (0..count)
        .filter(|&i| !only_changed || model.row_data(i).is_some_and(|f| f.change.as_str() != "unchanged"))
        .collect();
    if visible.is_empty() {
        return;
    }
    let cur = ps.get_inspect_selected().max(0) as usize;
    let next = if delta == 0 {
        if visible.contains(&cur) {
            cur
        } else {
            visible[0]
        }
    } else if delta > 0 {
        match visible.iter().position(|&i| i == cur) {
            Some(pos) => visible[(pos + 1) % visible.len()],
            None => visible[0],
        }
    } else {
        match visible.iter().position(|&i| i == cur) {
            Some(pos) => visible[(pos + visible.len() - 1) % visible.len()],
            None => visible[visible.len() - 1],
        }
    };
    ps.set_inspect_selected(next as i32);
    if let Some(file) = model.row_data(next) {
        ps.set_inspect_show_diff(file.has_diff);
    }
}

pub(super) fn clear_inspect_state(ui: &AppWindow) {
    let ps = ui.global::<PublishState>();
    ps.set_inspect_submission_id("".into());
    ps.set_inspect_files(ModelRc::new(VecModel::<PublishSubmissionFileItem>::default()));
    ps.set_inspect_selected(0);
    ps.set_inspect_loading(false);
    ps.set_inspect_is_update(false);
    ps.set_inspect_diff_summary("".into());
    ps.set_inspect_changed_count(0);
    ps.set_inspect_changed_only(true);
    ps.set_inspect_show_diff(true);
    ps.set_inspect_modal_open(false);
}

pub(crate) fn apply_submission_files_to_ui(ui: &AppWindow, resp: addon_shared::publish::SubmissionFilesResponse) {
    let items: Vec<PublishSubmissionFileItem> = resp
        .files
        .into_iter()
        .map(|f| {
            let has_diff = !f.diff.is_empty();
            let diff_lines: Vec<PublishDiffLineItem> = f
                .diff
                .into_iter()
                .map(|dl| PublishDiffLineItem {
                    kind: dl.kind.into(),
                    old_line: dl.old_line.map(|n| n.to_string()).unwrap_or_default().into(),
                    new_line: dl.new_line.map(|n| n.to_string()).unwrap_or_default().into(),
                    text: dl.text.into(),
                })
                .collect();
            PublishSubmissionFileItem {
                path: f.path.into(),
                size: app::human_size(f.size).into(),
                sha256: f.sha256.into(),
                has_preview: f.preview.is_some(),
                preview: f.preview.unwrap_or_default().into(),
                truncated: f.truncated,
                change: f.change.into(),
                diff: ModelRc::new(VecModel::from(diff_lines)),
                has_diff,
                diff_truncated: f.diff_truncated,
            }
        })
        .collect();

    let (summary_text, changed_count) = match resp.diff_summary {
        Some(s) => {
            let changed = s.files_added + s.files_modified + s.files_removed;
            let mut parts = Vec::new();
            if s.files_modified > 0 {
                parts.push(format!("~{} modified", s.files_modified));
            }
            if s.files_added > 0 {
                parts.push(format!("+{} added", s.files_added));
            }
            if s.files_removed > 0 {
                parts.push(format!("−{} removed", s.files_removed));
            }
            if parts.is_empty() {
                parts.push("no file changes".into());
            }
            let prefix = match (resp.previous_version.as_deref(), resp.previous_release) {
                (Some(ver), Some(rel)) if !ver.is_empty() => format!("vs v{} (r{rel}): ", ver.trim_start_matches('v')),
                (Some(ver), None) if !ver.is_empty() => format!("vs v{}: ", ver.trim_start_matches('v')),
                (None, Some(rel)) => format!("vs r{rel}: "),
                _ => "vs live: ".into(),
            };
            let line_part = if s.lines_added > 0 || s.lines_removed > 0 {
                format!("  (+{} / −{} lines)", s.lines_added, s.lines_removed)
            } else {
                String::new()
            };
            (format!("{prefix}{}{line_part}", parts.join(" · ")), changed)
        }
        None => (String::new(), 0),
    };

    let changed_only = resp.is_update && changed_count > 0;
    let initial_idx = if changed_only {
        items.iter().position(|f| f.change.as_str() != "unchanged").unwrap_or(0)
    } else {
        0
    };
    let initial_has_diff = items.get(initial_idx).is_some_and(|f| f.has_diff);
    let ps = ui.global::<PublishState>();
    ps.set_inspect_files(ModelRc::new(VecModel::from(items)));
    ps.set_inspect_selected(initial_idx.min(i32::MAX as usize) as i32);
    ps.set_inspect_is_update(resp.is_update);
    ps.set_inspect_diff_summary(summary_text.into());
    ps.set_inspect_changed_count(changed_count.min(i32::MAX as usize) as i32);
    ps.set_inspect_changed_only(changed_only);
    ps.set_inspect_show_diff(initial_has_diff);
    ps.set_inspect_loading(false);
}
