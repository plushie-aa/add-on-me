//! Changelog fetch and lazy README / image loading callbacks.

use crate::*;

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
    ui.global::<SettingsState>().on_load_changelog({
        let ctx = ctx.clone();
        move |force| {
            let repo = {
                let app = ctx.shared.read_or_recover();
                app.settings
                    .self_update
                    .url
                    .as_deref()
                    .and_then(api::parse_github_release_repo)
                    .unwrap_or_else(|| api::DEFAULT_CHANGELOG_REPO.to_string())
            };
            let repo_url = format!("{}/{repo}", api::GITHUB_WEB_URL);
            if !force {
                if let Some((cached_repo, cached_releases)) = ctx.changelog_cache.lock_or_recover().clone() {
                    if cached_repo == repo {
                        ctx.with_ui(move |ui| {
                            apply_changelog(&ui, &repo_url, &cached_releases, self_update::CURRENT_VERSION);
                        });
                        return;
                    }
                }
            }
            if ctx
                .loading_changelog
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            let repo_url_ui = repo_url.clone();
            ctx.with_ui(move |ui| {
                ui.global::<SettingsState>().set_changelog_repo_url(repo_url_ui.into());
                ui.global::<SettingsState>().set_changelog_loading(true);
                ui.global::<SettingsState>().set_changelog_error("".into());
            });
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn(async move {
                let res = ctx.api.github_releases(api::GITHUB_API_URL, &repo).await;
                ctx.loading_changelog.store(false, Ordering::SeqCst);
                match res {
                    Ok(releases) => {
                        *ctx.changelog_cache.lock_or_recover() = Some((repo, releases.clone()));
                        ctx.with_ui(move |ui| {
                            apply_changelog(&ui, &repo_url, &releases, self_update::CURRENT_VERSION);
                        });
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        ctx.with_ui(move |ui| {
                            ui.global::<SettingsState>().set_changelog_loading(false);
                            ui.global::<SettingsState>().set_changelog_error(msg.into());
                        });
                    }
                }
            });
        }
    });

    ui.on_open_details({
        let ctx = ctx.clone();
        move |source_url, id| {
            let (source_url, id) = (source_url.to_string(), id.to_string());
            let (repo, branch, initial_icon, initial_images) = app::readme_targets_for(&ctx.shared, &source_url, &id);
            let readme_job = (!repo.is_empty())
                .then(|| app::begin_readme_fetch(&ctx.shared, &repo, &branch))
                .flatten();
            let icon_job =
                initial_icon.and_then(|ic| app::begin_image_fetches(&ctx.shared, vec![ic]).into_iter().next());
            let initial_image_jobs = if readme_job.is_none() {
                app::begin_image_fetches(&ctx.shared, initial_images)
            } else {
                Vec::new()
            };
            if readme_job.is_none() && icon_job.is_none() && initial_image_jobs.is_empty() {
                return;
            }
            refresh_view(&ctx);
            let mut gen_rx = ctx.window_gen.subscribe();
            let my_gen = *gen_rx.borrow();
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn(async move {
                let image_jobs = if let Some((raw_base, r, b)) = readme_job {
                    let done = tokio::select! {
                        _ = gen_rx.changed() => false,
                        _ = app::finish_readme_fetch(&ctx.shared, &ctx.api, &raw_base, &r, &b) => true,
                    };
                    if !done || *gen_rx.borrow() != my_gen || ctx.ui.lock_or_recover().is_none() {
                        if let Some(ic) = icon_job {
                            app::cancel_image_fetches(&ctx.shared, &[ic]);
                        }
                        return;
                    }
                    let (_, _, _, images) = app::readme_targets_for(&ctx.shared, &source_url, &id);
                    let jobs = app::begin_image_fetches(&ctx.shared, images);
                    refresh_view_coalesced(&ctx);
                    jobs
                } else {
                    initial_image_jobs
                };
                if icon_job.is_none() && image_jobs.is_empty() {
                    return;
                }
                const MAX_CONCURRENT_MEDIA: usize = 4;
                let mut tasks = tokio::task::JoinSet::new();
                let mut in_flight: std::collections::HashSet<markdown::ImageSource> = std::collections::HashSet::new();
                if let Some(icon_src) = icon_job {
                    in_flight.insert(icon_src.clone());
                    let shared = ctx.shared.clone();
                    let api = ctx.api.clone();
                    tasks.spawn(async move {
                        app::finish_icon_fetch(&shared, &api, icon_src.clone()).await;
                        icon_src
                    });
                }
                let mut pending = image_jobs.into_iter();
                loop {
                    if *gen_rx.borrow() != my_gen || ctx.ui.lock_or_recover().is_none() {
                        tasks.abort_all();
                        let mut cancelled: Vec<markdown::ImageSource> = in_flight.drain().collect();
                        cancelled.extend(pending);
                        app::cancel_image_fetches(&ctx.shared, &cancelled);
                        return;
                    }
                    while tasks.len() < MAX_CONCURRENT_MEDIA {
                        let Some(src) = pending.next() else {
                            break;
                        };
                        in_flight.insert(src.clone());
                        let shared = ctx.shared.clone();
                        let api = ctx.api.clone();
                        tasks.spawn(async move {
                            app::finish_image_fetch(&shared, &api, src.clone()).await;
                            src
                        });
                    }
                    if tasks.is_empty() {
                        break;
                    }
                    let next_res = tokio::select! {
                        _ = gen_rx.changed() => {
                            tasks.abort_all();
                            let mut cancelled: Vec<markdown::ImageSource> = in_flight.drain().collect();
                            cancelled.extend(pending);
                            app::cancel_image_fetches(&ctx.shared, &cancelled);
                            return;
                        }
                        res = tasks.join_next() => res,
                    };
                    let Some(res) = next_res else {
                        break;
                    };
                    if let Ok(done_src) = res {
                        in_flight.remove(&done_src);
                    }
                    refresh_view_coalesced(&ctx);
                }
            });
        }
    });

    ui.on_open_readme_dialog({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |source_url, id| {
            let Some(ui) = weak.upgrade() else { return };
            let target_key = format!("{source_url}|{id}");
            let found = {
                let app = ctx.shared.read_or_recover();
                app.snapshot().items.into_iter().find_map(|it| match it {
                    app::Item::Addon(r) if r.source_url == source_url.as_str() && r.id == id.as_str() => Some((
                        r.name.clone(),
                        r.details.readme_source.clone(),
                        r.details.readme_blocks.clone(),
                    )),
                    _ => None,
                })
            };
            if let Some((name, readme_source, blocks)) = found {
                let subtitle = if readme_source.is_empty() {
                    "README.md".to_string()
                } else {
                    readme_source
                };
                ui.set_readme_dialog_key(target_key.into());
                ui.set_readme_dialog_title(name.into());
                ui.set_readme_dialog_subtitle(subtitle.into());
                ui.set_readme_dialog_blocks(view_model::readme_blocks_model(&blocks, usize::MAX));
                ui.set_show_readme(true);
            }
        }
    });
}
