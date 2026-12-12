//! General Slint UI callbacks (catalog, sources, settings, updates, details).

mod addons;
mod appearance;
mod media;
mod sources;

use crate::*;

static COPIED_TAG_GEN: AtomicU64 = AtomicU64::new(0);

/// Toggles `#tag` in or out of a whitespace-separated search query (case-insensitive).
pub(crate) fn toggle_search_tag_query(current: &str, tag: &str) -> String {
    let clean = tag.trim().trim_start_matches('#');
    if clean.is_empty() {
        return current.to_string();
    }
    let mut tokens: Vec<String> = current.split_whitespace().map(str::to_string).collect();
    let before = tokens.len();
    tokens.retain(|tok| !tok.strip_prefix('#').is_some_and(|t| t.eq_ignore_ascii_case(clean)));
    if tokens.len() == before {
        tokens.push(format!("#{clean}"));
    }
    tokens.join(" ")
}

pub(crate) fn wire_ui_callbacks(ui: &AppWindow, ctx: &Ctx) {
    ui.on_refresh({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Fetching the addon list…".into(), |c| async move {
                refresh_and_sync_files(&c).await
            });
        }
    });

    ui.on_refresh_source({
        let ctx = ctx.clone();
        move |key| {
            let key = key.to_string();
            run(&ctx, "Refreshing source…".into(), move |c| async move {
                let mut msg = app::refresh_source(&c.shared, &c.api, &key).await?;
                let (synced, sync_errs) = app::sync_all_changed_files(&c.shared, &c.api).await;
                if !synced.is_empty() {
                    msg = format!("{msg} {}", synced.join(" "));
                }
                if !sync_errs.is_empty() {
                    anyhow::bail!("{msg} Sync problems: {}", sync_errs.join("; "));
                }
                Ok(msg)
            });
        }
    });

    ui.on_toggle_section({
        let ctx = ctx.clone();
        move |key| {
            ctx.shared.write_or_recover().toggle_section(&key);
            refresh_view_and_icons(&ctx);
        }
    });

    ui.on_set_sidebar_open({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |open| {
            ctx.auto_collapsed_sidebar.store(false, Ordering::Relaxed);
            let result = ctx.shared.write_or_recover().set_sidebar_open(open);
            if let Some(ui) = weak.upgrade() {
                sync_grid_columns(&ctx, &ui, Some(open));
            }
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_select_source({
        let ctx = ctx.clone();
        move |key| select_source(&ctx, &key)
    });

    ui.on_select_source_index({
        let ctx = ctx.clone();
        move |idx| {
            let key = WINDOW.with(|w| {
                use slint::Model;
                w.borrow()
                    .as_ref()
                    .and_then(|ui| ui.get_sidebar_sources().row_data(idx.max(0) as usize))
                    .map(|item| item.key.to_string())
            });
            if let Some(key) = key {
                select_source(&ctx, &key);
            }
        }
    });

    sources::wire(ui, ctx);
    addons::wire(ui, ctx);
    appearance::wire(ui, ctx);
    media::wire(ui, ctx);

    ui.on_set_sort({
        let ctx = ctx.clone();
        move |index, descending| {
            let sort = settings::SortBy::ALL[(index.max(0) as usize).min(settings::SortBy::ALL.len() - 1)];
            let result = {
                let mut app = ctx.shared.write_or_recover();
                let installed_first = app.settings.installed_first;
                app.set_list_order(sort, descending, installed_first)
            };
            reset_list_and_scroll(&ctx);
            refresh_view(&ctx);
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.global::<SettingsState>().on_set_installed_first({
        let ctx = ctx.clone();
        move |installed_first| {
            let result = {
                let mut app = ctx.shared.write_or_recover();
                let (sort, descending) = (app.settings.sort, app.settings.descending);
                app.set_list_order(sort, descending, installed_first)
            };
            reset_list_and_scroll(&ctx);
            refresh_view(&ctx);
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_set_view_mode({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |grid| {
            if let Some(ui) = weak.upgrade() {
                let cols = window_grid_columns(&ui, None);
                ctx.grid_columns.store(cols, Ordering::Relaxed);
                ui.set_expanded_key("".into());
                view_model::reset_list_pagination();
                ui.invoke_reset_list_scroll();
            }
            let mode = if grid {
                settings::ViewMode::Grid
            } else {
                settings::ViewMode::List
            };
            let result = {
                let mut app = ctx.shared.write_or_recover();
                app.set_expanded_key(String::new());
                app.set_view_mode(mode)
            };
            refresh_view(&ctx);
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_set_filter({
        let ctx = ctx.clone();
        move |idx| {
            ctx.shared.write_or_recover().filter = app::FilterBy::from_index(idx);
            reset_list_and_scroll(&ctx);
            refresh_view_and_icons(&ctx);
        }
    });

    // 80 ms debounce for search typing; clearing the search box applies immediately.
    let search_timer = Rc::new(slint::Timer::default());
    let pending_query = Rc::new(RefCell::new(String::new()));
    ui.on_search_changed({
        let ctx = ctx.clone();
        let search_timer = search_timer.clone();
        let pending_query = pending_query.clone();
        move |text| {
            let q = text.to_string();
            if q.is_empty() {
                search_timer.stop();
                *pending_query.borrow_mut() = String::new();
                ctx.shared.write_or_recover().query.clear();
                reset_list_and_scroll(&ctx);
                refresh_view_and_icons(&ctx);
                return;
            }
            *pending_query.borrow_mut() = q;
            let ctx = ctx.clone();
            let pending_query = pending_query.clone();
            search_timer.start(
                slint::TimerMode::SingleShot,
                std::time::Duration::from_millis(80),
                move || {
                    ctx.shared.write_or_recover().query = pending_query.borrow().clone();
                    reset_list_and_scroll(&ctx);
                    refresh_view_and_icons(&ctx);
                },
            );
        }
    });

    ui.on_toggle_search_tag({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let search_timer = search_timer.clone();
        let pending_query = pending_query.clone();
        move |tag| {
            let Some(ui) = weak.upgrade() else { return };
            search_timer.stop();
            let current = ui.get_search().to_string();
            let next = toggle_search_tag_query(&current, &tag);
            *pending_query.borrow_mut() = next.clone();
            ui.set_search(next.clone().into());
            ctx.shared.write_or_recover().query = next;
            view_model::reset_list_pagination();
            ui.invoke_reset_list_scroll();
            refresh_view_and_icons(&ctx);
        }
    });

    ui.on_focus_discovery_addon({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let search_timer = search_timer.clone();
        let pending_query = pending_query.clone();
        move |source_url, id, name| {
            let Some(ui) = weak.upgrade() else { return };
            search_timer.stop();
            let query = name.to_string();
            let card_key = format!("{source_url}|{id}");
            *pending_query.borrow_mut() = query.clone();
            ui.set_search(query.clone().into());
            ui.set_expanded_key(card_key.clone().into());
            {
                let mut app = ctx.shared.write_or_recover();
                app.query = query;
                app.set_expanded_key(card_key);
            }
            view_model::reset_list_pagination();
            ui.invoke_reset_list_scroll();
            crate::refresh_view_sync(&ctx, &ui);
            ui.invoke_open_details(source_url, id);
        }
    });

    ui.on_load_more_items({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                view_model::load_more_list_items(&ui);
            }
        }
    });

    ui.on_load_prev_items({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                view_model::load_prev_list_items(&ui);
            }
        }
    });

    ui.on_expanded_changed({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |key| {
            ctx.shared.write_or_recover().set_expanded_key(key.to_string());
            if let Some(ui) = weak.upgrade() {
                crate::refresh_view_sync(&ctx, &ui);
            } else {
                refresh_view(&ctx);
            }
        }
    });

    let copied_timer = Rc::new(slint::Timer::default());
    ui.on_copied_to_clipboard({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let copied_timer = copied_timer.clone();
        move |tag| {
            let gen = COPIED_TAG_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(ui) = weak.upgrade() {
                ui.global::<SettingsState>().set_copied_tag(tag);
            }
            let weak_clear = weak.clone();
            copied_timer.start(
                slint::TimerMode::SingleShot,
                std::time::Duration::from_millis(1500),
                move || {
                    if COPIED_TAG_GEN.load(Ordering::SeqCst) == gen {
                        if let Some(ui) = weak_clear.upgrade() {
                            ui.global::<SettingsState>().set_copied_tag("".into());
                        }
                    }
                },
            );
            show_result(&ctx, Ok("Copied to clipboard.".into()));
        }
    });

    ui.on_dismiss_status({
        let ctx = ctx.clone();
        move || ctx.with_ui(|ui| set_status(&ui, "", false))
    });

    ui.on_update_preview_closed({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let mut pending = ctx.pending_updates.lock_or_recover();
            pending.clear();
            pending.shrink_to_fit();
            if let Some(ui) = weak.upgrade() {
                ui.set_update_preview_items(ModelRc::default());
            }
        }
    });

    ui.on_settings_closed({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.global::<SettingsState>().set_changelog_items(ModelRc::default());
            }
        }
    });
}

fn reset_list_and_scroll(ctx: &Ctx) {
    ctx.with_ui(|ui| {
        view_model::reset_list_pagination();
        ui.invoke_reset_list_scroll();
    });
}

fn select_source(ctx: &Ctx, key: &str) {
    let result = ctx.shared.write_or_recover().set_selected_source(key);
    reset_list_and_scroll(ctx);
    refresh_view_and_icons(ctx);
    if let Err(e) = result {
        show_result(ctx, Err(e));
    }
}
