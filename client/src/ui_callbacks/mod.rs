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
    let weak = ui.as_weak();
    let search_timer = Rc::new(slint::Timer::default());
    let pending_query = Rc::new(RefCell::new(String::new()));
    let copied_timer = Rc::new(slint::Timer::default());

    ui.on_refresh({
        let c = ctx.clone();
        move || on_refresh(&c)
    });
    ui.on_refresh_source({
        let c = ctx.clone();
        move |key| on_refresh_source(&c, &key)
    });
    ui.on_toggle_section({
        let c = ctx.clone();
        move |key| on_toggle_section(&c, &key)
    });
    ui.on_set_sidebar_open({
        let c = ctx.clone();
        let w = weak.clone();
        move |open| on_set_sidebar_open(&c, &w, open)
    });
    ui.on_select_source({
        let c = ctx.clone();
        move |key| select_source(&c, &key)
    });
    ui.on_select_source_index({
        let c = ctx.clone();
        move |idx| on_select_source_index(&c, idx)
    });

    sources::wire(ui, ctx);
    addons::wire(ui, ctx);
    appearance::wire(ui, ctx);
    media::wire(ui, ctx);

    ui.on_set_sort({
        let c = ctx.clone();
        move |i, desc| on_set_sort(&c, i, desc)
    });
    ui.global::<SettingsState>().on_set_installed_first({
        let c = ctx.clone();
        move |on| on_set_installed_first(&c, on)
    });
    ui.on_set_view_mode({
        let c = ctx.clone();
        let w = weak.clone();
        move |grid| on_set_view_mode(&c, &w, grid)
    });
    ui.on_set_filter({
        let c = ctx.clone();
        move |idx| on_set_filter(&c, idx)
    });
    ui.on_search_changed({
        let (c, t, q) = (ctx.clone(), search_timer.clone(), pending_query.clone());
        move |text| on_search_changed(&c, &t, &q, &text)
    });
    ui.on_toggle_search_tag({
        let (c, w, t, q) = (ctx.clone(), weak.clone(), search_timer.clone(), pending_query.clone());
        move |tag| on_toggle_search_tag(&c, &w, &t, &q, &tag)
    });
    ui.on_focus_discovery_addon({
        let (c, w, t, q) = (ctx.clone(), weak.clone(), search_timer, pending_query);
        move |src, id, name| on_focus_discovery_addon(&c, &w, &t, &q, src, id, &name)
    });
    ui.on_load_more_items({
        let w = weak.clone();
        move || on_load_more_items(&w)
    });
    ui.on_load_prev_items({
        let w = weak.clone();
        move || on_load_prev_items(&w)
    });
    ui.on_expanded_changed({
        let c = ctx.clone();
        let w = weak.clone();
        move |k| on_expanded_changed(&c, &w, &k)
    });
    ui.on_copied_to_clipboard({
        let (c, w, t) = (ctx.clone(), weak.clone(), copied_timer);
        move |tag| on_copied_to_clipboard(&c, &w, &t, tag)
    });
    ui.on_dismiss_status({
        let c = ctx.clone();
        move || on_dismiss_status(&c)
    });
    ui.on_update_preview_closed({
        let c = ctx.clone();
        let w = weak.clone();
        move || on_update_preview_closed(&c, &w)
    });
    ui.on_settings_closed({
        let w = weak;
        move || on_settings_closed(&w)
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

fn on_refresh(ctx: &Ctx) {
    run(ctx, "Fetching the addon list…".into(), |c| async move {
        refresh_and_sync_files(&c).await
    });
}

fn on_refresh_source(ctx: &Ctx, key: &str) {
    let key = key.to_string();
    run(ctx, "Refreshing source…".into(), move |c| async move {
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

fn on_toggle_section(ctx: &Ctx, key: &str) {
    ctx.shared.write_or_recover().toggle_section(key);
    refresh_view_and_icons(ctx);
}

fn on_set_sidebar_open(ctx: &Ctx, weak: &slint::Weak<AppWindow>, open: bool) {
    ctx.auto_collapsed_sidebar.store(false, Ordering::Relaxed);
    let result = ctx.shared.write_or_recover().set_sidebar_open(open);
    if let Some(ui) = weak.upgrade() {
        sync_grid_columns(ctx, &ui, Some(open));
    }
    if let Err(e) = result {
        show_result(ctx, Err(e));
    }
}

fn on_select_source_index(ctx: &Ctx, idx: i32) {
    let key = WINDOW.with(|w| {
        use slint::Model;
        w.borrow()
            .as_ref()
            .and_then(|ui| ui.get_sidebar_sources().row_data(idx.max(0) as usize))
            .map(|item| item.key.to_string())
    });
    if let Some(key) = key {
        select_source(ctx, &key);
    }
}

fn on_set_sort(ctx: &Ctx, index: i32, descending: bool) {
    let sort = settings::SortBy::ALL[(index.max(0) as usize).min(settings::SortBy::ALL.len() - 1)];
    let result = {
        let mut app = ctx.shared.write_or_recover();
        let installed_first = app.settings.installed_first;
        app.set_list_order(sort, descending, installed_first)
    };
    reset_list_and_scroll(ctx);
    refresh_view(ctx);
    if let Err(e) = result {
        show_result(ctx, Err(e));
    }
}

fn on_set_installed_first(ctx: &Ctx, installed_first: bool) {
    let result = {
        let mut app = ctx.shared.write_or_recover();
        let (sort, descending) = (app.settings.sort, app.settings.descending);
        app.set_list_order(sort, descending, installed_first)
    };
    reset_list_and_scroll(ctx);
    refresh_view(ctx);
    if let Err(e) = result {
        show_result(ctx, Err(e));
    }
}

fn on_set_view_mode(ctx: &Ctx, weak: &slint::Weak<AppWindow>, grid: bool) {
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
    refresh_view(ctx);
    if let Err(e) = result {
        show_result(ctx, Err(e));
    }
}

fn on_set_filter(ctx: &Ctx, idx: i32) {
    ctx.shared.write_or_recover().filter = app::FilterBy::from_index(idx);
    reset_list_and_scroll(ctx);
    refresh_view_and_icons(ctx);
}

/// 80 ms debounce for search typing; clearing the search box applies immediately.
fn on_search_changed(ctx: &Ctx, search_timer: &slint::Timer, pending_query: &Rc<RefCell<String>>, text: &str) {
    let q = text.to_string();
    if q.is_empty() {
        search_timer.stop();
        *pending_query.borrow_mut() = String::new();
        ctx.shared.write_or_recover().query.clear();
        reset_list_and_scroll(ctx);
        refresh_view_and_icons(ctx);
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

fn on_toggle_search_tag(
    ctx: &Ctx,
    weak: &slint::Weak<AppWindow>,
    search_timer: &slint::Timer,
    pending_query: &Rc<RefCell<String>>,
    tag: &str,
) {
    let Some(ui) = weak.upgrade() else { return };
    search_timer.stop();
    let current = ui.get_search().to_string();
    let next = toggle_search_tag_query(&current, tag);
    *pending_query.borrow_mut() = next.clone();
    ui.set_search(next.clone().into());
    ctx.shared.write_or_recover().query = next;
    view_model::reset_list_pagination();
    ui.invoke_reset_list_scroll();
    refresh_view_and_icons(ctx);
}

fn on_focus_discovery_addon(
    ctx: &Ctx,
    weak: &slint::Weak<AppWindow>,
    search_timer: &slint::Timer,
    pending_query: &Rc<RefCell<String>>,
    source_url: SharedString,
    id: SharedString,
    name: &str,
) {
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
    crate::refresh_view_sync(ctx, &ui);
    ui.invoke_open_details(source_url, id);
}

fn on_load_more_items(weak: &slint::Weak<AppWindow>) {
    if let Some(ui) = weak.upgrade() {
        view_model::load_more_list_items(&ui);
    }
}

fn on_load_prev_items(weak: &slint::Weak<AppWindow>) {
    if let Some(ui) = weak.upgrade() {
        view_model::load_prev_list_items(&ui);
    }
}

fn on_expanded_changed(ctx: &Ctx, weak: &slint::Weak<AppWindow>, key: &str) {
    ctx.shared.write_or_recover().set_expanded_key(key.to_string());
    if let Some(ui) = weak.upgrade() {
        crate::refresh_view_sync(ctx, &ui);
    } else {
        refresh_view(ctx);
    }
}

fn on_copied_to_clipboard(ctx: &Ctx, weak: &slint::Weak<AppWindow>, copied_timer: &slint::Timer, tag: SharedString) {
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
    show_result(ctx, Ok("Copied to clipboard.".into()));
}

fn on_dismiss_status(ctx: &Ctx) {
    ctx.with_ui(|ui| set_status(&ui, "", false));
}

fn on_update_preview_closed(ctx: &Ctx, weak: &slint::Weak<AppWindow>) {
    let mut pending = ctx.pending_updates.lock_or_recover();
    pending.clear();
    pending.shrink_to_fit();
    if let Some(ui) = weak.upgrade() {
        ui.set_update_preview_items(ModelRc::default());
    }
}

fn on_settings_closed(weak: &slint::Weak<AppWindow>) {
    if let Some(ui) = weak.upgrade() {
        ui.global::<SettingsState>().set_changelog_items(ModelRc::default());
    }
}
