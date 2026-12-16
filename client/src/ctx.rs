//! Shared runtime context (`Ctx`), serialized background task runner, OS file dialog launcher, and view refresh helpers.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    future::Future,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use anyhow::Result;
use slint::ComponentHandle;

use crate::{
    api::{self, Api},
    app::{self, App, Shared},
    markdown,
    os_dialogs::{choose_file, choose_folder, FileDialogSpec},
    tray,
    view_model::{self, apply, set_status},
    AppWindow, MutexExt, RwLockExt,
};

pub(crate) type ChangelogCache = Option<(String, Vec<api::ChangelogRelease>)>;

#[derive(Clone)]
pub(crate) struct Ctx {
    pub(crate) shared: Shared,
    pub(crate) api: Api,
    pub(crate) runtime: tokio::runtime::Handle,
    /// `None` while closed to the tray.
    pub(crate) ui: Arc<Mutex<Option<slint::Weak<AppWindow>>>>,
    pub(crate) tray: Arc<tray::Tray>,
    pub(crate) drawing: Drawing,
    /// `(exe_path, expected_sha256)` set right before quitting to relaunch a self-update.
    pub(crate) restart_exe: Arc<Mutex<Option<(PathBuf, String)>>>,
    pub(crate) checking_app_update: Arc<AtomicBool>,
    pub(crate) file_dialog_open: Arc<AtomicBool>,
    /// Per-source generation counter so new Discord logins/sign-outs cancel older polls.
    pub(crate) discord_logins: Arc<Mutex<HashMap<String, u64>>>,
    pub(crate) signing_in: Arc<Mutex<HashSet<String>>>,
    pub(crate) pending_updates: Arc<Mutex<Vec<(app::PendingUpdate, bool)>>>,
    pub(crate) pending_profile_import: Arc<Mutex<Option<app::ProfileImportPreview>>>,
    pub(crate) grid_columns: Arc<AtomicUsize>,
    pub(crate) window_size: Arc<Mutex<Option<(u32, u32)>>>,
    pub(crate) notified_updates: Arc<Mutex<HashSet<String>>>,
    pub(crate) publish_server: Arc<Mutex<String>>,
    pub(crate) publish_inspect_seq: Arc<AtomicU64>,
    pub(crate) changelog_cache: Arc<Mutex<ChangelogCache>>,
    pub(crate) loading_changelog: Arc<AtomicBool>,
    pub(crate) refresh_pending: Arc<AtomicBool>,
    pub(crate) snapshot_seq: Arc<AtomicU64>,
    /// Incremented when a new window is created or actually closed to tray to cancel stale icon/README fetch loops.
    pub(crate) window_gen: Arc<tokio::sync::watch::Sender<u64>>,
    /// Generation counter coordinating deferred `close_to_tray` with `open_window` without aborting active media fetches.
    pub(crate) close_gen: Arc<AtomicU64>,
    pub(crate) auto_collapsed_sidebar: Arc<AtomicBool>,
    pub(crate) preview: bool,
}

pub(crate) struct FileDialogGuard(Arc<AtomicBool>);

impl FileDialogGuard {
    pub(crate) fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self(flag.clone()))
    }
}

impl Drop for FileDialogGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Drawing {
    pub(crate) gpu: bool,
    pub(crate) forced: bool,
}

thread_local! {
    static TOAST_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
}

static TOAST_GEN: AtomicU64 = AtomicU64::new(0);

pub(crate) fn show_toast(ui: &AppWindow, text: &str, is_error: bool) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        ui.set_toast_visible(false);
        return;
    }
    let gen = TOAST_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    ui.set_toast_message(trimmed.into());
    ui.set_toast_is_error(is_error);
    ui.set_toast_visible(true);
    let weak = ui.as_weak();
    let duration = std::time::Duration::from_millis(if is_error { 7000 } else { 4000 });
    TOAST_TIMER.with(|cell| {
        let timer = slint::Timer::default();
        timer.start(slint::TimerMode::SingleShot, duration, move || {
            if TOAST_GEN.load(Ordering::SeqCst) == gen {
                if let Some(ui) = weak.upgrade() {
                    ui.set_toast_visible(false);
                }
            }
        });
        *cell.borrow_mut() = Some(timer);
    });
}

impl Ctx {
    pub(crate) fn new(
        shared: Shared,
        api: Api,
        runtime: tokio::runtime::Handle,
        ui: Option<slint::Weak<AppWindow>>,
        tray: tray::Tray,
        drawing: Drawing,
        preview: bool,
    ) -> Self {
        Self {
            shared,
            api,
            runtime,
            ui: Arc::new(Mutex::new(ui)),
            tray: Arc::new(tray),
            drawing,
            restart_exe: Arc::default(),
            checking_app_update: Arc::default(),
            file_dialog_open: Arc::default(),
            discord_logins: Arc::default(),
            signing_in: Arc::default(),
            pending_updates: Arc::default(),
            pending_profile_import: Arc::default(),
            grid_columns: Arc::new(AtomicUsize::new(2)),
            window_size: Arc::default(),
            notified_updates: Arc::default(),
            publish_server: Arc::default(),
            publish_inspect_seq: Arc::default(),
            changelog_cache: Arc::default(),
            loading_changelog: Arc::default(),
            refresh_pending: Arc::default(),
            snapshot_seq: Arc::default(),
            window_gen: Arc::new(tokio::sync::watch::channel(0u64).0),
            close_gen: Arc::default(),
            auto_collapsed_sidebar: Arc::default(),
            preview,
        }
    }

    pub(crate) fn with_ui(&self, f: impl FnOnce(AppWindow) + Send + 'static) {
        if let Some(weak) = self.ui.lock_or_recover().clone() {
            let _ = weak.upgrade_in_event_loop(f);
        }
    }

    /// Mutates shared `App` state, refreshes the view, and displays the status/toast result.
    pub(crate) fn apply_and_refresh(&self, f: impl FnOnce(&mut App) -> Result<String>) -> bool {
        let result = f(&mut self.shared.write_or_recover());
        let ok = result.is_ok();
        refresh_view(self);
        show_result(self, result);
        ok
    }
}

pub(crate) fn spawn_os_dialog(
    ctx: &Ctx,
    pick: impl FnOnce() -> Option<String> + Send + 'static,
    on_picked: impl FnOnce(Ctx, String) + Send + 'static,
) {
    let Some(guard) = FileDialogGuard::try_acquire(&ctx.file_dialog_open) else {
        return;
    };
    let ctx = ctx.clone();
    let _ = std::thread::Builder::new().spawn(move || {
        let _guard = guard;
        let picked = pick();
        drop(_guard);
        if let Some(path) = picked {
            on_picked(ctx, path);
        }
    });
}

pub(crate) fn spawn_file_dialog(
    ctx: &Ctx,
    spec: FileDialogSpec<'static>,
    on_picked: impl FnOnce(Ctx, String) + Send + 'static,
) {
    spawn_os_dialog(ctx, move || choose_file(spec), on_picked);
}

pub(crate) fn spawn_folder_dialog(
    ctx: &Ctx,
    title: &'static str,
    on_picked: impl FnOnce(Ctx, String) + Send + 'static,
) {
    spawn_os_dialog(ctx, move || choose_folder(title), on_picked);
}

pub(crate) async fn refresh_and_sync_files(c: &Ctx) -> Result<String> {
    let mut msg = app::refresh(&c.shared, &c.api).await?;
    let (synced, sync_errs) = app::sync_all_changed_files(&c.shared, &c.api).await;
    if !synced.is_empty() {
        msg = format!("{msg} {}", synced.join(" "));
    }
    if !sync_errs.is_empty() {
        anyhow::bail!("{msg} Sync problems: {}", sync_errs.join("; "));
    }
    Ok(msg)
}

pub(crate) fn kick_off_startup_checks(ctx: &Ctx) {
    let (due, anything_to_list, app_update_due) = {
        let app = ctx.shared.read_or_recover();
        let local = app.settings.addons.iter().any(|m| m.source.local_path().is_some());
        (
            app.auto_update_due(),
            !app.settings.sources.is_empty() || local,
            app.app_update_check_due_with(&ctx.api),
        )
    };
    if due {
        run(ctx, "Checking for updates…".into(), |c| async move {
            app::background_update_check(&c.shared, &c.api).await
        });
    } else if anything_to_list {
        run(ctx, "Fetching the addon list…".into(), |c| async move {
            refresh_and_sync_files(&c).await
        });
    }
    if app_update_due {
        spawn_background_app_update_check(ctx);
    }
}

pub(crate) fn update_selected(ctx: &Ctx, only_ids: Option<HashSet<String>>) -> bool {
    let label = match &only_ids {
        Some(ids) if ids.len() == 1 => "Updating 1 selected addon…".into(),
        Some(ids) => format!("Updating {} selected addons…", ids.len()),
        None => "Checking for updates…".into(),
    };
    run(ctx, label, move |c| async move {
        app::update_selected(&c.shared, &c.api, only_ids.as_ref()).await
    })
}

pub(crate) fn notify_once(ctx: &Ctx, dedup_key: &str, title: &str, body: &str) {
    if !ctx.shared.read_or_recover().settings.tray_notifications {
        return;
    }
    if !ctx.notified_updates.lock_or_recover().insert(dedup_key.to_string()) {
        return;
    }
    ctx.tray.notify(title, body);
}

pub(crate) fn spawn_background_app_update_check(ctx: &Ctx) {
    if ctx
        .checking_app_update
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        let _ = app::check_app_update(&ctx.shared, &ctx.api).await;
        let found = ctx
            .shared
            .read_or_recover()
            .available_app_update
            .as_ref()
            .map(|u| (u.version.clone(), u.release));
        ctx.checking_app_update.store(false, Ordering::SeqCst);
        refresh_view(&ctx);
        if let Some((version, release)) = found {
            notify_once(
                &ctx,
                &format!("app:{version}:{release}"),
                "add on me update available",
                &format!("Version {version} is ready to install."),
            );
        }
    });
}

/// Runs one serialized background task, updating busy/status state on start and finish.
/// Returns `true` if the task was started, or `false` if another operation is already in progress.
pub(crate) fn run<F, Fut>(ctx: &Ctx, busy_message: String, op: F) -> bool
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    run_inner(ctx, None, busy_message, op)
}

/// Runs one serialized background task tied to a specific addon card (`source_url|id` or `id`).
pub(crate) fn run_for_addon<F, Fut>(ctx: &Ctx, addon_key: String, busy_message: String, op: F) -> bool
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    run_inner(ctx, Some(addon_key), busy_message, op)
}

fn run_inner<F, Fut>(ctx: &Ctx, addon_key: Option<String>, busy_message: String, op: F) -> bool
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    {
        let mut app = ctx.shared.write_or_recover();
        if app.busy {
            drop(app);
            ctx.with_ui(|ui| {
                let msg = "Another operation is in progress — please wait for it to finish.";
                set_status(&ui, msg, true);
                show_toast(&ui, msg, true);
            });
            return false;
        }
        app.busy = true;
    }
    let busy_addon_key = addon_key.unwrap_or_default();
    ctx.with_ui(move |ui| {
        ui.set_busy(true);
        ui.set_busy_addon_key(busy_addon_key.into());
        ui.set_download_progress(-1.0);
        set_status(&ui, &busy_message, false);
    });
    let mut op_ctx = ctx.clone();
    op_ctx.api = ctx.api.with_progress({
        let progress_ctx = ctx.clone();
        let last_dispatch = Arc::new(Mutex::new(None::<std::time::Instant>));
        Arc::new(move |what, done, total| {
            let is_terminal = total.is_some_and(|t| t > 0 && done >= t);
            {
                let mut last = last_dispatch.lock_or_recover();
                let now = std::time::Instant::now();
                if !is_terminal
                    && done > 0
                    && last.is_some_and(|t| now.duration_since(t) < std::time::Duration::from_millis(75))
                {
                    return;
                }
                *last = Some(now);
            }
            let (msg, frac) = match total {
                Some(t) if t > 0 => {
                    let clamped = done.min(t);
                    let pct = ((clamped as u128) * 100 / (t as u128)) as u64;
                    (
                        format!(
                            "Downloading {what} — {} / {} ({pct}%)…",
                            app::human_size(done),
                            app::human_size(t)
                        ),
                        (clamped as f32) / (t as f32),
                    )
                }
                _ => (format!("Downloading {what} — {}…", app::human_size(done)), -1.0),
            };
            progress_ctx.with_ui(move |ui| {
                ui.set_download_progress(frac);
                set_status(&ui, &msg, false);
            });
        })
    });
    let fut = op(op_ctx);
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        // Run it as its own task, so that even a crash inside it ends with
        // the buttons working again and a message, not a stuck window.
        let result = match tokio::spawn(fut).await {
            Ok(result) => result,
            Err(e) => Err(anyhow::anyhow!(
                "That stopped unexpectedly ({e}). Nothing further was changed; try again."
            )),
        };
        ctx.shared.write_or_recover().busy = false;
        ctx.with_ui(|ui| {
            ui.set_download_progress(-1.0);
            ui.set_busy_addon_key("".into());
        });
        refresh_view_and_icons(&ctx);
        // When running minimized in the tray, notify on completed auto-updates
        // or newly detected pending addon updates (deduplicated per session).
        if ctx.ui.lock_or_recover().is_none() {
            if let Ok(msg) = &result {
                if msg.starts_with("Updated ") {
                    notify_once(&ctx, &format!("addon-updated:{msg}"), "add on me — Addons updated", msg);
                } else {
                    let pending = ctx.shared.read_or_recover().pending_update_keys();
                    if !pending.is_empty() {
                        let count = pending.len();
                        let key = format!("addon-pending:{}", pending.join(","));
                        let body = format!(
                            "{count} addon update{} ready to install in add on me.",
                            if count == 1 { " is" } else { "s are" }
                        );
                        notify_once(&ctx, &key, "Addon updates available", &body);
                    }
                }
            }
        }
        show_result(&ctx, result);
    });
    true
}

/// Runs up to `max_concurrent` media fetch jobs against a `JoinSet`, aborting and cancelling
/// in-flight (and optionally unspawned) slots cleanly whenever `gen_rx` changes or the window closes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_bounded_media_fetches<I, Out, Fut>(
    ctx: &Ctx,
    gen_rx: &mut tokio::sync::watch::Receiver<u64>,
    my_gen: u64,
    max_concurrent: usize,
    pending: I,
    cancel_remaining_on_abort: bool,
    mut spawn_one: impl FnMut(markdown::ImageSource) -> Option<Fut>,
    mut on_done: impl FnMut(markdown::ImageSource, Out),
) -> bool
where
    I: IntoIterator<Item = markdown::ImageSource>,
    Out: Send + 'static,
    Fut: Future<Output = Out> + Send + 'static,
{
    let mut pending = pending.into_iter();
    let mut in_flight: HashSet<markdown::ImageSource> = HashSet::new();
    let mut tasks: tokio::task::JoinSet<(markdown::ImageSource, Out)> = tokio::task::JoinSet::new();

    let abort_and_cancel =
        |tasks: &mut tokio::task::JoinSet<_>, in_flight: &mut HashSet<markdown::ImageSource>, pending: I::IntoIter| {
            tasks.abort_all();
            let mut cancelled: Vec<markdown::ImageSource> = in_flight.drain().collect();
            if cancel_remaining_on_abort {
                cancelled.extend(pending);
            }
            if !cancelled.is_empty() {
                app::cancel_image_fetches(&ctx.shared, &cancelled);
            }
        };

    loop {
        if *gen_rx.borrow() != my_gen || ctx.ui.lock_or_recover().is_none() {
            abort_and_cancel(&mut tasks, &mut in_flight, pending);
            return false;
        }
        while tasks.len() < max_concurrent {
            let Some(src) = pending.next() else {
                break;
            };
            let Some(fut) = spawn_one(src.clone()) else {
                continue;
            };
            if *gen_rx.borrow() != my_gen || ctx.ui.lock_or_recover().is_none() {
                in_flight.insert(src);
                abort_and_cancel(&mut tasks, &mut in_flight, pending);
                return false;
            }
            in_flight.insert(src.clone());
            tasks.spawn(async move { (src, fut.await) });
        }
        if tasks.is_empty() {
            return true;
        }
        let next_res = tokio::select! {
            _ = gen_rx.changed() => {
                abort_and_cancel(&mut tasks, &mut in_flight, pending);
                return false;
            }
            res = tasks.join_next() => res,
        };
        let Some(res) = next_res else {
            return true;
        };
        if let Ok((src, out)) = res {
            in_flight.remove(&src);
            on_done(src, out);
        }
    }
}

pub(crate) fn spawn_icon_fetches_for(ctx: &Ctx, targets: Vec<markdown::ImageSource>) {
    if targets.is_empty() || ctx.ui.lock_or_recover().is_none() {
        return;
    }
    let mut gen_rx = ctx.window_gen.subscribe();
    let my_gen = *gen_rx.borrow();
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        const MAX_CONCURRENT_ICONS: usize = 8;
        let mut batch = Vec::new();
        let mut last_flush = std::time::Instant::now();
        let completed = run_bounded_media_fetches(
            &ctx,
            &mut gen_rx,
            my_gen,
            MAX_CONCURRENT_ICONS,
            targets,
            false,
            |src| {
                // Reserve one MediaCache slot lazily right before spawning so >256-icon catalogs
                // never fill the cache with `Loading` entries or starve expanded-card README images.
                let src = app::begin_image_fetches(&ctx.shared, vec![src]).into_iter().next()?;
                let (shared, api, ui_slot) = (ctx.shared.clone(), ctx.api.clone(), ctx.ui.clone());
                Some(async move {
                    if ui_slot.lock_or_recover().is_none() {
                        app::cancel_image_fetches(&shared, std::slice::from_ref(&src));
                        return None;
                    }
                    app::finish_icon_fetch(&shared, &api, src).await
                })
            },
            |src, img| {
                if let Some(img) = img {
                    batch.push((src, img));
                }
                if !batch.is_empty()
                    && (batch.len() >= 12 || last_flush.elapsed() >= std::time::Duration::from_millis(40))
                {
                    let to_patch = std::mem::take(&mut batch);
                    last_flush = std::time::Instant::now();
                    ctx.with_ui(move |ui| view_model::patch_icons(&ui, to_patch));
                }
            },
        )
        .await;
        if completed && !batch.is_empty() && *gen_rx.borrow() == my_gen && ctx.ui.lock_or_recover().is_some() {
            ctx.with_ui(move |ui| view_model::patch_icons(&ui, batch));
        }
    });
}

pub(crate) fn refresh_view_and_icons(ctx: &Ctx) {
    if let Some(targets) = refresh_view_returning_icons(ctx) {
        spawn_icon_fetches_for(ctx, targets);
    }
}

/// Pushes app state to the UI (leaves `install_dir` untouched so unsaved edits persist).
pub(crate) fn refresh_view(ctx: &Ctx) {
    let _ = refresh_view_returning_icons(ctx);
}

/// Coalesces rapid background media/icon completions into a single UI snapshot & repaint (~40ms window).
pub(crate) fn refresh_view_coalesced(ctx: &Ctx) {
    if ctx.ui.lock_or_recover().is_none() {
        return;
    }
    if ctx
        .refresh_pending
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        ctx.refresh_pending.store(false, Ordering::Release);
        refresh_view(&ctx);
    });
}

fn take_view_snapshot(ctx: &Ctx) -> (app::Snapshot, u64, usize, HashSet<String>) {
    let (mut snapshot, seq) = {
        let app = ctx.shared.read_or_recover();
        let seq = ctx.snapshot_seq.fetch_add(1, Ordering::SeqCst) + 1;
        (app.snapshot(), seq)
    };
    if ctx.auto_collapsed_sidebar.load(Ordering::Relaxed) {
        snapshot.sidebar_open = false;
    }
    let cols = ctx.grid_columns.load(Ordering::Relaxed).clamp(1, 4);
    let signing_in = ctx.signing_in.lock_or_recover().clone();
    (snapshot, seq, cols, signing_in)
}

fn apply_snapshot_to_ui(
    ui: &AppWindow,
    shared: &Shared,
    snapshot: app::Snapshot,
    cols: usize,
    signing_in: &HashSet<String>,
) {
    let was_expanded = !ui.get_expanded_key().is_empty();
    apply(ui, snapshot, cols, signing_in);
    if was_expanded && ui.get_expanded_key().is_empty() {
        shared.write_or_recover().set_expanded_key(String::new());
    }
}

/// Synchronously applies the latest snapshot directly on the UI thread (avoids 1-frame stale flashes).
pub(crate) fn refresh_view_sync(ctx: &Ctx, ui: &AppWindow) {
    let (snapshot, _, cols, signing_in) = take_view_snapshot(ctx);
    apply_snapshot_to_ui(ui, &ctx.shared, snapshot, cols, &signing_in);
}

fn refresh_view_returning_icons(ctx: &Ctx) -> Option<Vec<markdown::ImageSource>> {
    if ctx.ui.lock_or_recover().is_none() {
        return None;
    }
    let (mut snapshot, seq, cols, signing_in) = take_view_snapshot(ctx);
    let targets = std::mem::take(&mut snapshot.icon_targets);
    let shared = ctx.shared.clone();
    let snapshot_seq = ctx.snapshot_seq.clone();
    ctx.with_ui(move |ui| {
        if snapshot_seq.load(Ordering::SeqCst) == seq {
            apply_snapshot_to_ui(&ui, &shared, snapshot, cols, &signing_in);
        }
    });
    Some(targets)
}

pub(crate) fn show_result(ctx: &Ctx, result: Result<String>) {
    let (text, is_error) = match result {
        Ok(msg) => (msg, false),
        Err(e) => (format!("{e:#}"), true),
    };
    ctx.with_ui(move |ui| {
        set_status(&ui, &text, is_error);
        if !text.trim().is_empty() {
            show_toast(&ui, &text, is_error);
        }
    });
}
