//! Headless Slint UI tests exercising `AppWindow`, `SettingsState`, `PublishState`,
//! real callback wiring, and the Review Queue diff viewer without a display server.

use std::{
    cell::RefCell,
    collections::VecDeque,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    rc::Rc,
    sync::{mpsc, Arc, Mutex, OnceLock, RwLock},
};

use addon_shared::{
    publish::{
        GuildRoleInfo, PublishStatus, PublishedAddonSummary, SubmissionDiffLine, SubmissionDiffSummary,
        SubmissionFileEntry, SubmissionFilesResponse, SubmissionSummary,
    },
    AddonInfo, AuthInfo, AuthUser,
};
use slint::{
    platform::{
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType, Rgb565Pixel},
        EventLoopProxy, Platform, WindowAdapter,
    },
    ComponentHandle, Model, ModelRc,
};

use crate::{
    api::{Api, RemoteAddon},
    app::App,
    publish_callbacks::{apply_submission_files_to_ui, wire_publish_callbacks},
    settings::{ManagedAddon, Source, SourceKind},
    tray::Tray,
    ui_callbacks::wire_ui_callbacks,
    view_model::{apply, apply_publish, init_static_models, sync_custom_theme_inputs, PublishViewData},
    AppWindow, Colors, Ctx, Drawing, MutexExt, PublishState, RwLockExt, SettingsState,
};

static UI_THREAD: OnceLock<mpsc::Sender<Box<dyn FnOnce() + Send>>> = OnceLock::new();
static SHARED_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static SHARED_API: OnceLock<Api> = OnceLock::new();
static PENDING_EVENTS: Mutex<VecDeque<Box<dyn FnOnce() + Send>>> = Mutex::new(VecDeque::new());

thread_local! {
    static LAST_WIN: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
}

struct TestEventLoopProxy;

impl EventLoopProxy for TestEventLoopProxy {
    fn quit_event_loop(&self) -> Result<(), slint::EventLoopError> {
        Ok(())
    }

    fn invoke_from_event_loop(&self, event: Box<dyn FnOnce() + Send>) -> Result<(), slint::EventLoopError> {
        PENDING_EVENTS.lock_or_recover().push_back(event);
        Ok(())
    }
}

struct HeadlessPlatform;

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let win = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
        LAST_WIN.with(|slot| *slot.borrow_mut() = Some(win.clone()));
        Ok(win)
    }

    fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
        Some(Box::new(TestEventLoopProxy))
    }
}

/// Executes `f` on the single dedicated headless Slint UI thread so every UI test in the
/// binary shares the same Slint platform thread even under parallel `cargo test`.
pub(crate) fn run_on_ui_thread<F>(f: F)
where
    F: FnOnce() + Send + 'static,
{
    let tx = UI_THREAD.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
        std::thread::Builder::new()
            .name("slint-headless-ui-tests".into())
            .spawn(move || {
                let _ = slint::platform::set_platform(Box::new(HeadlessPlatform));
                while let Ok(job) = rx.recv() {
                    job();
                }
            })
            .expect("spawn headless Slint UI test thread");
        tx
    });
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    tx.send(Box::new(move || {
        PENDING_EVENTS.lock_or_recover().clear();
        let res = catch_unwind(AssertUnwindSafe(f));
        PENDING_EVENTS.lock_or_recover().clear();
        let _ = done_tx.send(res);
    }))
    .expect("headless Slint UI test thread exited");
    match done_rx.recv().expect("headless Slint UI test thread panicked") {
        Ok(()) => {}
        Err(payload) => resume_unwind(payload),
    }
}

/// Creates a fresh headless `AppWindow` on the current (dedicated UI) thread.
pub(crate) fn create_headless_window() -> (AppWindow, Rc<MinimalSoftwareWindow>) {
    let ui = AppWindow::new().expect("AppWindow::new should not panic");
    let win = LAST_WIN
        .with(|slot| slot.borrow().clone())
        .expect("window adapter should be created");
    win.set_size(slint::PhysicalSize::new(960, 680));
    (ui, win)
}

fn drain_events() -> usize {
    let mut ran = 0;
    loop {
        let batch: Vec<_> = PENDING_EVENTS.lock_or_recover().drain(..).collect();
        if batch.is_empty() {
            break;
        }
        for ev in batch {
            ev();
            ran += 1;
        }
    }
    ran
}

struct HeadlessHarness {
    _tmp: tempfile::TempDir,
    ui: AppWindow,
    win: Rc<MinimalSoftwareWindow>,
    buf: RefCell<Vec<Rgb565Pixel>>,
    ctx: Ctx,
}

impl HeadlessHarness {
    fn new(configure: impl FnOnce(&mut App)) -> Self {
        Self::new_with_preview(false, configure)
    }

    fn new_preview(configure: impl FnOnce(&mut App)) -> Self {
        Self::new_with_preview(true, configure)
    }

    fn new_with_preview(preview: bool, configure: impl FnOnce(&mut App)) -> Self {
        let (ui, win) = create_headless_window();
        let tmp = tempfile::tempdir().expect("tempdir");
        let settings_path = tmp.path().join("settings.kdl");
        let (mut app, _) = if preview {
            (App::open_preview(tmp.path()), None)
        } else {
            App::open(settings_path)
        };
        app.set_expanded_key(String::new());
        configure(&mut app);

        let runtime = SHARED_RUNTIME.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime")
        });
        let api = SHARED_API.get_or_init(|| Api::new().expect("Api::new")).clone();

        let shared = Arc::new(RwLock::new(app));
        let ctx = Ctx::new(
            shared.clone(),
            api,
            runtime.handle().clone(),
            Some(ui.as_weak()),
            Tray::noop(),
            Drawing::default(),
            preview,
        );

        init_static_models(&ui);
        let first = shared.read_or_recover().snapshot();
        {
            let ss = ui.global::<SettingsState>();
            ss.set_install_dir(first.install_dir.clone().into());
            ss.set_accent_text(first.accent.clone().into());
            sync_custom_theme_inputs(&ui, first.theme, &first.custom_theme);
        }
        apply(&ui, first, 2, &Default::default());
        wire_ui_callbacks(&ui, &ctx);
        wire_publish_callbacks(&ui, &ctx);

        Self {
            _tmp: tmp,
            ui,
            win,
            buf: RefCell::new(Vec::new()),
            ctx,
        }
    }

    /// Flushes queued UI events without rasterizing a software framebuffer (fast path for callback assertions).
    fn pump(&self) -> usize {
        drain_events()
    }

    fn pump_and_render(&self) -> usize {
        let ran = drain_events();
        slint::platform::update_timers_and_animations();
        let size = self.win.size();
        let w = size.width.max(1) as usize;
        let h = size.height.max(1) as usize;
        let mut buf = self.buf.borrow_mut();
        if buf.len() < w * h {
            buf.resize(w * h, Rgb565Pixel(0));
        }
        self.win.draw_if_needed(|renderer| {
            renderer.render(&mut buf[..w * h], w);
        });
        ran
    }

    fn set_scale_and_size(&self, scale_factor: f32, w: u32, h: u32) {
        self.win
            .dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor });
        self.win.set_size(slint::PhysicalSize::new(w, h));
    }
}

fn model_rows<T: 'static>(model: &ModelRc<T>) -> Vec<T> {
    (0..model.row_count()).filter_map(|i| model.row_data(i)).collect()
}

fn find_row<T: 'static>(model: &ModelRc<T>, pred: impl Fn(&T) -> bool) -> Option<T> {
    (0..model.row_count()).filter_map(|i| model.row_data(i)).find(pred)
}

fn signed_source(name: &str, url: &str, auto_update: bool) -> Source {
    Source {
        name: name.into(),
        url: url.into(),
        auto_update,
        ..Source::default()
    }
}

fn auth_info(username: &str, is_reviewer: bool, pending_reviews: usize) -> AuthInfo {
    AuthInfo {
        enabled: true,
        publish_enabled: true,
        is_reviewer,
        pending_reviews,
        user: Some(AuthUser {
            id: "123456789012345678".into(),
            username: username.into(),
        }),
        ..AuthInfo::default()
    }
}

fn publish_status(review_updates: bool, is_reviewer: bool, key: Option<&str>) -> PublishStatus {
    PublishStatus {
        enabled: true,
        review_updates,
        is_reviewer,
        registered_key: key.map(Into::into),
        ..PublishStatus::default()
    }
}

fn publish_view(url: &str, name: &str, auth_user: &str, status: PublishStatus) -> PublishViewData {
    let key = status.registered_key.clone().unwrap_or_default();
    PublishViewData {
        server_url: url.into(),
        server_name: name.into(),
        server_publish_enabled: status.enabled,
        server_review_updates: status.review_updates,
        signed_in: true,
        auth_user: auth_user.into(),
        is_reviewer: status.is_reviewer,
        local_key: key.clone(),
        registered_key: key,
        status: Some(status),
    }
}

fn published_addon(id: &str, name: &str, version: &str, path: &str, author: &str) -> PublishedAddonSummary {
    PublishedAddonSummary {
        id: id.into(),
        name: name.into(),
        version: version.into(),
        release: 1,
        path: path.into(),
        description: format!("{name} description"),
        author: author.into(),
        repo: String::new(),
        branch: String::new(),
        tags: Vec::new(),
        dependencies: Vec::new(),
        keywords: Vec::new(),
        library: false,
        kofi: String::new(),
        owner_id: "123456789012345678".into(),
        owner_name: author.into(),
        is_owner: true,
        is_collaborator: false,
        collaborators: Vec::new(),
        pending_collaborators: Vec::new(),
        sync_files: Vec::new(),
        require_auth: false,
        require_roles: Vec::new(),
        warning: String::new(),
    }
}

fn submission_summary(sub_id: &str, addon_id: &str, name: &str, version: &str, author: &str) -> SubmissionSummary {
    SubmissionSummary {
        submission_id: sub_id.into(),
        addon_id: addon_id.into(),
        name: name.into(),
        version: version.into(),
        path: addon_id.into(),
        description: "Update".into(),
        author: author.into(),
        repo: String::new(),
        tags: Vec::new(),
        submitter_id: "111".into(),
        submitter_name: author.into(),
        is_update: true,
        status: "pending".into(),
        notes: String::new(),
        review_note: String::new(),
        zip_size: 2048,
        zip_sha256: "abc123".into(),
        lua_warnings: Vec::new(),
        sync_files: Vec::new(),
        created_at: "2026-01-01T00:00:00Z".into(),
    }
}

fn diff_line(kind: &str, old_line: Option<u32>, new_line: Option<u32>, text: &str) -> SubmissionDiffLine {
    SubmissionDiffLine {
        kind: kind.into(),
        old_line,
        new_line,
        text: text.into(),
    }
}

fn file_entry(path: &str, change: &str, preview: &str, diff: Vec<SubmissionDiffLine>) -> SubmissionFileEntry {
    SubmissionFileEntry {
        path: path.into(),
        size: preview.len().max(10) as u64,
        sha256: format!("sha_{path}"),
        preview: Some(preview.into()),
        truncated: false,
        change: change.into(),
        diff,
        diff_truncated: false,
    }
}

fn update_files_response(
    sub_id: &str,
    addon_id: &str,
    prev_ver: &str,
    diff_summary: SubmissionDiffSummary,
    files: Vec<SubmissionFileEntry>,
) -> SubmissionFilesResponse {
    SubmissionFilesResponse {
        submission_id: sub_id.into(),
        addon_id: addon_id.into(),
        zip_sha256: "abc123".into(),
        is_update: true,
        previous_version: Some(prev_ver.into()),
        previous_release: Some(1),
        diff_summary: Some(diff_summary),
        files,
    }
}

fn sample_remote(id: &str, name: &str, version: &str, release: u64, sha: &str) -> RemoteAddon {
    RemoteAddon::from_signed(AddonInfo {
        id: id.into(),
        name: name.into(),
        version: version.into(),
        description: format!("Description for {name}"),
        path: id.into(),
        sha256: sha.into(),
        size: 1024,
        release: Some(release),
        ..AddonInfo::default()
    })
}

fn sample_managed(
    id: &str,
    version: &str,
    release: u64,
    sha: &str,
    install_dir: std::path::PathBuf,
    source: Source,
) -> ManagedAddon {
    let name = format!("{}{}", id[..1].to_ascii_uppercase(), &id[1..]);
    ManagedAddon {
        id: id.into(),
        description: format!("Installed {name}"),
        name,
        version: version.into(),
        path: id.into(),
        install_dir,
        source,
        files: vec![format!("{id}/main.lua")],
        sha256: sha.into(),
        release: Some(release),
        ..ManagedAddon::default()
    }
}

#[test]
fn addons_page_callbacks_filter_sort_grid_and_expand() {
    run_on_ui_thread(|| {
        let source_url = "https://guild.example".to_string();
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            let src = signed_source("Guild Addons", &source_url, true);
            app.settings.sources.push(src.clone());
            let dir = app.settings_path.parent().unwrap().to_path_buf();
            app.settings
                .addons
                .push(sample_managed("alpha", "1.0.0", 1, "oldsha", dir.clone(), src.clone()));
            let mut beta = sample_managed("beta", "2.0.0", 2, "betasha", dir, src);
            beta.disabled = true;
            app.settings.addons.push(beta);
            app.remote.insert(
                source_url.clone(),
                Ok(vec![
                    sample_remote("alpha", "Alpha", "1.1.0", 2, "newsha"),
                    sample_remote("beta", "Beta", "2.0.0", 2, "betasha"),
                    sample_remote("gamma", "Gamma", "0.5.0", 1, "gammasha"),
                ]),
            );
        });
        h.pump_and_render();

        assert_eq!(h.ui.get_count_all(), 3);
        assert_eq!(h.ui.get_count_installed(), 2);
        assert_eq!(h.ui.get_count_updates(), 1);
        assert_eq!(h.ui.get_count_disabled(), 1);

        // Filter -> Updates only
        h.ui.invoke_set_filter(2);
        h.pump_and_render();
        assert_eq!(h.ui.get_filter_index(), 2);
        assert_eq!(h.ui.get_addon_count(), 1);

        // Filter -> All, switch to Grid view, expand one card
        h.ui.invoke_set_filter(0);
        h.pump_and_render();
        assert_eq!(h.ui.get_addon_count(), 3);

        h.ui.invoke_set_view_mode(true);
        h.pump_and_render();
        assert!(h.ui.get_grid_view());

        h.ui.invoke_expanded_changed(format!("{source_url}|alpha").into());
        h.pump_and_render();
        assert_eq!(
            h.ctx.shared.read_or_recover().expanded_key.as_deref(),
            Some("https://guild.example|alpha")
        );

        // Sort descending by name
        h.ui.invoke_set_sort(0, true);
        h.pump_and_render();
        assert!(h.ui.get_sort_descending());
    });
}

#[test]
fn settings_state_callbacks_update_accent_dev_mode_and_sources() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings
                .sources
                .push(signed_source("Guild", "https://guild.example", true));
        });
        h.ui.set_show_settings(true);
        h.pump_and_render();

        let ss = h.ui.global::<SettingsState>();
        for tab in 0..=3 {
            ss.set_settings_tab(tab);
            h.pump_and_render();
        }

        ss.invoke_set_accent("#ff5588".into());
        h.pump_and_render();
        assert_eq!(ss.get_accent_text().as_str(), "#ff5588");
        assert_eq!(h.ctx.shared.read_or_recover().settings.accent, "#ff5588");

        ss.invoke_set_development(true, true);
        h.pump_and_render();
        assert!(ss.get_allow_http());
        assert!(ss.get_allow_unsigned());

        ss.invoke_rename_source(0, "Renamed Guild".into());
        h.pump_and_render();
        assert_eq!(h.ctx.shared.read_or_recover().settings.sources[0].name, "Renamed Guild");

        ss.invoke_remove_source(0);
        h.pump_and_render();
        assert!(h.ctx.shared.read_or_recover().settings.sources.is_empty());
        assert_eq!(h.ui.get_sources().row_count(), 0);

        // Settings -> Advanced exposes the diagnostic log path next to settings.kdl.
        h.ui.set_show_settings(true);
        ss.set_settings_tab(3);
        h.pump_and_render();
        assert!(
            ss.get_diagnostic_log_path().as_str().ends_with("last.log"),
            "unexpected diagnostic log path: {}",
            ss.get_diagnostic_log_path()
        );
    });
}

#[test]
fn publish_studio_tabs_tags_and_server_switch_reset() {
    run_on_ui_thread(|| {
        let server_a = "https://a.example".to_string();
        let server_b = "https://b.example".to_string();
        let h = HeadlessHarness::new(|app| {
            for (name, url) in [("Server A", &server_a), ("Server B", &server_b)] {
                let is_b = url == &server_b;
                app.settings.sources.push(signed_source(name, url, true));
                app.source_auth
                    .insert(url.clone(), auth_info("Tester", is_b, usize::from(is_b) * 2));
            }
        });

        assert_eq!(h.ui.get_total_pending_reviews(), 2);
        h.ui.set_show_publish(true);
        h.ui.invoke_open_publish();
        h.pump_and_render();
        assert_eq!(
            h.ui.global::<PublishState>().get_selected_server_url().as_str(),
            server_b
        );
        assert_eq!(h.ui.global::<PublishState>().get_publish_tab(), 3);
        apply_publish(
            &h.ui,
            publish_view(
                &server_a,
                "Server A",
                "Tester",
                PublishStatus {
                    my_addons: vec![PublishedAddonSummary {
                        description: "Owned addon".into(),
                        tags: vec!["ui".into()],
                        ..published_addon("my_addon", "My Addon", "1.0.0", "my_addon", "Tester")
                    }],
                    pending_reviews: vec![SubmissionSummary {
                        submitter_id: "123456789012345678".into(),
                        notes: "Fixed timer".into(),
                        ..submission_summary("sub123", "my_addon", "My Addon", "1.1.0", "Tester")
                    }],
                    ..publish_status(true, true, Some("ed25519:localkey"))
                },
            ),
        );

        let ps = h.ui.global::<PublishState>();
        // Render all 4 tabs (Submit, My Addons, My Submissions, Review Queue).
        for tab in 0..=3 {
            ps.set_publish_tab(tab);
            h.pump_and_render();
        }

        // Toggle preset tags and verify active flags sync.
        ps.set_publish_tab(0);
        ps.invoke_toggle_tag("ui".into());
        ps.invoke_toggle_tag("combat".into());
        assert_eq!(ps.get_draft_tags().as_str(), "ui, combat");
        ps.invoke_toggle_tag("ui".into());
        assert_eq!(ps.get_draft_tags().as_str(), "combat");

        // Set inspector + management state, then switch servers -> must reset cleanly.
        ps.set_inspect_submission_id("sub123".into());
        ps.set_history_addon_id("my_addon".into());
        ps.set_manage_addon_id("my_addon".into());
        ps.set_unpublish_confirm_id("my_addon".into());

        ps.invoke_select_server(server_b.into());
        h.pump_and_render();
        assert_eq!(ps.get_inspect_submission_id().as_str(), "");
        assert_eq!(ps.get_history_addon_id().as_str(), "");
        assert_eq!(ps.get_manage_addon_id().as_str(), "");
        assert_eq!(ps.get_unpublish_confirm_id().as_str(), "");
    });
}

#[test]
fn review_queue_diff_viewer_renders_update_and_toggles() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|_| {});
        h.ui.set_show_publish(true);
        let status = PublishStatus {
            pending_reviews: vec![SubmissionSummary {
                description: "HUD update".into(),
                notes: "Tweaked colors".into(),
                zip_size: 4096,
                ..submission_summary("deadbeef", "raid_hud", "Raid HUD", "1.1.0", "Author")
            }],
            ..publish_status(true, true, Some("ed25519:modkey"))
        };
        apply_publish(&h.ui, publish_view("https://guild.example", "Guild", "Mod", status));

        let ps = h.ui.global::<PublishState>();
        ps.set_publish_tab(3);
        ps.set_inspect_submission_id("deadbeef".into());

        apply_submission_files_to_ui(
            &h.ui,
            update_files_response(
                "deadbeef",
                "raid_hud",
                "1.0.0",
                SubmissionDiffSummary {
                    files_added: 1,
                    files_modified: 1,
                    files_removed: 1,
                    files_unchanged: 1,
                    lines_added: 2,
                    lines_removed: 1,
                },
                vec![
                    file_entry(
                        "raid_hud/main.lua",
                        "modified",
                        "local a = 1\nlocal b = 42\n",
                        vec![
                            diff_line("hunk", None, None, "@@ -1,2 +1,3 @@"),
                            diff_line("ctx", Some(1), Some(1), "local a = 1"),
                            diff_line("del", Some(2), None, "local b = 2"),
                            diff_line("add", None, Some(2), "local b = 42"),
                        ],
                    ),
                    file_entry("raid_hud/new.lua", "added", "-- new file\n", vec![]),
                    file_entry("raid_hud/old.lua", "removed", "-- old file\n", vec![]),
                    file_entry("raid_hud/same.lua", "unchanged", "-- same\n", vec![]),
                ],
            ),
        );

        assert!(ps.get_inspect_is_update());
        assert_eq!(ps.get_inspect_changed_count(), 3);
        assert!(ps.get_inspect_changed_only());
        assert!(ps.get_inspect_show_diff());
        let summary = ps.get_inspect_diff_summary().to_string();
        for expected in [
            "vs v1.0.0 (r1)",
            "~1 modified",
            "+1 added",
            "−1 removed",
            "(+2 / −1 lines)",
        ] {
            assert!(summary.contains(expected), "summary was: {summary}");
        }

        // Render in Diff mode, Full-file mode, All-files filter, and Removed file selected.
        h.pump_and_render();
        ps.set_inspect_show_diff(false);
        h.pump_and_render();
        ps.set_inspect_changed_only(false);
        ps.set_inspect_selected(2);
        h.pump_and_render();

        // When index 0 is unchanged and index 1 is modified, auto-enabling Changed filter selects index 1.
        apply_submission_files_to_ui(
            &h.ui,
            update_files_response(
                "sub-auto",
                "hud",
                "1.0",
                SubmissionDiffSummary {
                    files_modified: 1,
                    files_unchanged: 1,
                    lines_added: 2,
                    lines_removed: 1,
                    ..Default::default()
                },
                vec![
                    file_entry("HUD/readme.txt", "unchanged", "same", vec![]),
                    file_entry(
                        "HUD/main.lua",
                        "modified",
                        "return {}",
                        vec![diff_line("add", None, Some(1), "return {}")],
                    ),
                ],
            ),
        );
        assert!(ps.get_inspect_changed_only());
        assert_eq!(ps.get_inspect_selected(), 1);
        assert!(ps.get_inspect_show_diff());
    });
}

#[test]
fn coalesced_refresh_batches_rapid_background_updates() {
    run_on_ui_thread(|| {
        let source_url = "https://guild.example".to_string();
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            app.settings.sources.push(signed_source("Guild", &source_url, true));
            app.remote.insert(
                source_url.clone(),
                Ok(vec![
                    sample_remote("alpha", "Alpha", "1.0.0", 1, "sha1"),
                    sample_remote("beta", "Beta", "1.0.0", 1, "sha2"),
                ]),
            );
        });
        h.pump();
        assert_eq!(h.ui.get_addon_count(), 2);

        // Trigger 5 rapid coalesced refreshes while mutating state; they should coalesce into 1 UI event.
        h.ctx.shared.write_or_recover().query = "alpha".into();
        for _ in 0..5 {
            crate::refresh_view_coalesced(&h.ctx);
        }
        // Bounded poll instead of a fixed 90ms sleep so slow CI runners don't flake.
        let mut events_ran = 0usize;
        for _ in 0..100 {
            events_ran += h.pump();
            if events_ran > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::thread::sleep(std::time::Duration::from_millis(60));
        events_ran += h.pump();
        assert_eq!(events_ran, 1, "expected rapid refreshes to coalesce into 1 UI update");
        assert_eq!(h.ui.get_addon_count(), 1);
    });
}

#[test]
fn publish_access_policy_panel_and_role_picker_work() {
    run_on_ui_thread(|| {
        let server_a = "https://guild-a.example".to_string();
        let server_b = "https://guild-b.example".to_string();
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.push(signed_source("Guild A", &server_a, true));
            app.settings.sources.push(signed_source("Guild B", &server_b, true));
        });

        h.ui.set_show_publish(true);
        apply_publish(
            &h.ui,
            publish_view(
                &server_a,
                "Guild A",
                "Officer",
                PublishStatus {
                    my_addons: vec![PublishedAddonSummary {
                        description: "Pre-existing addon".into(),
                        owner_id: String::new(),
                        owner_name: "Server catalog".into(),
                        is_owner: false,
                        require_auth: true,
                        require_roles: vec!["111111111111111111".into()],
                        warning: "Officers only".into(),
                        ..published_addon("disk_addon", "Disk Addon", "2.0.0", "DiskAddon", "Guild")
                    }],
                    guild_roles: vec![
                        GuildRoleInfo {
                            id: "111111111111111111".into(),
                            name: "Officer".into(),
                        },
                        GuildRoleInfo {
                            id: "222222222222222222".into(),
                            name: "Raider".into(),
                        },
                    ],
                    ..publish_status(false, true, None)
                },
            ),
        );

        let ps = h.ui.global::<PublishState>();
        ps.set_publish_tab(1);
        let addons_model = ps.get_my_addons();
        assert_eq!(addons_model.row_count(), 1);
        let item = addons_model.row_data(0).unwrap();
        assert!(item.is_server_catalog);
        assert!(item.require_auth);
        assert_eq!(item.require_roles_csv.as_str(), "111111111111111111");
        assert_eq!(item.require_roles_count, 1);
        assert_eq!(item.warning.as_str(), "Officers only");

        // Open the inline Access & Policy panel and toggle Discord role pills.
        ps.set_policy_addon_id("disk_addon".into());
        ps.set_policy_require_auth(false);
        ps.set_policy_roles_csv("".into());
        ps.set_policy_warning("Officers only".into());
        ps.invoke_policy_roles_text_changed("".into());
        h.pump_and_render();

        ps.invoke_toggle_policy_role("111111111111111111".into());
        assert_eq!(ps.get_policy_roles_csv().as_str(), "111111111111111111");
        assert!(ps.get_policy_require_auth(), "selecting a role should auto-enable auth");
        assert!(ps.get_guild_roles().row_data(0).unwrap().selected);
        assert!(!ps.get_guild_roles().row_data(1).unwrap().selected);

        ps.invoke_toggle_policy_role("222222222222222222".into());
        assert_eq!(
            ps.get_policy_roles_csv().as_str(),
            "111111111111111111, 222222222222222222"
        );
        assert!(ps.get_guild_roles().row_data(1).unwrap().selected);
        h.pump_and_render();

        // Removing a role updates CSV and pill selection cleanly.
        ps.invoke_toggle_policy_role("111111111111111111".into());
        assert_eq!(ps.get_policy_roles_csv().as_str(), "222222222222222222");
        assert!(!ps.get_guild_roles().row_data(0).unwrap().selected);
        assert!(ps.get_guild_roles().row_data(1).unwrap().selected);

        // Switching servers clears policy editor state cleanly.
        ps.invoke_select_server(server_b.into());
        h.pump_and_render();
        assert_eq!(ps.get_policy_addon_id().as_str(), "");
        assert!(!ps.get_policy_require_auth());
        assert_eq!(ps.get_policy_roles_csv().as_str(), "");
        assert_eq!(ps.get_policy_warning().as_str(), "");
    });
}

#[test]
fn publish_draft_sync_files_add_toggle_and_remove() {
    run_on_ui_thread(|| {
        let server_url = "https://guild.example".to_string();
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.push(signed_source("Guild", &server_url, false));
        });
        h.ui.set_show_publish(true);
        apply_publish(
            &h.ui,
            publish_view(
                &server_url,
                "Guild",
                "Author",
                publish_status(true, false, Some("ed25519:authorkey")),
            ),
        );

        let ps = h.ui.global::<PublishState>();
        ps.set_publish_tab(0);
        ps.set_draft_path("xonme".into());
        // Case-mismatched folder prefix + Windows backslashes must normalize cleanly to canonical `draft-path`.
        ps.set_draft_sync_target_input("XONME\\.data\\synced\\GuildList.txt".into());
        ps.set_draft_sync_live_input(true);
        ps.invoke_add_draft_sync_file();
        h.pump_and_render();

        let model = ps.get_draft_sync_files();
        assert_eq!(model.row_count(), 1);
        let row = model.row_data(0).unwrap();
        assert_eq!(row.target.as_str(), "xonme/.data/synced/GuildList.txt");
        assert!(row.live);
        assert!(
            !row.included,
            "manual row without local file should stay unchecked until browsed"
        );

        // Overlapping ancestor path must be rejected without adding a second row.
        ps.set_draft_sync_target_input(".data/synced".into());
        ps.invoke_add_draft_sync_file();
        assert_eq!(ps.get_draft_sync_files().row_count(), 1);

        // Toggle live mode off and back on.
        ps.invoke_toggle_draft_sync_live(0);
        assert!(!ps.get_draft_sync_files().row_data(0).unwrap().live);
        ps.invoke_toggle_draft_sync_live(0);
        assert!(ps.get_draft_sync_files().row_data(0).unwrap().live);
        h.pump_and_render();

        // Removing the row clears the list cleanly.
        ps.invoke_remove_draft_sync_file(0);
        h.pump_and_render();
        assert_eq!(ps.get_draft_sync_files().row_count(), 0);

        // Advisory API notes render separately from package warnings and clear on draft reset.
        ps.set_draft_api_note_lines(slint::ModelRc::new(slint::VecModel::from(vec![
            slint::SharedString::from(
                "[api note] main.lua:4: `api.CustomMod` is not listed in api.lua (may be a newer or undocumented AAC API)",
            ),
        ])));
        h.pump_and_render();
        assert_eq!(ps.get_draft_api_note_lines().row_count(), 1);
        assert_eq!(ps.get_draft_warning_lines().row_count(), 0);
        ps.invoke_reset_draft();
        h.pump_and_render();
        assert_eq!(ps.get_draft_api_note_lines().row_count(), 0);
    });
}

#[test]
fn theme_presets_custom_palette_and_color_picker() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|_| {});
        h.ui.set_show_settings(true);
        let ss = h.ui.global::<SettingsState>();
        let colors = h.ui.global::<Colors>();
        let rgb = slint::Color::from_rgb_u8;
        ss.set_settings_tab(3);
        h.pump();

        // Light theme -> light canvas, dark text.
        ss.invoke_set_theme("light".into());
        h.pump();
        assert_eq!(ss.get_theme_preset().as_str(), "light");
        assert_eq!(colors.get_window().red(), 0xf4);
        assert_eq!(colors.get_text().red(), 0x18);

        // High Contrast -> black canvas, white text, border alpha 0x68.
        ss.invoke_set_theme("high-contrast".into());
        h.pump();
        assert_eq!(ss.get_theme_preset().as_str(), "high-contrast");
        assert_eq!(colors.get_window().red(), 0x00);
        assert_eq!(colors.get_text().red(), 0xff);
        assert_eq!(colors.get_border().alpha(), 0x68);

        // Regression: dragging High Contrast window color to #000000 (which flips live preview to Custom,
        // lowering border alpha to 0x17) and cancelling must restore High Contrast's 0x68 border alpha.
        ss.invoke_open_color_picker("window".into());
        ss.invoke_picker_set_wheel(1.0, 0.0);
        ss.invoke_picker_set_value(0.0);
        assert_eq!(ss.get_color_picker_hex().as_str(), "#000000");
        assert_eq!(colors.get_border().alpha(), 0x17);
        ss.invoke_picker_cancel();
        h.pump();
        assert_eq!(ss.get_theme_preset().as_str(), "high-contrast");
        assert_eq!(
            colors.get_border().alpha(),
            0x68,
            "cancelling color picker in High Contrast must restore High Contrast border alpha"
        );

        // Override one slot from High Contrast -> switches to custom while preserving unsaved drafts & other slots.
        ss.set_custom_bar_hex("#223344".into());
        ss.invoke_set_custom_theme_color("window".into(), "#102030".into());
        h.pump();
        assert_eq!(ss.get_theme_preset().as_str(), "custom");
        assert_eq!(ss.get_custom_window_hex().as_str(), "#102030");
        assert_eq!(ss.get_custom_bar_hex().as_str(), "#223344");
        assert_eq!(colors.get_text().red(), 0xff);

        ss.invoke_set_custom_theme_color("bar".into(), "#223344".into());
        h.pump();
        ss.invoke_set_custom_theme_color("window".into(), "".into());
        h.pump();
        assert_eq!(colors.get_window().red(), 0x17);
        let b3 = colors.get_bar();
        assert_eq!((b3.red(), b3.green(), b3.blue()), (0x22, 0x33, 0x44));

        // Curated presets + shareable theme code import.
        for (preset, expected) in [
            ("nord", rgb(0x24, 0x29, 0x33)),
            ("catppuccin", rgb(0x18, 0x18, 0x25)),
            ("rose", rgb(0x19, 0x17, 0x24)),
        ] {
            ss.invoke_set_theme(preset.into());
            h.pump();
            assert_eq!(colors.get_window(), expected);
            if preset == "nord" {
                assert!(ss
                    .get_theme_export_code()
                    .as_str()
                    .starts_with("add-on-me-theme:#242933,"));
            }
        }

        ss.set_theme_import_draft("add-on-me-theme:#121314,#1a1b1c,#222324,#f0f1f2,#ff7eb6".into());
        ss.invoke_import_theme_code(ss.get_theme_import_draft());
        h.pump();
        assert_eq!(ss.get_theme_preset().as_str(), "custom");
        assert_eq!(ss.get_theme_import_draft().as_str(), "");
        assert_eq!(colors.get_window(), rgb(0x12, 0x13, 0x14));
        assert_eq!(h.ui.global::<crate::Theme>().get_accent(), rgb(0xff, 0x7e, 0xb6));

        // Color wheel picker: live preview survives `apply()`, invalid hex sets inline error, cancel reverts, apply persists.
        ss.invoke_open_color_picker("window".into());
        assert!(ss.get_color_picker_open());
        h.pump_and_render();
        ss.invoke_picker_set_wheel(1.0, 0.0);
        ss.invoke_picker_set_value(1.0);
        assert_eq!(ss.get_color_picker_hex().as_str(), "#ff0000");
        assert_eq!(colors.get_window(), rgb(0xff, 0x00, 0x00));

        let snap = h.ctx.shared.read_or_recover().snapshot();
        apply(&h.ui, snap, 2, &Default::default());
        assert_eq!(
            colors.get_window(),
            rgb(0xff, 0x00, 0x00),
            "view_model::apply must not clobber live color picker preview"
        );

        ss.set_color_picker_hex("#xyz".into());
        ss.invoke_picker_apply();
        assert!(ss.get_color_picker_open());
        assert!(!ss.get_color_picker_error().is_empty());

        ss.invoke_picker_cancel();
        h.pump();
        assert!(!ss.get_color_picker_open());
        assert!(ss.get_color_picker_error().is_empty());
        assert_eq!(colors.get_window(), rgb(0x12, 0x13, 0x14));

        ss.invoke_open_color_picker("window".into());
        ss.invoke_picker_set_wheel(1.0, 0.0);
        ss.invoke_picker_set_value(0.5);
        assert_eq!(ss.get_color_picker_hex().as_str(), "#800000");
        ss.set_color_picker_hex("#1e2430".into());
        ss.invoke_picker_set_hex("#1e2430".into());
        ss.invoke_picker_apply();
        h.pump();
        assert_eq!(colors.get_window(), rgb(0x1e, 0x24, 0x30));

        ss.invoke_open_color_picker("accent".into());
        ss.invoke_picker_set_wheel(0.0, 1.0);
        ss.invoke_picker_set_value(1.0);
        ss.invoke_picker_apply();
        h.pump_and_render();
        assert!(!ss.get_color_picker_open());
        assert_eq!(h.ui.global::<crate::Theme>().get_accent(), rgb(0x80, 0xff, 0x00));
    });
}

#[test]
fn publish_draft_live_validation_quick_pick_and_diff_stepping() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|_| {});
        h.ui.set_show_publish(true);
        apply_publish(
            &h.ui,
            publish_view(
                "https://guild.example",
                "Guild",
                "Author",
                PublishStatus {
                    my_addons: vec![PublishedAddonSummary {
                        description: "Raid HUD overlay".into(),
                        repo: "https://github.com/test/raid-hud".into(),
                        branch: "main".into(),
                        tags: vec!["raid".into(), "ui".into()],
                        keywords: vec!["hud".into()],
                        owner_id: "111".into(),
                        ..published_addon("raid_hud", "Raid HUD", "1.0.0", "RaidHUD", "Author")
                    }],
                    ..publish_status(true, true, Some("ed25519:key"))
                },
            ),
        );

        let ps = h.ui.global::<PublishState>();
        assert_eq!(ps.get_my_updatable_addon_labels().row_count(), 1);

        // Quick-pick existing addon in Push Update mode.
        ps.invoke_pick_updatable_addon(0);
        assert!(ps.get_draft_is_update());
        assert_eq!(ps.get_draft_id().as_str(), "raid_hud");
        assert_eq!(ps.get_draft_path().as_str(), "RaidHUD");
        assert!(!ps.get_draft_ready(), "not ready until zip/folder is chosen");

        // Invalid ID triggers live inline error.
        ps.set_draft_id("bad id!!".into());
        ps.invoke_draft_field_edited();
        assert!(!ps.get_draft_id_error().is_empty());
        assert!(!ps.get_draft_ready());

        // Fixing ID and setting a zip marks draft ready.
        ps.set_draft_id("raid_hud".into());
        ps.set_draft_zip("/tmp/raid_hud.zip".into());
        ps.invoke_draft_field_edited();
        assert!(ps.get_draft_id_error().is_empty());
        assert!(ps.get_draft_ready());

        // Diff file stepping skips unchanged files when changed_only is active.
        apply_submission_files_to_ui(
            &h.ui,
            update_files_response(
                "sub1",
                "raid_hud",
                "1.0.0",
                SubmissionDiffSummary {
                    files_added: 1,
                    files_modified: 1,
                    files_unchanged: 1,
                    lines_added: 1,
                    ..Default::default()
                },
                vec![
                    file_entry(
                        "RaidHUD/main.lua",
                        "modified",
                        "a",
                        vec![diff_line("add", None, Some(1), "a")],
                    ),
                    file_entry("RaidHUD/unchanged.lua", "unchanged", "b", vec![]),
                    file_entry("RaidHUD/new.lua", "added", "c", vec![]),
                ],
            ),
        );
        assert_eq!(ps.get_inspect_selected(), 0);
        ps.invoke_step_inspect_file(1);
        assert_eq!(ps.get_inspect_selected(), 2, "should skip unchanged index 1");
        ps.invoke_step_inspect_file(-1);
        assert_eq!(ps.get_inspect_selected(), 0);

        // Open expanded diff modal + shortcuts dialog and render both cleanly.
        ps.set_inspect_modal_open(true);
        h.pump_and_render();
        ps.set_inspect_modal_open(false);
        h.ui.set_show_shortcuts(true);
        h.pump_and_render();

        // Copied feedback sets copied_tag immediately.
        h.ui.invoke_copied_to_clipboard("settings-path".into());
        assert_eq!(
            h.ui.global::<SettingsState>().get_copied_tag().as_str(),
            "settings-path"
        );

        // Render toast, error status popover, and InstallLocalDialog (both tabs) at 1.25x scale.
        h.set_scale_and_size(1.25, 1200, 850);
        h.ui.set_status("Long status message that wraps across multiple lines to verify popover layout.".into());
        h.ui.set_status_is_error(true);
        h.ui.set_toast_message("Installed addon successfully.".into());
        h.ui.set_toast_visible(true);
        h.pump_and_render();
        h.ui.set_show_status_popover(true);
        h.pump_and_render();
        h.ui.set_show_status_popover(false);
        h.ui.set_show_local(true);
        h.ui.set_local_install_mode(0);
        h.pump_and_render();
        h.ui.set_local_install_mode(1);
        h.pump_and_render();
        h.ui.set_show_local(false);
        h.pump_and_render();
    });
}

#[test]
fn dashboard_tags_github_section_updates_and_drop_overlay() {
    run_on_ui_thread(|| {
        let source_url = "https://guild.example".to_string();
        let fake_addons_dir = std::env::temp_dir().join("fake-addons");
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            app.settings.default_install_dir = Some(fake_addons_dir.clone());
            app.settings.sources.push(signed_source("Guild", &source_url, false));
            let mut a1 = sample_remote("raid_hud", "Raid HUD", "2.0.0", 2, "sha1_new");
            a1.info.tags = vec!["raid".into(), "ui".into()];
            let mut a2 = sample_remote("ui_bar", "UI Bar", "1.0.0", 1, "sha2");
            a2.info.tags = vec!["ui".into()];
            let mut m1 = sample_managed(
                "raid_hud",
                "1.0.0",
                1,
                "sha1_old",
                fake_addons_dir.clone(),
                app.settings.sources[0].clone(),
            );
            m1.name = "Raid HUD".into();
            m1.path = "RaidHud".into();
            m1.tags = vec!["raid".into(), "ui".into()];
            let mut m_gh = sample_managed(
                "gh_mod",
                "1.0",
                0,
                "abc",
                fake_addons_dir.clone(),
                Source::github("https://github.com/alice/gh_mod".into()),
            );
            m_gh.release = None;
            m_gh.name = "GH Mod".into();
            m_gh.path = "GHMod".into();
            m_gh.repo = "alice/gh_mod".into();
            app.settings.addons.push(m1);
            app.settings.addons.push(m_gh);
            app.remote.insert(source_url.clone(), Ok(vec![a1, a2]));
            app.toggle_section(&source_url);
        });
        h.pump();
        assert_eq!(h.ui.get_addon_count(), 3);
        assert_eq!(h.ui.get_total_addon_count(), 3);
        let items = h.ui.get_items();
        let heading_item = items.row_data(0).unwrap();
        assert_eq!(heading_item.kind.as_str(), "source");
        assert_eq!(heading_item.updates, 1);
        let gh_heading = find_row(&items, |it| {
            it.kind == "source" && it.key.as_str() == crate::app::GITHUB_SECTION
        })
        .expect("GitHub heading should be present");
        assert_eq!(gh_heading.section.as_str(), "github");

        // Dashboard shows only installed addons across all sources.
        h.ui.invoke_select_source("__dashboard__".into());
        h.pump();
        assert_eq!(h.ui.get_selected_source().as_str(), "__dashboard__");
        assert_eq!(h.ui.get_addon_count(), 2);
        let dash_heading = h.ui.get_items().row_data(0).unwrap();
        assert_eq!(dash_heading.section.as_str(), "dashboard");
        assert_eq!(dash_heading.updates, 1);

        // Switch back to All sources before testing tag toggles.
        h.ui.invoke_select_source("__all__".into());
        h.pump();

        h.ui.invoke_toggle_search_tag("ui".into());
        h.pump();
        assert_eq!(h.ui.get_search().as_str(), "#ui");
        assert_eq!(h.ui.get_addon_count(), 2);
        assert_eq!(h.ui.get_total_addon_count(), 3);
        let first_card = h.ui.get_items().row_data(1).unwrap().addon;
        assert_eq!(first_card.tag_active.row_data(0), Some(false));
        assert_eq!(first_card.tag_active.row_data(1), Some(true));

        h.ui.invoke_toggle_search_tag("raid".into());
        h.pump();
        assert_eq!(h.ui.get_search().as_str(), "#ui #raid");
        assert_eq!(h.ui.get_addon_count(), 1);
        let matched_card = h.ui.get_items().row_data(1).unwrap().addon;
        assert_eq!(matched_card.tag_active.row_data(0), Some(true));
        assert_eq!(matched_card.tag_active.row_data(1), Some(true));

        h.ui.invoke_toggle_search_tag("UI".into());
        h.pump();
        assert_eq!(h.ui.get_search().as_str(), "#raid");
        h.ui.invoke_toggle_search_tag("raid".into());
        h.pump();
        assert_eq!(h.ui.get_search().as_str(), "");
        assert_eq!(h.ui.get_addon_count(), 3);

        // Render expanded card, emphasized updates button, full-window drag overlay, and 1.25x scale.
        let card_key = format!("{source_url}|raid_hud");
        h.ui.set_expanded_key(card_key.clone().into());
        h.ui.invoke_expanded_changed(card_key.into());
        h.set_scale_and_size(1.25, 1200, 850);
        h.ui.set_pending_update_count(3);
        h.pump_and_render();
        h.ui.set_dragging_file(true);
        h.pump_and_render();
        h.ui.set_dragging_file(false);
        h.ui.set_window_maximized(true);
        h.pump_and_render();
    });
}

#[test]
fn source_icons_render_in_sidebar_headings_and_settings() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.sources.push(Source {
                name: "ArcheAge Classic".into(),
                url: crate::api::CLASSIC_CATALOG_URL.into(),
                kind: SourceKind::Classic,
                ..Source::default()
            });
            app.settings
                .sources
                .push(signed_source("House of Mantis", "https://mantis.example", false));
            app.source_auth.insert(
                "https://mantis.example".into(),
                AuthInfo {
                    server_icon: Some("/api/icon?v=deadbeef0001".into()),
                    ..Default::default()
                },
            );
            let icon_src =
                crate::markdown::ImageSource::Remote("https://mantis.example/api/icon?v=deadbeef0001".into());
            let decoded = Arc::new(crate::markdown::DecodedImage::from_rgba(
                2,
                2,
                [0x20u8, 0x90, 0xf0, 0xff].repeat(4),
            ));
            app.media
                .write()
                .unwrap()
                .images
                .insert(icon_src, crate::app::ImageState::Loaded(Some(decoded)));
        });

        h.set_scale_and_size(1.25, 1200, 850);
        h.pump_and_render();

        let sidebar = h.ui.get_sidebar_sources();
        let classic_sb =
            find_row(&sidebar, |s| s.key.as_str() == crate::api::CLASSIC_CATALOG_URL).expect("classic sidebar row");
        assert!(classic_sb.is_classic);
        assert!(!classic_sb.has_icon);

        let mantis_sb = find_row(&sidebar, |s| s.key.as_str() == "https://mantis.example").expect("mantis sidebar row");
        assert!(!mantis_sb.is_classic);
        assert!(mantis_sb.has_icon);

        let items = h.ui.get_items();
        let classic_hd = find_row(&items, |it| {
            it.kind == "source" && it.key.as_str() == crate::api::CLASSIC_CATALOG_URL
        })
        .expect("classic heading");
        assert!(classic_hd.is_classic);

        let mantis_hd = find_row(&items, |it| {
            it.kind == "source" && it.key.as_str() == "https://mantis.example"
        })
        .expect("mantis heading");
        assert!(mantis_hd.has_source_icon);

        // Open Settings -> Sources tab and verify both server cards render with their icons.
        h.ui.set_show_settings(true);
        h.ui.global::<SettingsState>().set_settings_tab(0);
        h.pump_and_render();
        let mantis_src = find_row(&h.ui.get_sources(), |s| s.url.as_str() == "https://mantis.example")
            .expect("mantis settings source");
        assert!(mantis_src.has_icon);
        assert_eq!(mantis_src.initial.as_str(), "H");
    });
}

#[test]
fn pagination_row_179_expand_grid_icon_patch_and_preview_isolation() {
    run_on_ui_thread(|| {
        // 1. Sliding-window pagination: expanding the last visible row in a full 3-page window (index 179)
        // must keep its `addon-details` row in-window instead of clipping it off the bottom.
        let source_url = "https://big.example".to_string();
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            app.settings.sources.push(signed_source("Big", &source_url, false));
            let remotes: Vec<RemoteAddon> = (0..240)
                .map(|i| {
                    let mut r = sample_remote(
                        &format!("mod_{i:03}"),
                        &format!("Mod {i:03}"),
                        "1.0.0",
                        1,
                        &format!("sha{i}"),
                    );
                    r.info.icon = Some(format!("/api/addons/mod_{i:03}/icon"));
                    r
                })
                .collect();
            app.remote.insert(source_url.clone(), Ok(remotes));
            app.toggle_section(&source_url);
        });
        h.pump();

        // Advance from Page 1 (0..60) -> Page 2 (0..120) -> Page 3 (0..180).
        assert!(crate::view_model::load_more_list_items(&h.ui));
        assert!(crate::view_model::load_more_list_items(&h.ui));
        let last_visible_id = {
            let items = h.ui.get_items();
            // Item 0 is heading, items 1..180 are addons, last item is `load-more`.
            let last_addon = items.row_data(items.row_count() - 2).unwrap();
            assert_eq!(last_addon.kind.as_str(), "addon");
            last_addon.addon.id.to_string()
        };
        let expand_key = format!("{source_url}|{last_visible_id}");
        h.ui.set_expanded_key(expand_key.clone().into());
        h.ui.invoke_expanded_changed(expand_key.into());
        h.pump();
        let has_details = find_row(&h.ui.get_items(), |it| {
            it.kind.as_str() == "addon-details" && it.addon.id.as_str() == last_visible_id
        })
        .is_some();
        assert!(
            has_details,
            "expanding the last visible row in a 3-page window must keep its addon-details row mounted"
        );

        // Collapse and slide forward to Page 4 (60..240) and back via `load_prev_list_items`.
        h.ui.set_expanded_key("".into());
        h.ui.invoke_expanded_changed("".into());
        h.pump();
        assert!(crate::view_model::load_more_list_items(&h.ui));
        assert_eq!(h.ui.get_items().row_data(0).unwrap().kind.as_str(), "load-prev");
        assert!(crate::view_model::load_prev_list_items(&h.ui));

        // 2. Grid-mode icon patching must still update the live row even after an intervening `apply()`
        // keeps an older identical `Rc<VecModel<AddonRow>>` on the live `ListItem`.
        crate::view_model::reset_list_pagination();
        h.ui.invoke_set_view_mode(true);
        h.pump();
        for _ in 0..2 {
            let snap = h.ctx.shared.read_or_recover().snapshot();
            apply(&h.ui, snap, 2, &Default::default());
        }

        let decoded = Arc::new(crate::markdown::DecodedImage::from_rgba(2, 2, vec![0xff; 16]));
        let grid_icon = |id: &str| crate::markdown::ImageSource::SourceIcon {
            source_url: source_url.clone(),
            url: format!("{source_url}/api/addons/{id}/icon"),
        };
        crate::view_model::patch_icons(
            &h.ui,
            vec![(grid_icon("mod_000"), decoded.clone()), (grid_icon("mod_200"), decoded)],
        );
        let first_grid_row =
            find_row(&h.ui.get_items(), |it| it.kind.as_str() == "addon-grid-row").expect("grid row present");
        let card0 = first_grid_row.grid_cards.row_data(0).unwrap();
        assert_eq!(card0.id.as_str(), "mod_000");
        assert!(
            card0.has_icon,
            "Grid card icon must patch live VecModel even after intervening apply()"
        );
        // Load page containing `mod_200` and confirm off-window patched icon is preserved.
        while crate::view_model::load_more_list_items(&h.ui) {}
        let mod_200 = model_rows(&h.ui.get_items())
            .into_iter()
            .filter(|it| it.kind.as_str() == "addon-grid-row")
            .flat_map(|it| model_rows(&it.grid_cards))
            .find(|c| c.id.as_str() == "mod_200")
            .expect("mod_200 present after loading tail page");
        assert!(
            mod_200.has_icon,
            "off-window Grid icon patch must persist across page loads"
        );
    });
}

#[test]
fn preview_mode_blocks_os_mutating_settings() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new_preview(|_| {});
        let ss = h.ui.global::<SettingsState>();
        let orig_dir = ss.get_install_dir().to_string();
        let assert_blocked = || {
            h.pump();
            assert!(h.ui.get_status_is_error());
            assert!(h.ui.get_status().as_str().contains("--preview"));
        };

        ss.invoke_set_auto_detect_install_dir(true);
        assert_blocked();
        assert_eq!(ss.get_install_dir().as_str(), orig_dir);

        ss.invoke_set_autostart(true);
        assert_blocked();

        h.ui.invoke_respond_autostart_prompt(true);
        assert_blocked();

        ss.invoke_apply_app_update();
        assert_blocked();
    });
}

#[test]
fn ram_optimizations_lazy_wheel_modal_cleanup_readme_slice_and_in_place_icon_patch() {
    run_on_ui_thread(|| {
        let source_url = "https://guild.example".to_string();
        let addon_icon_url = "https://guild.example/api/addons/alpha/icon".to_string();
        let server_icon_url = "https://guild.example/api/icon?v=1234567890ab".to_string();
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            app.settings.sources.push(signed_source("Guild", &source_url, false));
            app.source_auth.insert(
                source_url.clone(),
                AuthInfo {
                    server_icon: Some("/api/icon?v=1234567890ab".into()),
                    ..Default::default()
                },
            );
            let mut remote = sample_remote("alpha", "Alpha", "1.0.0", 1, "sha1");
            remote.info.icon = Some("/api/addons/alpha/icon".into());
            remote.info.long_description = (1..=12)
                .map(|i| format!("## Section {i}\n\nParagraph {i}\n"))
                .collect::<Vec<_>>()
                .join("\n");
            app.remote.insert(source_url.clone(), Ok(vec![remote]));
            app.expanded_sections.insert(source_url.clone());
        });

        h.pump_and_render();

        // 1. Color wheel is NOT eagerly generated on window open; opens lazily and clears on cancel.
        let ss = h.ui.global::<SettingsState>();
        assert_eq!(
            ss.get_color_picker_wheel().size(),
            slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(0, 0).size()
        );
        ss.invoke_open_color_picker("accent".into());
        assert_eq!(ss.get_color_picker_wheel().size().width, 220);
        ss.invoke_picker_cancel();
        assert_eq!(ss.get_color_picker_wheel().size().width, 0);

        // 2. Expanded card slices inline readme_blocks to <= 8 while ReadmeDialog loads all blocks & clears on close.
        let card_key = format!("{source_url}|alpha");
        h.ui.set_expanded_key(card_key.clone().into());
        h.ui.invoke_expanded_changed(card_key.into());
        h.pump_and_render();
        let row = find_row(&h.ui.get_items(), |it| it.kind == "addon" && it.addon.id == "alpha")
            .expect("alpha addon row present");
        let expanded = h.ui.get_expanded_details();
        assert_eq!(expanded.readme_blocks.row_count(), 8);
        assert!(expanded.readme_total_blocks > 8);
        assert!(!row.addon.has_icon);

        h.ui.invoke_open_readme_dialog(source_url.clone().into(), "alpha".into());
        h.pump_and_render();
        assert!(h.ui.get_show_readme());
        assert_eq!(
            h.ui.get_readme_dialog_blocks().row_count(),
            expanded.readme_total_blocks as usize
        );
        h.ui.set_show_readme(false);
        h.pump_and_render();
        assert_eq!(h.ui.get_readme_dialog_blocks().row_count(), 0);

        // 3. In-place icon patching updates List addon, List heading, Sidebar, and Settings without apply().
        let decoded = Arc::new(crate::markdown::DecodedImage::from_rgba(2, 2, vec![0xff; 16]));
        let addon_icon_src = crate::markdown::ImageSource::SourceIcon {
            source_url: source_url.clone(),
            url: addon_icon_url,
        };
        let server_icon_src = crate::markdown::ImageSource::Remote(server_icon_url);
        crate::view_model::patch_icons(
            &h.ui,
            vec![(addon_icon_src, decoded.clone()), (server_icon_src, decoded)],
        );
        let items = h.ui.get_items();
        assert!(
            find_row(&items, |it| it.kind == "addon" && it.addon.id == "alpha")
                .unwrap()
                .addon
                .has_icon
        );
        assert!(
            find_row(&items, |it| it.kind == "source" && it.key == source_url)
                .unwrap()
                .has_source_icon
        );
        assert!(
            find_row(&h.ui.get_sidebar_sources(), |s| s.key == source_url)
                .unwrap()
                .has_icon
        );
        assert!(h.ui.get_sources().row_data(0).unwrap().has_icon);

        // 4. Closing Settings and Publish clears heavy models (changelog_items, inspect_files).
        h.ui.set_show_settings(true);
        h.pump_and_render();
        crate::view_model::apply_changelog(
            &h.ui,
            "https://github.com/plushie-aa/add-on-me",
            &[crate::api::ChangelogRelease {
                tag: "v0.5.0".into(),
                title: "v0.5.0".into(),
                date: "2026-12-09".into(),
                body: "- Test".into(),
                url: "https://github.com/plushie-aa/add-on-me/releases/tag/v0.5.0".into(),
                prerelease: false,
            }],
            "0.5.0",
        );
        assert_eq!(ss.get_changelog_items().row_count(), 1);
        h.ui.set_show_settings(false);
        h.pump_and_render();
        assert_eq!(ss.get_changelog_items().row_count(), 0);
    });
}

#[cfg(target_os = "linux")]
fn read_linux_rss_mb() -> (f64, f64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let parse_kb = |prefix: &str| -> f64 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(prefix))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|n| n.parse::<f64>().ok())
            .unwrap_or(0.0)
            / 1024.0
    };
    (parse_kb("VmRSS:"), parse_kb("VmHWM:"))
}

/// Measures actual RSS across large addon catalogs (List, Grid, icons, and tray-idle trim).
/// Run manually with: `cargo test -p add-on-me bench_large_addon_list_ram -- --ignored --nocapture`
#[cfg(target_os = "linux")]
#[test]
#[ignore]
fn bench_large_addon_list_ram() {
    run_on_ui_thread(|| {
        let trim = || unsafe {
            libc::malloc_trim(0);
        };
        let report = |label: &str| {
            trim();
            let (rss, hwm) = read_linux_rss_mb();
            eprintln!("[ram-bench] {label:<42} RSS = {rss:6.1} MiB   Peak(HWM) = {hwm:6.1} MiB");
        };

        report("0. baseline (before AppWindow)");

        let source_url = "https://bench.example".to_string();
        let make_remotes = |n: usize, with_icon: bool| -> Vec<RemoteAddon> {
            (0..n)
                .map(|i| {
                    let mut r = sample_remote(
                        &format!("addon_{i:04}"),
                        &format!("Benchmark Addon #{i:04}"),
                        "1.2.3",
                        (i as u64) + 1,
                        &format!("{i:064x}"),
                    );
                    r.info.author = format!("Author{}", i % 37);
                    r.info.description =
                        "Compact description for benchmarking realistic Slint AddonCard widget memory usage.".into();
                    r.info.tags = vec!["ui".into(), "hud".into(), format!("cat{}", i % 8)];
                    r.info.downloads = Some((i as u64 + 1) * 42);
                    r.info.like_percentage = Some(92);
                    if with_icon {
                        r.info.icon = Some(format!("/api/addons/addon_{i:04}/icon"));
                    }
                    r
                })
                .collect()
        };

        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            app.settings
                .sources
                .push(signed_source("Benchmark Catalog", &source_url, false));
            app.settings.view_mode = crate::settings::ViewMode::List;
            app.remote.insert(source_url.clone(), Ok(Vec::new()));
        });
        h.pump_and_render();
        report("1. empty AppWindow (0 addons)");

        for &count in &[100usize, 300, 500, 1000] {
            let remotes = make_remotes(count, false);
            {
                let mut app = h.ctx.shared.write_or_recover();
                app.settings.view_mode = crate::settings::ViewMode::List;
                app.expanded_sections.remove(&source_url);
                app.remote.insert(source_url.clone(), Ok(remotes));
            }
            let snap = h.ctx.shared.read_or_recover().snapshot();
            apply(&h.ui, snap, 2, &Default::default());
            h.pump_and_render();
            report(&format!("2.{count} addons (collapsed section)"));

            {
                let mut app = h.ctx.shared.write_or_recover();
                app.expanded_sections.insert(source_url.clone());
                app.settings.view_mode = crate::settings::ViewMode::List;
            }
            let snap = h.ctx.shared.read_or_recover().snapshot();
            apply(&h.ui, snap, 2, &Default::default());
            h.pump_and_render();
            report(&format!("3.{count} addons (expanded List)"));

            {
                let mut app = h.ctx.shared.write_or_recover();
                app.settings.view_mode = crate::settings::ViewMode::Grid;
            }
            let snap = h.ctx.shared.read_or_recover().snapshot();
            apply(&h.ui, snap, 2, &Default::default());
            h.pump_and_render();
            report(&format!("4.{count} addons (expanded Grid 2-col)"));
        }

        // 200 addons with 72x72 decoded RGBA8 icons populated in MediaCache + IMAGE_CACHE.
        {
            let remotes = make_remotes(200, true);
            let mut app = h.ctx.shared.write_or_recover();
            app.settings.view_mode = crate::settings::ViewMode::List;
            app.expanded_sections.insert(source_url.clone());
            app.remote.insert(source_url.clone(), Ok(remotes));
            let mut media = app.media.write_or_recover();
            for i in 0..200 {
                let src = crate::markdown::ImageSource::SourceIcon {
                    source_url: source_url.clone(),
                    url: format!("{source_url}/api/addons/addon_{i:04}/icon"),
                };
                let dim = crate::markdown::MAX_ICON_DIM;
                let img = Arc::new(crate::markdown::DecodedImage::from_rgba(
                    dim,
                    dim,
                    vec![(i & 0xff) as u8; (dim * dim * 4) as usize],
                ));
                media.images.insert(src, crate::app::ImageState::Loaded(Some(img)));
            }
        }
        let snap = h.ctx.shared.read_or_recover().snapshot();
        apply(&h.ui, snap, 2, &Default::default());
        h.pump_and_render();
        report("5. 200 addons + 200 decoded 72x72 icons");

        // Simulate close_to_tray(): clear caches, trim_for_idle, drop AppWindow.
        h.ctx.shared.write_or_recover().trim_for_idle();
        h.ctx.api.trim_cache_for_idle();
        crate::view_model::clear_image_cache();
        drop(h);
        report("6. after tray close + trim_for_idle()");
    });
}

#[test]
fn discovery_shelf_top_tags_and_updated_sort() {
    run_on_ui_thread(|| {
        let url = "https://aac.gaijin.dev";
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.sources.push(Source {
                name: "ArcheAge Classic".into(),
                url: url.into(),
                kind: SourceKind::Classic,
                ..Source::default()
            });
            app.settings.selected_source = Some(url.into());
            app.settings.installed_first = false;
            let mk = |id: &str, name: &str, tags: &[&str], dl: u64, like: Option<u8>, pub_at: &str| RemoteAddon {
                info: AddonInfo {
                    id: id.into(),
                    name: name.into(),
                    version: "1.0.0".into(),
                    path: id.into(),
                    author: "Tester".into(),
                    description: format!("Description for {name}"),
                    tags: tags.iter().map(|s| (*s).into()).collect(),
                    downloads: Some(dl),
                    like_percentage: like,
                    votes: Some(12),
                    added_at: Some("2025-01-01T00:00:00Z".into()),
                    published_at: Some(pub_at.into()),
                    ..AddonInfo::default()
                },
                has_release: true,
            };
            app.remote.insert(
                url.into(),
                Ok(vec![
                    mk(
                        "alpha",
                        "Alpha Bars",
                        &["ui", "hud"],
                        5_400,
                        Some(98),
                        "2025-05-01T00:00:00Z",
                    ),
                    mk(
                        "beta",
                        "Beta Combat",
                        &["combat", "ui"],
                        1_200,
                        Some(91),
                        "2026-12-08T00:00:00Z",
                    ),
                    mk(
                        "gamma",
                        "Gamma Trade",
                        &["trade", "ui"],
                        400,
                        Some(85),
                        "2026-12-11T00:00:00Z",
                    ),
                    mk(
                        "delta",
                        "Delta Raid",
                        &["raid", "combat"],
                        8_200,
                        Some(99),
                        "2025-03-01T00:00:00Z",
                    ),
                ]),
            );
        });
        h.pump_and_render();

        // Top tags and discovery shelf populate and render in wide, compact, and collapsed states.
        let top_tags = model_rows(&h.ui.get_top_tags());
        assert!(top_tags.len() >= 4, "expected top tags, got {top_tags:?}");
        assert_eq!(top_tags[0].tag.as_str(), "ui");
        assert_eq!(top_tags[0].count, 3);
        assert!(!top_tags[0].active);

        let disc = model_rows(&h.ui.get_discovery_items());
        assert_eq!(disc.len(), 4);
        assert_eq!(disc[0].id.as_str(), "gamma");
        assert_eq!(disc[0].badge.as_str(), "Updated");

        h.ui.set_compact_window(true);
        h.pump_and_render();
        h.ui.set_discovery_collapsed(true);
        h.pump_and_render();
        h.ui.set_discovery_collapsed(false);
        h.ui.set_compact_window(false);
        h.pump_and_render();

        // Toggling a top tag updates search, highlights the tag pill, and hides the discovery shelf.
        h.ui.invoke_toggle_search_tag("ui".into());
        h.pump_and_render();
        assert_eq!(h.ui.get_search().as_str(), "#ui");
        let ui_tag = find_row(&h.ui.get_top_tags(), |t| t.tag == "ui").expect("ui tag present");
        assert!(ui_tag.active);
        assert_eq!(h.ui.get_discovery_items().row_count(), 0);

        h.ui.invoke_toggle_search_tag("ui".into());
        h.pump_and_render();
        assert_eq!(h.ui.get_search().as_str(), "");
        assert_eq!(h.ui.get_discovery_items().row_count(), 4);

        // Selecting SortBy::Updated via set_sort sorts newest published_at first.
        let updated_idx = crate::settings::SortBy::ALL
            .iter()
            .position(|&s| s == crate::settings::SortBy::Updated)
            .unwrap() as i32;
        h.ui.invoke_set_sort(updated_idx, false);
        h.pump_and_render();
        assert_eq!(
            h.ctx.shared.read_or_recover().settings.sort,
            crate::settings::SortBy::Updated
        );
        let addon_ids: Vec<String> = model_rows(&h.ui.get_items())
            .into_iter()
            .filter(|it| it.kind == "addon")
            .map(|it| it.addon.id.to_string())
            .collect();
        assert_eq!(addon_ids, vec!["gamma", "beta", "alpha", "delta"]);

        // Clicking a discovery card focuses/searches and expands its details panel.
        h.ui.invoke_focus_discovery_addon(url.into(), "delta".into(), "Delta Raid".into());
        h.pump_and_render();
        assert_eq!(h.ui.get_search().as_str(), "Delta Raid");
        assert_eq!(h.ui.get_expanded_key().as_str(), format!("{url}|delta"));
        assert!(find_row(&h.ui.get_items(), |it| it.kind == "addon-details").is_some());
    });
}

#[test]
fn bundled_discord_onboarding_modal_renders_and_transitions() {
    run_on_ui_thread(|| {
        let tmp = tempfile::tempdir().unwrap();
        let pub_key = "ed25519:ctdJmkU3NMRW5EuxOsd2oKwjZXkCSqMffggL6V4n1UY=";
        let guild_url = "https://guild.onboarding.example";
        let bundled = tmp.path().join("add-on-me.kdl");
        std::fs::write(
            &bundled,
            format!(
                "welcome \"Welcome raiders!\"\n\
                 appearance accent=\"#ff7eb6\"\n\
                 source \"Guild Raid\" url=\"{guild_url}\" key=\"{pub_key}\" require-discord=#true\n"
            ),
        )
        .unwrap();

        let (ui, win) = create_headless_window();
        let (mut app, _) = App::open_with_bundled(tmp.path().join("settings.kdl"), Some(&bundled));
        app.set_expanded_key(String::new());
        let shared = Arc::new(RwLock::new(app));
        let rt = SHARED_RUNTIME.get_or_init(|| tokio::runtime::Runtime::new().expect("rt"));
        let api = SHARED_API.get_or_init(|| Api::new().expect("api")).clone();
        let ctx = Ctx::new(
            shared.clone(),
            api,
            rt.handle().clone(),
            Some(ui.as_weak()),
            Tray::noop(),
            Drawing::default(),
            false,
        );
        init_static_models(&ui);
        wire_ui_callbacks(&ui, &ctx);
        let h = HeadlessHarness {
            _tmp: tmp,
            ui,
            win,
            buf: RefCell::new(Vec::new()),
            ctx,
        };
        let snap0 = h.ctx.shared.read_or_recover().snapshot();
        apply(&h.ui, snap0, 2, &Default::default());
        h.pump_and_render();

        assert!(h.ui.get_show_bundled_prompt());
        assert_eq!(h.ui.get_bundled_prompt_filename().as_str(), "add-on-me.kdl");
        assert_eq!(h.ui.get_bundled_prompt_welcome().as_str(), "Welcome raiders!");
        assert_eq!(h.ui.get_bundled_prompt_servers().row_count(), 1);
        let srv0 = h.ui.get_bundled_prompt_servers().row_data(0).unwrap();
        assert_eq!(srv0.name.as_str(), "Guild Raid");
        assert!(srv0.require_discord);
        assert!(srv0.key_short.starts_with("ed25519:"));
        assert!(!h.ui.get_show_bundled_discord_prompt());

        // Accept bundled config with inline autostart off: guided Discord sign-in modal opens immediately.
        h.ctx
            .shared
            .write_or_recover()
            .accept_bundled_config_with_autostart(Some(false))
            .unwrap();
        let snap1 = h.ctx.shared.read_or_recover().snapshot();
        apply(&h.ui, snap1, 2, &Default::default());
        h.pump_and_render();

        assert!(!h.ui.get_show_bundled_prompt());
        assert!(h.ui.get_show_bundled_discord_prompt());
        assert_eq!(h.ui.get_bundled_discord_source_name().as_str(), "Guild Raid");
        assert_eq!(h.ui.get_bundled_discord_source_url().as_str(), guild_url);
        assert_eq!(h.ui.get_bundled_discord_source_initial().as_str(), "G");
        assert!(!h.ui.get_bundled_discord_has_icon());
        assert!(!h.ui.get_bundled_discord_signing_in());

        // Live server icon patches directly into the open Discord onboarding modal.
        {
            let mut app = h.ctx.shared.write_or_recover();
            let src = app.source_by_url(guild_url).unwrap().clone();
            app.apply_auth_info(
                &src,
                Some(AuthInfo {
                    enabled: true,
                    required: true,
                    provider: Some("discord".into()),
                    server_icon: Some(addon_shared::SERVER_ICON_PATH.into()),
                    ..AuthInfo::default()
                }),
            );
        }
        let snap_icon = h.ctx.shared.read_or_recover().snapshot();
        let icon_src = snap_icon
            .bundled_discord_prompt
            .as_ref()
            .and_then(|p| p.icon_source.clone())
            .expect("bundled discord modal should request server icon");
        apply(&h.ui, snap_icon, 2, &Default::default());
        let icon_img = Arc::new(crate::markdown::DecodedImage::from_rgba(2, 2, vec![255; 16]));
        crate::view_model::patch_icons(&h.ui, vec![(icon_src, icon_img)]);
        h.pump_and_render();
        assert!(h.ui.get_bundled_discord_has_icon());

        // Render signing-in spinner state and inline error state cleanly.
        let signing_set: std::collections::HashSet<String> = [guild_url.to_string()].into_iter().collect();
        let snap2 = h.ctx.shared.read_or_recover().snapshot();
        apply(&h.ui, snap2, 2, &signing_set);
        h.pump_and_render();
        assert!(h.ui.get_bundled_discord_signing_in());

        h.ui.set_bundled_discord_error("Browser could not be opened.".into());
        let snap3 = h.ctx.shared.read_or_recover().snapshot();
        apply(&h.ui, snap3, 2, &Default::default());
        h.pump_and_render();
        assert!(!h.ui.get_bundled_discord_signing_in());
        assert_eq!(
            h.ui.get_bundled_discord_error().as_str(),
            "Browser could not be opened."
        );

        // Render forbidden-role state cleanly.
        {
            let mut app = h.ctx.shared.write_or_recover();
            let src = app.source_by_url(guild_url).unwrap().clone();
            app.apply_auth_info(
                &src,
                Some(AuthInfo {
                    enabled: true,
                    required: true,
                    provider: Some("discord".into()),
                    user: Some(AuthUser {
                        id: "42".into(),
                        username: "guest".into(),
                    }),
                    status: Some("forbidden".into()),
                    message: Some("Missing Guild Member role.".into()),
                    ..AuthInfo::default()
                }),
            );
        }
        let snap4 = h.ctx.shared.read_or_recover().snapshot();
        apply(&h.ui, snap4, 2, &Default::default());
        h.pump_and_render();
        assert!(h.ui.get_show_bundled_discord_prompt());
        assert_eq!(h.ui.get_bundled_discord_auth_status().as_str(), "forbidden");
        assert_eq!(h.ui.get_bundled_discord_auth_user().as_str(), "guest");

        // Skip dismisses the modal, clears error text, does not pop separate autostart dialog,
        // and surfaces the starter "Install all" banner when uninstalled trusted addons exist.
        {
            let mut app = h.ctx.shared.write_or_recover();
            app.settings.allow_unsigned = true;
            app.settings
                .sources
                .iter_mut()
                .find(|s| s.url == guild_url)
                .unwrap()
                .key = None;
            let info = addon_shared::AddonInfo {
                id: "starter_hud".into(),
                name: "Starter HUD".into(),
                version: "1.0.0".into(),
                path: "StarterHud".into(),
                ..Default::default()
            };
            app.remote.insert(
                guild_url.to_string(),
                Ok(vec![RemoteAddon {
                    info,
                    has_release: true,
                }]),
            );
        }
        h.ui.invoke_skip_bundled_discord();
        h.pump_and_render();
        assert!(!h.ui.get_show_bundled_discord_prompt());
        assert!(!h.ui.get_show_autostart_prompt());
        assert_eq!(h.ui.get_bundled_discord_error().as_str(), "");
        assert_eq!(h.ui.get_bundled_install_count(), 1);
        assert_eq!(h.ui.get_bundled_install_source_name().as_str(), "Guild Raid");

        // Dismissing the starter banner hides it cleanly.
        h.ui.invoke_dismiss_bundled_install_banner();
        h.pump_and_render();
        assert_eq!(h.ui.get_bundled_install_count(), 0);
    });
}

#[test]
fn onboarding_modals_dismiss_shortcuts_and_file_dialog_guard_unwinds_cleanly() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|app| {
            app.settings.autostart_prompted = true;
        });

        // Opening each onboarding modal closes an open ShortcutsDialog.
        h.ui.set_show_shortcuts(true);
        h.pump_and_render();
        assert!(h.ui.get_show_shortcuts());

        h.ui.set_show_bundled_prompt(true);
        h.pump_and_render();
        assert!(!h.ui.get_show_shortcuts());
        h.ui.set_show_bundled_prompt(false);
        h.pump_and_render();

        h.ui.set_show_shortcuts(true);
        h.pump_and_render();
        h.ui.set_show_bundled_discord_prompt(true);
        h.pump_and_render();
        assert!(!h.ui.get_show_shortcuts());
        h.ui.set_show_bundled_discord_prompt(false);
        h.pump_and_render();

        h.ui.set_show_shortcuts(true);
        h.pump_and_render();
        h.ui.set_show_autostart_prompt(true);
        h.pump_and_render();
        assert!(!h.ui.get_show_shortcuts());
        h.ui.set_show_autostart_prompt(false);
        h.pump_and_render();
    });

    // FileDialogGuard blocks concurrent opens and resets the latch on panic unwind.
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let res = catch_unwind(AssertUnwindSafe(|| {
        let _guard = crate::FileDialogGuard::try_acquire(&flag).expect("first acquire succeeds");
        assert!(crate::FileDialogGuard::try_acquire(&flag).is_none());
        panic!("simulated dialog panic");
    }));
    assert!(res.is_err());
    assert!(!flag.load(std::sync::atomic::Ordering::SeqCst));
    assert!(crate::FileDialogGuard::try_acquire(&flag).is_some());
}
