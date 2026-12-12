//! Headless Slint UI tests exercising `AppWindow`, `SettingsState`, `PublishState`,
//! real callback wiring, and the Review Queue diff viewer without a display server.

use std::{
    cell::RefCell,
    collections::VecDeque,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize},
        mpsc, Arc, Mutex, OnceLock, RwLock,
    },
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
    ComponentHandle, Model,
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
    _runtime: tokio::runtime::Runtime,
    ui: AppWindow,
    win: Rc<MinimalSoftwareWindow>,
    buf: RefCell<Vec<Rgb565Pixel>>,
    ctx: Ctx,
}

impl HeadlessHarness {
    fn new(configure: impl FnOnce(&mut App)) -> Self {
        let (ui, win) = create_headless_window();
        let tmp = tempfile::tempdir().expect("tempdir");
        let settings_path = tmp.path().join("settings.kdl");
        let (mut app, _) = App::open(settings_path);
        app.set_expanded_key(String::new());
        configure(&mut app);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let shared = Arc::new(RwLock::new(app));
        let ctx = Ctx {
            shared: shared.clone(),
            api: Api::new().expect("Api::new"),
            runtime: runtime.handle().clone(),
            ui: Arc::new(Mutex::new(Some(ui.as_weak()))),
            tray: Arc::new(Tray::noop()),
            drawing: Drawing {
                gpu: false,
                forced: false,
            },
            restart_exe: Arc::default(),
            checking_app_update: Arc::new(AtomicBool::new(false)),
            file_dialog_open: Arc::new(AtomicBool::new(false)),
            discord_logins: Arc::default(),
            signing_in: Arc::default(),
            pending_updates: Arc::default(),
            pending_profile_import: Arc::default(),
            grid_columns: Arc::new(AtomicUsize::new(2)),
            window_size: Arc::default(),
            notified_updates: Arc::default(),
            publish_server: Arc::default(),
            publish_inspect_seq: Arc::new(AtomicU64::new(0)),
            changelog_cache: Arc::default(),
            loading_changelog: Arc::new(AtomicBool::new(false)),
            refresh_pending: Arc::new(AtomicBool::new(false)),
            snapshot_seq: Arc::new(AtomicU64::new(0)),
            window_gen: Arc::new(tokio::sync::watch::channel(0u64).0),
            auto_collapsed_sidebar: Arc::new(AtomicBool::new(false)),
            preview: false,
        };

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
            _runtime: runtime,
            ui,
            win,
            buf: RefCell::new(vec![Rgb565Pixel(0); 960 * 680]),
            ctx,
        }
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
}

fn sample_remote(id: &str, name: &str, version: &str, release: u64, sha: &str) -> RemoteAddon {
    RemoteAddon::from_signed(AddonInfo {
        id: id.into(),
        name: name.into(),
        version: version.into(),
        description: format!("Description for {name}"),
        long_description: String::new(),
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
        name: name.clone(),
        alias: String::new(),
        version: version.into(),
        description: format!("Installed {name}"),
        long_description: String::new(),
        path: id.into(),
        author: String::new(),
        repo: String::new(),
        branch: String::new(),
        icon: None,
        warning: None,
        tags: Vec::new(),
        dependencies: Vec::new(),
        keywords: Vec::new(),
        library: false,
        kofi: None,
        downloads: None,
        like_percentage: None,
        votes: None,
        disabled: false,
        install_dir,
        source,
        files: vec![format!("{id}/main.lua")],
        sha256: sha.into(),
        release: Some(release),
        data_release: None,
        published_at: None,
        added_at: None,
        commit: None,
        synced: Vec::new(),
        sync_disabled: Vec::new(),
    }
}

#[test]
fn addons_page_callbacks_filter_sort_grid_and_expand() {
    run_on_ui_thread(|| {
        let source_url = "https://guild.example".to_string();
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            let src = Source {
                name: "Guild Addons".into(),
                url: source_url.clone(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: true,
            };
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
            app.settings.sources.push(Source {
                name: "Guild".into(),
                url: "https://guild.example".into(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: true,
            });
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
    });
}

#[test]
fn publish_studio_tabs_tags_and_server_switch_reset() {
    run_on_ui_thread(|| {
        let server_a = "https://a.example".to_string();
        let server_b = "https://b.example".to_string();
        let h = HeadlessHarness::new(|app| {
            for (name, url) in [("Server A", &server_a), ("Server B", &server_b)] {
                app.settings.sources.push(Source {
                    name: name.into(),
                    url: url.clone(),
                    key: None,
                    kind: SourceKind::Signed,
                    auto_update: true,
                });
                app.source_auth.insert(
                    url.clone(),
                    AuthInfo {
                        enabled: true,
                        publish_enabled: true,
                        is_reviewer: url == &server_b,
                        pending_reviews: usize::from(url == &server_b) * 2,
                        user: Some(AuthUser {
                            id: "123456789012345678".into(),
                            username: "Tester".into(),
                        }),
                        ..AuthInfo::default()
                    },
                );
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
            PublishViewData {
                server_url: server_a.clone(),
                server_name: "Server A".into(),
                server_publish_enabled: true,
                server_review_updates: true,
                signed_in: true,
                auth_user: "Tester".into(),
                is_reviewer: true,
                local_key: "ed25519:localkey".into(),
                registered_key: "ed25519:localkey".into(),
                status: Some(PublishStatus {
                    enabled: true,
                    review_updates: true,
                    is_reviewer: true,
                    registered_key: Some("ed25519:localkey".into()),
                    my_addons: vec![PublishedAddonSummary {
                        id: "my_addon".into(),
                        name: "My Addon".into(),
                        version: "1.0.0".into(),
                        release: 1,
                        path: "my_addon".into(),
                        description: "Owned addon".into(),
                        author: "Tester".into(),
                        repo: String::new(),
                        branch: String::new(),
                        tags: vec!["ui".into()],
                        dependencies: Vec::new(),
                        keywords: Vec::new(),
                        library: false,
                        kofi: String::new(),
                        owner_id: "123456789012345678".into(),
                        owner_name: "Tester".into(),
                        is_owner: true,
                        is_collaborator: false,
                        collaborators: Vec::new(),
                        pending_collaborators: Vec::new(),
                        sync_files: Vec::new(),
                        require_auth: false,
                        require_roles: Vec::new(),
                        warning: String::new(),
                    }],
                    my_submissions: Vec::new(),
                    pending_reviews: vec![SubmissionSummary {
                        submission_id: "sub123".into(),
                        addon_id: "my_addon".into(),
                        name: "My Addon".into(),
                        version: "1.1.0".into(),
                        path: "my_addon".into(),
                        description: "Update".into(),
                        author: "Tester".into(),
                        repo: String::new(),
                        tags: Vec::new(),
                        submitter_id: "123456789012345678".into(),
                        submitter_name: "Tester".into(),
                        is_update: true,
                        status: "pending".into(),
                        notes: "Fixed timer".into(),
                        review_note: String::new(),
                        zip_size: 2048,
                        zip_sha256: "abc123".into(),
                        lua_warnings: Vec::new(),
                        sync_files: Vec::new(),
                        created_at: "2026-01-01T00:00:00Z".into(),
                    }],
                    pending_collaborator_reviews: Vec::new(),
                    guild_roles: Vec::new(),
                }),
            },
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
        apply_publish(
            &h.ui,
            PublishViewData {
                server_url: "https://guild.example".into(),
                server_name: "Guild".into(),
                server_publish_enabled: true,
                server_review_updates: true,
                signed_in: true,
                auth_user: "Mod".into(),
                is_reviewer: true,
                local_key: "ed25519:modkey".into(),
                registered_key: "ed25519:modkey".into(),
                status: Some(PublishStatus {
                    enabled: true,
                    review_updates: true,
                    is_reviewer: true,
                    registered_key: Some("ed25519:modkey".into()),
                    my_addons: Vec::new(),
                    my_submissions: Vec::new(),
                    pending_reviews: vec![SubmissionSummary {
                        submission_id: "deadbeef".into(),
                        addon_id: "raid_hud".into(),
                        name: "Raid HUD".into(),
                        version: "1.1.0".into(),
                        path: "raid_hud".into(),
                        description: "HUD update".into(),
                        author: "Author".into(),
                        repo: String::new(),
                        tags: Vec::new(),
                        submitter_id: "111".into(),
                        submitter_name: "Author".into(),
                        is_update: true,
                        status: "pending".into(),
                        notes: "Tweaked colors".into(),
                        review_note: String::new(),
                        zip_size: 4096,
                        zip_sha256: "abc123".into(),
                        lua_warnings: Vec::new(),
                        sync_files: Vec::new(),
                        created_at: "2026-01-01T00:00:00Z".into(),
                    }],
                    pending_collaborator_reviews: Vec::new(),
                    guild_roles: Vec::new(),
                }),
            },
        );

        let ps = h.ui.global::<PublishState>();
        ps.set_publish_tab(3);
        ps.set_inspect_submission_id("deadbeef".into());

        apply_submission_files_to_ui(
            &h.ui,
            SubmissionFilesResponse {
                submission_id: "deadbeef".into(),
                addon_id: "raid_hud".into(),
                zip_sha256: "abc123".into(),
                is_update: true,
                previous_version: Some("1.0.0".into()),
                previous_release: Some(1),
                diff_summary: Some(SubmissionDiffSummary {
                    files_added: 1,
                    files_modified: 1,
                    files_removed: 1,
                    files_unchanged: 1,
                    lines_added: 2,
                    lines_removed: 1,
                }),
                files: vec![
                    SubmissionFileEntry {
                        path: "raid_hud/main.lua".into(),
                        size: 120,
                        sha256: "sha_main".into(),
                        preview: Some("local a = 1\nlocal b = 42\n".into()),
                        truncated: false,
                        change: "modified".into(),
                        diff: vec![
                            SubmissionDiffLine {
                                kind: "hunk".into(),
                                old_line: None,
                                new_line: None,
                                text: "@@ -1,2 +1,3 @@".into(),
                            },
                            SubmissionDiffLine {
                                kind: "ctx".into(),
                                old_line: Some(1),
                                new_line: Some(1),
                                text: "local a = 1".into(),
                            },
                            SubmissionDiffLine {
                                kind: "del".into(),
                                old_line: Some(2),
                                new_line: None,
                                text: "local b = 2".into(),
                            },
                            SubmissionDiffLine {
                                kind: "add".into(),
                                old_line: None,
                                new_line: Some(2),
                                text: "local b = 42".into(),
                            },
                        ],
                        diff_truncated: false,
                    },
                    SubmissionFileEntry {
                        path: "raid_hud/new.lua".into(),
                        size: 32,
                        sha256: "sha_new".into(),
                        preview: Some("-- new file\n".into()),
                        truncated: false,
                        change: "added".into(),
                        diff: Vec::new(),
                        diff_truncated: false,
                    },
                    SubmissionFileEntry {
                        path: "raid_hud/old.lua".into(),
                        size: 20,
                        sha256: "sha_old".into(),
                        preview: Some("-- old file\n".into()),
                        truncated: false,
                        change: "removed".into(),
                        diff: Vec::new(),
                        diff_truncated: false,
                    },
                    SubmissionFileEntry {
                        path: "raid_hud/same.lua".into(),
                        size: 10,
                        sha256: "sha_same".into(),
                        preview: Some("-- same\n".into()),
                        truncated: false,
                        change: "unchanged".into(),
                        diff: Vec::new(),
                        diff_truncated: false,
                    },
                ],
            },
        );

        assert!(ps.get_inspect_is_update());
        assert_eq!(ps.get_inspect_changed_count(), 3);
        assert!(ps.get_inspect_changed_only());
        assert!(ps.get_inspect_show_diff());
        let summary = ps.get_inspect_diff_summary().to_string();
        assert!(summary.contains("vs v1.0.0 (r1)"), "summary was: {summary}");
        assert!(summary.contains("~1 modified"), "summary was: {summary}");
        assert!(summary.contains("+1 added"), "summary was: {summary}");
        assert!(summary.contains("−1 removed"), "summary was: {summary}");
        assert!(summary.contains("(+2 / −1 lines)"), "summary was: {summary}");

        // Render in Diff mode, Full-file mode, All-files filter, and Removed file selected.
        h.pump_and_render();
        ps.set_inspect_show_diff(false);
        h.pump_and_render();
        ps.set_inspect_changed_only(false);
        ps.set_inspect_selected(2);
        h.pump_and_render();
    });
}

#[test]
fn coalesced_refresh_batches_rapid_background_updates() {
    run_on_ui_thread(|| {
        let source_url = "https://guild.example".to_string();
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            app.settings.sources.push(Source {
                name: "Guild".into(),
                url: source_url.clone(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: true,
            });
            app.remote.insert(
                source_url.clone(),
                Ok(vec![
                    sample_remote("alpha", "Alpha", "1.0.0", 1, "sha1"),
                    sample_remote("beta", "Beta", "1.0.0", 1, "sha2"),
                ]),
            );
        });
        h.pump_and_render();
        assert_eq!(h.ui.get_addon_count(), 2);

        // Trigger 5 rapid coalesced refreshes while mutating state; they should coalesce into 1 UI event.
        h.ctx.shared.write_or_recover().query = "alpha".into();
        for _ in 0..5 {
            crate::refresh_view_coalesced(&h.ctx);
        }
        std::thread::sleep(std::time::Duration::from_millis(90));
        let events_ran = h.pump_and_render();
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
            app.settings.sources.push(Source {
                name: "Guild A".into(),
                url: server_a.clone(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: true,
            });
            app.settings.sources.push(Source {
                name: "Guild B".into(),
                url: server_b.clone(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: true,
            });
        });

        h.ui.set_show_publish(true);
        apply_publish(
            &h.ui,
            PublishViewData {
                server_url: server_a.clone(),
                server_name: "Guild A".into(),
                server_publish_enabled: true,
                server_review_updates: false,
                signed_in: true,
                auth_user: "Officer".into(),
                is_reviewer: true,
                local_key: String::new(),
                registered_key: String::new(),
                status: Some(PublishStatus {
                    enabled: true,
                    review_updates: false,
                    is_reviewer: true,
                    registered_key: None,
                    my_addons: vec![PublishedAddonSummary {
                        id: "disk_addon".into(),
                        name: "Disk Addon".into(),
                        version: "2.0.0".into(),
                        release: 1,
                        path: "DiskAddon".into(),
                        description: "Pre-existing addon".into(),
                        author: "Guild".into(),
                        repo: String::new(),
                        branch: String::new(),
                        tags: Vec::new(),
                        dependencies: Vec::new(),
                        keywords: Vec::new(),
                        library: false,
                        kofi: String::new(),
                        owner_id: String::new(),
                        owner_name: "Server catalog".into(),
                        is_owner: false,
                        is_collaborator: false,
                        collaborators: Vec::new(),
                        pending_collaborators: Vec::new(),
                        sync_files: Vec::new(),
                        require_auth: true,
                        require_roles: vec!["111111111111111111".into()],
                        warning: "Officers only".into(),
                    }],
                    my_submissions: Vec::new(),
                    pending_reviews: Vec::new(),
                    pending_collaborator_reviews: Vec::new(),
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
                }),
            },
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
            app.settings.sources.push(Source {
                name: "Guild".into(),
                url: server_url.clone(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: false,
            });
        });
        h.ui.set_show_publish(true);
        apply_publish(
            &h.ui,
            PublishViewData {
                server_url: server_url.clone(),
                server_name: "Guild".into(),
                server_publish_enabled: true,
                server_review_updates: true,
                signed_in: true,
                auth_user: "Author".into(),
                is_reviewer: false,
                local_key: "ed25519:authorkey".into(),
                registered_key: "ed25519:authorkey".into(),
                status: Some(PublishStatus {
                    enabled: true,
                    review_updates: true,
                    is_reviewer: false,
                    registered_key: Some("ed25519:authorkey".into()),
                    my_addons: Vec::new(),
                    my_submissions: Vec::new(),
                    pending_reviews: Vec::new(),
                    pending_collaborator_reviews: Vec::new(),
                    guild_roles: Vec::new(),
                }),
            },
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
fn theme_presets_and_custom_palette_apply_and_persist() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|_| {});
        h.ui.set_show_settings(true);
        let ss = h.ui.global::<SettingsState>();
        ss.set_settings_tab(3);
        h.pump_and_render();

        // Switch to Light theme -> window color becomes light and text becomes dark.
        ss.invoke_set_theme("light".into());
        h.pump_and_render();
        assert_eq!(ss.get_theme_preset().as_str(), "light");
        assert_eq!(h.ui.global::<Colors>().get_window().red(), 0xf4);
        assert_eq!(h.ui.global::<Colors>().get_text().red(), 0x18);

        // Switch to High Contrast -> black canvas, white text.
        ss.invoke_set_theme("high-contrast".into());
        h.pump_and_render();
        assert_eq!(ss.get_theme_preset().as_str(), "high-contrast");
        assert_eq!(h.ui.global::<Colors>().get_window().red(), 0x00);
        assert_eq!(h.ui.global::<Colors>().get_text().red(), 0xff);

        // Override a single slot from High Contrast -> switches to "custom" while keeping the other 3 colours intact.
        ss.set_custom_bar_hex("#223344".into()); // unsaved draft in another box must not be wiped
        ss.invoke_set_custom_theme_color("window".into(), "#102030".into());
        h.pump_and_render();
        assert_eq!(ss.get_theme_preset().as_str(), "custom");
        assert_eq!(ss.get_custom_window_hex().as_str(), "#102030");
        assert_eq!(
            ss.get_custom_bar_hex().as_str(),
            "#223344",
            "applying one slot must not wipe an unsaved draft in another slot"
        );
        let w = h.ui.global::<Colors>().get_window();
        assert_eq!((w.red(), w.green(), w.blue()), (0x10, 0x20, 0x30));
        assert_eq!(
            h.ui.global::<Colors>().get_text().red(),
            0xff,
            "High Contrast text colour must stay preserved instead of resetting to Dark"
        );

        // Applying a second slot keeps the first custom colour intact.
        ss.invoke_set_custom_theme_color("bar".into(), "#223344".into());
        h.pump_and_render();
        let w2 = h.ui.global::<Colors>().get_window();
        let b2 = h.ui.global::<Colors>().get_bar();
        assert_eq!((w2.red(), w2.green(), w2.blue()), (0x10, 0x20, 0x30));
        assert_eq!((b2.red(), b2.green(), b2.blue()), (0x22, 0x33, 0x44));

        // Reset slot with empty string -> restores default dark canvas without wiping the other custom slots.
        ss.invoke_set_custom_theme_color("window".into(), "".into());
        h.pump_and_render();
        assert_eq!(h.ui.global::<Colors>().get_window().red(), 0x17);
        let b3 = h.ui.global::<Colors>().get_bar();
        assert_eq!((b3.red(), b3.green(), b3.blue()), (0x22, 0x33, 0x44));
    });
}

#[test]
fn publish_draft_live_validation_quick_pick_and_diff_stepping() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|_| {});
        h.ui.set_show_publish(true);
        apply_publish(
            &h.ui,
            PublishViewData {
                server_url: "https://guild.example".into(),
                server_name: "Guild".into(),
                server_publish_enabled: true,
                server_review_updates: true,
                signed_in: true,
                auth_user: "Author".into(),
                is_reviewer: true,
                local_key: "ed25519:key".into(),
                registered_key: "ed25519:key".into(),
                status: Some(PublishStatus {
                    enabled: true,
                    review_updates: true,
                    is_reviewer: true,
                    registered_key: Some("ed25519:key".into()),
                    my_addons: vec![PublishedAddonSummary {
                        id: "raid_hud".into(),
                        name: "Raid HUD".into(),
                        version: "1.0.0".into(),
                        release: 1,
                        path: "RaidHUD".into(),
                        description: "Raid HUD overlay".into(),
                        author: "Author".into(),
                        repo: "https://github.com/test/raid-hud".into(),
                        branch: "main".into(),
                        tags: vec!["raid".into(), "ui".into()],
                        dependencies: Vec::new(),
                        keywords: vec!["hud".into()],
                        library: false,
                        kofi: String::new(),
                        owner_id: "111".into(),
                        owner_name: "Author".into(),
                        is_owner: true,
                        is_collaborator: false,
                        collaborators: Vec::new(),
                        pending_collaborators: Vec::new(),
                        sync_files: Vec::new(),
                        require_auth: false,
                        require_roles: Vec::new(),
                        warning: String::new(),
                    }],
                    my_submissions: Vec::new(),
                    pending_reviews: Vec::new(),
                    pending_collaborator_reviews: Vec::new(),
                    guild_roles: Vec::new(),
                }),
            },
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
            SubmissionFilesResponse {
                submission_id: "sub1".into(),
                addon_id: "raid_hud".into(),
                zip_sha256: "sha".into(),
                is_update: true,
                previous_version: Some("1.0.0".into()),
                previous_release: Some(1),
                diff_summary: Some(SubmissionDiffSummary {
                    files_added: 1,
                    files_modified: 1,
                    files_removed: 0,
                    files_unchanged: 1,
                    lines_added: 1,
                    lines_removed: 0,
                }),
                files: vec![
                    SubmissionFileEntry {
                        path: "RaidHUD/main.lua".into(),
                        size: 50,
                        sha256: "s1".into(),
                        preview: Some("a".into()),
                        truncated: false,
                        change: "modified".into(),
                        diff: vec![SubmissionDiffLine {
                            kind: "add".into(),
                            old_line: None,
                            new_line: Some(1),
                            text: "a".into(),
                        }],
                        diff_truncated: false,
                    },
                    SubmissionFileEntry {
                        path: "RaidHUD/unchanged.lua".into(),
                        size: 20,
                        sha256: "s2".into(),
                        preview: Some("b".into()),
                        truncated: false,
                        change: "unchanged".into(),
                        diff: Vec::new(),
                        diff_truncated: false,
                    },
                    SubmissionFileEntry {
                        path: "RaidHUD/new.lua".into(),
                        size: 30,
                        sha256: "s3".into(),
                        preview: Some("c".into()),
                        truncated: false,
                        change: "added".into(),
                        diff: Vec::new(),
                        diff_truncated: false,
                    },
                ],
            },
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
        h.win
            .dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: 1.25 });
        h.win.set_size(slint::PhysicalSize::new(1200, 850));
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
fn tag_toggle_themes_updates_button_and_drop_overlay() {
    run_on_ui_thread(|| {
        let source_url = "https://guild.example".to_string();
        let fake_addons_dir = std::env::temp_dir().join("fake-addons");
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.allow_unsigned = true;
            app.settings.default_install_dir = Some(fake_addons_dir.clone());
            app.settings.sources.push(Source {
                name: "Guild".into(),
                url: source_url.clone(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: false,
            });
            let mut a1 = sample_remote("raid_hud", "Raid HUD", "2.0.0", 2, "sha1_new");
            a1.info.tags = vec!["raid".into(), "ui".into()];
            let mut a2 = sample_remote("ui_bar", "UI Bar", "1.0.0", 1, "sha2");
            a2.info.tags = vec!["ui".into()];
            app.settings.addons.push(addon_core::settings::ManagedAddon {
                id: "raid_hud".into(),
                name: "Raid HUD".into(),
                alias: String::new(),
                description: String::new(),
                long_description: String::new(),
                version: "1.0.0".into(),
                release: Some(1),
                data_release: None,
                published_at: None,
                added_at: None,
                commit: None,
                path: "RaidHud".into(),
                tags: vec!["raid".into(), "ui".into()],
                keywords: Vec::new(),
                dependencies: Vec::new(),
                author: String::new(),
                repo: String::new(),
                branch: String::new(),
                icon: None,
                warning: None,
                library: false,
                kofi: None,
                downloads: None,
                like_percentage: None,
                votes: None,
                disabled: false,
                sha256: "sha1_old".into(),
                source: app.settings.sources[0].clone(),
                install_dir: fake_addons_dir.clone(),
                files: vec!["RaidHud/main.lua".into()],
                synced: Vec::new(),
                sync_disabled: Vec::new(),
            });
            app.remote.insert(source_url.clone(), Ok(vec![a1, a2]));
            app.toggle_section(&source_url);
        });
        h.pump_and_render();
        assert_eq!(h.ui.get_addon_count(), 2);
        assert_eq!(h.ui.get_total_addon_count(), 2);
        // SourceHeading carries the section's pending update count.
        let heading_item = h.ui.get_items().row_data(0).unwrap();
        assert_eq!(heading_item.kind.as_str(), "source");
        assert_eq!(heading_item.updates, 1);

        // Dashboard shows only installed addons across all sources.
        h.ui.invoke_select_source("__dashboard__".into());
        h.pump_and_render();
        assert_eq!(h.ui.get_selected_source().as_str(), "__dashboard__");
        assert_eq!(h.ui.get_addon_count(), 1);
        assert_eq!(h.ui.get_total_addon_count(), 1);
        let dash_heading = h.ui.get_items().row_data(0).unwrap();
        assert_eq!(dash_heading.section.as_str(), "dashboard");
        assert_eq!(dash_heading.updates, 1);
        let dash_card = h.ui.get_items().row_data(1).unwrap().addon;
        assert_eq!(dash_card.id.as_str(), "raid_hud");

        // Switch back to All sources before testing tag toggles across both addons.
        h.ui.invoke_select_source("__all__".into());
        h.pump_and_render();

        // Tag toggle adds, combines, highlights active tags, and removes tags cleanly.
        h.ui.invoke_toggle_search_tag("ui".into());
        h.pump_and_render();
        assert_eq!(h.ui.get_search().as_str(), "#ui");
        assert_eq!(h.ui.get_addon_count(), 2);
        assert_eq!(h.ui.get_total_addon_count(), 2);
        let first_card = h.ui.get_items().row_data(1).unwrap().addon;
        assert_eq!(first_card.tag_active.row_data(0), Some(false));
        assert_eq!(first_card.tag_active.row_data(1), Some(true));

        h.ui.invoke_toggle_search_tag("raid".into());
        h.pump_and_render();
        assert_eq!(h.ui.get_search().as_str(), "#ui #raid");
        assert_eq!(h.ui.get_addon_count(), 1);
        assert_eq!(h.ui.get_total_addon_count(), 2);
        let matched_card = h.ui.get_items().row_data(1).unwrap().addon;
        assert_eq!(matched_card.tag_active.row_data(0), Some(true));
        assert_eq!(matched_card.tag_active.row_data(1), Some(true));

        h.ui.invoke_toggle_search_tag("UI".into());
        h.pump_and_render();
        assert_eq!(h.ui.get_search().as_str(), "#raid");
        assert_eq!(h.ui.get_addon_count(), 1);
        let matched_card = h.ui.get_items().row_data(1).unwrap().addon;
        assert_eq!(matched_card.tag_active.row_data(0), Some(true));
        assert_eq!(matched_card.tag_active.row_data(1), Some(false));

        h.ui.invoke_toggle_search_tag("raid".into());
        h.pump_and_render();
        assert_eq!(h.ui.get_search().as_str(), "");
        assert_eq!(h.ui.get_addon_count(), 2);
        let cleared_card = h.ui.get_items().row_data(1).unwrap().addon;
        assert_eq!(cleared_card.tag_active.row_data(0), Some(false));
        assert_eq!(cleared_card.tag_active.row_data(1), Some(false));

        // Expand installed card to verify Copy path / Copy ID details panel renders cleanly.
        let card_key = format!("{source_url}|raid_hud");
        h.ui.set_expanded_key(card_key.clone().into());
        h.ui.invoke_expanded_changed(card_key.into());
        h.pump_and_render();

        // Curated theme presets + shareable theme code import apply live colours.
        let ss = h.ui.global::<SettingsState>();
        ss.invoke_set_theme("nord".into());
        h.pump_and_render();
        assert_eq!(ss.get_theme_preset().as_str(), "nord");
        assert_eq!(
            h.ui.global::<Colors>().get_window(),
            slint::Color::from_rgb_u8(0x24, 0x29, 0x33)
        );
        assert!(ss
            .get_theme_export_code()
            .as_str()
            .starts_with("add-on-me-theme:#242933,"));

        ss.invoke_set_theme("catppuccin".into());
        h.pump_and_render();
        assert_eq!(
            h.ui.global::<Colors>().get_window(),
            slint::Color::from_rgb_u8(0x18, 0x18, 0x25)
        );

        ss.invoke_set_theme("rose".into());
        h.pump_and_render();
        assert_eq!(
            h.ui.global::<Colors>().get_window(),
            slint::Color::from_rgb_u8(0x19, 0x17, 0x24)
        );

        ss.set_theme_import_draft("add-on-me-theme:#121314,#1a1b1c,#222324,#f0f1f2,#ff7eb6".into());
        ss.invoke_import_theme_code(ss.get_theme_import_draft());
        h.pump_and_render();
        assert_eq!(ss.get_theme_preset().as_str(), "custom");
        assert_eq!(ss.get_theme_import_draft().as_str(), "");
        assert_eq!(
            h.ui.global::<Colors>().get_window(),
            slint::Color::from_rgb_u8(0x12, 0x13, 0x14)
        );
        assert_eq!(
            h.ui.global::<crate::Theme>().get_accent(),
            slint::Color::from_rgb_u8(0xff, 0x7e, 0xb6)
        );

        // Render emphasized updates button, full-window drag overlay, and Settings -> Appearance at 1.25x scale.
        h.win
            .dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: 1.25 });
        h.win.set_size(slint::PhysicalSize::new(1200, 850));
        h.ui.set_pending_update_count(3);
        h.pump_and_render();
        h.ui.set_dragging_file(true);
        h.pump_and_render();
        h.ui.set_dragging_file(false);
        ss.set_settings_tab(2);
        h.ui.set_show_settings(true);
        h.pump_and_render();
        h.ui.set_window_maximized(true);
        h.pump_and_render();
        h.ui.set_window_maximized(false);
        h.pump_and_render();

        // Color wheel picker opens from palette samples, responds to wheel/value/hex, and applies cleanly.
        ss.invoke_open_color_picker("window".into());
        assert!(ss.get_color_picker_open());
        assert_eq!(ss.get_color_picker_slot().as_str(), "window");
        h.pump_and_render();

        // Drag to pure red edge (angle 0, sat 1) and full brightness (v = 1.0) -> live preview updates Colors.window immediately.
        ss.invoke_picker_set_wheel(1.0, 0.0);
        ss.invoke_picker_set_value(1.0);
        assert_eq!(ss.get_color_picker_hex().as_str(), "#ff0000");
        assert_eq!(
            h.ui.global::<Colors>().get_window(),
            slint::Color::from_rgb_u8(0xff, 0x00, 0x00),
            "color picker should preview live on the window while dragging"
        );
        h.pump_and_render();

        // Cancelling reverts the live preview back to the previously saved window colour (#121314).
        ss.invoke_picker_cancel();
        h.pump_and_render();
        assert!(!ss.get_color_picker_open());
        assert_eq!(
            h.ui.global::<Colors>().get_window(),
            slint::Color::from_rgb_u8(0x12, 0x13, 0x14),
            "cancelling color picker must revert live preview"
        );

        // Re-open, verify brightness dimming to #800000, then apply custom hex #1e2430.
        ss.invoke_open_color_picker("window".into());
        ss.invoke_picker_set_wheel(1.0, 0.0);
        ss.invoke_picker_set_value(0.5);
        assert_eq!(ss.get_color_picker_hex().as_str(), "#800000");

        // Typing a custom hex syncs the picker colour and applies to the target slot.
        ss.set_color_picker_hex("#1e2430".into());
        ss.invoke_picker_set_hex("#1e2430".into());
        ss.invoke_picker_apply();
        h.pump_and_render();
        assert!(!ss.get_color_picker_open());
        assert_eq!(
            h.ui.global::<Colors>().get_window(),
            slint::Color::from_rgb_u8(0x1e, 0x24, 0x30)
        );

        // Accent colour slot works through the same wheel picker.
        ss.invoke_open_color_picker("accent".into());
        assert!(ss.get_color_picker_open());
        ss.invoke_picker_set_wheel(0.0, 1.0); // 90 deg (chartreuse)
        ss.invoke_picker_set_value(1.0);
        ss.invoke_picker_apply();
        h.pump_and_render();
        assert!(!ss.get_color_picker_open());
        assert_eq!(
            h.ui.global::<crate::Theme>().get_accent(),
            slint::Color::from_rgb_u8(0x80, 0xff, 0x00)
        );
    });
}

#[test]
fn source_icons_render_in_sidebar_headings_and_settings() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.sources.push(crate::settings::Source {
                name: "ArcheAge Classic".into(),
                url: crate::api::CLASSIC_CATALOG_URL.into(),
                key: None,
                kind: crate::settings::SourceKind::Classic,
                auto_update: false,
            });
            app.settings.sources.push(crate::settings::Source {
                name: "House of Mantis".into(),
                url: "https://mantis.example".into(),
                key: None,
                kind: crate::settings::SourceKind::Signed,
                auto_update: false,
            });
            app.source_auth.insert(
                "https://mantis.example".into(),
                addon_shared::AuthInfo {
                    server_icon: Some("/api/icon?v=deadbeef0001".into()),
                    ..Default::default()
                },
            );
            let icon_src =
                crate::markdown::ImageSource::Remote("https://mantis.example/api/icon?v=deadbeef0001".into());
            let decoded = Arc::new(crate::markdown::DecodedImage::from_rgba(
                2,
                2,
                vec![
                    0x20, 0x90, 0xf0, 0xff, 0x20, 0x90, 0xf0, 0xff, 0x20, 0x90, 0xf0, 0xff, 0x20, 0x90, 0xf0, 0xff,
                ],
            ));
            app.media
                .write()
                .unwrap()
                .images
                .insert(icon_src, crate::app::ImageState::Loaded(Some(decoded)));
        });

        h.win
            .dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: 1.25 });
        h.win.set_size(slint::PhysicalSize::new(1200, 850));
        h.pump_and_render();

        let sidebar = h.ui.get_sidebar_sources();
        let classic_sb = (0..sidebar.row_count())
            .filter_map(|i| sidebar.row_data(i))
            .find(|s| s.key.as_str() == crate::api::CLASSIC_CATALOG_URL)
            .expect("classic sidebar row");
        assert!(classic_sb.is_classic);
        assert!(!classic_sb.has_icon);

        let mantis_sb = (0..sidebar.row_count())
            .filter_map(|i| sidebar.row_data(i))
            .find(|s| s.key.as_str() == "https://mantis.example")
            .expect("mantis sidebar row");
        assert!(!mantis_sb.is_classic);
        assert!(mantis_sb.has_icon);

        let items = h.ui.get_items();
        let classic_hd = (0..items.row_count())
            .filter_map(|i| items.row_data(i))
            .find(|it| it.kind == "source" && it.key.as_str() == crate::api::CLASSIC_CATALOG_URL)
            .expect("classic heading");
        assert!(classic_hd.is_classic);

        let mantis_hd = (0..items.row_count())
            .filter_map(|i| items.row_data(i))
            .find(|it| it.kind == "source" && it.key.as_str() == "https://mantis.example")
            .expect("mantis heading");
        assert!(mantis_hd.has_source_icon);

        // Open Settings -> Sources tab and verify both server cards render with their icons.
        h.ui.set_show_settings(true);
        h.ui.global::<SettingsState>().set_settings_tab(0);
        h.pump_and_render();
        let sources = h.ui.get_sources();
        let mantis_src = (0..sources.row_count())
            .filter_map(|i| sources.row_data(i))
            .find(|s| s.url.as_str() == "https://mantis.example")
            .expect("mantis settings source");
        assert!(mantis_src.has_icon);
        assert_eq!(mantis_src.initial.as_str(), "H");
    });
}

#[test]
fn color_picker_preview_survives_apply_and_github_heading_uses_github_section() {
    run_on_ui_thread(|| {
        let h = HeadlessHarness::new(|app| {
            app.settings.sources.clear();
            app.settings.addons.push(ManagedAddon {
                id: "gh_mod".into(),
                name: "GH Mod".into(),
                alias: String::new(),
                description: String::new(),
                long_description: String::new(),
                version: "1.0".into(),
                release: None,
                data_release: None,
                published_at: None,
                added_at: None,
                commit: None,
                path: "GHMod".into(),
                tags: Vec::new(),
                keywords: Vec::new(),
                dependencies: Vec::new(),
                author: String::new(),
                repo: "alice/gh_mod".into(),
                branch: "main".into(),
                icon: None,
                warning: None,
                library: false,
                kofi: None,
                downloads: None,
                like_percentage: None,
                votes: None,
                disabled: false,
                sha256: "abc".into(),
                source: Source {
                    name: "GitHub".into(),
                    url: "https://github.com/alice/gh_mod".into(),
                    key: None,
                    kind: SourceKind::Signed,
                    auto_update: false,
                },
                install_dir: app.settings.default_install_dir.clone().unwrap_or_default(),
                files: vec!["GHMod/main.lua".into()],
                synced: Vec::new(),
                sync_disabled: Vec::new(),
            });
        });

        h.pump_and_render();
        let items = h.ui.get_items();
        let gh_heading = (0..items.row_count())
            .filter_map(|i| items.row_data(i))
            .find(|it| it.kind == "source" && it.key.as_str() == crate::app::GITHUB_SECTION)
            .expect("GitHub heading should be present");
        assert_eq!(gh_heading.section.as_str(), "github");

        // While the Color Picker is open, view_model::apply must NOT clobber the live preview accent.
        let preview_color = slint::Color::from_rgb_u8(0x12, 0xab, 0x34);
        h.ui.global::<SettingsState>().set_color_picker_open(true);
        h.ui.global::<crate::Theme>().set_accent(preview_color);
        let snap = h.ctx.shared.read_or_recover().snapshot();
        apply(&h.ui, snap, 2, &Default::default());
        assert_eq!(h.ui.global::<crate::Theme>().get_accent(), preview_color);

        // Invalid hex in Color Picker sets inline color_picker_error and keeps dialog open; cancel clears it.
        let ss = h.ui.global::<SettingsState>();
        ss.set_color_picker_slot("accent".into());
        ss.set_color_picker_hex("#xyz".into());
        ss.invoke_picker_apply();
        assert!(ss.get_color_picker_open());
        assert!(!ss.get_color_picker_error().is_empty());
        ss.invoke_picker_cancel();
        assert!(!ss.get_color_picker_open());
        assert!(ss.get_color_picker_error().is_empty());

        // Review Queue diff inspector selects the first changed file when Changed filter auto-enables.
        apply_submission_files_to_ui(
            &h.ui,
            SubmissionFilesResponse {
                submission_id: "sub-1".into(),
                addon_id: "hud".into(),
                zip_sha256: "sha".into(),
                is_update: true,
                previous_version: Some("1.0".into()),
                previous_release: Some(1),
                diff_summary: Some(SubmissionDiffSummary {
                    files_added: 0,
                    files_modified: 1,
                    files_removed: 0,
                    files_unchanged: 1,
                    lines_added: 2,
                    lines_removed: 1,
                }),
                files: vec![
                    SubmissionFileEntry {
                        path: "HUD/readme.txt".into(),
                        size: 10,
                        sha256: "s0".into(),
                        preview: Some("same".into()),
                        truncated: false,
                        change: "unchanged".into(),
                        diff: vec![],
                        diff_truncated: false,
                    },
                    SubmissionFileEntry {
                        path: "HUD/main.lua".into(),
                        size: 20,
                        sha256: "s1".into(),
                        preview: Some("return {}".into()),
                        truncated: false,
                        change: "modified".into(),
                        diff: vec![SubmissionDiffLine {
                            kind: "add".into(),
                            old_line: None,
                            new_line: Some(1),
                            text: "return {}".into(),
                        }],
                        diff_truncated: false,
                    },
                ],
            },
        );
        let ps = h.ui.global::<PublishState>();
        assert!(ps.get_inspect_changed_only());
        assert_eq!(ps.get_inspect_selected(), 1);
        assert!(ps.get_inspect_show_diff());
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
            app.settings.sources.push(Source {
                name: "Guild".into(),
                url: source_url.clone(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: false,
            });
            app.source_auth.insert(
                source_url.clone(),
                addon_shared::AuthInfo {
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
        let items = h.ui.get_items();
        let row = (0..items.row_count())
            .filter_map(|i| items.row_data(i))
            .find(|it| it.kind == "addon" && it.addon.id == "alpha")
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
        let patched_addon = (0..items.row_count())
            .filter_map(|i| items.row_data(i))
            .find(|it| it.kind == "addon" && it.addon.id == "alpha")
            .unwrap();
        assert!(patched_addon.addon.has_icon);
        let patched_heading = (0..items.row_count())
            .filter_map(|i| items.row_data(i))
            .find(|it| it.kind == "source" && it.key == source_url)
            .unwrap();
        assert!(patched_heading.has_source_icon);
        let sidebar = h.ui.get_sidebar_sources();
        let patched_sidebar = (0..sidebar.row_count())
            .filter_map(|i| sidebar.row_data(i))
            .find(|s| s.key == source_url)
            .unwrap();
        assert!(patched_sidebar.has_icon);
        let sources = h.ui.get_sources();
        assert!(sources.row_data(0).unwrap().has_icon);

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
            app.settings.sources.push(Source {
                name: "Benchmark Catalog".into(),
                url: source_url.clone(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: false,
            });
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
