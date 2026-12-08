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
    view_model::{apply, apply_publish, init_static_models, PublishViewData},
    AppWindow, Ctx, Drawing, MutexExt, PublishState, RwLockExt, SettingsState,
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
        };

        init_static_models(&ui);
        let first = shared.read_or_recover().snapshot();
        {
            let ss = ui.global::<SettingsState>();
            ss.set_install_dir(first.install_dir.clone().into());
            ss.set_accent_text(first.accent.clone().into());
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
        let mut buf = self.buf.borrow_mut();
        self.win.draw_if_needed(|renderer| {
            renderer.render(&mut buf, 960);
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
    });
}
