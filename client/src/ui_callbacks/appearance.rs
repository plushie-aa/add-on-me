//! Theme preset, custom palette, HSV color picker, renderer, and developer-mode callbacks.

use crate::*;

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
    ui.global::<SettingsState>().on_set_accent({
        let ctx = ctx.clone();
        move |text| {
            let result = ctx.shared.write_or_recover().set_accent(&text);
            if result.is_ok() {
                let accent = ctx.shared.read_or_recover().settings.accent.clone();
                ctx.with_ui(move |ui| ui.global::<SettingsState>().set_accent_text(accent.into()));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_theme({
        let ctx = ctx.clone();
        move |key| {
            let result = ctx.shared.write_or_recover().set_theme(&key);
            if result.is_ok() {
                let (preset, custom) = {
                    let app = ctx.shared.read_or_recover();
                    (app.settings.theme, app.settings.custom_theme.clone())
                };
                ctx.with_ui(move |ui| sync_custom_theme_inputs(&ui, preset, &custom));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_custom_theme_color({
        let ctx = ctx.clone();
        move |slot, hex| {
            let slot_str = slot.to_string();
            let result = ctx.shared.write_or_recover().set_custom_theme_color(&slot_str, &hex);
            if result.is_ok() {
                let (preset, custom) = {
                    let app = ctx.shared.read_or_recover();
                    (app.settings.theme, app.settings.custom_theme.clone())
                };
                ctx.with_ui(move |ui| view_model::sync_custom_theme_input_slot(&ui, preset, &custom, &slot_str));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_import_theme_code({
        let ctx = ctx.clone();
        move |code| {
            let result = ctx.shared.write_or_recover().import_theme_code(&code);
            if result.is_ok() {
                let (preset, custom, accent) = {
                    let app = ctx.shared.read_or_recover();
                    (
                        app.settings.theme,
                        app.settings.custom_theme.clone(),
                        app.settings.accent.clone(),
                    )
                };
                ctx.with_ui(move |ui| {
                    let ss = ui.global::<SettingsState>();
                    ss.set_accent_text(accent.into());
                    ss.set_theme_import_draft("".into());
                    sync_custom_theme_inputs(&ui, preset, &custom);
                });
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    let picker_hsv = Rc::new(RefCell::new((200.0_f32, 0.6_f32, 1.0_f32)));
    ui.global::<SettingsState>().on_open_color_picker({
        let weak = ui.as_weak();
        let picker_hsv = picker_hsv.clone();
        move |slot| {
            let Some(ui) = weak.upgrade() else { return };
            let colors = ui.global::<Colors>();
            let (title, current) = match slot.as_str() {
                "window" => ("Window background", colors.get_window()),
                "bar" => ("Header & sidebar", colors.get_bar()),
                "card" => ("Cards & panels", colors.get_card()),
                "text" => ("Primary text", colors.get_text()),
                "accent" => ("Accent colour", ui.global::<Theme>().get_accent()),
                _ => return,
            };
            let (h, s, v) = view_model::rgb_to_hsv(current.red(), current.green(), current.blue());
            *picker_hsv.borrow_mut() = (h, s, v);
            let ss = ui.global::<SettingsState>();
            ss.set_color_picker_slot(slot);
            ss.set_color_picker_title(title.into());
            ss.set_color_picker_original(current);
            ss.set_color_picker_error("".into());
            ss.set_color_picker_wheel(view_model::color_wheel_image());
            view_model::apply_color_picker_hsv(&ui, h, s, v, true);
            ss.set_color_picker_open(true);
        }
    });

    let preview_picker_theme = |ui: &AppWindow, ctx: &Ctx| {
        let ss = ui.global::<SettingsState>();
        let slot = ss.get_color_picker_slot().to_string();
        let hex = ss.get_color_picker_hex().to_string();
        let Some(norm) = settings::normalize_color(&hex) else {
            return;
        };
        let (mut preset, mut custom, mut accent) = {
            let app = ctx.shared.read_or_recover();
            (
                app.settings.theme,
                app.settings.custom_theme.clone(),
                app.settings.accent.clone(),
            )
        };
        if slot == "accent" {
            accent = norm;
        } else {
            if preset != settings::ThemePreset::Custom {
                let (bw, bb, bc, bt) = preset.base_hexes();
                custom = settings::CustomThemeColors {
                    window: Some(bw.into()),
                    bar: Some(bb.into()),
                    card: Some(bc.into()),
                    text: Some(bt.into()),
                };
                preset = settings::ThemePreset::Custom;
            }
            match slot.as_str() {
                "window" => custom.window = Some(norm),
                "bar" => custom.bar = Some(norm),
                "card" => custom.card = Some(norm),
                "text" => custom.text = Some(norm),
                _ => return,
            }
        }
        view_model::apply_theme(ui, preset, &custom, &accent);
    };

    ui.global::<SettingsState>().on_picker_set_wheel({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let picker_hsv = picker_hsv.clone();
        move |nx, ny| {
            let Some(ui) = weak.upgrade() else { return };
            let h = ny.atan2(nx).to_degrees().rem_euclid(360.0);
            let s = (nx * nx + ny * ny).sqrt().clamp(0.0, 1.0);
            let v = {
                let mut state = picker_hsv.borrow_mut();
                state.0 = h;
                state.1 = s;
                state.2
            };
            view_model::apply_color_picker_hsv(&ui, h, s, v, true);
            ui.global::<SettingsState>().set_color_picker_error("".into());
            preview_picker_theme(&ui, &ctx);
        }
    });

    ui.global::<SettingsState>().on_picker_set_value({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let picker_hsv = picker_hsv.clone();
        move |val| {
            let Some(ui) = weak.upgrade() else { return };
            let v = val.clamp(0.0, 1.0);
            let (h, s) = {
                let mut state = picker_hsv.borrow_mut();
                state.2 = v;
                (state.0, state.1)
            };
            view_model::apply_color_picker_hsv(&ui, h, s, v, true);
            ui.global::<SettingsState>().set_color_picker_error("".into());
            preview_picker_theme(&ui, &ctx);
        }
    });

    ui.global::<SettingsState>().on_picker_set_hex({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let picker_hsv = picker_hsv.clone();
        move |text| {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(norm) = settings::normalize_color(&text) {
                if let Some(c) = view_model::parse_color(&norm) {
                    let (h, s, v) = view_model::rgb_to_hsv(c.red(), c.green(), c.blue());
                    *picker_hsv.borrow_mut() = (h, s, v);
                    view_model::apply_color_picker_hsv(&ui, h, s, v, false);
                    ui.global::<SettingsState>().set_color_picker_error("".into());
                    preview_picker_theme(&ui, &ctx);
                }
            }
        }
    });

    ui.global::<SettingsState>().on_picker_cancel({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let ss = ui.global::<SettingsState>();
            close_color_picker(&ss);
            let (preset, custom, accent) = {
                let app = ctx.shared.read_or_recover();
                (
                    app.settings.theme,
                    app.settings.custom_theme.clone(),
                    app.settings.accent.clone(),
                )
            };
            view_model::apply_theme(&ui, preset, &custom, &accent);
        }
    });

    ui.global::<SettingsState>().on_picker_apply({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let ss = ui.global::<SettingsState>();
            let slot = ss.get_color_picker_slot().to_string();
            let hex = ss.get_color_picker_hex().to_string();
            let result = if slot == "accent" {
                let res = ctx.shared.write_or_recover().set_accent(&hex);
                if res.is_ok() {
                    let accent = ctx.shared.read_or_recover().settings.accent.clone();
                    ss.set_accent_text(accent.into());
                }
                res
            } else {
                let res = ctx.shared.write_or_recover().set_custom_theme_color(&slot, &hex);
                if res.is_ok() {
                    let (preset, custom) = {
                        let app = ctx.shared.read_or_recover();
                        (app.settings.theme, app.settings.custom_theme.clone())
                    };
                    view_model::sync_custom_theme_input_slot(&ui, preset, &custom, &slot);
                }
                res
            };
            match result {
                Ok(msg) => {
                    close_color_picker(&ss);
                    refresh_view(&ctx);
                    show_result(&ctx, Ok(msg));
                }
                Err(e) => {
                    ss.set_color_picker_error(format!("{e:#}").into());
                }
            }
        }
    });

    ui.global::<SettingsState>().on_set_renderer({
        let ctx = ctx.clone();
        move |gpu| {
            let renderer = if gpu {
                settings::Renderer::OpenGl
            } else {
                settings::Renderer::Software
            };
            let result = ctx.shared.write_or_recover().set_renderer(renderer);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_development({
        let ctx = ctx.clone();
        move |allow_http, allow_unsigned| {
            let result = ctx
                .shared
                .write_or_recover()
                .set_development(allow_http, allow_unsigned);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_check_aac_api({
        let ctx = ctx.clone();
        move |enabled| {
            let result = ctx.shared.write_or_recover().set_check_aac_api(enabled);
            refresh_view(&ctx);
            show_result(&ctx, result);
            re_inspect_publish_draft_if_present(&ctx);
        }
    });

    ui.global::<SettingsState>().on_set_aac_api_spec_path({
        let ctx = ctx.clone();
        move |path| {
            let result = ctx.shared.write_or_recover().set_aac_api_spec_path(path.as_str());
            refresh_view(&ctx);
            show_result(&ctx, result);
            re_inspect_publish_draft_if_present(&ctx);
        }
    });

    ui.global::<SettingsState>().on_browse_aac_api_spec({
        let ctx = ctx.clone();
        move || {
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn_blocking(move || {
                if let Some(path) = os_dialogs::choose_file(os_dialogs::FileDialogSpec {
                    title: "Choose ArcheAge Classic api.lua",
                    filter_name: "Lua files",
                    extensions: &["lua"],
                    default_name: "",
                    save: false,
                }) {
                    let result = ctx.shared.write_or_recover().set_aac_api_spec_path(&path);
                    refresh_view(&ctx);
                    show_result(&ctx, result);
                    re_inspect_publish_draft_if_present(&ctx);
                }
            });
        }
    });
}

fn re_inspect_publish_draft_if_present(ctx: &Ctx) {
    let ctx_inner = ctx.clone();
    ctx.with_ui(move |ui| {
        let draft = ui.global::<PublishState>().get_draft_zip().to_string();
        if !draft.trim().is_empty() {
            crate::publish_callbacks::inspect_publish_source_async(&ctx_inner, draft, false, false);
        }
    });
}

fn close_color_picker(ss: &SettingsState<'_>) {
    ss.set_color_picker_error("".into());
    ss.set_color_picker_open(false);
    ss.set_color_picker_wheel(slint::Image::default());
    view_model::clear_color_wheel_cache();
}
