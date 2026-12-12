//! Color math, HSV color-wheel generation, and Slint theme palette application.

use std::cell::RefCell;

use slint::{ComponentHandle, SharedString};

use crate::{settings, AppWindow, Colors, SettingsState, Theme};

thread_local! {
    /// Lazily generated 220×220 HSV color wheel image (freed when picker closes or on tray hide).
    static COLOR_WHEEL_CACHE: RefCell<Option<slint::Image>> = const { RefCell::new(None) };
}

pub fn clear_color_wheel_cache() {
    COLOR_WHEEL_CACHE.with(|c| *c.borrow_mut() = None);
}

pub fn parse_color(hex: &str) -> Option<slint::Color> {
    let raw = hex.strip_prefix('#')?;
    if raw.len() != 6 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let v = u32::from_str_radix(raw, 16).ok()?;
    Some(slint::Color::from_rgb_u8((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

/// Converts HSV (`h` in `0..360`, `s` and `v` in `0..=1`) to 8-bit RGB.
pub fn hsv_to_rgb(h: f32, s: f32, v: f32) -> (u8, u8, u8) {
    let h = h.rem_euclid(360.0);
    let s = s.clamp(0.0, 1.0);
    let v = v.clamp(0.0, 1.0);
    let c = v * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = v - c;
    let (r1, g1, b1) = match (h / 60.0).floor() as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let to_u8 = |ch: f32| ((ch + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    (to_u8(r1), to_u8(g1), to_u8(b1))
}

/// Converts 8-bit RGB to HSV (`h` in `0..360`, `s` and `v` in `0..=1`).
pub fn rgb_to_hsv(r: u8, g: u8, b: u8) -> (f32, f32, f32) {
    let rf = r as f32 / 255.0;
    let gf = g as f32 / 255.0;
    let bf = b as f32 / 255.0;
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
    let d = max - min;
    let h = if d <= f32::EPSILON {
        0.0
    } else if (max - rf).abs() <= f32::EPSILON {
        60.0 * (((gf - bf) / d).rem_euclid(6.0))
    } else if (max - gf).abs() <= f32::EPSILON {
        60.0 * (((bf - rf) / d) + 2.0)
    } else {
        60.0 * (((rf - gf) / d) + 4.0)
    };
    let s = if max <= f32::EPSILON { 0.0 } else { d / max };
    (h.rem_euclid(360.0), s, max)
}

/// Generates and caches a smooth anti-aliased 220×220 circular HSV color wheel image on demand.
pub fn color_wheel_image() -> slint::Image {
    COLOR_WHEEL_CACHE.with(|cell| {
        if let Some(img) = cell.borrow().as_ref() {
            return img.clone();
        }
        const SIZE: u32 = 220;
        let center = (SIZE as f32 - 1.0) * 0.5;
        let radius = center - 2.0;
        let mut buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(SIZE, SIZE);
        let pixels = buf.make_mut_slice();
        for y in 0..SIZE {
            for x in 0..SIZE {
                let dx = x as f32 - center;
                let dy = y as f32 - center;
                let dist_px = (dx * dx + dy * dy).sqrt();
                let alpha = ((radius + 0.5 - dist_px) / 1.5).clamp(0.0, 1.0);
                let idx = (y * SIZE + x) as usize;
                if alpha <= 0.0 {
                    pixels[idx] = slint::Rgba8Pixel { r: 0, g: 0, b: 0, a: 0 };
                } else {
                    let sat = (dist_px / radius).clamp(0.0, 1.0);
                    let hue = dy.atan2(dx).to_degrees().rem_euclid(360.0);
                    let (r, g, b) = hsv_to_rgb(hue, sat, 1.0);
                    pixels[idx] = slint::Rgba8Pixel {
                        r,
                        g,
                        b,
                        a: (alpha * 255.0).round().clamp(0.0, 255.0) as u8,
                    };
                }
            }
        }
        let img = slint::Image::from_rgba8(buf);
        *cell.borrow_mut() = Some(img.clone());
        img
    })
}

/// Pushes an `(h, s, v)` color picker state into `SettingsState` (syncing thumb, preview, and `#rrggbb`).
pub fn apply_color_picker_hsv(ui: &AppWindow, h: f32, s: f32, v: f32, sync_hex: bool) {
    let h = h.rem_euclid(360.0);
    let s = s.clamp(0.0, 1.0);
    let v = v.clamp(0.0, 1.0);
    let (fr, fg, fb) = hsv_to_rgb(h, s, 1.0);
    let (r, g, b) = hsv_to_rgb(h, s, v);
    let rad = h.to_radians();
    let dot_x = 0.5 + 0.5 * s * rad.cos();
    let dot_y = 0.5 + 0.5 * s * rad.sin();
    let ss = ui.global::<SettingsState>();
    ss.set_color_picker_dot_x(dot_x);
    ss.set_color_picker_dot_y(dot_y);
    ss.set_color_picker_val(v);
    ss.set_color_picker_full_color(slint::Color::from_rgb_u8(fr, fg, fb));
    ss.set_color_picker_color(slint::Color::from_rgb_u8(r, g, b));
    if sync_hex {
        ss.set_color_picker_hex(format!("#{r:02x}{g:02x}{b:02x}").into());
    }
}

fn color_rgb(c: slint::Color) -> (u8, u8, u8) {
    (c.red(), c.green(), c.blue())
}

fn color_luma(c: slint::Color) -> f32 {
    0.2126 * c.red() as f32 + 0.7152 * c.green() as f32 + 0.0722 * c.blue() as f32
}

fn shift_color(c: slint::Color, delta: i16) -> slint::Color {
    let (r, g, b) = color_rgb(c);
    let clamp = |v: u8| (v as i16 + delta).clamp(0, 255) as u8;
    slint::Color::from_rgb_u8(clamp(r), clamp(g), clamp(b))
}

fn blend_color(fg: slint::Color, bg: slint::Color, fg_weight: f32) -> slint::Color {
    let w = fg_weight.clamp(0.0, 1.0);
    let inv = 1.0 - w;
    let mix = |a: u8, b: u8| ((a as f32) * w + (b as f32) * inv).round().clamp(0.0, 255.0) as u8;
    slint::Color::from_rgb_u8(
        mix(fg.red(), bg.red()),
        mix(fg.green(), bg.green()),
        mix(fg.blue(), bg.blue()),
    )
}

fn with_alpha(c: slint::Color, alpha: u8) -> slint::Color {
    slint::Color::from_argb_u8(alpha, c.red(), c.green(), c.blue())
}

/// Base `(window, bar, card, text)` `#rrggbb` hexes for each built-in theme preset.
pub fn theme_base_hexes(preset: settings::ThemePreset) -> (&'static str, &'static str, &'static str, &'static str) {
    preset.base_hexes()
}

/// Populates the Settings → Appearance custom colour text boxes with the active hex values.
pub fn sync_custom_theme_inputs(ui: &AppWindow, preset: settings::ThemePreset, custom: &settings::CustomThemeColors) {
    let (base_w, base_b, base_c, base_t) = theme_base_hexes(preset);
    let ss = ui.global::<SettingsState>();
    let use_custom = preset == settings::ThemePreset::Custom;
    ss.set_custom_window_hex(
        if use_custom {
            custom.window.as_deref().unwrap_or(base_w)
        } else {
            base_w
        }
        .into(),
    );
    ss.set_custom_bar_hex(
        if use_custom {
            custom.bar.as_deref().unwrap_or(base_b)
        } else {
            base_b
        }
        .into(),
    );
    ss.set_custom_card_hex(
        if use_custom {
            custom.card.as_deref().unwrap_or(base_c)
        } else {
            base_c
        }
        .into(),
    );
    ss.set_custom_text_hex(
        if use_custom {
            custom.text.as_deref().unwrap_or(base_t)
        } else {
            base_t
        }
        .into(),
    );
}

/// Updates only one Settings → Appearance custom colour text box so unsaved edits in other slots stay intact.
pub fn sync_custom_theme_input_slot(
    ui: &AppWindow,
    preset: settings::ThemePreset,
    custom: &settings::CustomThemeColors,
    slot: &str,
) {
    let (base_w, base_b, base_c, base_t) = theme_base_hexes(preset);
    let ss = ui.global::<SettingsState>();
    let use_custom = preset == settings::ThemePreset::Custom;
    let pick = |val: Option<&str>, base: &str| SharedString::from(if use_custom { val.unwrap_or(base) } else { base });
    match slot {
        "window" => ss.set_custom_window_hex(pick(custom.window.as_deref(), base_w)),
        "bar" => ss.set_custom_bar_hex(pick(custom.bar.as_deref(), base_b)),
        "card" => ss.set_custom_card_hex(pick(custom.card.as_deref(), base_c)),
        "text" => ss.set_custom_text_hex(pick(custom.text.as_deref(), base_t)),
        _ => {}
    }
}

/// Applies the active accent colour, theme preset, and any custom palette overrides to `Theme` and `Colors`.
pub fn apply_theme(
    ui: &AppWindow,
    preset: settings::ThemePreset,
    custom: &settings::CustomThemeColors,
    accent_hex: &str,
) {
    let (base_w, base_b, base_c, base_t) = theme_base_hexes(preset);
    let pick = |override_hex: Option<&str>, fallback: &str| {
        if preset == settings::ThemePreset::Custom {
            override_hex.and_then(parse_color)
        } else {
            None
        }
        .or_else(|| parse_color(fallback))
        .unwrap_or_else(|| slint::Color::from_rgb_u8(0x17, 0x17, 0x1a))
    };

    let window = pick(custom.window.as_deref(), base_w);
    let bar = pick(custom.bar.as_deref(), base_b);
    let card = pick(custom.card.as_deref(), base_c);
    let text = pick(custom.text.as_deref(), base_t);

    let parsed_accent = parse_color(accent_hex);
    let is_light = color_luma(window) > 128.0;
    let is_hc = preset == settings::ThemePreset::HighContrast;
    let expected_border_a: u8 = if is_hc {
        0x68
    } else if is_light {
        0x22
    } else {
        0x17
    };
    let theme = ui.global::<Theme>();
    let colors = ui.global::<Colors>();
    let accent_same = parsed_accent.is_none_or(|a| theme.get_accent() == a);
    if accent_same
        && colors.get_window() == window
        && colors.get_bar() == bar
        && colors.get_card() == card
        && colors.get_text() == text
        && colors.get_border().alpha() == expected_border_a
    {
        return;
    }

    if let Some(accent) = parsed_accent {
        theme.set_accent(accent);
        theme.set_on_accent(if color_luma(accent) > 140.0 {
            slint::Color::from_rgb_u8(0, 0, 0)
        } else {
            slint::Color::from_rgb_u8(255, 255, 255)
        });
    }

    let dir: i16 = if is_light { -1 } else { 1 };

    let card_hover = shift_color(card, dir * if is_hc { 14 } else { 6 });
    let card_expanded = shift_color(card, dir * if is_hc { 10 } else { 4 });
    let section = if is_light {
        blend_color(window, bar, 0.55)
    } else {
        blend_color(card, window, 0.60)
    };
    let section_hover = shift_color(section, dir * if is_hc { 14 } else { 7 });
    let surface_alt = if is_light {
        shift_color(window, -5)
    } else {
        blend_color(card, window, 0.35)
    };
    let inset = if is_light {
        shift_color(window, -8)
    } else {
        shift_color(window, 3)
    };

    let ink = if is_light {
        slint::Color::from_rgb_u8(0, 0, 0)
    } else {
        slint::Color::from_rgb_u8(255, 255, 255)
    };
    let (border_a, divider_a, fill_a, hover_a, pressed_a, disabled_a, switch_a) = if is_hc {
        (0x68, 0x40, 0x20, 0x34, 0x46, 0x10, 0x48)
    } else if is_light {
        (0x22, 0x14, 0x0d, 0x18, 0x24, 0x08, 0x30)
    } else {
        (0x17, 0x0e, 0x10, 0x1c, 0x26, 0x08, 0x24)
    };

    let (soft_w, muted_w) = if is_hc {
        (0.92, 0.78)
    } else if is_light {
        (0.78, 0.55)
    } else {
        (0.82, 0.58)
    };

    let colors = ui.global::<Colors>();
    colors.set_window(window);
    colors.set_bar(bar);
    colors.set_card(card);
    colors.set_card_hover(card_hover);
    colors.set_card_expanded(card_expanded);
    colors.set_section(section);
    colors.set_section_hover(section_hover);
    colors.set_surface_alt(surface_alt);
    colors.set_inset(inset);
    colors.set_border(with_alpha(ink, border_a));
    colors.set_divider(with_alpha(ink, divider_a));
    colors.set_subtle_fill(with_alpha(ink, fill_a));
    colors.set_subtle_hover(with_alpha(ink, hover_a));
    colors.set_subtle_pressed(with_alpha(ink, pressed_a));
    colors.set_subtle_disabled(with_alpha(ink, disabled_a));
    colors.set_switch_off(with_alpha(ink, switch_a));
    colors.set_text(text);
    colors.set_text_soft(blend_color(text, card, soft_w));
    colors.set_muted(blend_color(text, card, muted_w));
    if is_light {
        colors.set_ok(slint::Color::from_rgb_u8(0x1c, 0x82, 0x46));
        colors.set_attention(slint::Color::from_rgb_u8(0xb5, 0x67, 0x00));
        colors.set_on_attention(slint::Color::from_rgb_u8(0xff, 0xff, 0xff));
        colors.set_error(slint::Color::from_rgb_u8(0xc9, 0x2a, 0x2a));
        colors.set_members(slint::Color::from_rgb_u8(0x6b, 0x4f, 0xd6));
        colors.set_live(slint::Color::from_rgb_u8(0x0d, 0x85, 0x76));
    } else {
        colors.set_ok(slint::Color::from_rgb_u8(0x5c, 0xc8, 0x78));
        colors.set_attention(slint::Color::from_rgb_u8(0xf0, 0xa0, 0x30));
        colors.set_on_attention(slint::Color::from_rgb_u8(0x14, 0x10, 0x08));
        colors.set_error(slint::Color::from_rgb_u8(0xff, 0x70, 0x70));
        colors.set_members(slint::Color::from_rgb_u8(0x9b, 0x87, 0xf5));
        colors.set_live(slint::Color::from_rgb_u8(0x3e, 0xc9, 0xb6));
    }
}
