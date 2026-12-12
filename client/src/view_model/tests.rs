use super::list::{addon_monogram, empty_list_item, format_compact_metrics};
use super::*;
use crate::AddonRow;

#[test]
fn hsv_rgb_round_trip_and_wheel_image() {
    for (r, g, b) in [
        (0xff, 0x00, 0x00),
        (0x00, 0xff, 0x00),
        (0x00, 0x00, 0xff),
        (0x60, 0xcd, 0xff),
        (0x17, 0x17, 0x1a),
        (0xff, 0xff, 0xff),
        (0x00, 0x00, 0x00),
    ] {
        let (h, s, v) = rgb_to_hsv(r, g, b);
        let (r2, g2, b2) = hsv_to_rgb(h, s, v);
        assert!(
            r.abs_diff(r2) <= 1 && g.abs_diff(g2) <= 1 && b.abs_diff(b2) <= 1,
            "round-trip mismatch for ({r},{g},{b}) -> ({h},{s},{v}) -> ({r2},{g2},{b2})"
        );
    }
    let img = color_wheel_image();
    assert_eq!((img.size().width, img.size().height), (220, 220));
    assert_eq!(
        parse_color("#60cdff"),
        Some(slint::Color::from_rgb_u8(0x60, 0xcd, 0xff))
    );
    assert_eq!(parse_color("#fff"), None);
    assert_eq!(parse_color("#12345678"), None);
    assert_eq!(parse_color("#12345g"), None);
}

#[test]
fn formats_compact_metrics() {
    assert_eq!(format_compact_metrics(Some(96), 1_200), "96% · 1.2k");
    assert_eq!(format_compact_metrics(Some(100), 3_400_000), "100% · 3.4M");
    assert_eq!(format_compact_metrics(Some(88), 0), "88%");
    assert_eq!(format_compact_metrics(None, 420), "420");
    assert_eq!(format_compact_metrics(None, 0), "");
}

#[test]
fn computes_responsive_grid_columns() {
    assert_eq!(grid_columns_for_width(880.0, true), 2);
    assert_eq!(grid_columns_for_width(880.0, false), 2);
    assert_eq!(grid_columns_for_width(640.0, true), 1);
    assert_eq!(grid_columns_for_width(640.0, false), 2);
    assert_eq!(grid_columns_for_width(1220.0, true), 3);
    assert_eq!(grid_columns_for_width(1000.0, false), 3);
    assert_eq!(grid_columns_for_width(1580.0, true), 4);
    assert_eq!(grid_columns_for_width(1360.0, false), 4);
}

#[test]
fn builds_two_letter_monogram_with_short_name_fallbacks() {
    assert_eq!(addon_monogram("Accountant"), "AC");
    assert_eq!(addon_monogram("Local Marks"), "LO");
    assert_eq!(addon_monogram("<TnT> Raid Tools"), "TN");
    assert_eq!(addon_monogram("X-Up"), "XU");
    assert_eq!(addon_monogram("3D Map"), "DM");
    assert_eq!(addon_monogram("X"), "X");
    assert_eq!(addon_monogram("a!"), "A");
    assert_eq!(addon_monogram("A1"), "A1");
    assert_eq!(addon_monogram("42"), "42");
    assert_eq!(addon_monogram("7"), "7");
    assert_eq!(addon_monogram(""), "?");
    assert_eq!(addon_monogram("---"), "?");
    assert_eq!(addon_monogram("ß"), "SS");
}

#[test]
fn app_window_renders_list_grid_and_expanded_without_recursion() {
    crate::ui_tests::run_on_ui_thread(|| {
        use slint::{platform::software_renderer::Rgb565Pixel, Model};

        let (ui, win) = crate::ui_tests::create_headless_window();
        win.set_size(slint::PhysicalSize::new(900, 640));

        let mut buf = vec![Rgb565Pixel(0); 900 * 640];
        let mut render = || {
            slint::platform::update_timers_and_animations();
            win.draw_if_needed(|renderer| {
                renderer.render(&mut buf, 900);
            });
        };

        // 1. Empty initial render.
        render();

        // 2. List mode with source heading + two addons (and expand one).
        let sample_addon = |id: &str| AddonRow {
            source_url: "https://example.test".into(),
            id: id.into(),
            card_key: format!("https://example.test|{id}").into(),
            name: format!("Addon {id}").into(),
            description: "Sample addon".into(),
            ..AddonRow::default()
        };
        let list_items = vec![
            ListItem {
                kind: "source".into(),
                title: "Test Server".into(),
                key: "https://example.test".into(),
                section: "server".into(),
                section_has_body: true,
                count: 2,
                ..empty_list_item()
            },
            ListItem {
                kind: "addon".into(),
                addon: sample_addon("a1"),
                section_first: true,
                ..empty_list_item()
            },
            ListItem {
                kind: "addon".into(),
                addon: sample_addon("a2"),
                section_last: true,
                ..empty_list_item()
            },
        ];
        sync_list_items(&ui, list_items.clone());
        render();

        ui.set_expanded_key("https://example.test|a1".into());
        ui.set_expanded_details(AddonDetails {
            release_notes: "## Changes\n- Added feature\n- Fixed bug".into(),
            release_notes_blocks: markdown_text_blocks("## Changes\n- Added feature\n- Fixed bug"),
            ..AddonDetails::default()
        });
        sync_list_items(&ui, list_items);
        render();

        // 3. Grid mode with expanded card.
        let grid_items = vec![
            ListItem {
                kind: "source".into(),
                title: "Test Server".into(),
                key: "https://example.test".into(),
                section: "server".into(),
                section_has_body: true,
                count: 2,
                ..empty_list_item()
            },
            ListItem {
                kind: "addon-grid-row".into(),
                grid_cols: 2,
                section_first: true,
                section_last: true,
                grid_cards: ModelRc::from(Rc::new(VecModel::from(vec![sample_addon("a1"), sample_addon("a2")]))),
                ..empty_list_item()
            },
        ];
        ui.set_grid_view(true);
        sync_list_items(&ui, grid_items);
        render();

        // 4. Sliding-window pagination (3-page cap, load-more, load-prev, and reset).
        reset_list_pagination();
        let big_list: Vec<ListItem> = (0..250)
            .map(|i| ListItem {
                kind: "addon".into(),
                addon: sample_addon(&format!("a{i}")),
                ..empty_list_item()
            })
            .collect();
        sync_list_items(&ui, big_list);
        assert_eq!(ui.get_items().row_count(), list::LIST_PAGE_SIZE + 1);
        assert_eq!(ui.get_items().row_data(list::LIST_PAGE_SIZE).unwrap().kind, "load-more");

        assert!(load_more_list_items(&ui)); // 0..120 + load-more
        assert_eq!(ui.get_items().row_count(), list::LIST_PAGE_SIZE * 2 + 1);
        assert!(load_more_list_items(&ui)); // 0..180 + load-more
        assert_eq!(ui.get_items().row_count(), list::LIST_PAGE_SIZE * 3 + 1);
        assert!(load_more_list_items(&ui)); // slides to 60..240 -> load-prev + 180 + load-more
        assert_eq!(ui.get_items().row_data(0).unwrap().kind, "load-prev");
        assert_eq!(ui.get_items().row_count(), list::LIST_PAGE_SIZE * 3 + 2);
        assert!(load_more_list_items(&ui)); // slides to 70..250 -> load-prev + 180
        assert_eq!(ui.get_items().row_count(), list::LIST_PAGE_SIZE * 3 + 1);
        assert!(!load_more_list_items(&ui)); // reached end
        assert!(load_prev_list_items(&ui)); // slides back
        assert_eq!(ui.get_items().row_data(0).unwrap().kind, "load-prev");
        render();
        reset_list_pagination();
    });
}
