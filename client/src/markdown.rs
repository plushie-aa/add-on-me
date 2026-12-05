//! Lightweight GitHub-flavored Markdown to block-list converter for rendering
//! addon `README.md` files inside Slint without a webview or HTML engine.
//!
//! Handles ATX & Setext headings, paragraphs, unordered/ordered/nested lists,
//! blockquotes, fenced code blocks, GFM tables, horizontal rules, HTML comments
//! and common inline tags, links, images/badges, and emphasis markers.

use std::{
    collections::HashMap,
    io::Cursor,
    path::{Path, PathBuf},
};

use addon_shared::clean_rel_path;

/// Known safe remote hosts from which addon icons and README images may be
/// auto-fetched without exposing the user's IP to arbitrary third-party hosts.
const SAFE_IMAGE_HOSTS: &[&str] = &[
    "raw.githubusercontent.com",
    "github.com",
    "www.github.com",
    "avatars.githubusercontent.com",
    "user-images.githubusercontent.com",
    "private-user-images.githubusercontent.com",
    "camo.githubusercontent.com",
    "objects.githubusercontent.com",
    "media.githubusercontent.com",
    "aac.gaijin.dev",
    "assets.gaijin.dev",
    "img.shields.io",
    "i.imgur.com",
];

/// Extracts a normalized lowercase host name from a URL string, if present.
pub fn host_from_url(raw: &str) -> Option<String> {
    reqwest::Url::parse(raw.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

/// Returns true if `url` is allowed for automatic image/icon fetching.
///
/// Enforces:
/// - No embedded credentials (`user:pass@host`)
/// - `https://` scheme (or `http://` ONLY when `allow_http` is true)
/// - Host is in [`SAFE_IMAGE_HOSTS`] or in `extra_hosts` (e.g. a configured
///   addon source's host or local test mock host).
pub fn is_safe_image_url(url: &reqwest::Url, extra_hosts: &[String], allow_http: bool) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        _ => return false,
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    SAFE_IMAGE_HOSTS.iter().any(|&h| h == host_lower)
        || extra_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host_lower))
}

/// Maximum README size accepted from disk or network (512 KiB).
pub const MAX_README_BYTES: usize = 512 * 1024;

/// Maximum raw image size accepted from disk or network (10 MiB).
pub const MAX_IMAGE_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum images rendered per README.
const MAX_IMAGES_PER_README: usize = 24;

/// Maximum rendered blocks kept per README so pathological files stay fast.
const MAX_BLOCKS: usize = 400;

/// Maximum decoded dimensions before downscaling (guards against image bombs).
const MAX_DECODE_DIM: u32 = 4096;
/// Maximum display width/height after downscaling for crisp, low-memory README rendering.
const MAX_DISPLAY_WIDTH: u32 = 680;
const MAX_DISPLAY_HEIGHT: u32 = 480;
/// Maximum display width/height for addon icons (shown at 36–40px logical, up to 2–3× HiDPI).
pub const MAX_ICON_DIM: u32 = 128;

/// Decoded RGBA8 image ready to convert into a Slint `Image` on the UI thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Where an image referenced by a README should be loaded from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ImageSource {
    Remote(String),
    Local { base_dir: PathBuf, rel: String },
}

/// One block rendered in the Slint README view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// `"h1"`, `"h2"`, `"h3"`, `"p"`, `"bullet"`, `"quote"`, `"code"`, `"rule"`, or `"image"`.
    pub kind: &'static str,
    pub text: String,
    /// Bullet marker (`"•"` or `"1."`) for `"bullet"` blocks.
    pub prefix: String,
    /// Nesting level (`0..=3`) for `"bullet"` blocks.
    pub indent: i32,
    /// Raw image URL or relative path for `"image"` blocks.
    pub image_url: String,
}

impl Block {
    fn simple(kind: &'static str, text: String) -> Self {
        Block {
            kind,
            text,
            prefix: String::new(),
            indent: 0,
            image_url: String::new(),
        }
    }

    fn image(alt: String, url: String) -> Self {
        Block {
            kind: "image",
            text: alt,
            prefix: String::new(),
            indent: 0,
            image_url: url,
        }
    }
}

/// Parses Markdown text into a bounded list of styled blocks for display.
pub fn parse(input: &str) -> Vec<Block> {
    let cleaned = strip_html_comments(input);
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut blocks: Vec<Block> = Vec::new();
    let mut image_count = 0usize;
    let mut i = 0;

    while i < lines.len() && blocks.len() < MAX_BLOCKS {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fenced code block (``` or ~~~).
        if let Some(fence_char) = fence_marker(trimmed) {
            let fence_len = trimmed.bytes().take_while(|&b| b == fence_char).count();
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() {
                let t = lines[i].trim();
                if t.bytes().take_while(|&b| b == fence_char).count() >= fence_len
                    && t.bytes().all(|b| b == fence_char || b == b' ')
                {
                    i += 1;
                    break;
                }
                code_lines.push(lines[i]);
                i += 1;
            }
            let text = code_lines.join("\n").trim_end_matches('\n').to_string();
            if !text.is_empty() {
                blocks.push(Block::simple("code", text));
            }
            continue;
        }

        // Horizontal rule (---, ***, ___, or <hr>).
        if is_horizontal_rule(trimmed) {
            blocks.push(Block::simple("rule", String::new()));
            i += 1;
            continue;
        }

        // ATX heading (# .. ######).
        if let Some((level, heading)) = parse_atx_heading(trimmed) {
            let text = clean_inline(heading);
            if !text.is_empty() {
                let kind = match level {
                    1 => "h1",
                    2 => "h2",
                    _ => "h3",
                };
                blocks.push(Block::simple(kind, text));
            }
            i += 1;
            continue;
        }

        // Blockquote (> ...).
        if trimmed.starts_with('>') {
            let mut quote_lines = Vec::new();
            while i < lines.len() {
                let t = lines[i].trim();
                if let Some(rest) = t.strip_prefix('>') {
                    quote_lines.push(rest.trim_start());
                    i += 1;
                } else {
                    break;
                }
            }
            let text = clean_inline(&quote_lines.join(" "));
            if !text.is_empty() {
                blocks.push(Block::simple("quote", text));
            }
            continue;
        }

        // GFM table (header row followed by separator row like | --- | --- |).
        if i + 1 < lines.len() && is_table_separator(lines[i + 1].trim()) && trimmed.contains('|') {
            let mut table_rows = Vec::new();
            table_rows.push(parse_table_row(trimmed));
            i += 2; // skip header + separator
            while i < lines.len() {
                let t = lines[i].trim();
                if t.is_empty() || !t.contains('|') {
                    break;
                }
                table_rows.push(parse_table_row(t));
                i += 1;
            }
            let rendered = format_table(&table_rows);
            if !rendered.is_empty() {
                blocks.push(Block::simple("code", rendered));
            }
            continue;
        }

        // Unordered or ordered list item.
        if let Some((indent, prefix, first_text)) = parse_list_item(line) {
            let mut item_parts = vec![first_text.to_string()];
            i += 1;
            // Continuation lines indented further without starting a new block.
            while i < lines.len() {
                let next = lines[i];
                let next_trimmed = next.trim();
                if next_trimmed.is_empty()
                    || parse_list_item(next).is_some()
                    || parse_atx_heading(next_trimmed).is_some()
                    || fence_marker(next_trimmed).is_some()
                    || next_trimmed.starts_with('>')
                    || is_horizontal_rule(next_trimmed)
                {
                    break;
                }
                if next.starts_with("  ") || next.starts_with('\t') {
                    item_parts.push(next_trimmed.to_string());
                    i += 1;
                } else {
                    break;
                }
            }
            let text = clean_inline(&item_parts.join(" "));
            if !text.is_empty() {
                blocks.push(Block {
                    kind: "bullet",
                    text,
                    prefix,
                    indent,
                    image_url: String::new(),
                });
            }
            continue;
        }

        // HTML heading tags on their own line (e.g. `<h1>Title</h1>`).
        if let Some((kind, inner)) = parse_html_heading(trimmed) {
            let text = clean_inline(&inner);
            if !text.is_empty() {
                blocks.push(Block::simple(kind, text));
            }
            i += 1;
            continue;
        }

        // Setext heading: single line followed by === or ---.
        if i + 1 < lines.len() {
            let next_trimmed = lines[i + 1].trim();
            if is_setext_underline(next_trimmed, '=') {
                let text = clean_inline(trimmed);
                if !text.is_empty() {
                    blocks.push(Block::simple("h1", text));
                }
                i += 2;
                continue;
            }
            if is_setext_underline(next_trimmed, '-') {
                let text = clean_inline(trimmed);
                if !text.is_empty() {
                    blocks.push(Block::simple("h2", text));
                }
                i += 2;
                continue;
            }
        }

        // Paragraph: collect contiguous non-block lines.
        let mut para = Vec::new();
        while i < lines.len() {
            let cur = lines[i];
            let cur_trimmed = cur.trim();
            if cur_trimmed.is_empty() {
                break;
            }
            if !para.is_empty()
                && (fence_marker(cur_trimmed).is_some()
                    || parse_atx_heading(cur_trimmed).is_some()
                    || cur_trimmed.starts_with('>')
                    || is_horizontal_rule(cur_trimmed)
                    || parse_list_item(cur).is_some()
                    || parse_html_heading(cur_trimmed).is_some())
            {
                break;
            }
            // Respect explicit line breaks (`<br>` or trailing two spaces).
            let hard_break = cur.ends_with("  ") || cur_trimmed.ends_with("<br>") || cur_trimmed.ends_with("<br/>") || cur_trimmed.ends_with("<br />");
            para.push((cur_trimmed, hard_break));
            i += 1;
            // Stop before a Setext heading underline on the next line if para has 1 line.
            if i < lines.len()
                && (is_setext_underline(lines[i].trim(), '=') || is_setext_underline(lines[i].trim(), '-'))
            {
                break;
            }
        }
        let mut joined = String::new();
        for (idx, (part, hard_break)) in para.iter().enumerate() {
            if idx > 0 {
                if para[idx - 1].1 {
                    joined.push('\n');
                } else {
                    joined.push(' ');
                }
            }
            joined.push_str(part);
            let _ = hard_break;
        }
        let images = extract_images(&joined);
        let text = clean_inline(&joined);
        if !text.is_empty() {
            blocks.push(Block::simple("p", text));
        }
        for (alt, url) in images {
            if image_count >= MAX_IMAGES_PER_README || blocks.len() >= MAX_BLOCKS {
                break;
            }
            blocks.push(Block::image(alt, url));
            image_count += 1;
        }
    }

    if blocks.len() >= MAX_BLOCKS && i < lines.len() {
        blocks.push(Block::simple("quote", "… README truncated for display.".into()));
    }
    blocks
}

fn strip_html_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        rest = &rest[start + 4..];
        match rest.find("-->") {
            Some(end) => rest = &rest[end + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn fence_marker(trimmed: &str) -> Option<u8> {
    if trimmed.starts_with("```") {
        Some(b'`')
    } else if trimmed.starts_with("~~~") {
        Some(b'~')
    } else {
        None
    }
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "<hr>" | "<hr/>" | "<hr />") {
        return true;
    }
    let chars: Vec<char> = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    chars.len() >= 3 && matches!(chars[0], '-' | '*' | '_') && chars.iter().all(|&c| c == chars[0])
}

fn is_setext_underline(trimmed: &str, ch: char) -> bool {
    trimmed.len() >= 3 && trimmed.chars().all(|c| c == ch)
}

fn parse_atx_heading(trimmed: &str) -> Option<(usize, &str)> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let content = rest.trim().trim_end_matches('#').trim();
    Some((hashes, content))
}

fn parse_html_heading(trimmed: &str) -> Option<(&'static str, String)> {
    let lower = trimmed.to_ascii_lowercase();
    for (tag, kind) in [
        ("h1", "h1"),
        ("h2", "h2"),
        ("h3", "h3"),
        ("h4", "h3"),
        ("h5", "h3"),
        ("h6", "h3"),
    ] {
        let open = format!("<{tag}");
        let close = format!("</{tag}>");
        if lower.starts_with(&open)
            && matches!(lower.as_bytes().get(open.len()), Some(b'>' | b' ' | b'\t'))
        {
            if let Some(gt) = trimmed.find('>') {
                let after = &trimmed[gt + 1..];
                if let Some(end) = after.to_ascii_lowercase().find(&close) {
                    return Some((kind, after[..end].to_string()));
                }
            }
        }
    }
    None
}

fn parse_list_item(line: &str) -> Option<(i32, String, &str)> {
    let leading_spaces: usize = line
        .chars()
        .take_while(|&c| c == ' ' || c == '\t')
        .map(|c| if c == '\t' { 4 } else { 1 })
        .sum();
    let indent = ((leading_spaces / 2) as i32).min(3);
    let trimmed = line.trim_start();

    // Unordered list: `- `, `* `, `+ ` (and GitHub task lists `- [x] ` / `- [ ] `).
    if let Some(rest) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
    {
        if let Some(task) = rest.strip_prefix("[x] ").or_else(|| rest.strip_prefix("[X] ")) {
            return Some((indent, "☑".into(), task.trim()));
        }
        if let Some(task) = rest.strip_prefix("[ ] ") {
            return Some((indent, "☐".into(), task.trim()));
        }
        return Some((indent, "•".into(), rest.trim()));
    }

    // Ordered list: `1. ` or `1) `.
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 && digits <= 4 {
        let after = &trimmed[digits..];
        if let Some(rest) = after.strip_prefix(". ").or_else(|| after.strip_prefix(") ")) {
            return Some((indent, format!("{}.", &trimmed[..digits]), rest.trim()));
        }
    }
    None
}

fn is_table_separator(trimmed: &str) -> bool {
    if !trimmed.contains('-') || !trimmed.contains('|') {
        return false;
    }
    trimmed
        .chars()
        .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

fn parse_table_row(trimmed: &str) -> Vec<String> {
    let inner = trimmed.trim().trim_start_matches('|').trim_end_matches('|');
    inner.split('|').map(|c| clean_inline(c.trim())).collect()
}

fn format_table(rows: &[Vec<String>]) -> String {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    if cols == 0 {
        return String::new();
    }
    let mut widths = vec![0usize; cols];
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(cell.chars().count().min(36));
        }
    }
    let mut out = String::new();
    for (r_idx, row) in rows.iter().enumerate() {
        for (c_idx, &w) in widths.iter().enumerate().take(cols) {
            if c_idx > 0 {
                out.push_str(" │ ");
            }
            let cell = row.get(c_idx).map(String::as_str).unwrap_or("");
            out.push_str(cell);
            let len = cell.chars().count();
            if len < w && c_idx + 1 < cols {
                for _ in 0..(w - len) {
                    out.push(' ');
                }
            }
        }
        out.push('\n');
        if r_idx == 0 && rows.len() > 1 {
            for (c_idx, &w) in widths.iter().enumerate() {
                if c_idx > 0 {
                    out.push_str("─┼─");
                }
                for _ in 0..w.max(3) {
                    out.push('─');
                }
            }
            out.push('\n');
        }
    }
    out.trim_end().to_string()
}

/// Converts inline Markdown & HTML into clean display text:
/// - strips `<img>` tags and Markdown image syntax (dropping noisy badge images)
/// - simplifies `[label](url)` to `label`
/// - removes `**`, `__`, `*`, `_`, `~~`, and `` ` `` emphasis delimiters
/// - turns `<br>` into newlines, strips other HTML tags, and decodes basic HTML entities
fn clean_inline(input: &str) -> String {
    let s = replace_br_and_strip_html(input);
    let s = strip_md_images_and_links(&s);
    let s = strip_emphasis(&s);
    let s = decode_html_entities(&s);
    // Collapse runs of spaces per line while preserving explicit line breaks.
    s.split('\n')
        .map(|line| {
            line.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn replace_br_and_strip_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some(rel_end) = input[i..].find('>') {
                let tag = &input[i + 1..i + rel_end];
                let tag_trim = tag.trim();
                // Preserve autolinks like <https://example.com>.
                if tag_trim.starts_with("http://") || tag_trim.starts_with("https://") {
                    out.push_str(tag_trim);
                    i += rel_end + 1;
                    continue;
                }
                let lower = tag_trim.to_ascii_lowercase();
                if lower == "br" || lower == "br/" || lower == "br /" || lower == "/p" || lower == "/div" {
                    out.push('\n');
                    i += rel_end + 1;
                    continue;
                }
                // Only strip things that look like HTML tags (`<tag...>` or `</tag>`).
                let first = tag_trim.chars().next();
                if first.is_some_and(|c| c.is_ascii_alphabetic() || c == '/' || c == '!') {
                    i += rel_end + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_md_images_and_links(input: &str) -> String {
    // Pass 1: remove Markdown images `![alt](url)` (keep alt only if it's meaningful and not a badge URL).
    let no_imgs = replace_bracket_paren(input, true);
    // Pass 2: convert links `[label](url)` -> `label`.
    replace_bracket_paren(&no_imgs, false)
}

fn replace_bracket_paren(input: &str, images_only: bool) -> String {
    let brackets = match_pairs(input, b'[', b']', true);
    let parens = match_pairs(input, b'(', b')', false);
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        let is_img = rest.starts_with("![");
        let is_link = !images_only && rest.starts_with('[');
        if (images_only && is_img) || is_link {
            let open_bracket = if is_img { i + 1 } else { i };
            if let Some(&close_bracket) = brackets.get(&open_bracket) {
                let after_bracket = close_bracket + 1;
                if input.as_bytes().get(after_bracket) == Some(&b'(') {
                    if let Some(&close_paren) = parens.get(&after_bracket) {
                        if !is_img {
                            out.push_str(&input[open_bracket + 1..close_bracket]);
                        }
                        i = close_paren + 1;
                        continue;
                    }
                }
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Precomputes matching delimiter byte indices in a single O(n) pass so
/// inputs full of unclosed `![` or `(` never trigger quadratic rescans.
fn match_pairs(s: &str, open: u8, close: u8, respect_backslash: bool) -> HashMap<usize, usize> {
    let bytes = s.as_bytes();
    let mut stack: Vec<usize> = Vec::new();
    let mut pairs = HashMap::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if respect_backslash && b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == open {
            stack.push(i);
        } else if b == close {
            if let Some(start) = stack.pop() {
                pairs.insert(start, i);
            }
        }
        i += 1;
    }
    pairs
}

fn strip_emphasis(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        // Backslash escape of Markdown punctuation.
        if c == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '*' | '_' | '`' | '~' | '[' | ']' | '#') {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        // Double delimiters: **, __, ~~
        if i + 1 < chars.len() && chars[i + 1] == c && matches!(c, '*' | '_' | '~') {
            i += 2;
            continue;
        }
        // Inline code backticks
        if c == '`' {
            i += 1;
            continue;
        }
        // Single `*` used as emphasis (not surrounded by spaces on both sides)
        if c == '*' {
            let prev_space = i == 0 || chars[i - 1].is_whitespace();
            let next_space = i + 1 >= chars.len() || chars[i + 1].is_whitespace();
            if !(prev_space && next_space) {
                i += 1;
                continue;
            }
        }
        // Single `_` only when at a word boundary (preserve snake_case identifiers like `main_lua`).
        if c == '_' {
            let prev_alnum = i > 0 && chars[i - 1].is_alphanumeric();
            let next_alnum = i + 1 < chars.len() && chars[i + 1].is_alphanumeric();
            if !(prev_alnum && next_alnum) {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

fn decode_html_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
}

/// Extracts `(alt, url)` pairs from Markdown images (`![alt](url)`, including
/// linked images `[![alt](url)](href)`) and HTML `<img ...>` tags in source order.
fn extract_images(input: &str) -> Vec<(String, String)> {
    let brackets = match_pairs(input, b'[', b']', true);
    let parens = match_pairs(input, b'(', b')', false);
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        if rest.starts_with("![") {
            let open_bracket = i + 1;
            if let Some(&close_bracket) = brackets.get(&open_bracket) {
                let after_bracket = close_bracket + 1;
                if input.as_bytes().get(after_bracket) == Some(&b'(') {
                    if let Some(&close_paren) = parens.get(&after_bracket) {
                        let alt = &input[open_bracket + 1..close_bracket];
                        let raw_url = &input[after_bracket + 1..close_paren];
                        let url = clean_image_dest(raw_url);
                        if !url.is_empty() {
                            out.push((decode_html_entities(alt.trim()), url));
                        }
                        i = close_paren + 1;
                        continue;
                    }
                }
            }
        } else if rest.starts_with('<') {
            let lower_prefix = rest.get(..4).map(str::to_ascii_lowercase);
            if matches!(lower_prefix.as_deref(), Some("<img"))
                && matches!(rest.as_bytes().get(4), Some(b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>'))
            {
                if let Some(end) = rest.find('>') {
                    let tag = &rest[4..end];
                    if let Some(src) = parse_html_attr(tag, "src") {
                        let url = clean_image_dest(&src);
                        if !url.is_empty() {
                            let alt = parse_html_attr(tag, "alt")
                                .map(|a| decode_html_entities(a.trim()))
                                .unwrap_or_default();
                            out.push((alt, url));
                        }
                    }
                    i += end + 1;
                    continue;
                }
            }
        }
        let ch = rest.chars().next().unwrap();
        i += ch.len_utf8();
    }
    out
}

/// Extracts the URL destination from a Markdown image target (stripping
/// optional `<...>` angle brackets and trailing `"title"`).
fn clean_image_dest(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('<').and_then(|t| t.split_once('>')).map(|(a, _)| a) {
        return decode_html_entities(inner.trim());
    }
    let url = s.split_whitespace().next().unwrap_or("");
    decode_html_entities(url)
}

/// Reads an HTML attribute value (`name="value"`, `name='value'`, or `name=value`).
fn parse_html_attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut pos = 0;
    while pos < lower.len() {
        let rest = &lower[pos..];
        let Some(rel) = rest.find(name) else { break };
        let start = pos + rel;
        let before_ok = start == 0 || !lower.as_bytes()[start - 1].is_ascii_alphanumeric();
        let after = start + name.len();
        if before_ok {
            let mut eq = after;
            while matches!(tag.as_bytes().get(eq), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                eq += 1;
            }
            if tag.as_bytes().get(eq) == Some(&b'=') {
                let mut val_start = eq + 1;
                while matches!(tag.as_bytes().get(val_start), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                    val_start += 1;
                }
                let val_rest = &tag[val_start..];
                if let Some(after_q) = val_rest.strip_prefix('"') {
                    return after_q.split_once('"').map(|(v, _)| v.to_string());
                }
                if let Some(after_q) = val_rest.strip_prefix('\'') {
                    return after_q.split_once('\'').map(|(v, _)| v.to_string());
                }
                let end = val_rest
                    .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
                    .unwrap_or(val_rest.len());
                if end > 0 {
                    return Some(val_rest[..end].to_string());
                }
            }
        }
        pos = after;
    }
    None
}

/// Resolves a Markdown/HTML image `src` into either a remote HTTPS URL on an
/// allowed host or a safe local file path inside `local_dir`.
///
/// - `https://...` URLs are rewritten for GitHub `/blob/` links and accepted
///   only when [`is_safe_image_url`] allows the host.
/// - `http://...` URLs are allowed only when `allow_http` is true (or
///   `raw_base` itself is `http://` in tests) AND the host is allowed.
/// - Relative paths resolve against `{raw_base}/{repo}/refs/heads/{branch}/{path}`
///   when `repo` is non-empty, or against `local_dir` (refusing `..` / escapes).
#[cfg(test)]
pub fn resolve_image_source(
    raw: &str,
    raw_base: &str,
    repo: &str,
    branch: &str,
    local_dir: Option<&Path>,
    extra_hosts: &[String],
    allow_http: bool,
) -> Option<ImageSource> {
    let mut allowed: Vec<String> = extra_hosts.to_vec();
    if let Some(h) = host_from_url(raw_base) {
        if !allowed.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
            allowed.push(h);
        }
    }
    let allow_http_eff = allow_http || raw_base.to_ascii_lowercase().starts_with("http://");
    resolve_image_source_with_hosts(raw, raw_base, repo, branch, local_dir, &allowed, allow_http_eff)
}

/// Fast path for [`resolve_image_source`] when the caller has already computed
/// `allowed_hosts` (including `raw_base`'s host) and `allow_http_eff` once per batch.
pub fn resolve_image_source_with_hosts(
    raw: &str,
    raw_base: &str,
    repo: &str,
    branch: &str,
    local_dir: Option<&Path>,
    allowed_hosts: &[String],
    allow_http_eff: bool,
) -> Option<ImageSource> {
    let url = clean_image_dest(raw);
    if url.is_empty() || url.starts_with('#') || url.starts_with("data:") {
        return None;
    }

    let is_https = url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://");
    let is_http = !is_https && url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://");
    if is_https || is_http {
        let rewritten = if is_https {
            rewrite_github_blob(&url, raw_base)
        } else {
            url
        };
        let parsed = reqwest::Url::parse(&rewritten).ok()?;
        if !is_safe_image_url(&parsed, allowed_hosts, allow_http_eff) {
            return None;
        }
        return Some(ImageSource::Remote(parsed.into()));
    }
    if url.contains("://") {
        return None;
    }

    // Relative path: strip leading `./` or `/` and validate with `clean_rel_path`.
    let rel_no_query = url.split(['?', '#']).next().unwrap_or("");
    let trimmed = rel_no_query.trim_start_matches("./").trim_start_matches('/');
    let rel = clean_rel_path(trimmed)?;

    let repo = repo.trim().trim_matches('/');
    if !repo.is_empty() && addon_shared::is_valid_github_repo(repo) {
        let branch = match branch.trim() {
            "" => "main",
            b => b,
        };
        let base = raw_base.trim_end_matches('/');
        let candidate = format!("{base}/{repo}/refs/heads/{branch}/{rel}");
        let parsed = reqwest::Url::parse(&candidate).ok()?;
        if !is_safe_image_url(&parsed, allowed_hosts, allow_http_eff) {
            return None;
        }
        return Some(ImageSource::Remote(parsed.into()));
    }

    let dir = local_dir?;
    Some(ImageSource::Local {
        base_dir: dir.to_path_buf(),
        rel,
    })
}

/// Rewrites `https://github.com/<owner>/<repo>/blob/<ref>/<path>` to raw host URL.
fn rewrite_github_blob(url: &str, raw_base: &str) -> String {
    let Some(rest) = url
        .strip_prefix("https://github.com/")
        .or_else(|| url.strip_prefix("https://www.github.com/"))
    else {
        return url.to_string();
    };
    let path_only = rest.split(['?', '#']).next().unwrap_or(rest);
    let parts: Vec<&str> = path_only.split('/').collect();
    if parts.len() >= 5 && parts[2] == "blob" {
        let owner = parts[0];
        let repo = parts[1];
        let rest_path = parts[3..].join("/");
        if addon_shared::is_valid_github_repo(&format!("{owner}/{repo}")) && !rest_path.contains("..") {
            return format!("{}/{owner}/{repo}/{rest_path}", raw_base.trim_end_matches('/'));
        }
    }
    url.to_string()
}

/// Decodes PNG/JPEG/GIF/WebP bytes safely with strict dimension/memory limits
/// and downscales oversized images to fit within [`MAX_DISPLAY_WIDTH`] × [`MAX_DISPLAY_HEIGHT`].
pub fn decode_image(bytes: &[u8]) -> Option<DecodedImage> {
    decode_image_with_max(bytes, MAX_DISPLAY_WIDTH, MAX_DISPLAY_HEIGHT)
}

/// Decodes an addon icon image, downscaling to [`MAX_ICON_DIM`] × [`MAX_ICON_DIM`]
/// so the software renderer blits tiny thumbnails with minimal RAM and CPU.
pub fn decode_icon(bytes: &[u8]) -> Option<DecodedImage> {
    decode_image_with_max(bytes, MAX_ICON_DIM, MAX_ICON_DIM)
}

pub fn decode_image_with_max(bytes: &[u8], max_width: u32, max_height: u32) -> Option<DecodedImage> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_IMAGE_BYTES {
        return None;
    }
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DECODE_DIM);
    limits.max_image_height = Some(MAX_DECODE_DIM);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);

    let img = reader.decode().ok()?;
    let img = if img.width() > max_width || img.height() > max_height {
        img.resize(
            max_width,
            max_height,
            image::imageops::FilterType::Triangle,
        )
    } else {
        img
    };
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    Some(DecodedImage {
        width,
        height,
        rgba: rgba.into_raw(),
    })
}

/// Reads and decodes a local image file safely (never following symlinks on
/// any intermediate directory or leaf inside `base_dir`, capped at [`MAX_IMAGE_BYTES`]).
pub fn load_local_image(base_dir: &Path, rel: &str) -> Option<DecodedImage> {
    load_local_image_with_max(base_dir, rel, MAX_DISPLAY_WIDTH, MAX_DISPLAY_HEIGHT)
}

/// Reads and decodes a local addon icon file safely, downscaling to [`MAX_ICON_DIM`].
pub fn load_local_icon(base_dir: &Path, rel: &str) -> Option<DecodedImage> {
    load_local_image_with_max(base_dir, rel, MAX_ICON_DIM, MAX_ICON_DIM)
}

fn load_local_image_with_max(base_dir: &Path, rel: &str, max_width: u32, max_height: u32) -> Option<DecodedImage> {
    let clean = clean_rel_path(rel)?;
    let mut cur = base_dir.to_path_buf();
    let base_meta = std::fs::symlink_metadata(&cur).ok()?;
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return None;
    }
    let parts: Vec<&str> = clean.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if idx + 1 < parts.len() {
            if !meta.is_dir() {
                return None;
            }
        } else if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_IMAGE_BYTES {
            return None;
        }
    }
    let bytes = std::fs::read(&cur).ok()?;
    decode_image_with_max(&bytes, max_width, max_height)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headings_lists_code_quotes_tables_and_inline() {
        let md = "\
<!-- hidden comment -->
# My Addon

[![Build](https://img.shields.io/badge/ok-green)](https://example.com)

<p align=\"center\"><img src=\"docs/shot.png\" alt=\"Screenshot\"></p>

A **great** addon with `snake_case` and [docs](https://example.com/docs).

## Features
- First *feature*
  - Nested item
- [x] Done task
1. Step one

> Note: keep `.data/` intact.

```lua
local x = 1
print(x)
```

| Command | Effect |
| --- | --- |
| `/hi` | Says hello |

---
";
        let blocks = parse(md);
        assert_eq!(blocks[0], Block::simple("h1", "My Addon".into()));
        assert_eq!(
            blocks[1],
            Block::image("Build".into(), "https://img.shields.io/badge/ok-green".into())
        );
        assert_eq!(
            blocks[2],
            Block::image("Screenshot".into(), "docs/shot.png".into())
        );
        assert_eq!(
            blocks[3],
            Block::simple("p", "A great addon with snake_case and docs.".into())
        );
        assert_eq!(blocks[4], Block::simple("h2", "Features".into()));
        assert_eq!(
            blocks[5],
            Block {
                kind: "bullet",
                text: "First feature".into(),
                prefix: "•".into(),
                indent: 0,
                image_url: String::new(),
            }
        );
        assert_eq!(
            blocks[6],
            Block {
                kind: "bullet",
                text: "Nested item".into(),
                prefix: "•".into(),
                indent: 1,
                image_url: String::new(),
            }
        );
        assert_eq!(
            blocks[7],
            Block {
                kind: "bullet",
                text: "Done task".into(),
                prefix: "☑".into(),
                indent: 0,
                image_url: String::new(),
            }
        );
        assert_eq!(
            blocks[8],
            Block {
                kind: "bullet",
                text: "Step one".into(),
                prefix: "1.".into(),
                indent: 0,
                image_url: String::new(),
            }
        );
        assert_eq!(blocks[9], Block::simple("quote", "Note: keep .data/ intact.".into()));
        assert_eq!(blocks[10], Block::simple("code", "local x = 1\nprint(x)".into()));
        assert_eq!(blocks[11].kind, "code");
        assert!(blocks[11].text.contains("Command") && blocks[11].text.contains("/hi"));
        assert_eq!(blocks[12], Block::simple("rule", String::new()));
    }

    #[test]
    fn resolves_github_blob_relative_and_local_images_and_decodes_png() {
        let raw_base = "https://raw.githubusercontent.com";
        assert_eq!(
            resolve_image_source("./docs/ui.png", raw_base, "alice/addon", "dev", None, &[], false),
            Some(ImageSource::Remote(
                "https://raw.githubusercontent.com/alice/addon/refs/heads/dev/docs/ui.png".into()
            ))
        );
        assert_eq!(
            resolve_image_source(
                "https://github.com/alice/addon/blob/main/img/pic.png?raw=true",
                raw_base,
                "",
                "",
                None,
                &[],
                false,
            ),
            Some(ImageSource::Remote(
                "https://raw.githubusercontent.com/alice/addon/main/img/pic.png".into()
            ))
        );
        // Rejects traversal, arbitrary unknown hosts, and plain http in production mode.
        assert_eq!(
            resolve_image_source("../secret.png", raw_base, "", "", Some(Path::new("/tmp/addon")), &[], false),
            None
        );
        assert_eq!(
            resolve_image_source("http://evil.example/a.png", raw_base, "", "", None, &[], false),
            None
        );
        assert_eq!(
            resolve_image_source("https://tracker.evil.example/pixel.png", raw_base, "", "", None, &[], false),
            None
        );
        // Allows Classic Addon Manager CDN icons on assets.gaijin.dev.
        assert_eq!(
            resolve_image_source(
                "https://assets.gaijin.dev/icons/23f289ab-6aaf-495a-8bf4-0ed953bcb6c7.png",
                raw_base,
                "",
                "",
                None,
                &[],
                false,
            ),
            Some(ImageSource::Remote(
                "https://assets.gaijin.dev/icons/23f289ab-6aaf-495a-8bf4-0ed953bcb6c7.png".into()
            ))
        );
        // Allows extra configured source hosts.
        assert_eq!(
            resolve_image_source(
                "https://addons.myguild.example/icons/foo.png",
                raw_base,
                "",
                "",
                None,
                &["addons.myguild.example".into()],
                false,
            ),
            Some(ImageSource::Remote("https://addons.myguild.example/icons/foo.png".into()))
        );
        assert_eq!(
            resolve_image_source("shots/1.png", raw_base, "", "", Some(Path::new("/tmp/addon")), &[], false),
            Some(ImageSource::Local {
                base_dir: PathBuf::from("/tmp/addon"),
                rel: "shots/1.png".into(),
            })
        );

        // Decodes a real PNG (our embedded icon.png) cleanly.
        let decoded = decode_image(include_bytes!("../assets/icon.png")).unwrap();
        assert_eq!((decoded.width, decoded.height), (155, 155));
        assert_eq!(decoded.rgba.len(), 155 * 155 * 4);

        // Icon decoding downscales thumbnails to MAX_ICON_DIM (128x128) for low-RAM blitting.
        let icon = decode_icon(include_bytes!("../assets/icon.png")).unwrap();
        assert_eq!((icon.width, icon.height), (MAX_ICON_DIM, MAX_ICON_DIM));
        assert_eq!(icon.rgba.len(), (MAX_ICON_DIM * MAX_ICON_DIM * 4) as usize);
    }

    #[test]
    fn unclosed_image_markers_stay_linear() {
        let pathological = "![".repeat(25_000);
        let start = std::time::Instant::now();
        let blocks = parse(&pathological);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert!(!blocks.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn load_local_image_rejects_intermediate_and_leaf_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        let addon = tmp.path().join("addon");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&addon).unwrap();
        let png = include_bytes!("../assets/icon.png");
        std::fs::write(outside.join("secret.png"), png).unwrap();
        std::fs::write(addon.join("good.png"), png).unwrap();

        // Legitimate file inside addon dir succeeds.
        assert!(load_local_image(&addon, "good.png").is_some());

        // Leaf symlink is rejected.
        std::os::unix::fs::symlink(outside.join("secret.png"), addon.join("leaf.png")).unwrap();
        assert!(load_local_image(&addon, "leaf.png").is_none());

        // Intermediate directory symlink is rejected.
        std::os::unix::fs::symlink(&outside, addon.join("docs")).unwrap();
        assert!(load_local_image(&addon, "docs/secret.png").is_none());
    }
}
