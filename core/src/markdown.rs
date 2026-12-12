//! GFM-to-block converter (`pulldown-cmark`) and safe image loader for rendering READMEs and release notes in Slint.

use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

use addon_shared::clean_rel_path;
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

/// Allowlisted remote hosts for automatic icon and README image fetches.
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

/// Exact `(scheme, host, port)` origin allowed for image fetches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AllowedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl AllowedOrigin {
    pub fn from_url(raw: &str) -> Option<Self> {
        let u = reqwest::Url::parse(raw.trim()).ok()?;
        let scheme = u.scheme().to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return None;
        }
        let host = u.host_str()?.to_ascii_lowercase();
        let port = u.port_or_known_default()?;
        Some(Self { scheme, host, port })
    }

    pub fn matches(&self, url: &reqwest::Url) -> bool {
        url.scheme().eq_ignore_ascii_case(&self.scheme)
            && url.host_str().is_some_and(|h| h.eq_ignore_ascii_case(&self.host))
            && url.port_or_known_default() == Some(self.port)
    }
}

pub fn host_from_url(raw: &str) -> Option<String> {
    reqwest::Url::parse(raw.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

/// Returns true when `url` has no credentials and matches a built-in HTTPS:443 safe host or an exact `extra_origins` entry.
pub fn is_safe_image_url(url: &reqwest::Url, extra_origins: &[AllowedOrigin], allow_http: bool) -> bool {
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
    let Some(port) = url.port_or_known_default() else {
        return false;
    };
    if url.scheme() == "https" && port == 443 && SAFE_IMAGE_HOSTS.iter().any(|&h| h.eq_ignore_ascii_case(host)) {
        return true;
    }
    extra_origins
        .iter()
        .any(|o| o.matches(url) && (o.scheme == "https" || allow_http))
}

pub const MAX_README_BYTES: usize = 512 * 1024;
pub const MAX_IMAGE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_IMAGES_PER_README: usize = 24;
const MAX_BLOCKS: usize = 400;
const MAX_DECODE_DIM: u32 = 4096;
const MAX_DISPLAY_WIDTH: u32 = 680;
const MAX_DISPLAY_HEIGHT: u32 = 480;
pub const MAX_ICON_DIM: u32 = 72;

/// Image payload stored inside [`DecodedImage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageData {
    /// Ready-to-upload RGBA8 pixels (`width * height * 4` bytes).
    Rgba(Vec<u8>),
    /// Validated compressed PNG/JPEG/GIF/WebP bytes decoded on demand into Slint's image cache.
    Compressed(Vec<u8>),
}

/// Validated image ready to convert into a Slint `Image` on the UI thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    pub data: ImageData,
}

impl DecodedImage {
    pub fn from_rgba(width: u32, height: u32, rgba: Vec<u8>) -> Self {
        Self {
            width,
            height,
            data: ImageData::Rgba(rgba),
        }
    }

    pub fn from_compressed(width: u32, height: u32, bytes: Vec<u8>) -> Self {
        Self {
            width,
            height,
            data: ImageData::Compressed(bytes),
        }
    }

    /// Cached in-memory payload size in bytes (compressed bytes for README images, RGBA8 for icons).
    pub fn byte_len(&self) -> usize {
        match &self.data {
            ImageData::Rgba(v) | ImageData::Compressed(v) => v.len(),
        }
    }

    /// Uncompressed RGBA8 byte size when uploaded to a Slint pixel buffer.
    pub fn decoded_byte_len(&self) -> usize {
        (self.width as usize)
            .saturating_mul(self.height as usize)
            .saturating_mul(4)
    }

    /// Returns RGBA8 pixel bytes, borrowing directly when already decoded or decoding compressed bytes on demand.
    pub fn to_rgba_cow(&self) -> Option<std::borrow::Cow<'_, [u8]>> {
        match &self.data {
            ImageData::Rgba(v) => Some(std::borrow::Cow::Borrowed(v.as_slice())),
            ImageData::Compressed(bytes) => {
                let decoded = decode_image(bytes)?;
                if decoded.width != self.width || decoded.height != self.height {
                    return None;
                }
                match decoded.data {
                    ImageData::Rgba(v) => Some(std::borrow::Cow::Owned(v)),
                    ImageData::Compressed(_) => None,
                }
            }
        }
    }
}

/// Where an image referenced by a README or addon icon should be loaded from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ImageSource {
    Remote(String),
    /// Server-relative `/api/addons/<id>/icon` bound to the specific configured source that served it.
    SourceIcon {
        source_url: String,
        url: String,
    },
    Local {
        base_dir: PathBuf,
        rel: String,
    },
}

/// One rendered Markdown block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// `"h1"`, `"h2"`, `"h3"`, `"p"`, `"bullet"`, `"quote"`, `"code"`, `"rule"`, or `"image"`.
    pub kind: &'static str,
    pub text: String,
    pub prefix: String,
    pub indent: i32,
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

#[derive(Clone, Copy)]
struct ListState {
    ordered: bool,
    next_index: u64,
}

struct ImageCapture {
    url: String,
    alt: String,
}

struct Builder {
    blocks: Vec<Block>,
    truncated: bool,
    image_count: usize,

    // Active text buffer & inline image queue for the current paragraph/heading/item.
    buf: String,
    pending_images: Vec<(String, String)>,
    image_capture: Option<ImageCapture>,

    // Structural state.
    heading_kind: Option<&'static str>,
    in_code_block: bool,
    code_buf: String,
    blockquote_depth: usize,
    lists: Vec<ListState>,
    item_depth: usize,
    item_prefix: Option<(i32, String)>,
    html_heading_kind: Option<&'static str>,

    // Table state.
    in_table: bool,
    table_rows: Vec<Vec<String>>,
    table_row: Vec<String>,
    in_table_cell: bool,
    cell_buf: String,
}

impl Builder {
    fn new() -> Self {
        Builder {
            blocks: Vec::new(),
            truncated: false,
            image_count: 0,
            buf: String::new(),
            pending_images: Vec::new(),
            image_capture: None,
            heading_kind: None,
            in_code_block: false,
            code_buf: String::new(),
            blockquote_depth: 0,
            lists: Vec::new(),
            item_depth: 0,
            item_prefix: None,
            html_heading_kind: None,
            in_table: false,
            table_rows: Vec::new(),
            table_row: Vec::new(),
            in_table_cell: false,
            cell_buf: String::new(),
        }
    }

    fn push_block(&mut self, block: Block) {
        if self.blocks.len() >= MAX_BLOCKS {
            self.truncated = true;
            return;
        }
        self.blocks.push(block);
    }

    fn flush_pending_images(&mut self) {
        for (alt, url) in std::mem::take(&mut self.pending_images) {
            if self.image_count >= MAX_IMAGES_PER_README || self.blocks.len() >= MAX_BLOCKS {
                break;
            }
            self.push_block(Block::image(alt, url));
            self.image_count += 1;
        }
    }

    fn flush_text_block(&mut self, kind: &'static str) {
        let text = normalize_whitespace(&std::mem::take(&mut self.buf));
        if !text.is_empty() {
            self.push_block(Block::simple(kind, text));
        }
        self.flush_pending_images();
    }

    fn flush_list_item(&mut self) {
        let text = normalize_whitespace(&std::mem::take(&mut self.buf));
        if let Some((indent, prefix)) = self.item_prefix.take() {
            if !text.is_empty() {
                self.push_block(Block {
                    kind: "bullet",
                    text,
                    prefix,
                    indent,
                    image_url: String::new(),
                });
            }
        } else if !text.is_empty() {
            let kind = if self.blockquote_depth > 0 { "quote" } else { "p" };
            self.push_block(Block::simple(kind, text));
        }
        self.flush_pending_images();
    }

    fn push_text(&mut self, s: &str) {
        if let Some(cap) = &mut self.image_capture {
            cap.alt.push_str(s);
        } else if self.in_code_block {
            self.code_buf.push_str(s);
        } else if self.in_table_cell {
            self.cell_buf.push_str(s);
        } else {
            self.buf.push_str(s);
        }
    }

    fn handle_html(&mut self, raw: &str, is_block: bool) {
        // Strip all HTML comments inline so trailing tags/text after a comment are preserved.
        let cleaned = strip_html_comments(raw);
        let mut cursor = cleaned.as_ref();
        let mut skip_tag: Option<&'static str> = None;

        while let Some(lt) = cursor.find('<') {
            let before = &cursor[..lt];
            if is_block && skip_tag.is_none() && !before.trim().is_empty() {
                self.push_text(&decode_basic_entities(before));
            }
            let after_lt = &cursor[lt + 1..];
            let Some(gt) = after_lt.find('>') else {
                cursor = "";
                break;
            };
            let inner = after_lt[..gt].trim();
            cursor = &after_lt[gt + 1..];

            if inner.is_empty() || inner.starts_with("!--") {
                continue;
            }
            let lower = inner.to_ascii_lowercase();
            let tag_name = lower
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("");

            if let Some(closing) = skip_tag {
                if tag_name == closing {
                    skip_tag = None;
                }
                continue;
            }
            if tag_name == "script" {
                skip_tag = Some("/script");
                continue;
            }
            if tag_name == "style" {
                skip_tag = Some("/style");
                continue;
            }

            if matches!(lower.as_str(), "hr" | "hr/" | "hr /") {
                if is_block {
                    self.flush_list_item();
                    self.push_block(Block::simple("rule", String::new()));
                }
                continue;
            }
            if matches!(lower.as_str(), "br" | "br/" | "br /") {
                self.push_text("\n");
                continue;
            }
            if matches!(lower.as_str(), "/p" | "/div" | "/summary" | "/li") {
                if !self.buf.is_empty() && !self.buf.ends_with('\n') {
                    self.push_text("\n");
                }
                continue;
            }

            // Extract `<img src="..." alt="...">`.
            if lower.starts_with("img")
                && matches!(
                    lower.as_bytes().get(3),
                    Some(b' ' | b'\t' | b'\n' | b'\r' | b'/') | None
                )
            {
                let attrs = &inner[3..];
                if let Some(src) = parse_html_attr(attrs, "src") {
                    let url = clean_image_dest(&src);
                    if !url.is_empty() {
                        let alt = parse_html_attr(attrs, "alt")
                            .map(|a| decode_basic_entities(a.trim()))
                            .unwrap_or_default();
                        self.pending_images.push((alt, url));
                    }
                }
                continue;
            }

            // Detect inline/block HTML headings (`<h1>`..`<h6>`).
            if let Some(kind) = html_heading_open(&lower) {
                self.flush_list_item();
                self.html_heading_kind = Some(kind);
                // If the same HTML block also carries inner text before `</hN>`, capture it.
                if is_block {
                    if let Some(close_idx) = find_html_heading_close(cursor) {
                        let heading_text = strip_simple_tags(&cursor[..close_idx]);
                        let clean = normalize_whitespace(&decode_basic_entities(&heading_text));
                        if !clean.is_empty() {
                            self.push_block(Block::simple(kind, clean));
                        }
                        self.html_heading_kind = None;
                        if let Some(close_gt) = cursor[close_idx..].find('>') {
                            cursor = &cursor[close_idx + close_gt + 1..];
                        }
                    }
                }
                continue;
            }
            if html_heading_close(&lower) {
                if let Some(kind) = self.html_heading_kind.take() {
                    self.flush_text_block(kind);
                }
            }
        }
        if is_block {
            if skip_tag.is_none() && !cursor.trim().is_empty() {
                self.push_text(&decode_basic_entities(cursor));
            }
            if let Some(kind) = self.html_heading_kind.take() {
                self.flush_text_block(kind);
            } else if !self.buf.is_empty() {
                self.flush_list_item();
            } else {
                self.flush_pending_images();
            }
        }
    }
}

/// Parses Markdown text into a bounded list of styled blocks using `pulldown-cmark` (GFM).
pub fn parse(input: &str) -> Vec<Block> {
    let options = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let parser = Parser::new_ext(input, options);
    let mut b = Builder::new();

    for event in parser {
        if b.blocks.len() >= MAX_BLOCKS {
            b.truncated = true;
            break;
        }
        match event {
            Event::Start(tag) => match tag {
                Tag::Heading { level, .. } => {
                    b.flush_list_item();
                    b.heading_kind = Some(match level {
                        HeadingLevel::H1 => "h1",
                        HeadingLevel::H2 => "h2",
                        _ => "h3",
                    });
                }
                Tag::Paragraph => {}
                Tag::BlockQuote(_) => {
                    b.flush_list_item();
                    b.blockquote_depth += 1;
                }
                Tag::CodeBlock(_) => {
                    b.flush_list_item();
                    b.in_code_block = true;
                    b.code_buf.clear();
                }
                Tag::List(start) => {
                    // Flush parent list item's text before starting a nested sublist.
                    if b.item_depth > 0 {
                        b.flush_list_item();
                    }
                    b.lists.push(ListState {
                        ordered: start.is_some(),
                        next_index: start.unwrap_or(1),
                    });
                }
                Tag::Item => {
                    b.flush_list_item();
                    b.item_depth += 1;
                    let indent = (b.lists.len().saturating_sub(1) as i32).min(3);
                    let prefix = if let Some(top) = b.lists.last_mut() {
                        if top.ordered {
                            let n = top.next_index;
                            top.next_index = top.next_index.saturating_add(1);
                            format!("{n}.")
                        } else {
                            "•".into()
                        }
                    } else {
                        "•".into()
                    };
                    b.item_prefix = Some((indent, prefix));
                }
                Tag::Table(_) => {
                    b.flush_list_item();
                    b.in_table = true;
                    b.table_rows.clear();
                }
                Tag::TableHead | Tag::TableRow => {
                    b.table_row.clear();
                }
                Tag::TableCell => {
                    b.in_table_cell = true;
                    b.cell_buf.clear();
                }
                Tag::Image { dest_url, .. } => {
                    b.image_capture = Some(ImageCapture {
                        url: clean_image_dest(&dest_url),
                        alt: String::new(),
                    });
                }
                _ => {}
            },
            Event::End(tag_end) => match tag_end {
                TagEnd::Heading(_) => {
                    let kind = b.heading_kind.take().unwrap_or("h3");
                    b.flush_text_block(kind);
                }
                TagEnd::Paragraph => {
                    if let Some(kind) = b.html_heading_kind.take() {
                        b.flush_text_block(kind);
                    } else if b.item_depth > 0 {
                        b.flush_list_item();
                    } else {
                        let kind = if b.blockquote_depth > 0 { "quote" } else { "p" };
                        b.flush_text_block(kind);
                    }
                }
                TagEnd::BlockQuote(_) => {
                    b.flush_text_block("quote");
                    b.blockquote_depth = b.blockquote_depth.saturating_sub(1);
                }
                TagEnd::CodeBlock => {
                    b.in_code_block = false;
                    let code = std::mem::take(&mut b.code_buf)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    if !code.is_empty() {
                        b.push_block(Block::simple("code", code));
                    }
                }
                TagEnd::List(_) => {
                    b.lists.pop();
                }
                TagEnd::Item => {
                    b.flush_list_item();
                    b.item_depth = b.item_depth.saturating_sub(1);
                }
                TagEnd::TableCell => {
                    b.in_table_cell = false;
                    let cell = normalize_whitespace(&std::mem::take(&mut b.cell_buf));
                    b.table_row.push(cell);
                }
                TagEnd::TableHead | TagEnd::TableRow => {
                    if !b.table_row.is_empty() {
                        let row = std::mem::take(&mut b.table_row);
                        b.table_rows.push(row);
                    }
                }
                TagEnd::Table => {
                    b.in_table = false;
                    let rendered = format_table(&b.table_rows);
                    b.table_rows.clear();
                    if !rendered.is_empty() {
                        b.push_block(Block::simple("code", rendered));
                    }
                    b.flush_pending_images();
                }
                TagEnd::Image => {
                    if let Some(cap) = b.image_capture.take() {
                        if !cap.url.is_empty() {
                            b.pending_images.push((cap.alt.trim().to_string(), cap.url));
                        }
                    }
                }
                _ => {}
            },
            Event::Text(text) | Event::Code(text) => {
                b.push_text(&text);
            }
            Event::SoftBreak => {
                if !b.in_code_block {
                    b.push_text(" ");
                }
            }
            Event::HardBreak => {
                b.push_text("\n");
            }
            Event::Rule => {
                b.flush_list_item();
                b.push_block(Block::simple("rule", String::new()));
            }
            Event::TaskListMarker(checked) => {
                if let Some((_, prefix)) = &mut b.item_prefix {
                    *prefix = if checked { "[x]".into() } else { "[ ]".into() };
                }
            }
            Event::Html(html) => {
                b.handle_html(&html, true);
            }
            Event::InlineHtml(html) => {
                b.handle_html(&html, false);
            }
            Event::InlineMath(m) | Event::DisplayMath(m) => {
                b.push_text(&m);
            }
            Event::FootnoteReference(r) => {
                b.push_text(&format!("[{r}]"));
            }
        }
    }

    b.flush_list_item();
    if b.truncated {
        b.blocks
            .push(Block::simple("quote", "… README truncated for display.".into()));
    }
    b.blocks
}

fn normalize_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut first_line = true;
    for line in s.split('\n') {
        let mut words = line.split_whitespace();
        let Some(first_word) = words.next() else {
            continue;
        };
        if !first_line {
            out.push('\n');
        }
        first_line = false;
        out.push_str(first_word);
        for w in words {
            out.push(' ');
            out.push_str(w);
        }
    }
    out
}

fn html_heading_open(lower_inner: &str) -> Option<&'static str> {
    for (tag, kind) in [
        ("h1", "h1"),
        ("h2", "h2"),
        ("h3", "h3"),
        ("h4", "h3"),
        ("h5", "h3"),
        ("h6", "h3"),
    ] {
        if lower_inner == tag
            || (lower_inner.starts_with(tag) && matches!(lower_inner.as_bytes().get(tag.len()), Some(b' ' | b'\t')))
        {
            return Some(kind);
        }
    }
    None
}

fn html_heading_close(lower_inner: &str) -> bool {
    matches!(lower_inner, "/h1" | "/h2" | "/h3" | "/h4" | "/h5" | "/h6")
}

fn find_html_heading_close(s: &str) -> Option<usize> {
    let lower = s.to_ascii_lowercase();
    ["</h1", "</h2", "</h3", "</h4", "</h5", "</h6"]
        .into_iter()
        .filter_map(|tag| lower.find(tag))
        .min()
}

fn strip_simple_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn strip_html_comments(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains("<!--") {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        match after.find("-->") {
            Some(end) => rest = &after[end + 3..],
            None => return std::borrow::Cow::Owned(out),
        }
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

fn format_table(rows: &[Vec<String>]) -> String {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    if cols == 0 {
        return String::new();
    }
    let mut widths = vec![3usize; cols];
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
            let len = cell.chars().count();
            let shown_len = if len > w {
                for ch in cell.chars().take(w.saturating_sub(1)) {
                    out.push(ch);
                }
                out.push('…');
                w
            } else {
                out.push_str(cell);
                len
            };
            if shown_len < w && c_idx + 1 < cols {
                for _ in 0..(w - shown_len) {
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
                for _ in 0..w {
                    out.push('─');
                }
            }
            out.push('\n');
        }
    }
    out.trim_end().to_string()
}

/// Decodes basic HTML entities in attribute values (replaces `&amp;` last to prevent double-unescaping).
fn decode_basic_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

fn clean_image_dest(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('<').and_then(|t| t.split_once('>')).map(|(a, _)| a) {
        return decode_basic_entities(inner.trim());
    }
    let url = s.split_whitespace().next().unwrap_or("");
    decode_basic_entities(url)
}

fn parse_html_attr(tag: &str, name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let name_start = i;
        while i < len && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':' | b'.')) {
            i += 1;
        }
        if i == name_start {
            // Advance past any unexpected character cleanly on a UTF-8 boundary.
            if let Some(ch) = tag[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        let attr_name = &tag[name_start..i];
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            continue;
        }
        i += 1; // consume '='
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let val_start = i;
            while i < len && bytes[i] != quote {
                i += 1;
            }
            let slice = &tag[val_start..i];
            if i < len {
                i += 1; // consume closing quote
            }
            slice
        } else {
            let val_start = i;
            while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' && bytes[i] != b'>' {
                i += 1;
            }
            &tag[val_start..i]
        };
        if attr_name.eq_ignore_ascii_case(name) {
            return Some(val.to_string());
        }
    }
    None
}

fn is_safe_git_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 128
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.contains("..")
        && !branch.contains('\\')
        && !branch.contains('?')
        && !branch.contains('#')
        && !branch.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Resolves an image `src` to an allowlisted remote URL or a safe path inside `local_dir`.
#[cfg(test)]
pub fn resolve_image_source(
    raw: &str,
    raw_base: &str,
    repo: &str,
    branch: &str,
    local_dir: Option<&Path>,
    extra_origins: &[AllowedOrigin],
    allow_http: bool,
) -> Option<ImageSource> {
    let mut allowed: Vec<AllowedOrigin> = extra_origins.to_vec();
    if let Some(origin) = AllowedOrigin::from_url(raw_base) {
        if !allowed.contains(&origin) {
            allowed.push(origin);
        }
    }
    let allow_http_eff = allow_http || raw_base.to_ascii_lowercase().starts_with("http://");
    resolve_image_source_with_origins(raw, raw_base, repo, branch, local_dir, &allowed, allow_http_eff)
}

/// Batch fast path for [`resolve_image_source`] with precomputed `allowed_origins`.
pub fn resolve_image_source_with_origins(
    raw: &str,
    raw_base: &str,
    repo: &str,
    branch: &str,
    local_dir: Option<&Path>,
    allowed_origins: &[AllowedOrigin],
    allow_http_eff: bool,
) -> Option<ImageSource> {
    let url = clean_image_dest(raw);
    if url.is_empty() || url.starts_with('#') || url.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("data:")) {
        return None;
    }

    let is_https = url.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://"));
    let is_http = !is_https && url.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://"));
    if is_https || is_http {
        let rewritten = if is_https {
            rewrite_github_blob(&url, raw_base)
        } else {
            url
        };
        let parsed = reqwest::Url::parse(&rewritten).ok()?;
        if !is_safe_image_url(&parsed, allowed_origins, allow_http_eff) {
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
        if !is_safe_git_branch(branch) {
            return None;
        }
        let base = raw_base.trim_end_matches('/');
        let candidate = format!("{base}/{repo}/refs/heads/{branch}/{rel}");
        let parsed = reqwest::Url::parse(&candidate).ok()?;
        if !is_safe_image_url(&parsed, allowed_origins, allow_http_eff) {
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

/// Decodes PNG/JPEG/GIF/WebP with dimension/memory limits, downscaling to display bounds.
pub fn decode_image(bytes: &[u8]) -> Option<DecodedImage> {
    decode_image_with_limits(bytes, MAX_DISPLAY_WIDTH, MAX_DISPLAY_HEIGHT, 64 * 1024 * 1024)
}

/// Decodes and downscales an addon icon to [`MAX_ICON_DIM`].
pub fn decode_icon(bytes: &[u8]) -> Option<DecodedImage> {
    decode_image_with_limits(bytes, MAX_ICON_DIM, MAX_ICON_DIM, 16 * 1024 * 1024)
}

pub fn decode_image_with_max(bytes: &[u8], max_width: u32, max_height: u32) -> Option<DecodedImage> {
    decode_image_with_limits(bytes, max_width, max_height, 64 * 1024 * 1024)
}

fn decode_image_with_limits(bytes: &[u8], max_width: u32, max_height: u32, max_alloc: u64) -> Option<DecodedImage> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_IMAGE_BYTES {
        return None;
    }
    let mut reader = image::ImageReader::new(Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DECODE_DIM);
    limits.max_image_height = Some(MAX_DECODE_DIM);
    limits.max_alloc = Some(max_alloc);
    reader.limits(limits);

    let img = reader.decode().ok()?;
    let img = if img.width() > max_width || img.height() > max_height {
        img.resize(max_width, max_height, image::imageops::FilterType::Triangle)
    } else {
        img
    };
    let rgba = img.into_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    Some(DecodedImage::from_rgba(width, height, rgba.into_raw()))
}

/// Validates and downscales a README image, keeping compact compressed bytes in `MediaCache`
/// instead of a permanent uncompressed RGBA8 buffer.
pub fn cache_readme_image(bytes: &[u8]) -> Option<DecodedImage> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_IMAGE_BYTES {
        return None;
    }
    let mut reader = image::ImageReader::new(Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DECODE_DIM);
    limits.max_image_height = Some(MAX_DECODE_DIM);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);

    let img = reader.decode().ok()?;
    let needs_resize = img.width() > MAX_DISPLAY_WIDTH || img.height() > MAX_DISPLAY_HEIGHT;
    let img = if needs_resize {
        img.resize(
            MAX_DISPLAY_WIDTH,
            MAX_DISPLAY_HEIGHT,
            image::imageops::FilterType::Triangle,
        )
    } else {
        img
    };
    let rgba = img.into_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    let raw = rgba.into_raw();
    if !needs_resize && bytes.len() < raw.len() {
        return Some(DecodedImage::from_compressed(width, height, bytes.to_vec()));
    }
    let mut encoded = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new_with_quality(
        &mut encoded,
        image::codecs::png::CompressionType::Fast,
        image::codecs::png::FilterType::Sub,
    );
    if image::ImageEncoder::write_image(encoder, &raw, width, height, image::ExtendedColorType::Rgba8).is_ok()
        && !encoded.is_empty()
        && encoded.len() < raw.len()
    {
        encoded.shrink_to_fit();
        return Some(DecodedImage::from_compressed(width, height, encoded));
    }
    Some(DecodedImage::from_rgba(width, height, raw))
}

/// Reads and decodes a local image without following symlinks (capped at `MAX_IMAGE_BYTES`).
pub fn load_local_image(base_dir: &Path, rel: &str) -> Option<DecodedImage> {
    let bytes = read_local_image_bytes(base_dir, rel)?;
    decode_image_with_max(&bytes, MAX_DISPLAY_WIDTH, MAX_DISPLAY_HEIGHT)
}

/// Reads, validates, and caches a local README image as compressed bytes without following symlinks.
pub fn load_local_readme_image(base_dir: &Path, rel: &str) -> Option<DecodedImage> {
    let bytes = read_local_image_bytes(base_dir, rel)?;
    cache_readme_image(&bytes)
}

pub fn load_local_icon(base_dir: &Path, rel: &str) -> Option<DecodedImage> {
    let bytes = read_local_image_bytes(base_dir, rel)?;
    decode_icon(&bytes)
}

fn read_local_image_bytes(base_dir: &Path, rel: &str) -> Option<Vec<u8>> {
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
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&cur).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() || fd_meta.len() == 0 || fd_meta.len() > MAX_IMAGE_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity((fd_meta.len() as usize).min(MAX_IMAGE_BYTES as usize));
    file.take(MAX_IMAGE_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_IMAGE_BYTES {
        return None;
    }
    Some(bytes)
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
        assert_eq!(blocks[2], Block::image("Screenshot".into(), "docs/shot.png".into()));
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
                prefix: "[x]".into(),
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
    fn preserves_inline_code_entities_headings_and_ref_links() {
        let md = "\
# C# Guide

Edit `<id>.kdl` with `Vec<String>` and `__all__` and `2*3*4`.

Literal entity: &amp;lt;tag&gt; &mdash; ok.

Read [the guide][g].

[g]: https://example.com/guide

```xml
<!-- keep this comment inside code -->
<root/>
```
";
        let blocks = parse(md);
        assert_eq!(blocks[0], Block::simple("h1", "C# Guide".into()));
        assert_eq!(
            blocks[1],
            Block::simple("p", "Edit <id>.kdl with Vec<String> and __all__ and 2*3*4.".into())
        );
        assert_eq!(blocks[2], Block::simple("p", "Literal entity: &lt;tag> — ok.".into()));
        assert_eq!(blocks[3], Block::simple("p", "Read the guide.".into()));
        assert_eq!(
            blocks[4],
            Block::simple("code", "<!-- keep this comment inside code -->\n<root/>".into())
        );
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
        // Multi-byte UTF-8 paths crossing byte indices 7 and 8 must not panic.
        assert_eq!(
            resolve_image_source(
                "aa画像.png",
                raw_base,
                "",
                "",
                Some(Path::new("/tmp/addon")),
                &[],
                false
            ),
            Some(ImageSource::Local {
                base_dir: PathBuf::from("/tmp/addon"),
                rel: "aa画像.png".into(),
            })
        );
        assert_eq!(
            resolve_image_source(
                "日本語.png",
                raw_base,
                "",
                "",
                Some(Path::new("/tmp/addon")),
                &[],
                false
            ),
            Some(ImageSource::Local {
                base_dir: PathBuf::from("/tmp/addon"),
                rel: "日本語.png".into(),
            })
        );
        // Unsafe branch traversal is rejected.
        assert_eq!(
            resolve_image_source(
                "docs/ui.png",
                raw_base,
                "alice/addon",
                "../../evil/repo",
                None,
                &[],
                false
            ),
            None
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
        assert_eq!(
            resolve_image_source(
                "../secret.png",
                raw_base,
                "",
                "",
                Some(Path::new("/tmp/addon")),
                &[],
                false
            ),
            None
        );
        assert_eq!(
            resolve_image_source("http://evil.example/a.png", raw_base, "", "", None, &[], false),
            None
        );
        assert_eq!(
            resolve_image_source(
                "https://tracker.evil.example/pixel.png",
                raw_base,
                "",
                "",
                None,
                &[],
                false
            ),
            None
        );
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
        assert_eq!(
            resolve_image_source(
                "https://addons.myguild.example/icons/foo.png",
                raw_base,
                "",
                "",
                None,
                &[AllowedOrigin::from_url("https://addons.myguild.example").unwrap()],
                false,
            ),
            Some(ImageSource::Remote(
                "https://addons.myguild.example/icons/foo.png".into()
            ))
        );
        assert_eq!(
            resolve_image_source(
                "shots/1.png",
                raw_base,
                "",
                "",
                Some(Path::new("/tmp/addon")),
                &[],
                false
            ),
            Some(ImageSource::Local {
                base_dir: PathBuf::from("/tmp/addon"),
                rel: "shots/1.png".into(),
            })
        );

        let decoded = decode_image(include_bytes!("../../client/assets/icon.png")).unwrap();
        assert_eq!((decoded.width, decoded.height), (155, 155));
        assert_eq!(decoded.byte_len(), 155 * 155 * 4);

        let cached_readme = cache_readme_image(include_bytes!("../../client/assets/icon.png")).unwrap();
        assert_eq!((cached_readme.width, cached_readme.height), (155, 155));
        assert!(matches!(cached_readme.data, ImageData::Compressed(_)));
        assert!(cached_readme.byte_len() < cached_readme.decoded_byte_len());
        assert_eq!(cached_readme.to_rgba_cow().unwrap().len(), 155 * 155 * 4);

        let icon = decode_icon(include_bytes!("../../client/assets/icon.png")).unwrap();
        assert_eq!((icon.width, icon.height), (MAX_ICON_DIM, MAX_ICON_DIM));
        assert_eq!(icon.byte_len(), (MAX_ICON_DIM * MAX_ICON_DIM * 4) as usize);
    }

    #[test]
    fn unclosed_markers_stay_linear() {
        let pathological_img = "![".repeat(25_000);
        let pathological_lt = "<".repeat(25_000);
        let start = std::time::Instant::now();
        let blocks1 = parse(&pathological_img);
        let blocks2 = parse(&pathological_lt);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert!(!blocks1.is_empty());
        assert!(!blocks2.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn load_local_image_rejects_intermediate_and_leaf_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        let addon = tmp.path().join("addon");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&addon).unwrap();
        let png = include_bytes!("../../client/assets/icon.png");
        std::fs::write(outside.join("secret.png"), png).unwrap();
        std::fs::write(addon.join("good.png"), png).unwrap();

        assert!(load_local_image(&addon, "good.png").is_some());

        std::os::unix::fs::symlink(outside.join("secret.png"), addon.join("leaf.png")).unwrap();
        assert!(load_local_image(&addon, "leaf.png").is_none());

        std::os::unix::fs::symlink(&outside, addon.join("docs")).unwrap();
        assert!(load_local_image(&addon, "docs/secret.png").is_none());
    }

    #[test]
    fn html_comments_blocks_unclosed_headings_attrs_and_table_images() {
        // Leading comment followed by HTML paragraph & img must not drop trailing content.
        let md = "\
<!-- banner -->
<p align=\"center\">Welcome to <b>My Addon</b></p>

<!-- note --><img data-src=\"wrong.png\" alt=\"src=fake\" src=\"real.png\">

<h1>Unclosed heading

Normal paragraph after unclosed heading.

| A | B |
| - | - |
| ![pic](tbl.png) | x |
";
        let blocks = parse(md);
        assert!(
            blocks.iter().any(|b| b.kind == "p" && b.text == "Welcome to My Addon"),
            "{blocks:?}"
        );
        assert!(
            blocks
                .iter()
                .any(|b| b.kind == "image" && b.image_url == "real.png" && b.text == "src=fake"),
            "{blocks:?}"
        );
        assert!(
            blocks
                .iter()
                .any(|b| b.kind == "p" && b.text == "Normal paragraph after unclosed heading."),
            "unclosed <h1> must not leak into next paragraph: {blocks:?}"
        );
        assert!(
            blocks.iter().any(|b| b.kind == "image" && b.image_url == "tbl.png"),
            "table images must flush at end of table: {blocks:?}"
        );
        let table = blocks.iter().find(|b| b.kind == "code").expect("table block");
        let lines: Vec<&str> = table.text.lines().collect();
        assert!(lines.len() >= 3, "{table:?}");
        // Column separator `│` and `┼` must align at the same character index.
        let bar_pos = lines[0].chars().position(|c| c == '│').unwrap();
        let cross_pos = lines[1].chars().position(|c| c == '┼').unwrap();
        assert_eq!(bar_pos, cross_pos, "table columns misaligned:\n{}", table.text);
    }
}
