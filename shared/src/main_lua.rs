//! Lightweight Lua 5.1 / LuaJIT validator and metadata extractor for ArcheAge
//! Classic `main.lua` files.
//!
//! ArcheAge Classic loads each enabled addon by executing `<folder>/main.lua`
//! and expects it to return a module table (typically with `name`, `author`,
//! `version`, `desc`, `OnLoad`, `OnUnload`). If `main.lua` is missing, has a
//! syntax error, or returns `nil` (no top-level `return`), the game's addon
//! loader crashes and stops loading remaining addons.

use std::{collections::HashMap, fs, path::Path};

/// Maximum `main.lua` size we read/parse in memory (8 MiB).
pub const MAX_MAIN_LUA_BYTES: usize = 8 * 1024 * 1024;

const MAX_SHORT_FIELD_LEN: usize = 200;
const MAX_DESC_FIELD_LEN: usize = 500;

/// Metadata extracted from an ArcheAge Classic addon's `main.lua`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MainLuaInfo {
    pub name: Option<String>,
    pub author: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
}

/// Validation result for an addon's `main.lua` on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MainLuaStatus {
    /// `main.lua` is present, syntactically valid Lua, and returns a table/module.
    Valid(MainLuaInfo),
    /// `main.lua` is missing from the addon folder.
    Missing,
    /// `main.lua` exists, but is unreadable or not a valid ArcheAge Classic addon script.
    Invalid(String),
}

impl MainLuaStatus {
    pub fn info(&self) -> Option<&MainLuaInfo> {
        match self {
            MainLuaStatus::Valid(info) => Some(info),
            MainLuaStatus::Missing | MainLuaStatus::Invalid(_) => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        matches!(self, MainLuaStatus::Valid(_))
    }

    /// Human-readable problem description if `main.lua` is missing or invalid.
    pub fn problem(&self) -> Option<String> {
        match self {
            MainLuaStatus::Valid(_) => None,
            MainLuaStatus::Missing => Some("Missing main.lua".into()),
            MainLuaStatus::Invalid(why) => Some(format!("Invalid main.lua: {why}")),
        }
    }
}

/// Inspects `path` (expected to be `<addon>/main.lua`) on disk without
/// following symlinks.
pub fn inspect_file(path: &Path) -> MainLuaStatus {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return MainLuaStatus::Missing,
        Err(e) => return MainLuaStatus::Invalid(format!("could not read file: {e}")),
    };
    if meta.file_type().is_symlink() {
        return MainLuaStatus::Invalid("main.lua is a symbolic link".into());
    }
    if !meta.is_file() {
        return MainLuaStatus::Invalid("main.lua is not a regular file".into());
    }
    if meta.len() as usize > MAX_MAIN_LUA_BYTES {
        return MainLuaStatus::Invalid(format!(
            "main.lua is larger than {} MiB",
            MAX_MAIN_LUA_BYTES / (1024 * 1024)
        ));
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return MainLuaStatus::Invalid(format!("could not read file: {e}")),
    };
    match parse_and_validate(&bytes) {
        Ok(info) => MainLuaStatus::Valid(info),
        Err(why) => MainLuaStatus::Invalid(why),
    }
}

/// Validates that `bytes` looks like a valid ArcheAge Classic `main.lua`
/// source file that returns an addon table/module, and extracts optional
/// `name`, `author`, `version`, and `desc`/`description` metadata from it.
pub fn parse_and_validate(bytes: &[u8]) -> Result<MainLuaInfo, String> {
    if bytes.is_empty() {
        return Err("file is empty".into());
    }
    if bytes.len() > MAX_MAIN_LUA_BYTES {
        return Err(format!(
            "file is larger than {} MiB",
            MAX_MAIN_LUA_BYTES / (1024 * 1024)
        ));
    }
    if bytes.starts_with(b"\x1bLua") {
        return Err("compiled Lua bytecode is not supported; expected a Lua source file".into());
    }
    if bytes.contains(&0) {
        return Err("file appears to be binary, not Lua source".into());
    }

    let lossy = String::from_utf8_lossy(bytes);
    let mut src = lossy.as_ref();
    if let Some(rest) = src.strip_prefix('\u{FEFF}') {
        src = rest;
    }
    if src.starts_with("#!") {
        src = src.split_once('\n').map_or("", |(_, rest)| rest);
    }

    let tokens = tokenize(src)?;
    if tokens.is_empty() {
        return Err("file contains no Lua code".into());
    }
    check_balanced_scopes(&tokens)?;
    extract_and_check_return(&tokens)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    Num(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Assign,
    Dot,
    Concat,
    Varargs,
    Comma,
    Semi,
    Colon,
    Other,
}

fn tokenize(src: &str) -> Result<Vec<Token>, String> {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0;
    let mut out = Vec::new();

    while i < n {
        let c = b[i];
        // Whitespace.
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments: --[[...]] or --...
        if c == b'-' && i + 1 < n && b[i + 1] == b'-' {
            i += 2;
            if let Some((eqs, after_open)) = long_bracket_open(b, i) {
                i = consume_long_bracket(src, after_open, eqs)
                    .map_err(|()| "unclosed block comment".to_string())?
                    .1;
            } else {
                while i < n && b[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }
        // Long-bracket strings: [[...]] or [=[...]=]
        if c == b'[' {
            if let Some((eqs, after_open)) = long_bracket_open(b, i) {
                let (s, next) = consume_long_bracket(src, after_open, eqs)
                    .map_err(|()| "unclosed long string literal".to_string())?;
                out.push(Token::Str(s));
                i = next;
                continue;
            }
            out.push(Token::LBracket);
            i += 1;
            continue;
        }
        // Quoted strings: "..." or '...'
        if c == b'"' || c == b'\'' {
            let (s, next) = consume_quoted_string(src, i)?;
            out.push(Token::Str(s));
            i = next;
            continue;
        }
        // Numbers: 123, 1.5, .5, 0x1F, 1ULL
        if c.is_ascii_digit() || (c == b'.' && i + 1 < n && b[i + 1].is_ascii_digit()) {
            let start = i;
            if c == b'0' && i + 1 < n && matches!(b[i + 1], b'x' | b'X') {
                i += 2;
                while i < n && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i < n && b[i] == b'.' {
                    i += 1;
                    while i < n && b[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                }
                if i < n && matches!(b[i], b'p' | b'P') {
                    i += 1;
                    if i < n && matches!(b[i], b'+' | b'-') {
                        i += 1;
                    }
                    while i < n && b[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            } else {
                while i < n && b[i].is_ascii_digit() {
                    i += 1;
                }
                if i < n && b[i] == b'.' {
                    i += 1;
                    while i < n && b[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < n && matches!(b[i], b'e' | b'E') {
                    i += 1;
                    if i < n && matches!(b[i], b'+' | b'-') {
                        i += 1;
                    }
                    while i < n && b[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            }
            // LuaJIT numeric suffixes (ULL, LL, i, etc.)
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Token::Num(src[start..i].to_string()));
            continue;
        }
        // Identifiers and keywords.
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            i += 1;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Token::Ident(src[start..i].to_string()));
            continue;
        }
        // Punctuation and operators.
        match c {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b'{' => {
                out.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(Token::RBrace);
                i += 1;
            }
            b']' => {
                out.push(Token::RBracket);
                i += 1;
            }
            b',' => {
                out.push(Token::Comma);
                i += 1;
            }
            b';' => {
                out.push(Token::Semi);
                i += 1;
            }
            b':' => {
                if i + 1 < n && b[i + 1] == b':' {
                    out.push(Token::Other);
                    i += 2;
                } else {
                    out.push(Token::Colon);
                    i += 1;
                }
            }
            b'.' => {
                if i + 2 < n && b[i + 1] == b'.' && b[i + 2] == b'.' {
                    out.push(Token::Varargs);
                    i += 3;
                } else if i + 1 < n && b[i + 1] == b'.' {
                    out.push(Token::Concat);
                    i += 2;
                } else {
                    out.push(Token::Dot);
                    i += 1;
                }
            }
            b'=' => {
                if i + 1 < n && b[i + 1] == b'=' {
                    out.push(Token::Other);
                    i += 2;
                } else {
                    out.push(Token::Assign);
                    i += 1;
                }
            }
            b'~' | b'<' | b'>' | b'/' => {
                if i + 1 < n && (b[i + 1] == b'=' || (c == b'/' && b[i + 1] == b'/') || (c == b'<' && b[i + 1] == b'<') || (c == b'>' && b[i + 1] == b'>')) {
                    i += 2;
                } else {
                    i += 1;
                }
                out.push(Token::Other);
            }
            b'+' | b'-' | b'*' | b'%' | b'^' | b'#' | b'&' | b'|' => {
                out.push(Token::Other);
                i += 1;
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('?');
                return Err(format!("unexpected character {ch:?} in Lua source"));
            }
        }
    }
    Ok(out)
}

/// If `b[pos..]` starts with `[=*[`, returns `(eq_count, index_after_second_bracket)`.
fn long_bracket_open(b: &[u8], pos: usize) -> Option<(usize, usize)> {
    if b.get(pos) != Some(&b'[') {
        return None;
    }
    let mut i = pos + 1;
    let mut eqs = 0;
    while b.get(i) == Some(&b'=') {
        eqs += 1;
        i += 1;
    }
    if b.get(i) == Some(&b'[') {
        Some((eqs, i + 1))
    } else {
        None
    }
}

/// Consumes a long-bracket body starting immediately after `[=*[`, returning
/// `(content, index_after_closing_bracket)`.
fn consume_long_bracket(src: &str, start: usize, eqs: usize) -> Result<(String, usize), ()> {
    let b = src.as_bytes();
    let n = b.len();
    let mut content_start = start;
    // Lua strips a single immediate newline right after the opening bracket.
    if b.get(content_start) == Some(&b'\r') && b.get(content_start + 1) == Some(&b'\n') {
        content_start += 2;
    } else if b.get(content_start) == Some(&b'\n') {
        content_start += 1;
    }
    let mut i = content_start;
    while i < n {
        if b[i] == b']' {
            let mut j = i + 1;
            let mut count = 0;
            while j < n && b[j] == b'=' && count < eqs {
                count += 1;
                j += 1;
            }
            if count == eqs && b.get(j) == Some(&b']') {
                return Ok((src[content_start..i].to_string(), j + 1));
            }
        }
        i += 1;
    }
    Err(())
}

/// Consumes a `"..."` or `'...'` string literal starting at the opening quote.
fn consume_quoted_string(src: &str, start: usize) -> Result<(String, usize), String> {
    let b = src.as_bytes();
    let n = b.len();
    let quote = b[start];
    let mut i = start + 1;
    let mut out = String::new();

    while i < n {
        let c = b[i];
        if c == quote {
            return Ok((out, i + 1));
        }
        if c == b'\n' || c == b'\r' {
            return Err("unclosed string literal".into());
        }
        if c == b'\\' {
            i += 1;
            if i >= n {
                return Err("unclosed string escape".into());
            }
            match b[i] {
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'\'' => {
                    out.push('\'');
                    i += 1;
                }
                b'a' => {
                    out.push('\x07');
                    i += 1;
                }
                b'b' => {
                    out.push('\x08');
                    i += 1;
                }
                b'f' => {
                    out.push('\x0c');
                    i += 1;
                }
                b'v' => {
                    out.push('\x0b');
                    i += 1;
                }
                b'\r' => {
                    out.push('\n');
                    i += 1;
                    if i < n && b[i] == b'\n' {
                        i += 1;
                    }
                }
                b'\n' => {
                    out.push('\n');
                    i += 1;
                }
                b'z' => {
                    // Lua 5.2+ / LuaJIT: skips following span of whitespace.
                    i += 1;
                    while i < n && b[i].is_ascii_whitespace() {
                        i += 1;
                    }
                }
                b'x' if i + 2 < n && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() => {
                    if let Ok(val) = u8::from_str_radix(&src[i + 1..i + 3], 16) {
                        out.push(val as char);
                    }
                    i += 3;
                }
                d if d.is_ascii_digit() => {
                    let mut val: u32 = 0;
                    let mut digits = 0;
                    while i < n && digits < 3 && b[i].is_ascii_digit() {
                        val = val * 10 + (b[i] - b'0') as u32;
                        i += 1;
                        digits += 1;
                    }
                    if val <= 255 {
                        out.push(val as u8 as char);
                    }
                }
                _ => {
                    let ch = src[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Err("unclosed string literal".into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Paren,
    Brace,
    Bracket,
    Function,
    If,
    Do,
    Repeat,
}

impl Scope {
    fn label(self) -> &'static str {
        match self {
            Scope::Paren => "'('",
            Scope::Brace => "'{'",
            Scope::Bracket => "'['",
            Scope::Function => "'function'",
            Scope::If => "'if'",
            Scope::Do => "'do'",
            Scope::Repeat => "'repeat'",
        }
    }
}

fn check_balanced_scopes(tokens: &[Token]) -> Result<(), String> {
    let mut stack: Vec<Scope> = Vec::new();
    for tok in tokens {
        match tok {
            Token::LParen => stack.push(Scope::Paren),
            Token::LBrace => stack.push(Scope::Brace),
            Token::LBracket => stack.push(Scope::Bracket),
            Token::RParen => match stack.pop() {
                Some(Scope::Paren) => {}
                Some(other) => return Err(format!("unexpected ')' while {} is still open", other.label())),
                None => return Err("unexpected ')'".into()),
            },
            Token::RBrace => match stack.pop() {
                Some(Scope::Brace) => {}
                Some(other) => return Err(format!("unexpected '}}' while {} is still open", other.label())),
                None => return Err("unexpected '}'".into()),
            },
            Token::RBracket => match stack.pop() {
                Some(Scope::Bracket) => {}
                Some(other) => return Err(format!("unexpected ']' while {} is still open", other.label())),
                None => return Err("unexpected ']'".into()),
            },
            Token::Ident(kw) => match kw.as_str() {
                "function" => stack.push(Scope::Function),
                "if" => stack.push(Scope::If),
                "do" => stack.push(Scope::Do),
                "repeat" => stack.push(Scope::Repeat),
                "else" | "elseif" => {
                    if stack.last() != Some(&Scope::If) {
                        return Err(format!("unexpected '{kw}' without matching 'if'"));
                    }
                }
                "end" => match stack.pop() {
                    Some(Scope::Function | Scope::If | Scope::Do) => {}
                    Some(other) => return Err(format!("unexpected 'end' while {} is still open", other.label())),
                    None => return Err("unexpected 'end'".into()),
                },
                "until" => match stack.pop() {
                    Some(Scope::Repeat) => {}
                    Some(other) => return Err(format!("unexpected 'until' while {} is still open", other.label())),
                    None => return Err("unexpected 'until' without matching 'repeat'".into()),
                },
                _ => {}
            },
            _ => {}
        }
    }
    if let Some(open) = stack.last() {
        return Err(format!("unclosed {}", open.label()));
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum ScalarVal {
    Text(String),
    Number(String),
    Primitive,
}

impl ScalarVal {
    fn as_metadata_str(&self) -> Option<&str> {
        match self {
            ScalarVal::Text(s) | ScalarVal::Number(s) => Some(s.as_str()),
            ScalarVal::Primitive => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct TableFields {
    name: Option<String>,
    author: Option<String>,
    version: Option<String>,
    description: Option<String>,
    /// True once an exact lowercase key set the field (so PascalCase doesn't overwrite it).
    name_exact: bool,
    author_exact: bool,
    version_exact: bool,
    description_exact: bool,
}

impl TableFields {
    fn set(&mut self, raw_key: &str, value: String) {
        let lower = raw_key.to_ascii_lowercase();
        let exact = raw_key == lower;
        let (slot, flag, max_len) = match lower.as_str() {
            "name" => (&mut self.name, &mut self.name_exact, MAX_SHORT_FIELD_LEN),
            "author" => (&mut self.author, &mut self.author_exact, MAX_SHORT_FIELD_LEN),
            "version" => (&mut self.version, &mut self.version_exact, MAX_SHORT_FIELD_LEN),
            "desc" | "description" => (&mut self.description, &mut self.description_exact, MAX_DESC_FIELD_LEN),
            _ => return,
        };
        if exact || !*flag {
            if let Some(clean) = clean_field(&value, max_len) {
                *slot = Some(clean);
                if exact {
                    *flag = true;
                }
            }
        }
    }

    fn count(&self) -> usize {
        self.name.is_some() as usize
            + self.author.is_some() as usize
            + self.version.is_some() as usize
            + self.description.is_some() as usize
    }

    fn into_info(self) -> MainLuaInfo {
        MainLuaInfo {
            name: self.name,
            author: self.author,
            version: self.version,
            description: self.description,
        }
    }
}

fn clean_field(raw: &str, max_len: usize) -> Option<String> {
    let collapsed: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return None;
    }
    let capped: String = trimmed.chars().take(max_len).collect();
    Some(capped)
}

#[derive(Debug, Clone)]
enum ReturnTarget {
    InlineTable(TableFields),
    Ident(String),
    Expr,
}

fn extract_and_check_return(tokens: &[Token]) -> Result<MainLuaInfo, String> {
    let mut scopes: Vec<Scope> = Vec::new();
    let mut fn_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;

    let mut scalars: HashMap<String, ScalarVal> = HashMap::new();
    let mut tables: HashMap<String, TableFields> = HashMap::new();
    let mut valid_returns: Vec<ReturnTarget> = Vec::new();
    let mut saw_invalid_return = false;

    let mut i = 0;
    while i < tokens.len() {
        let at_stmt_level = fn_depth == 0 && paren_depth == 0 && brace_depth == 0 && bracket_depth == 0;

        if at_stmt_level {
            // 1. Chunk-level `return ...`
            if matches!(&tokens[i], Token::Ident(kw) if kw == "return") {
                match analyze_return(tokens, i + 1, &scalars, &tables) {
                    Some(target) => valid_returns.push(target),
                    None => saw_invalid_return = true,
                }
                i += 1;
                continue;
            }

            // 2. Top-level `[local] <ident> = <expr>` (single variable assignment).
            let (is_local, var_idx) = if matches!(&tokens[i], Token::Ident(kw) if kw == "local") {
                (true, i + 1)
            } else {
                (false, i)
            };
            if let (Some(Token::Ident(name)), Some(Token::Assign)) =
                (tokens.get(var_idx), tokens.get(var_idx + 1))
            {
                if !is_keyword(name) {
                    let expr_idx = var_idx + 2;
                    if matches!(tokens.get(expr_idx), Some(Token::LBrace)) {
                        let (fields, end_idx) = parse_table_literal(tokens, expr_idx, &scalars);
                        tables.insert(name.clone(), fields);
                        scalars.remove(name);
                        i = end_idx;
                        continue;
                    } else if let Some((val, next_idx)) = eval_scalar_expr(tokens, expr_idx, &scalars) {
                        scalars.insert(name.clone(), val);
                        tables.remove(name);
                        i = next_idx;
                        continue;
                    } else {
                        // Unknown runtime expression (e.g. `local addon = require(...)`).
                        scalars.remove(name);
                    }
                    let _ = is_local;
                }
            }

            // 3. Top-level table field assignment: `<ident>.<field> = <expr>`
            if let (
                Some(Token::Ident(tbl)),
                Some(Token::Dot),
                Some(Token::Ident(field)),
                Some(Token::Assign),
            ) = (
                tokens.get(i),
                tokens.get(i + 1),
                tokens.get(i + 2),
                tokens.get(i + 3),
            ) {
                if !is_keyword(tbl) {
                    scalars.remove(tbl);
                    let entry = tables.entry(tbl.clone()).or_default();
                    if let Some((val, next_idx)) = eval_scalar_expr(tokens, i + 4, &scalars) {
                        if let Some(s) = val.as_metadata_str() {
                            entry.set(field, s.to_string());
                        }
                        i = next_idx;
                        continue;
                    }
                }
            }

            // 4. Top-level bracket field assignment: `<ident>["<field>"] = <expr>`
            if let (
                Some(Token::Ident(tbl)),
                Some(Token::LBracket),
                Some(Token::Str(field)),
                Some(Token::RBracket),
                Some(Token::Assign),
            ) = (
                tokens.get(i),
                tokens.get(i + 1),
                tokens.get(i + 2),
                tokens.get(i + 3),
                tokens.get(i + 4),
            ) {
                if !is_keyword(tbl) {
                    scalars.remove(tbl);
                    let entry = tables.entry(tbl.clone()).or_default();
                    if let Some((val, next_idx)) = eval_scalar_expr(tokens, i + 5, &scalars) {
                        if let Some(s) = val.as_metadata_str() {
                            entry.set(field, s.to_string());
                        }
                        i = next_idx;
                        continue;
                    }
                }
            }
        }

        // Advance scope depths for the current token.
        match &tokens[i] {
            Token::LParen => {
                scopes.push(Scope::Paren);
                paren_depth += 1;
            }
            Token::RParen => {
                scopes.pop();
                paren_depth = paren_depth.saturating_sub(1);
            }
            Token::LBrace => {
                scopes.push(Scope::Brace);
                brace_depth += 1;
            }
            Token::RBrace => {
                scopes.pop();
                brace_depth = brace_depth.saturating_sub(1);
            }
            Token::LBracket => {
                scopes.push(Scope::Bracket);
                bracket_depth += 1;
            }
            Token::RBracket => {
                scopes.pop();
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            Token::Ident(kw) => match kw.as_str() {
                "function" => {
                    scopes.push(Scope::Function);
                    fn_depth += 1;
                }
                "if" => scopes.push(Scope::If),
                "do" => scopes.push(Scope::Do),
                "repeat" => scopes.push(Scope::Repeat),
                "end" => {
                    if scopes.pop() == Some(Scope::Function) {
                        fn_depth = fn_depth.saturating_sub(1);
                    }
                }
                "until" => {
                    scopes.pop();
                }
                _ => {}
            },
            _ => {}
        }
        i += 1;
    }

    let Some(chosen) = valid_returns.last() else {
        if saw_invalid_return {
            return Err("does not return an addon table (returns nothing or a primitive value)".into());
        }
        return Err("does not return an addon table (missing top-level return statement)".into());
    };

    let mut info = match chosen {
        ReturnTarget::InlineTable(fields) => fields.clone().into_info(),
        ReturnTarget::Ident(name) => tables.get(name).cloned().unwrap_or_default().into_info(),
        ReturnTarget::Expr => MainLuaInfo::default(),
    };

    // Fallback when `main.lua` returns an indirect expression (e.g. `return build_addon()`)
    // but defined a clear top-level addon metadata table.
    if info == MainLuaInfo::default() {
        let best = tables
            .values()
            .filter(|t| t.count() >= 2)
            .max_by_key(|t| t.count());
        if let Some(t) = best {
            info = t.clone().into_info();
        }
    }

    Ok(info)
}

/// Inspects the expression following a chunk-level `return`.
/// Returns `None` for bare `return` or clearly non-table primitive returns
/// (`nil`, `true`, `false`, string, number, or a variable known to hold one).
fn analyze_return(
    tokens: &[Token],
    idx: usize,
    scalars: &HashMap<String, ScalarVal>,
    tables: &HashMap<String, TableFields>,
) -> Option<ReturnTarget> {
    let tok = tokens.get(idx)?;
    if is_return_terminator(tok) {
        return None;
    }
    // `return { ... }`
    if matches!(tok, Token::LBrace) {
        let (fields, _) = parse_table_literal(tokens, idx, scalars);
        return Some(ReturnTarget::InlineTable(fields));
    }
    let next = tokens.get(idx + 1);
    let ends_immediately = next.is_none_or(is_return_expr_end);

    if ends_immediately {
        match tok {
            Token::Str(_) | Token::Num(_) => return None,
            Token::Ident(kw) if matches!(kw.as_str(), "nil" | "true" | "false") => return None,
            Token::Ident(name) if !is_keyword(name) => {
                if scalars.contains_key(name) && !tables.contains_key(name) {
                    return None;
                }
                return Some(ReturnTarget::Ident(name.clone()));
            }
            _ => {}
        }
    }
    // Check for simple string concatenation return like `return "a" .. "b"`.
    if let Some((_, after)) = eval_scalar_expr(tokens, idx, scalars) {
        if tokens.get(after).is_none_or(is_return_expr_end) {
            return None;
        }
    }
    Some(ReturnTarget::Expr)
}

fn is_return_terminator(tok: &Token) -> bool {
    matches!(tok, Token::Semi)
        || matches!(tok, Token::Ident(kw) if matches!(kw.as_str(), "end" | "else" | "elseif" | "until"))
}

fn is_return_expr_end(tok: &Token) -> bool {
    matches!(tok, Token::Comma) || is_return_terminator(tok)
}

fn is_keyword(s: &str) -> bool {
    matches!(
        s,
        "and"
            | "break"
            | "do"
            | "else"
            | "elseif"
            | "end"
            | "false"
            | "for"
            | "function"
            | "if"
            | "in"
            | "local"
            | "nil"
            | "not"
            | "or"
            | "repeat"
            | "return"
            | "then"
            | "true"
            | "until"
            | "while"
    )
}

/// Parses a `{ ... }` table literal starting at `start` (which must be `Token::LBrace`),
/// extracting top-level key/value metadata fields and returning `(fields, index_after_closing_brace)`.
fn parse_table_literal(
    tokens: &[Token],
    start: usize,
    scalars: &HashMap<String, ScalarVal>,
) -> (TableFields, usize) {
    let mut fields = TableFields::default();
    let mut depth = 0usize;
    let mut blocks: Vec<Scope> = Vec::new();
    let mut fn_depth = 0usize;
    let mut i = start;
    while i < tokens.len() {
        if depth == 1 && fn_depth == 0 {
            // `["key"] = expr`
            if let (
                Some(Token::LBracket),
                Some(Token::Str(key)),
                Some(Token::RBracket),
                Some(Token::Assign),
            ) = (
                tokens.get(i),
                tokens.get(i + 1),
                tokens.get(i + 2),
                tokens.get(i + 3),
            ) {
                if let Some((val, next_idx)) = eval_scalar_expr(tokens, i + 4, scalars) {
                    if let Some(s) = val.as_metadata_str() {
                        fields.set(key, s.to_string());
                    }
                    i = next_idx;
                    continue;
                }
            }
            // `key = expr`
            if let (Token::Ident(key), Some(Token::Assign)) = (&tokens[i], tokens.get(i + 1)) {
                if !is_keyword(key) {
                    if let Some((val, next_idx)) = eval_scalar_expr(tokens, i + 2, scalars) {
                        if let Some(s) = val.as_metadata_str() {
                            fields.set(key, s.to_string());
                        }
                        i = next_idx;
                        continue;
                    }
                }
            }
        }
        match &tokens[i] {
            Token::LBrace | Token::LParen | Token::LBracket => {
                depth += 1;
                i += 1;
            }
            Token::RBrace => {
                depth = depth.saturating_sub(1);
                i += 1;
                if depth == 0 {
                    break;
                }
            }
            Token::RParen | Token::RBracket => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            Token::Ident(kw) => {
                match kw.as_str() {
                    "function" => {
                        blocks.push(Scope::Function);
                        fn_depth += 1;
                    }
                    "if" => blocks.push(Scope::If),
                    "do" => blocks.push(Scope::Do),
                    "repeat" => blocks.push(Scope::Repeat),
                    "end" => {
                        if blocks.pop() == Some(Scope::Function) {
                            fn_depth = fn_depth.saturating_sub(1);
                        }
                    }
                    "until" => {
                        blocks.pop();
                    }
                    _ => {}
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    (fields, i)
}

/// Evaluates a simple scalar expression (string literal, number literal,
/// `nil`/`true`/`false`, scalar variable reference, or `..` concatenation of
/// strings/numbers/scalar variables). Returns `None` for complex expressions
/// (function calls, table literals, arithmetic, etc.).
fn eval_scalar_expr(
    tokens: &[Token],
    start: usize,
    scalars: &HashMap<String, ScalarVal>,
) -> Option<(ScalarVal, usize)> {
    let first = eval_scalar_atom(tokens.get(start)?, scalars)?;
    let mut i = start + 1;

    // Handle `a .. b .. c` string concatenation.
    if matches!(tokens.get(i), Some(Token::Concat)) {
        let mut combined = first.as_metadata_str()?.to_string();
        while matches!(tokens.get(i), Some(Token::Concat)) {
            let rhs = eval_scalar_atom(tokens.get(i + 1)?, scalars)?;
            combined.push_str(rhs.as_metadata_str()?);
            i += 2;
        }
        if is_expr_continuation(tokens.get(i)) {
            return None;
        }
        return Some((ScalarVal::Text(combined), i));
    }

    if is_expr_continuation(tokens.get(i)) {
        return None;
    }
    Some((first, i))
}

fn eval_scalar_atom(tok: &Token, scalars: &HashMap<String, ScalarVal>) -> Option<ScalarVal> {
    match tok {
        Token::Str(s) => Some(ScalarVal::Text(s.clone())),
        Token::Num(n) => Some(ScalarVal::Number(n.clone())),
        Token::Ident(kw) if matches!(kw.as_str(), "nil" | "true" | "false") => Some(ScalarVal::Primitive),
        Token::Ident(name) if !is_keyword(name) => scalars.get(name).cloned(),
        _ => None,
    }
}

/// True when the token after an atom continues an expression (like a call,
/// field access, or binary operator), meaning the expression is not a standalone scalar.
fn is_expr_continuation(tok: Option<&Token>) -> bool {
    match tok {
        None => false,
        Some(
            Token::LParen
            | Token::LBracket
            | Token::LBrace
            | Token::Dot
            | Token::Colon
            | Token::Concat
            | Token::Other
            | Token::Str(_),
        ) => true,
        Some(Token::Ident(kw)) if matches!(kw.as_str(), "and" | "or") => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_standard_aac_addon_table() {
        let lua = r#"
local api = require("api")

local hello_world_addon = {
    name = "Hello World",
    author = "add on me",
    version = "1.0.1",
    desc = "A tiny example addon that prints a greeting in chat."
}

local function OnLoad()
    local btn = { name = "ignored_widget", version = "9.9.9" }
    return btn
end

hello_world_addon.OnLoad = OnLoad

return hello_world_addon
"#;
        let info = parse_and_validate(lua.as_bytes()).expect("valid aac addon");
        assert_eq!(info.name.as_deref(), Some("Hello World"));
        assert_eq!(info.author.as_deref(), Some("add on me"));
        assert_eq!(info.version.as_deref(), Some("1.0.1"));
        assert_eq!(
            info.description.as_deref(),
            Some("A tiny example addon that prints a greeting in chat.")
        );
    }

    #[test]
    fn extracts_inline_return_and_field_assignments_and_constants() {
        let inline = r#"
return {
    name = 'Direct',
    author = [[Plushie]],
    version = 2.5,
    ["description"] = "Inline return table"
}
"#;
        let info = parse_and_validate(inline.as_bytes()).unwrap();
        assert_eq!(info.name.as_deref(), Some("Direct"));
        assert_eq!(info.author.as_deref(), Some("Plushie"));
        assert_eq!(info.version.as_deref(), Some("2.5"));
        assert_eq!(info.description.as_deref(), Some("Inline return table"));

        let assigned = r#"
-- Leading comment with fake return
--[[
    return nil
    version = "0.0.0"
]]
local MAJOR = "1"
local addon = {}
addon.name = "Assigned"
addon.author = "Winterflame"
addon.version = MAJOR .. ".4.2"
addon["desc"] = "Built via assignments"
return addon
"#;
        let info = parse_and_validate(assigned.as_bytes()).unwrap();
        assert_eq!(info.name.as_deref(), Some("Assigned"));
        assert_eq!(info.author.as_deref(), Some("Winterflame"));
        assert_eq!(info.version.as_deref(), Some("1.4.2"));
        assert_eq!(info.description.as_deref(), Some("Built via assignments"));
    }

    #[test]
    fn handles_utf8_bom_and_complex_lua_constructs() {
        let lua = "\u{FEFF}local addon = { author = \"Bob\", version = \"v3.0\" }\n\
            local s = [==[nested [[brackets]] and \"quotes\" and end]==]\n\
            for i = 1, 3 do\n\
                if i == 1 then\n\
                    repeat i = i + 1 until i > 2\n\
                elseif i == 2 then\n\
                    local f = function() return nil end\n\
                else\n\
                    do local x = 0x10ULL end\n\
                end\n\
            end\n\
            return addon\n";
        let info = parse_and_validate(lua.as_bytes()).unwrap();
        assert_eq!(info.author.as_deref(), Some("Bob"));
        assert_eq!(info.version.as_deref(), Some("v3.0"));
    }

    #[test]
    fn accepts_indirect_module_return() {
        let info = parse_and_validate(b"return require('src/init')").unwrap();
        assert_eq!(info, MainLuaInfo::default());
    }

    #[test]
    fn rejects_invalid_or_non_returning_main_lua() {
        // Empty / comments only
        assert!(parse_and_validate(b"").is_err());
        assert!(parse_and_validate(b"-- just a comment\n").is_err());
        // Binary / bytecode
        assert!(parse_and_validate(b"\x1bLua\x51\x00").is_err());
        assert!(parse_and_validate(b"return {}\x00").is_err());
        // No return (the exact bug that crashed AAC addons.lua:149!)
        assert!(parse_and_validate(b"print(\"Hello from an addon!\")").is_err());
        // Return only inside a nested function, not at chunk level
        assert!(parse_and_validate(b"local function f() return {} end\nf()").is_err());
        // Bare return or primitive return
        assert!(parse_and_validate(b"return").is_err());
        assert!(parse_and_validate(b"return nil").is_err());
        assert!(parse_and_validate(b"return true").is_err());
        assert!(parse_and_validate(b"return 123").is_err());
        assert!(parse_and_validate(b"return \"hello\"").is_err());
        assert!(parse_and_validate(b"local x = \"nope\"\nreturn x").is_err());
        // Syntax errors
        assert!(parse_and_validate(b"local a = \"unclosed\nreturn {}").is_err());
        assert!(parse_and_validate(b"local function f() return {} -- missing end").is_err());
        assert!(parse_and_validate(b"local t = { a = 1 return t").is_err());
        assert!(parse_and_validate(b"end\nreturn {}").is_err());
    }
}
