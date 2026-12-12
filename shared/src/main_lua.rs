//! Lua 5.1/LuaJIT validator, metadata extractor, and static linter for ArcheAge Classic addons.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
};

use full_moon::{
    ast::{
        Ast, BinOp, Block, Call, Expression, Field, FunctionArgs, FunctionCall, Index, LastStmt, Prefix, Stmt, Suffix,
        TableConstructor, UnOp, Var,
    },
    tokenizer::{StringLiteralQuoteType, Symbol, TokenReference, TokenType},
    visitors::Visitor,
};

pub const MAX_MAIN_LUA_BYTES: usize = 8 * 1024 * 1024;
const MAX_ADDON_WALK_FILES: usize = 4096;
const MAX_WARNINGS: usize = 10;

const MAX_SHORT_FIELD_LEN: usize = 200;
const MAX_DESC_FIELD_LEN: usize = 500;

pub const MISSING_ON_LOAD_WARNING: &str = "main.lua does not define OnLoad on the returned addon table";

/// Metadata and non-blocking lint warnings extracted from an addon's Lua files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MainLuaInfo {
    pub name: Option<String>,
    pub author: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
    pub warnings: Vec<String>,
}

impl MainLuaInfo {
    fn has_no_metadata(&self) -> bool {
        self.name.is_none() && self.author.is_none() && self.version.is_none() && self.description.is_none()
    }

    /// Library addons suppress the missing-`OnLoad` warning.
    pub fn warnings_for(&self, is_library: bool) -> Vec<&str> {
        self.warnings
            .iter()
            .map(String::as_str)
            .filter(|w| !(is_library && is_on_load_warning(w)))
            .collect()
    }
}

pub fn is_on_load_warning(warning: &str) -> bool {
    warning == MISSING_ON_LOAD_WARNING
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MainLuaStatus {
    Valid(MainLuaInfo),
    Missing,
    Invalid(String),
    InvalidScript {
        path: String,
        reason: String,
        main_info: Box<MainLuaInfo>,
    },
}

impl MainLuaStatus {
    pub fn info(&self) -> Option<&MainLuaInfo> {
        match self {
            MainLuaStatus::Valid(info) => Some(info),
            MainLuaStatus::InvalidScript { main_info, .. } => Some(main_info),
            MainLuaStatus::Missing | MainLuaStatus::Invalid(_) => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        matches!(self, MainLuaStatus::Valid(_))
    }

    pub fn problem(&self) -> Option<String> {
        match self {
            MainLuaStatus::Valid(_) => None,
            MainLuaStatus::Missing => Some("Missing main.lua".into()),
            MainLuaStatus::Invalid(why) => Some(format!("Invalid main.lua: {why}")),
            MainLuaStatus::InvalidScript { path, reason, .. } => Some(format!("Invalid Lua in {path}: {reason}")),
        }
    }

    pub fn warnings(&self) -> &[String] {
        match self {
            MainLuaStatus::Valid(info) => &info.warnings,
            _ => &[],
        }
    }
}

/// True for non-source subpaths (`.data/`, `.git/`, `__MACOSX/`).
pub fn is_skipped_addon_subpath(rel: &str) -> bool {
    rel.split(['/', '\\']).any(|seg| {
        seg.eq_ignore_ascii_case(".data") || seg.eq_ignore_ascii_case(".git") || seg.eq_ignore_ascii_case("__macosx")
    })
}

pub fn is_lua_rel_path(rel: &str) -> bool {
    rel.rsplit('/').next().is_some_and(|name| {
        let b = name.as_bytes();
        b.len() > 4 && b[b.len() - 4..].eq_ignore_ascii_case(b".lua")
    })
}

pub fn inspect_file(path: &Path) -> MainLuaStatus {
    let bytes = match read_lua_file_no_symlink(path, "main.lua") {
        Ok(Some(b)) => b,
        Ok(None) => return MainLuaStatus::Missing,
        Err(why) => return MainLuaStatus::Invalid(why),
    };
    match parse_and_validate(&bytes) {
        Ok(info) => MainLuaStatus::Valid(info),
        Err(why) => MainLuaStatus::Invalid(why),
    }
}

/// Validates `main.lua` and all addon `.lua` files on disk (without following symlinks) and collects warnings.
pub fn inspect_addon_dir(addon_dir: &Path) -> MainLuaStatus {
    inspect_addon_dir_with_api(addon_dir, None).0
}

/// Validates `main.lua` and all addon `.lua` files on disk in a single parse pass, optionally
/// running advisory [`crate::api_check`] checks on the same parsed ASTs.
pub fn inspect_addon_dir_with_api(
    addon_dir: &Path,
    api_spec: Option<&crate::api_check::ApiSpec>,
) -> (MainLuaStatus, Vec<crate::api_check::ApiFinding>) {
    let mut rel_files: Vec<String> = Vec::new();
    collect_dir_files(addon_dir, "", 0, &mut rel_files);
    rel_files.sort();
    inspect_addon_dir_with_files_and_api(addon_dir, &rel_files, api_spec)
}

/// Same as [`inspect_addon_dir`], reusing a pre-walked relative file list.
pub fn inspect_addon_dir_with_files(addon_dir: &Path, rel_files: &[String]) -> MainLuaStatus {
    inspect_addon_dir_with_files_and_api(addon_dir, rel_files, None).0
}

/// Same as [`inspect_addon_dir_with_api`], reusing a pre-walked relative file list so each
/// `.lua` file is read and parsed at most once.
pub fn inspect_addon_dir_with_files_and_api(
    addon_dir: &Path,
    rel_files: &[String],
    api_spec: Option<&crate::api_check::ApiSpec>,
) -> (MainLuaStatus, Vec<crate::api_check::ApiFinding>) {
    for rel in rel_files {
        if crate::clean_rel_path(rel).as_deref() != Some(rel.as_str()) {
            return (
                MainLuaStatus::Invalid(format!("unsafe relative file path: {rel:?}")),
                Vec::new(),
            );
        }
    }
    let main_rel = rel_files
        .iter()
        .find(|r| r.eq_ignore_ascii_case("main.lua"))
        .map(String::as_str)
        .unwrap_or("main.lua");
    let main_lua_path = addon_dir.join(main_rel);
    let main_bytes = match read_lua_file_no_symlink(&main_lua_path, "main.lua") {
        Ok(Some(b)) => b,
        Ok(None) => return (MainLuaStatus::Missing, Vec::new()),
        Err(why) => return (MainLuaStatus::Invalid(why), Vec::new()),
    };
    let mut api_session = api_spec.map(crate::api_check::ApiCheckSession::new);
    let (mut info, main_lint) = match parse_main_lua_with_lint_and_api(&main_bytes, main_rel, api_session.as_mut()) {
        Ok(res) => res,
        Err(why) => return (MainLuaStatus::Invalid(why), Vec::new()),
    };

    let folder_name = addon_dir.file_name().and_then(|s| s.to_str()).unwrap_or("");

    let files_lower: HashSet<String> = rel_files
        .iter()
        .filter(|rel| !is_skipped_addon_subpath(rel))
        .map(|p| p.to_ascii_lowercase())
        .collect();
    let mut all_lints: Vec<(String, ScriptLint)> = vec![("main.lua".to_string(), main_lint)];

    for rel in rel_files {
        if is_skipped_addon_subpath(rel) || rel.eq_ignore_ascii_case("main.lua") || !is_lua_rel_path(rel) {
            continue;
        }
        let full = addon_dir.join(rel);
        let bytes = match read_lua_file_no_symlink(&full, rel) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(reason) => {
                return (
                    MainLuaStatus::InvalidScript {
                        path: rel.clone(),
                        reason,
                        main_info: Box::new(info),
                    },
                    Vec::new(),
                );
            }
        };
        match lint_lua_script_with_api(&bytes, rel, api_session.as_mut()) {
            Ok(lint) => all_lints.push((rel.clone(), lint)),
            Err(reason) => {
                return (
                    MainLuaStatus::InvalidScript {
                        path: rel.clone(),
                        reason,
                        main_info: Box::new(info),
                    },
                    Vec::new(),
                );
            }
        }
    }

    append_addon_lint_warnings(&mut info.warnings, folder_name, &files_lower, &all_lints);
    let api_findings = api_session.map_or_else(Vec::new, crate::api_check::ApiCheckSession::finish);
    (MainLuaStatus::Valid(info), api_findings)
}

/// Parses and lints one non-`main.lua` script or standalone Lua object/expression (e.g. `api.File:Read` data files).
pub fn lint_lua_script(bytes: &[u8]) -> Result<ScriptLint, String> {
    lint_lua_script_with_api(bytes, "", None)
}

fn lint_lua_script_with_api(
    bytes: &[u8],
    rel: &str,
    api_session: Option<&mut crate::api_check::ApiCheckSession<'_>>,
) -> Result<ScriptLint, String> {
    let ast = parse_lua_script_or_expr_ast(bytes)?;
    if let Some(session) = api_session {
        session.check_ast(rel, &ast);
    }
    Ok(lint_ast(&ast))
}

/// Finalizes addon script validation from `main.lua` bytes and pre-linted extra scripts.
pub fn finalize_addon_validation(
    folder_name: &str,
    main_lua_bytes: &[u8],
    all_rel_files: &[String],
    extra_lints: Vec<(String, ScriptLint)>,
) -> Result<MainLuaInfo, String> {
    let (mut info, main_lint) = parse_main_lua_with_lint(main_lua_bytes)?;
    let files_lower: HashSet<String> = all_rel_files
        .iter()
        .filter(|rel| !is_skipped_addon_subpath(rel))
        .map(|p| p.to_ascii_lowercase())
        .collect();
    let mut all_lints: Vec<(String, ScriptLint)> = Vec::with_capacity(extra_lints.len() + 1);
    all_lints.push(("main.lua".to_string(), main_lint));
    all_lints.extend(extra_lints);
    append_addon_lint_warnings(&mut info.warnings, folder_name, &files_lower, &all_lints);
    Ok(info)
}

/// Validates in-memory `main.lua` and extra `.lua` scripts extracted from an archive.
pub fn validate_addon_scripts(
    folder_name: &str,
    main_lua_bytes: &[u8],
    all_rel_files: &[String],
    extra_lua_scripts: &[(String, Vec<u8>)],
) -> Result<MainLuaInfo, String> {
    let mut extra_lints = Vec::with_capacity(extra_lua_scripts.len());
    for (rel, bytes) in extra_lua_scripts {
        if is_skipped_addon_subpath(rel) || rel.eq_ignore_ascii_case("main.lua") {
            continue;
        }
        let lint = lint_lua_script(bytes).map_err(|why| format!("{rel}: {why}"))?;
        extra_lints.push((rel.clone(), lint));
    }
    finalize_addon_validation(folder_name, main_lua_bytes, all_rel_files, extra_lints)
}

/// Checks Lua 5.1/LuaJIT syntax (statement chunk or standalone Lua object/expression) without requiring a top-level `return`.
pub fn validate_lua_syntax(bytes: &[u8]) -> Result<(), String> {
    parse_lua_script_or_expr_ast(bytes).map(|_| ())
}

/// Validates `main.lua` syntax and module return, extracting metadata and single-file warnings.
pub fn parse_and_validate(bytes: &[u8]) -> Result<MainLuaInfo, String> {
    let (mut info, lint) = parse_main_lua_with_lint(bytes)?;
    append_sandbox_warnings(&mut info.warnings, &[("main.lua".to_string(), lint)]);
    cap_warnings(&mut info.warnings);
    Ok(info)
}

fn read_lua_file_no_symlink(path: &Path, label: &str) -> Result<Option<Vec<u8>>, String> {
    if let Err(e) = fs::symlink_metadata(path) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(format!("could not read file: {e}"));
    }
    crate::read_bounded_no_symlink(path, MAX_MAIN_LUA_BYTES as u64, label)
        .map(Some)
        .map_err(|e| format!("{e:#}"))
}

const MAX_ADDON_WALK_DEPTH: usize = 32;

fn collect_dir_files(dir: &Path, prefix: &str, depth: usize, out: &mut Vec<String>) {
    if depth >= MAX_ADDON_WALK_DEPTH || out.len() >= MAX_ADDON_WALK_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_ADDON_WALK_FILES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if is_skipped_addon_subpath(&rel) {
            continue;
        }
        if ft.is_dir() {
            collect_dir_files(&entry.path(), &rel, depth + 1, out);
        } else if ft.is_file() {
            out.push(rel);
        }
    }
}

fn strip_utf8_boms(mut bytes: &[u8]) -> &[u8] {
    while let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        bytes = rest;
    }
    bytes
}

fn decode_lua_source(bytes: &[u8]) -> Result<std::borrow::Cow<'_, str>, String> {
    if bytes.len() > MAX_MAIN_LUA_BYTES {
        return Err(format!(
            "file is larger than {} MiB",
            MAX_MAIN_LUA_BYTES / (1024 * 1024)
        ));
    }
    let after_bom = strip_utf8_boms(bytes);
    if after_bom.starts_with(b"\x1bLua") || after_bom.starts_with(b"\x1bLJ") {
        return Err("compiled Lua/LuaJIT bytecode is not supported; expected a Lua source file".into());
    }
    if bytes.contains(&0) {
        return Err("file appears to be binary, not Lua source".into());
    }
    Ok(String::from_utf8_lossy(after_bom))
}

const MAX_PARSE_NESTING_DEPTH: usize = 128;

/// Fast O(n) lexical check that rejects pathological delimiter, keyword-block, unary-operator,
/// or binary-operator-chain nesting before handing untrusted source to `full_moon::parse`.
fn check_lua_nesting_depth(src: &str) -> Result<(), String> {
    let b = src.as_bytes();
    let mut i = 0usize;
    // Lua / full_moon ignores an optional line-1 shebang `#!...`.
    if b.starts_with(b"#!") {
        while i < b.len() && b[i] != b'\n' {
            i += 1;
        }
    }
    let mut delim_depth = 0usize;
    let mut block_depth = 0usize;
    let mut unary_run = 0usize;
    let mut binop_stack: Vec<usize> = vec![0];
    let check_limit = |delim: usize, block: usize, extra: usize| -> Result<(), String> {
        if delim.saturating_add(block).saturating_add(extra) > MAX_PARSE_NESTING_DEPTH {
            return Err(format!(
                "Lua source exceeds maximum nesting depth ({MAX_PARSE_NESTING_DEPTH})"
            ));
        }
        Ok(())
    };
    while i < b.len() {
        // Skip whitespace without breaking a unary run or binary-op chain.
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line or long comment `--` / `--[=[...]=]`
        if b[i] == b'-' && i + 1 < b.len() && b[i + 1] == b'-' {
            i += 2;
            if let Some(eq_len) = match_long_bracket_open(b, i) {
                i += 2 + eq_len;
                i = skip_long_bracket_close(b, i, eq_len);
            } else {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }
        // Single- or double-quoted string literal (handling `\\\r\n` and LuaJIT `\z` whitespace escapes)
        if b[i] == b'\'' || b[i] == b'"' {
            unary_run = 0;
            let quote = b[i];
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
                    if i + 1 < b.len() && b[i + 1] == b'z' {
                        i += 2;
                        while i < b.len() && b[i].is_ascii_whitespace() {
                            i += 1;
                        }
                    } else if i + 2 < b.len() && b[i + 1] == b'\r' && b[i + 2] == b'\n' {
                        i += 3;
                    } else {
                        i = (i + 2).min(b.len());
                    }
                    continue;
                }
                if b[i] == quote {
                    i += 1;
                    break;
                }
                if b[i] == b'\n' {
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Long bracket string literal `[=[...]=]`
        if let Some(eq_len) = match_long_bracket_open(b, i) {
            unary_run = 0;
            i += 2 + eq_len;
            i = skip_long_bracket_close(b, i, eq_len);
            continue;
        }
        // Identifiers / Lua keywords
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            match &b[start..i] {
                b"not" => {
                    unary_run += 1;
                    check_limit(delim_depth, block_depth, unary_run)?;
                }
                b"and" | b"or" => {
                    unary_run = 0;
                    if let Some(top) = binop_stack.last_mut() {
                        *top += 1;
                        check_limit(delim_depth, block_depth, *top)?;
                    }
                }
                b"do" | b"if" | b"repeat" | b"function" => {
                    unary_run = 0;
                    block_depth += 1;
                    check_limit(delim_depth, block_depth, 0)?;
                    binop_stack.push(0);
                }
                b"end" => {
                    unary_run = 0;
                    block_depth = block_depth.saturating_sub(1);
                    if binop_stack.len() > 1 {
                        binop_stack.pop();
                    }
                }
                b"until" => {
                    unary_run = 0;
                    block_depth = block_depth.saturating_sub(1);
                    if binop_stack.len() > 1 {
                        binop_stack.pop();
                    }
                    if let Some(top) = binop_stack.last_mut() {
                        *top = 0;
                    }
                }
                b"local" | b"return" | b"then" | b"elseif" | b"else" | b"while" | b"for" | b"in" | b"break"
                | b"goto" => {
                    unary_run = 0;
                    if let Some(top) = binop_stack.last_mut() {
                        *top = 0;
                    }
                }
                _ => {
                    unary_run = 0;
                }
            }
            continue;
        }
        // Multi-byte operators (`...`, `..`, `==`, `~=`, `<=`, `>=`, `//`, `<<`, `>>`)
        if b[i] == b'.' && i + 2 < b.len() && b[i + 1] == b'.' && b[i + 2] == b'.' {
            unary_run = 0;
            i += 3;
            continue;
        }
        let next = b.get(i + 1).copied();
        let is_two_char_binop = matches!(
            (b[i], next),
            (b'.', Some(b'.'))
                | (b'=', Some(b'='))
                | (b'~', Some(b'='))
                | (b'<', Some(b'='))
                | (b'>', Some(b'='))
                | (b'/', Some(b'/'))
                | (b'<', Some(b'<'))
                | (b'>', Some(b'>'))
        );
        if is_two_char_binop {
            unary_run = 0;
            if let Some(top) = binop_stack.last_mut() {
                *top += 1;
                check_limit(delim_depth, block_depth, *top)?;
            }
            i += 2;
            continue;
        }
        match b[i] {
            b'(' | b'{' | b'[' => {
                unary_run = 0;
                delim_depth += 1;
                check_limit(delim_depth, block_depth, 0)?;
                binop_stack.push(0);
            }
            b')' | b'}' | b']' => {
                unary_run = 0;
                delim_depth = delim_depth.saturating_sub(1);
                if binop_stack.len() > 1 {
                    binop_stack.pop();
                }
            }
            b',' | b';' | b'=' => {
                unary_run = 0;
                if let Some(top) = binop_stack.last_mut() {
                    *top = 0;
                }
            }
            b'#' => {
                unary_run += 1;
                check_limit(delim_depth, block_depth, unary_run)?;
            }
            b'-' | b'~' => {
                unary_run += 1;
                check_limit(delim_depth, block_depth, unary_run)?;
                if let Some(top) = binop_stack.last_mut() {
                    *top += 1;
                    check_limit(delim_depth, block_depth, *top)?;
                }
            }
            b'+' | b'*' | b'/' | b'%' | b'^' | b'&' | b'|' | b'<' | b'>' => {
                unary_run = 0;
                if let Some(top) = binop_stack.last_mut() {
                    *top += 1;
                    check_limit(delim_depth, block_depth, *top)?;
                }
            }
            _ => {
                unary_run = 0;
            }
        }
        i += 1;
    }
    Ok(())
}

fn match_long_bracket_open(b: &[u8], start: usize) -> Option<usize> {
    if start >= b.len() || b[start] != b'[' {
        return None;
    }
    let mut j = start + 1;
    while j < b.len() && b[j] == b'=' {
        j += 1;
    }
    if j < b.len() && b[j] == b'[' {
        Some(j - (start + 1))
    } else {
        None
    }
}

fn skip_long_bracket_close(b: &[u8], mut i: usize, eq_len: usize) -> usize {
    while i < b.len() {
        if b[i] == b']' {
            let mut j = i + 1;
            let mut eq = 0usize;
            while j < b.len() && b[j] == b'=' && eq < eq_len {
                j += 1;
                eq += 1;
            }
            if eq == eq_len && j < b.len() && b[j] == b']' {
                return j + 1;
            }
        }
        i += 1;
    }
    b.len()
}

pub(crate) fn parse_lua_ast(bytes: &[u8]) -> Result<Ast, String> {
    let lossy = decode_lua_source(bytes)?;
    let src = lossy.as_ref();
    check_lua_nesting_depth(src)?;
    full_moon::parse(src).map_err(format_parse_errors)
}

/// Parses a normal Lua chunk, falling back to a standalone Lua object/expression (e.g. bare `{ ... }`
/// config/data files loaded via ArcheAge Classic's `api.File:Read(...)`).
fn parse_lua_script_or_expr_ast(bytes: &[u8]) -> Result<Ast, String> {
    let lossy = decode_lua_source(bytes)?;
    let src = lossy.as_ref();
    check_lua_nesting_depth(src)?;
    match full_moon::parse(src) {
        Ok(ast) => Ok(ast),
        Err(orig_errs) => {
            let wrapped = format!("return \n{src}");
            if let Ok(ast) = full_moon::parse(&wrapped) {
                let root = ast.nodes();
                let single_expr = root.stmts().next().is_none()
                    && matches!(
                        root.last_stmt(),
                        Some(LastStmt::Return(ret)) if ret.returns().len() == 1
                    );
                if single_expr {
                    return Ok(ast);
                }
            }
            Err(format_parse_errors(orig_errs))
        }
    }
}

/// Validates that `bytes` is a pure Lua data-literal file (`{ ... }` or `return { ... }` / literal value)
/// containing ONLY literal primitives and nested literal tables — zero functions, calls, variables,
/// operators (other than unary `-` on numbers), loops, statements, or bytecode.
pub fn validate_lua_data_literal(bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("live .lua data file is empty".into());
    }
    if bytes.len() > MAX_MAIN_LUA_BYTES {
        return Err(format!(
            "live .lua data file is larger than {} MiB",
            MAX_MAIN_LUA_BYTES / (1024 * 1024)
        ));
    }
    let after_bom = strip_utf8_boms(bytes);
    if after_bom.starts_with(b"\x1bLua") || after_bom.starts_with(b"\x1bLJ") {
        return Err("compiled Lua/LuaJIT bytecode is not allowed in live .lua data files".into());
    }
    if after_bom.starts_with(b"#!") {
        return Err("script shebang (#!) is not allowed in live .lua data files".into());
    }
    if bytes.contains(&0) {
        return Err("live .lua data file appears to be binary".into());
    }
    // Require strict UTF-8 for live data files to avoid byte-vs-UTF-8 parser differentials.
    if std::str::from_utf8(after_bom).is_err() {
        return Err("live .lua data file must be valid UTF-8 text".into());
    }
    let ast = parse_lua_script_or_expr_ast(after_bom)?;
    let root = ast.nodes();
    if root.stmts().next().is_some() {
        return Err(
            "live .lua data files may only contain a single pure literal table/value (no statements, assignments, or code)"
                .into(),
        );
    }
    let Some(LastStmt::Return(ret)) = root.last_stmt() else {
        return Err("live .lua data files must be a literal table/value (e.g. `{ ... }` or `return { ... }`)".into());
    };
    if ret.returns().len() != 1 {
        return Err("live .lua data files must contain exactly one literal value/table".into());
    }
    let expr = ret.returns().iter().next().unwrap();
    let mut budget = MAX_DATA_LITERAL_NODES;
    check_pure_data_expr(expr, 0, &mut budget)
}

const MAX_DATA_LITERAL_NODES: usize = 200_000;

fn check_pure_data_expr(expr: &Expression, depth: usize, budget: &mut usize) -> Result<(), String> {
    if depth >= MAX_ANALYZE_DEPTH {
        return Err(format!(
            "live .lua data file exceeds maximum nesting depth of {MAX_ANALYZE_DEPTH}"
        ));
    }
    if *budget == 0 {
        return Err(format!(
            "live .lua data file exceeds maximum of {MAX_DATA_LITERAL_NODES} literal elements"
        ));
    }
    *budget -= 1;

    match expr {
        Expression::Parentheses { expression, .. } => check_pure_data_expr(expression, depth + 1, budget),
        Expression::String(_) | Expression::Number(_) => Ok(()),
        Expression::Symbol(tok)
            if matches!(
                tok.token_type(),
                TokenType::Symbol {
                    symbol: Symbol::Nil | Symbol::True | Symbol::False
                }
            ) =>
        {
            Ok(())
        }
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } if matches!(unwrap_parens(expression), Expression::Number(_)) => Ok(()),
        Expression::TableConstructor(table) => {
            for field in table.fields() {
                match field {
                    Field::NameKey { value, .. } => {
                        check_pure_data_expr(value, depth + 1, budget)?;
                    }
                    Field::ExpressionKey { key, value, .. } => {
                        check_pure_data_key(key, depth + 1, budget)?;
                        check_pure_data_expr(value, depth + 1, budget)?;
                    }
                    Field::NoKey(value) => {
                        check_pure_data_expr(value, depth + 1, budget)?;
                    }
                    _ => {
                        return Err(
                            "live .lua data files may only contain literal table fields (no executable expressions)"
                                .into(),
                        );
                    }
                }
            }
            Ok(())
        }
        _ => Err(
            "live .lua data files may only contain pure literal values/tables (no functions, calls, variables, or operators)"
                .into(),
        ),
    }
}

fn check_pure_data_key(key: &Expression, depth: usize, budget: &mut usize) -> Result<(), String> {
    if depth >= MAX_ANALYZE_DEPTH {
        return Err(format!(
            "live .lua data file exceeds maximum nesting depth of {MAX_ANALYZE_DEPTH}"
        ));
    }
    if *budget == 0 {
        return Err(format!(
            "live .lua data file exceeds maximum of {MAX_DATA_LITERAL_NODES} literal elements"
        ));
    }
    *budget -= 1;

    match unwrap_parens(key) {
        Expression::String(_) | Expression::Number(_) => Ok(()),
        Expression::Symbol(tok)
            if matches!(
                tok.token_type(),
                TokenType::Symbol {
                    symbol: Symbol::True | Symbol::False
                }
            ) =>
        {
            Ok(())
        }
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } if matches!(unwrap_parens(expression), Expression::Number(_)) => Ok(()),
        _ => Err(
            "live .lua data table keys must be literal strings, numbers, or booleans (no variables, calls, or nil)"
                .into(),
        ),
    }
}

fn parse_main_lua_with_lint(bytes: &[u8]) -> Result<(MainLuaInfo, ScriptLint), String> {
    parse_main_lua_with_lint_and_api(bytes, "main.lua", None)
}

fn parse_main_lua_with_lint_and_api(
    bytes: &[u8],
    rel: &str,
    api_session: Option<&mut crate::api_check::ApiCheckSession<'_>>,
) -> Result<(MainLuaInfo, ScriptLint), String> {
    if bytes.is_empty() {
        return Err("file is empty".into());
    }
    let ast = parse_lua_ast(bytes)?;
    let root = ast.nodes();
    if root.stmts().next().is_none() && root.last_stmt().is_none() {
        return Err("file contains no Lua code".into());
    }

    let mut state = ChunkAnalyzer::default();
    state.visit_block(root, 0);
    let info = state.finish()?;
    let lint = lint_ast(&ast);
    if let Some(session) = api_session {
        session.check_ast(rel, &ast);
    }
    Ok((info, lint))
}

fn format_parse_errors(errors: Vec<full_moon::Error>) -> String {
    match errors.first() {
        Some(err) => {
            let line = err.range().0.line();
            let msg = err.error_message();
            if line > 0 {
                format!("Lua syntax error on line {line}: {msg}")
            } else {
                format!("Lua syntax error: {msg}")
            }
        }
        None => "Lua syntax error".into(),
    }
}

#[derive(Debug, Default)]
pub struct ScriptLint {
    requires: Vec<String>,
    disallowed_calls: Vec<String>,
}

fn lint_ast(ast: &Ast) -> ScriptLint {
    let mut visitor = ScriptLintVisitor::default();
    visitor.visit_ast(ast);
    visitor.lint
}

#[derive(Default)]
struct ScriptLintVisitor {
    lint: ScriptLint,
    seen_calls: HashSet<String>,
}

impl ScriptLintVisitor {
    fn record_disallowed(&mut self, name: &str) {
        if self.seen_calls.insert(name.to_string()) {
            self.lint.disallowed_calls.push(name.to_string());
        }
    }
}

impl Visitor for ScriptLintVisitor {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        let Prefix::Name(prefix_tok) = call.prefix() else {
            return;
        };
        let Some(root_name) = ident_name(prefix_tok) else {
            return;
        };
        let mut suffixes = call.suffixes();
        match (suffixes.next(), suffixes.next()) {
            (Some(Suffix::Call(Call::AnonymousCall(args))), _) => {
                if root_name == "require" {
                    if let Some(target) = first_string_arg(args) {
                        if target.eq_ignore_ascii_case("ffi") {
                            self.record_disallowed("require(\"ffi\")");
                        }
                        self.lint.requires.push(target);
                    }
                } else if matches!(
                    root_name,
                    "dofile" | "loadfile" | "loadstring" | "load" | "getfenv" | "setfenv"
                ) {
                    self.record_disallowed(root_name);
                }
            }
            (Some(Suffix::Index(index)), Some(Suffix::Call(Call::AnonymousCall(_)))) => {
                let member = match index {
                    Index::Dot { name, .. } => ident_name(name).map(str::to_string),
                    Index::Brackets { expression, .. } => match unwrap_parens(expression) {
                        Expression::String(tok) => decode_string_token(tok),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(member) = member {
                    if is_disallowed_sandbox_call(root_name, &member) {
                        self.record_disallowed(&format!("{root_name}.{member}"));
                    }
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn first_string_arg(args: &FunctionArgs) -> Option<String> {
    match args {
        FunctionArgs::String(tok) => decode_string_token(tok),
        FunctionArgs::Parentheses { arguments, .. } => {
            let first = arguments.iter().next()?;
            match unwrap_parens(first) {
                Expression::String(tok) => decode_string_token(tok),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Standard library calls stripped from ArcheAge Classic's sandbox (timing calls like `os.time` are allowed).
fn is_disallowed_sandbox_call(module: &str, member: &str) -> bool {
    match module {
        "io" => matches!(member, "popen" | "open" | "lines" | "input" | "output" | "tmpfile"),
        "os" => matches!(
            member,
            "execute" | "remove" | "rename" | "exit" | "getenv" | "tmpname" | "setlocale"
        ),
        "package" => member == "loadlib",
        "debug" | "ffi" => true,
        _ => false,
    }
}

fn append_addon_lint_warnings(
    warnings: &mut Vec<String>,
    folder_name: &str,
    files_lower: &HashSet<String>,
    all_lints: &[(String, ScriptLint)],
) {
    let mut seen_missing_req: HashSet<String> = HashSet::new();
    for (file, lint) in all_lints {
        for target in &lint.requires {
            let Some(subpath) = resolve_local_require_subpath(folder_name, target) else {
                continue;
            };
            if !local_require_exists(&subpath, files_lower) {
                let dedup = format!("{file}\0{}", target.to_ascii_lowercase());
                if seen_missing_req.insert(dedup) {
                    warnings.push(format!("{file} requires '{target}', which was not found in this addon"));
                }
            }
        }
    }
    append_sandbox_warnings(warnings, all_lints);
    cap_warnings(warnings);
}

fn append_sandbox_warnings(warnings: &mut Vec<String>, all_lints: &[(String, ScriptLint)]) {
    let mut seen_call: HashSet<String> = HashSet::new();
    for (file, lint) in all_lints {
        for call in &lint.disallowed_calls {
            if seen_call.insert(call.clone()) {
                warnings.push(format!(
                    "{file} calls '{call}', which is typically unavailable in ArcheAge Classic's Lua sandbox"
                ));
            }
        }
    }
}

fn cap_warnings(warnings: &mut Vec<String>) {
    if warnings.len() > MAX_WARNINGS {
        let extra = warnings.len() - MAX_WARNINGS;
        warnings.truncate(MAX_WARNINGS);
        warnings.push(format!(
            "...and {extra} more Lua warning{}",
            if extra == 1 { "" } else { "s" }
        ));
    }
}

/// Resolves addon-local `require` targets (`<folder>/...`, `<folder>.<mod>`, `./...`), returning `None` for external modules.
fn resolve_local_require_subpath(folder_name: &str, target: &str) -> Option<String> {
    let normalized = target.replace('\\', "/");
    if normalized.is_empty() {
        return None;
    }

    let raw_sub = if let Some(rest) = normalized.strip_prefix("./") {
        let mut s = rest;
        while let Some(next) = s.strip_prefix("./") {
            s = next;
        }
        s.to_string()
    } else if !folder_name.is_empty() {
        if let Some((head, tail)) = normalized.split_once('/') {
            if !head.eq_ignore_ascii_case(folder_name) {
                return None;
            }
            tail.to_string()
        } else if let Some((head, tail)) = normalized.split_once('.') {
            if !head.eq_ignore_ascii_case(folder_name) {
                return None;
            }
            tail.replace('.', "/")
        } else {
            return None;
        }
    } else {
        return None;
    };

    let trimmed = raw_sub.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_string())
}

fn local_require_exists(subpath: &str, files_lower: &HashSet<String>) -> bool {
    let lower = subpath.to_ascii_lowercase();
    if lower.ends_with(".lua") && files_lower.contains(&lower) {
        return true;
    }
    let stem = lower.strip_suffix(".lua").unwrap_or(&lower);
    let as_file = format!("{stem}.lua");
    let as_init = format!("{stem}/init.lua");
    if files_lower.contains(&as_file) || files_lower.contains(&as_init) {
        return true;
    }
    // Also handle mixed slash + dot module paths like `MyAddon/sub.helper`.
    if stem.contains('.') {
        let dotted = stem.replace('.', "/");
        if files_lower.contains(&format!("{dotted}.lua")) || files_lower.contains(&format!("{dotted}/init.lua")) {
            return true;
        }
    }
    false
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
    /// Exact lowercase keys take precedence over PascalCase.
    name_exact: bool,
    author_exact: bool,
    version_exact: bool,
    description_exact: bool,
    from_literal: bool,
    has_on_load: bool,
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
            warnings: Vec::new(),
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
    Some(trimmed.chars().take(max_len).collect())
}

#[derive(Debug, Clone)]
enum ReturnTarget {
    InlineTable(TableFields),
    Ident(String),
    Expr,
}

const MAX_ANALYZE_DEPTH: usize = 64;
const MAX_SCALAR_BYTES: usize = 1024;
const MAX_TRACKED_BINDINGS: usize = 512;

#[derive(Default)]
struct ChunkAnalyzer {
    scalars: HashMap<String, ScalarVal>,
    tables: HashMap<String, TableFields>,
    valid_returns: Vec<ReturnTarget>,
    saw_invalid_return: bool,
}

impl ChunkAnalyzer {
    /// Walks chunk-level statements without descending into nested function bodies.
    fn visit_block(&mut self, block: &Block, depth: usize) {
        if depth >= MAX_ANALYZE_DEPTH {
            return;
        }
        for stmt in block.stmts() {
            match stmt {
                Stmt::LocalAssignment(la) => {
                    let mut exprs = la.expressions().iter();
                    for name_tok in la.names() {
                        let Some(name) = ident_name(name_tok) else {
                            let _ = exprs.next();
                            continue;
                        };
                        match exprs.next() {
                            Some(expr) => self.record_var_binding(name, expr),
                            None => {
                                self.scalars.remove(name);
                            }
                        }
                    }
                }
                Stmt::Assignment(assign) => {
                    let mut exprs = assign.expressions().iter();
                    for var in assign.variables() {
                        let expr = exprs.next();
                        match var {
                            Var::Name(name_tok) => {
                                if let Some(name) = ident_name(name_tok) {
                                    match expr {
                                        Some(e) => self.record_var_binding(name, e),
                                        None => {
                                            self.scalars.remove(name);
                                        }
                                    }
                                }
                            }
                            Var::Expression(var_expr) => {
                                if let Some(e) = expr {
                                    self.record_table_field_assignment(var_expr, e);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Stmt::FunctionDeclaration(fd) => {
                    let names: Vec<&str> = fd.name().names().iter().filter_map(ident_name).collect();
                    let target = match (names.as_slice(), fd.name().method_name().and_then(ident_name)) {
                        ([tbl], Some(method)) => Some((*tbl, method)),
                        ([tbl, field], None) => Some((*tbl, *field)),
                        _ => None,
                    };
                    if let Some((tbl, field)) = target {
                        if field == "OnLoad"
                            && (self.tables.contains_key(tbl) || self.tables.len() < MAX_TRACKED_BINDINGS)
                        {
                            self.tables.entry(tbl.to_string()).or_default().has_on_load = true;
                        }
                    }
                }
                Stmt::Do(do_stmt) => self.visit_block(do_stmt.block(), depth + 1),
                Stmt::If(if_stmt) => {
                    self.visit_block(if_stmt.block(), depth + 1);
                    if let Some(else_ifs) = if_stmt.else_if() {
                        for branch in else_ifs {
                            self.visit_block(branch.block(), depth + 1);
                        }
                    }
                    if let Some(else_block) = if_stmt.else_block() {
                        self.visit_block(else_block, depth + 1);
                    }
                }
                Stmt::While(while_stmt) => self.visit_block(while_stmt.block(), depth + 1),
                Stmt::Repeat(repeat_stmt) => self.visit_block(repeat_stmt.block(), depth + 1),
                Stmt::NumericFor(for_stmt) => self.visit_block(for_stmt.block(), depth + 1),
                Stmt::GenericFor(for_stmt) => self.visit_block(for_stmt.block(), depth + 1),
                _ => {}
            }
        }

        if let Some(LastStmt::Return(ret)) = block.last_stmt() {
            match ret.returns().iter().next() {
                None => self.saw_invalid_return = true,
                Some(expr) => match self.analyze_return_expr(expr) {
                    Some(target) => self.valid_returns.push(target),
                    None => self.saw_invalid_return = true,
                },
            }
        }
    }

    fn record_var_binding(&mut self, name: &str, expr: &Expression) {
        let expr = unwrap_parens(expr);
        if let Expression::TableConstructor(table) = expr {
            if self.tables.contains_key(name) || self.tables.len() < MAX_TRACKED_BINDINGS {
                let fields = extract_table_fields(table, &self.scalars);
                self.tables.insert(name.to_string(), fields);
            }
            self.scalars.remove(name);
        } else if let Some(val) = eval_scalar_expr(expr, &self.scalars) {
            if self.scalars.contains_key(name) || self.scalars.len() < MAX_TRACKED_BINDINGS {
                self.scalars.insert(name.to_string(), val);
            }
            self.tables.remove(name);
        } else {
            self.scalars.remove(name);
            self.tables.remove(name);
        }
    }

    fn record_table_field_assignment(&mut self, var_expr: &full_moon::ast::VarExpression, rhs: &Expression) {
        let Prefix::Name(tbl_tok) = var_expr.prefix() else {
            return;
        };
        let Some(tbl_name) = ident_name(tbl_tok) else {
            return;
        };
        let mut suffixes = var_expr.suffixes();
        let (Some(Suffix::Index(index)), None) = (suffixes.next(), suffixes.next()) else {
            return;
        };
        let field_key: String = match index {
            Index::Dot { name, .. } => match ident_name(name) {
                Some(k) => k.to_string(),
                None => return,
            },
            Index::Brackets { expression, .. } => match eval_scalar_expr(expression, &self.scalars) {
                Some(ScalarVal::Text(s)) => s,
                _ => return,
            },
            _ => return,
        };

        self.scalars.remove(tbl_name);
        let val = eval_scalar_expr(rhs, &self.scalars);
        let entry = self.tables.entry(tbl_name.to_string()).or_default();
        if field_key == "OnLoad" {
            entry.has_on_load = true;
        }
        if let Some(s) = val.as_ref().and_then(ScalarVal::as_metadata_str) {
            entry.set(&field_key, s.to_string());
        }
    }

    /// Returns `None` for clearly non-table primitive returns.
    fn analyze_return_expr(&self, expr: &Expression) -> Option<ReturnTarget> {
        let expr = unwrap_parens(expr);
        match expr {
            Expression::TableConstructor(table) => {
                Some(ReturnTarget::InlineTable(extract_table_fields(table, &self.scalars)))
            }
            Expression::String(_) | Expression::Number(_) => None,
            Expression::Symbol(tok)
                if matches!(
                    tok.token_type(),
                    TokenType::Symbol {
                        symbol: Symbol::Nil | Symbol::True | Symbol::False
                    }
                ) =>
            {
                None
            }
            Expression::Var(Var::Name(name_tok)) => {
                let name = ident_name(name_tok)?;
                if self.scalars.contains_key(name) && !self.tables.contains_key(name) {
                    return None;
                }
                Some(ReturnTarget::Ident(name.to_string()))
            }
            _ => {
                if eval_scalar_expr(expr, &self.scalars).is_some() {
                    return None;
                }
                Some(ReturnTarget::Expr)
            }
        }
    }

    fn finish(self) -> Result<MainLuaInfo, String> {
        let Some(chosen) = self.valid_returns.last() else {
            if self.saw_invalid_return {
                return Err("does not return an addon table (returns nothing or a primitive value)".into());
            }
            return Err("does not return an addon table (missing top-level return statement)".into());
        };

        let (mut info, missing_on_load) = match chosen {
            ReturnTarget::InlineTable(fields) => {
                let missing = fields.from_literal && !fields.has_on_load;
                (fields.clone().into_info(), missing)
            }
            ReturnTarget::Ident(name) => match self.tables.get(name) {
                Some(fields) => {
                    let missing = fields.from_literal && !fields.has_on_load;
                    (fields.clone().into_info(), missing)
                }
                None => (MainLuaInfo::default(), false),
            },
            ReturnTarget::Expr => (MainLuaInfo::default(), false),
        };

        // Fallback to the richest top-level table when returning an indirect expression.
        if info.has_no_metadata() {
            if let Some(best) = self
                .tables
                .values()
                .filter(|t| t.count() >= 2)
                .max_by_key(|t| t.count())
            {
                info = best.clone().into_info();
            }
        }

        if missing_on_load {
            info.warnings.push(MISSING_ON_LOAD_WARNING.to_string());
        }

        Ok(info)
    }
}

pub(crate) fn unwrap_parens(mut expr: &Expression) -> &Expression {
    let mut depth = 0usize;
    while let Expression::Parentheses { expression, .. } = expr {
        depth += 1;
        if depth >= MAX_ANALYZE_DEPTH {
            break;
        }
        expr = expression;
    }
    expr
}

pub(crate) fn ident_name(tok: &TokenReference) -> Option<&str> {
    match tok.token_type() {
        TokenType::Identifier { identifier } => Some(identifier.as_str()),
        _ => None,
    }
}

fn extract_table_fields(table: &TableConstructor, scalars: &HashMap<String, ScalarVal>) -> TableFields {
    let mut fields = TableFields {
        from_literal: true,
        ..TableFields::default()
    };
    for field in table.fields() {
        match field {
            Field::NameKey { key, value, .. } => {
                if let Some(k) = ident_name(key) {
                    if k == "OnLoad" {
                        fields.has_on_load = true;
                    }
                    if let Some(val) = eval_scalar_expr(value, scalars) {
                        if let Some(s) = val.as_metadata_str() {
                            fields.set(k, s.to_string());
                        }
                    }
                }
            }
            Field::ExpressionKey { key, value, .. } => {
                if let Some(ScalarVal::Text(k)) = eval_scalar_expr(key, scalars) {
                    if k == "OnLoad" {
                        fields.has_on_load = true;
                    }
                    if let Some(val) = eval_scalar_expr(value, scalars) {
                        if let Some(s) = val.as_metadata_str() {
                            fields.set(&k, s.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    fields
}

fn eval_scalar_expr(expr: &Expression, scalars: &HashMap<String, ScalarVal>) -> Option<ScalarVal> {
    eval_scalar_expr_depth(expr, scalars, 0)
}

fn eval_scalar_expr_depth(expr: &Expression, scalars: &HashMap<String, ScalarVal>, depth: usize) -> Option<ScalarVal> {
    if depth >= MAX_ANALYZE_DEPTH {
        return None;
    }
    match unwrap_parens(expr) {
        Expression::String(tok) => {
            let s = decode_string_token(tok)?;
            (s.len() <= MAX_SCALAR_BYTES).then_some(ScalarVal::Text(s))
        }
        Expression::Number(tok) => match tok.token_type() {
            TokenType::Number { text } => Some(ScalarVal::Number(text.to_string())),
            _ => None,
        },
        Expression::Symbol(tok)
            if matches!(
                tok.token_type(),
                TokenType::Symbol {
                    symbol: Symbol::Nil | Symbol::True | Symbol::False
                }
            ) =>
        {
            Some(ScalarVal::Primitive)
        }
        Expression::Var(Var::Name(name_tok)) => {
            let name = ident_name(name_tok)?;
            scalars.get(name).cloned()
        }
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::TwoDots(_),
            rhs,
        } => {
            let left = eval_scalar_expr_depth(lhs, scalars, depth + 1)?;
            let right = eval_scalar_expr_depth(rhs, scalars, depth + 1)?;
            let l = left.as_metadata_str()?;
            let r = right.as_metadata_str()?;
            if l.len().saturating_add(r.len()) > MAX_SCALAR_BYTES {
                return None;
            }
            let mut combined = String::with_capacity(l.len() + r.len());
            combined.push_str(l);
            combined.push_str(r);
            Some(ScalarVal::Text(combined))
        }
        _ => None,
    }
}

pub(crate) fn decode_string_token(tok: &TokenReference) -> Option<String> {
    let TokenType::StringLiteral {
        literal, quote_type, ..
    } = tok.token_type()
    else {
        return None;
    };
    match quote_type {
        StringLiteralQuoteType::Brackets => {
            let s = literal
                .strip_prefix("\r\n")
                .or_else(|| literal.strip_prefix('\n'))
                .unwrap_or(literal.as_str());
            Some(s.to_string())
        }
        StringLiteralQuoteType::Single | StringLiteralQuoteType::Double => {
            Some(unescape_quoted_lua_string(literal.as_str()))
        }
        _ => Some(literal.to_string()),
    }
}

fn unescape_quoted_lua_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('a') => out.push('\x07'),
            Some('b') => out.push('\x08'),
            Some('f') => out.push('\x0C'),
            Some('v') => out.push('\x0B'),
            Some('\n') => out.push('\n'),
            Some('\r') => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            Some('z') => {
                while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
                    chars.next();
                }
            }
            Some('x') => {
                let mut hex = String::with_capacity(2);
                for _ in 0..2 {
                    if let Some(&h) = chars.peek() {
                        if h.is_ascii_hexdigit() {
                            hex.push(h);
                            chars.next();
                        }
                    }
                }
                if hex.len() == 2 {
                    if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                        out.push(byte as char);
                    }
                }
            }
            Some(d) if d.is_ascii_digit() => {
                let mut val = (d as u32) - ('0' as u32);
                for _ in 0..2 {
                    if let Some(&next_d) = chars.peek() {
                        if next_d.is_ascii_digit() {
                            val = val * 10 + ((next_d as u32) - ('0' as u32));
                            chars.next();
                        } else {
                            break;
                        }
                    }
                }
                if let Ok(byte) = u8::try_from(val) {
                    out.push(byte as char);
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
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
        assert!(info.warnings.is_empty(), "unexpected warnings: {:?}", info.warnings);
    }

    #[test]
    fn extracts_inline_return_and_field_assignments_and_constants() {
        let inline = r#"
return {
    name = 'Direct',
    author = [[Plushie]],
    version = 2.5,
    ["description"] = "Inline return table",
    OnLoad = function() end
}
"#;
        let info = parse_and_validate(inline.as_bytes()).unwrap();
        assert_eq!(info.name.as_deref(), Some("Direct"));
        assert_eq!(info.author.as_deref(), Some("Plushie"));
        assert_eq!(info.version.as_deref(), Some("2.5"));
        assert_eq!(info.description.as_deref(), Some("Inline return table"));
        assert!(info.warnings.is_empty(), "unexpected warnings: {:?}", info.warnings);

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
function addon:OnLoad() end
return addon
"#;
        let info = parse_and_validate(assigned.as_bytes()).unwrap();
        assert_eq!(info.name.as_deref(), Some("Assigned"));
        assert_eq!(info.author.as_deref(), Some("Winterflame"));
        assert_eq!(info.version.as_deref(), Some("1.4.2"));
        assert_eq!(info.description.as_deref(), Some("Built via assignments"));
        assert!(info.warnings.is_empty(), "unexpected warnings: {:?}", info.warnings);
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
            goto done\n\
            ::done::\n\
            function addon.OnLoad() end\n\
            return addon\n";
        let info = parse_and_validate(lua.as_bytes()).unwrap();
        assert_eq!(info.author.as_deref(), Some("Bob"));
        assert_eq!(info.version.as_deref(), Some("v3.0"));
        assert!(info.warnings.is_empty(), "unexpected warnings: {:?}", info.warnings);
    }

    #[test]
    fn accepts_indirect_module_return() {
        let info = parse_and_validate(b"return require('src/init')").unwrap();
        assert_eq!(info, MainLuaInfo::default());
    }

    #[test]
    fn rejects_invalid_or_non_returning_main_lua() {
        assert!(parse_and_validate(b"").is_err());
        assert!(parse_and_validate(b"-- just a comment\n").is_err());
        assert!(parse_and_validate(b"\x1bLua\x51\x00").is_err());
        assert!(parse_and_validate(b"return {}\x00").is_err());
        assert!(parse_and_validate(b"print(\"Hello from an addon!\")").is_err());
        assert!(parse_and_validate(b"local function f() return {} end\nf()").is_err());
        assert!(parse_and_validate(b"return").is_err());
        assert!(parse_and_validate(b"return nil").is_err());
        assert!(parse_and_validate(b"return true").is_err());
        assert!(parse_and_validate(b"return 123").is_err());
        assert!(parse_and_validate(b"return \"hello\"").is_err());
        assert!(parse_and_validate(b"local x = \"nope\"\nreturn x").is_err());
        assert!(parse_and_validate(b"local a = \"unclosed\nreturn {}").is_err());
        assert!(parse_and_validate(b"local function f() return {} -- missing end").is_err());
        assert!(parse_and_validate(b"local t = { a = 1 return t").is_err());
        assert!(parse_and_validate(b"end\nreturn {}").is_err());
        assert!(parse_and_validate(b"local x = 1 + * 2\nreturn {}").is_err());
        assert!(parse_and_validate(b"local t = { a = 1 b = 2 }\nreturn t").is_err());
        assert!(parse_and_validate(b"if true print('missing then') end\nreturn {}").is_err());
        assert!(parse_and_validate(b"local = 5\nreturn {}").is_err());
    }

    #[test]
    fn validates_all_addon_lua_files_and_reports_non_blocking_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let addon = dir.path().join("CoolHud");
        fs::create_dir_all(addon.join("sub")).unwrap();
        fs::create_dir_all(addon.join(".data")).unwrap();

        fs::write(addon.join(".data/saved.lua"), "not valid lua !!!").unwrap();
        fs::write(
            addon.join("main.lua"),
            r#"
local api = require("api")
local other = require("OtherLibrary/util")
local helper = require("coolhud/sub/helper")
local missing = require("CoolHud/does_not_exist")
local now = os.time()
local addon = { name = "Cool HUD", version = "1.0" }
return addon
"#,
        )
        .unwrap();
        fs::write(
            addon.join("sub/helper.lua"),
            r#"
local function run()
    os.execute("echo hi")
    io.popen("ls")
end
return { run = run }
"#,
        )
        .unwrap();

        let status = inspect_addon_dir(&addon);
        assert!(status.is_valid(), "warnings should not fail validation: {status:?}");
        let info = status.info().unwrap();
        assert_eq!(info.name.as_deref(), Some("Cool HUD"));
        assert!(info.warnings.iter().any(|w| is_on_load_warning(w)));
        assert!(
            !info.warnings_for(true).iter().any(|w| is_on_load_warning(w)),
            "libraries should suppress OnLoad warning"
        );
        assert!(
            info.warnings.iter().any(|w| w.contains("CoolHud/does_not_exist")),
            "expected missing local require warning: {:?}",
            info.warnings
        );
        assert!(
            !info.warnings.iter().any(|w| w.contains("requires 'coolhud/sub/helper'")
                || w.contains("requires 'OtherLibrary")
                || w.contains("requires 'api'")),
            "valid or external requires must not warn: {:?}",
            info.warnings
        );
        assert!(info.warnings.iter().any(|w| w.contains("os.execute")));
        assert!(info.warnings.iter().any(|w| w.contains("io.popen")));
        assert!(!info.warnings.iter().any(|w| w.contains("os.time")));

        fs::write(addon.join("sub/helper.lua"), "local x = 1 + * 2\n").unwrap();
        let broken = inspect_addon_dir(&addon);
        assert!(!broken.is_valid());
        let problem = broken.problem().expect("expected hard error");
        assert!(problem.contains("sub/helper.lua"), "{problem}");
        assert!(problem.contains("Lua syntax error"), "{problem}");
        assert_eq!(broken.info().and_then(|i| i.name.as_deref()), Some("Cool HUD"));
    }

    #[test]
    fn billion_laughs_string_concat_and_dynamic_code_lints() {
        // Exponential string doubling (Billion Laughs) must be capped instead of OOMing.
        let mut src = String::from("local s0 = 'aaaaaaaaaa'\n");
        for i in 1..=32 {
            src.push_str(&format!("local s{i} = s{} .. s{}\n", i - 1, i - 1));
        }
        src.push_str("local f = require('ffi')\nlocal g = loadstring('return 1')\nlocal d = debug.getinfo(1)\n");
        src.push_str("return { name = s32, version = '1.0', OnLoad = function() end }\n");
        let info = validate_addon_scripts("Bomb", src.as_bytes(), &["main.lua".into()], &[]).unwrap();
        assert!(
            info.name.is_none(),
            "oversized concat must drop scalar instead of OOMing"
        );
        assert!(info.warnings.iter().any(|w| w.contains("ffi")), "{:?}", info.warnings);
        assert!(
            info.warnings.iter().any(|w| w.contains("loadstring")),
            "{:?}",
            info.warnings
        );
        assert!(
            info.warnings.iter().any(|w| w.contains("debug.")),
            "{:?}",
            info.warnings
        );
    }

    #[test]
    fn is_lua_rel_path_handles_non_ascii_without_panicking() {
        assert!(!is_lua_rel_path("café.md"));
        assert!(!is_lua_rel_path("é.txt"));
        assert!(!is_lua_rel_path("日本語"));
        assert!(is_lua_rel_path("한글.lua"));
        assert!(is_lua_rel_path("sub/한.LUA"));
    }

    #[test]
    fn allows_standalone_lua_table_and_expression_data_files() {
        let main = b"return { name = 'Notify', version = '1.0', OnLoad = function() end }\n";
        let away_table = b"\
-- saved away config
{
    enabled = true,
    message = \"BRB\",
    nested = { 1, 2, 3 },
}
";
        let scalar = b"\"hello\"";
        let info = validate_addon_scripts(
            "notify",
            main,
            &["main.lua".into(), "away.lua".into(), "label.lua".into()],
            &[
                ("away.lua".into(), away_table.to_vec()),
                ("label.lua".into(), scalar.to_vec()),
            ],
        )
        .expect("bare Lua table/expression data files must be accepted");
        assert_eq!(info.name.as_deref(), Some("Notify"));
        assert!(validate_lua_syntax(away_table).is_ok());

        // Sandbox lints still inspect functions inside bare Lua objects.
        let risky_table = b"{ hook = function() os.execute('echo hi') end }";
        let lint = lint_lua_script(risky_table).expect("valid bare table with function");
        assert!(lint.disallowed_calls.iter().any(|c| c == "os.execute"));

        // Broken syntax is still rejected with the original line number.
        let broken = b"{\n  enabled = true,\n  bad = 1 + * 2,\n}\n";
        let err = lint_lua_script(broken).unwrap_err();
        assert!(err.contains("Lua syntax error"), "{err}");

        // main.lua itself must still be a statement chunk with a `return`.
        assert!(parse_and_validate(away_table).is_err());
    }

    #[test]
    fn rejects_deep_nesting_before_recursive_parse() {
        let deep_parens = format!("return {}1{}", "(".repeat(200), ")".repeat(200));
        let err = validate_lua_syntax(deep_parens.as_bytes()).unwrap_err();
        assert!(err.contains("nesting depth"), "{err}");

        let deep_tables = format!("return {}1{}", "{".repeat(200), "}".repeat(200));
        let err = validate_lua_data_literal(deep_tables.as_bytes()).unwrap_err();
        assert!(err.contains("nesting depth"), "{err}");

        // Strings and comments containing many delimiters must NOT trigger false positives.
        let safe_str = format!("return {{ s = '{}', OnLoad = function() end }}\n", "(".repeat(300));
        assert!(parse_and_validate(safe_str.as_bytes()).is_ok());

        // Deep keyword-block nesting (`do ... end`) and unary chains (`not not ...`) must also be rejected.
        let deep_blocks = format!("{}local x = 1{}", "do ".repeat(200), " end".repeat(200));
        let err = validate_lua_syntax(deep_blocks.as_bytes()).unwrap_err();
        assert!(err.contains("nesting depth"), "{err}");

        let deep_unary = format!("return {}true", "not ".repeat(200));
        let err = validate_lua_syntax(deep_unary.as_bytes()).unwrap_err();
        assert!(err.contains("nesting depth"), "{err}");

        // Deep binary operator chains (right-associative `..`/`^` and long `+` chains) must be rejected.
        let deep_concat = format!("return {}", vec!["\"a\""; 200].join(" .. "));
        let err = validate_lua_syntax(deep_concat.as_bytes()).unwrap_err();
        assert!(err.contains("nesting depth"), "{err}");

        let deep_add = format!("return {}", vec!["1"; 200].join(" + "));
        let err = validate_lua_syntax(deep_add.as_bytes()).unwrap_err();
        assert!(err.contains("nesting depth"), "{err}");

        // Quoted-string `\z\n` / `\\\r\n` continuations and line-1 `#!` shebangs cannot desync the scanner.
        let z_bypass = format!(
            "local s = \"a\\z\n[[ \"\nreturn {}1{}\n-- ]]\n",
            "(".repeat(200),
            ")".repeat(200)
        );
        assert!(validate_lua_syntax(z_bypass.as_bytes()).is_err());

        let crlf_bypass = format!(
            "local s = \"a\\\r\n[[ \"\nreturn {}1{}\n-- ]]\n",
            "(".repeat(200),
            ")".repeat(200)
        );
        assert!(validate_lua_syntax(crlf_bypass.as_bytes()).is_err());

        let shebang_bypass = format!("#! [[\nreturn {}1{}\n-- ]]\n", "(".repeat(200), ")".repeat(200));
        assert!(validate_lua_syntax(shebang_bypass.as_bytes()).is_err());

        // Legitimate LuaJIT `\z` and CRLF continuations + normal multi-entry tables stay accepted by check_lua_nesting_depth.
        let valid_luajit = "return { a = \"hello\\z\n   world\", b = \"line1\\\r\nline2\", OnLoad = function() end }\n";
        check_lua_nesting_depth(valid_luajit).expect("valid_luajit must pass check_lua_nesting_depth");
        parse_and_validate("return { b = \"line1\\\nline2\", OnLoad = function() end }\n".as_bytes())
            .expect("LF continuation must parse cleanly");

        // Double UTF-8 BOM cannot bypass `#!` shebang rejection in live Lua data files.
        let double_bom_shebang = b"\xEF\xBB\xBF\xEF\xBB\xBF#!/bin/sh\nreturn { a = 1 }\n";
        let err = validate_lua_data_literal(double_bom_shebang).unwrap_err();
        assert!(err.contains("shebang"), "{err}");

        // `function() end + function() end + ...` must NOT reset the enclosing binary-op chain counter.
        let fn_chain = format!("return {}", vec!["function() end"; 200].join(" + "));
        let err = validate_lua_syntax(fn_chain.as_bytes()).unwrap_err();
        assert!(err.contains("nesting depth"), "{err}");

        // `inspect_addon_dir_with_files_and_api` must reject unsafe relative paths.
        let tmp = tempfile::tempdir().unwrap();
        let (st, _) = inspect_addon_dir_with_files_and_api(tmp.path(), &["../escape.lua".to_string()], None);
        assert!(matches!(st, MainLuaStatus::Invalid(msg) if msg.contains("unsafe")));
    }
}
