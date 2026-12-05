//! Lua 5.1 / LuaJIT validator and metadata extractor for ArcheAge Classic
//! addons, powered by `full_moon`.
//!
//! ArcheAge Classic loads each enabled addon by executing `<folder>/main.lua`
//! and expects it to return a module table (typically with `name`, `author`,
//! `version`, `desc`, `OnLoad`, `OnUnload`). If `main.lua` is missing, has a
//! syntax error, or returns `nil` (no top-level `return`), the game's addon
//! loader crashes and stops loading remaining addons.
//!
//! In addition to hard LuaJIT grammar validation across all `.lua` files in an
//! addon (excluding `.data/`, `.git/`, and `__MACOSX/`), this module computes
//! non-blocking static warnings for common issues:
//! - Missing `OnLoad` on a statically constructed returned addon table
//! - Broken local `require("<addon>/...")` targets that don't exist in the addon
//! - Calls to standard Lua functions stripped from ArcheAge Classic's sandbox
//!   (such as `os.execute`, `io.popen`, `io.open`, `dofile`, `loadfile`)

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
};

use full_moon::{
    ast::{
        Ast, BinOp, Block, Call, Expression, Field, FunctionArgs, FunctionCall, Index, LastStmt,
        Prefix, Stmt, Suffix, TableConstructor, Var,
    },
    tokenizer::{StringLiteralQuoteType, Symbol, TokenReference, TokenType},
    visitors::Visitor,
};

/// Maximum single `.lua` file size we read/parse in memory (8 MiB).
pub const MAX_MAIN_LUA_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of files walked when inspecting an addon directory.
const MAX_ADDON_WALK_FILES: usize = 4096;

/// Maximum number of non-blocking warnings stored per addon.
const MAX_WARNINGS: usize = 10;

const MAX_SHORT_FIELD_LEN: usize = 200;
const MAX_DESC_FIELD_LEN: usize = 500;

/// Non-blocking warning text used when a statically constructed `main.lua`
/// addon table does not define `OnLoad`.
pub const MISSING_ON_LOAD_WARNING: &str =
    "main.lua does not define OnLoad on the returned addon table";

/// Metadata and non-blocking static warnings extracted from an ArcheAge Classic
/// addon's Lua files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MainLuaInfo {
    pub name: Option<String>,
    pub author: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
    pub warnings: Vec<String>,
}

impl MainLuaInfo {
    /// Returns true if none of the metadata fields were extracted.
    fn has_no_metadata(&self) -> bool {
        self.name.is_none()
            && self.author.is_none()
            && self.version.is_none()
            && self.description.is_none()
    }

    /// Returns non-blocking warnings applicable to this addon. Library addons
    /// suppress the missing-`OnLoad` warning since libraries typically export
    /// helper functions rather than lifecycle hooks.
    pub fn warnings_for(&self, is_library: bool) -> Vec<&str> {
        self.warnings
            .iter()
            .map(String::as_str)
            .filter(|w| !(is_library && is_on_load_warning(w)))
            .collect()
    }
}

/// Returns true if `warning` is the missing-`OnLoad` warning.
pub fn is_on_load_warning(warning: &str) -> bool {
    warning == MISSING_ON_LOAD_WARNING
}

/// Validation result for an addon's Lua scripts on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MainLuaStatus {
    /// `main.lua` (and all scanned `.lua` files in the addon) are syntactically
    /// valid LuaJIT and `main.lua` returns a module/table.
    Valid(MainLuaInfo),
    /// `main.lua` is missing from the addon folder.
    Missing,
    /// `main.lua` exists, but is unreadable or not a valid ArcheAge Classic addon script.
    Invalid(String),
    /// `main.lua` is valid, but another `.lua` file in the addon failed LuaJIT
    /// syntax validation.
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

    /// Human-readable hard error if `main.lua` is missing/invalid or any other
    /// `.lua` file in the addon has a syntax error.
    pub fn problem(&self) -> Option<String> {
        match self {
            MainLuaStatus::Valid(_) => None,
            MainLuaStatus::Missing => Some("Missing main.lua".into()),
            MainLuaStatus::Invalid(why) => Some(format!("Invalid main.lua: {why}")),
            MainLuaStatus::InvalidScript { path, reason, .. } => {
                Some(format!("Invalid Lua in {path}: {reason}"))
            }
        }
    }

    /// Non-blocking static warnings when validation succeeded.
    pub fn warnings(&self) -> &[String] {
        match self {
            MainLuaStatus::Valid(info) => &info.warnings,
            _ => &[],
        }
    }
}

/// Returns true for non-source subpaths inside an addon folder (user runtime
/// `.data/`, git metadata `.git/`, macOS `__MACOSX/`).
pub fn is_skipped_addon_subpath(rel: &str) -> bool {
    rel.split(['/', '\\']).any(|seg| {
        seg.eq_ignore_ascii_case(".data")
            || seg.eq_ignore_ascii_case(".git")
            || seg.eq_ignore_ascii_case("__macosx")
    })
}

/// Returns true if a relative path has a `.lua` extension (case-insensitive).
pub fn is_lua_rel_path(rel: &str) -> bool {
    rel.rsplit('/')
        .next()
        .is_some_and(|name| name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".lua"))
}

/// Inspects a single `main.lua` file on disk without following symlinks.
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

/// Inspects an entire addon directory on disk without following symlinks:
/// 1. Validates `main.lua` (must exist, valid LuaJIT, returns a module/table).
/// 2. Hard-validates LuaJIT grammar on every other `.lua` file under `addon_dir`
///    (skipping `.data/`, `.git/`, `__MACOSX/`, and symlinks).
/// 3. Computes non-blocking warnings (missing `OnLoad`, broken local `require`,
///    and disallowed AAC sandbox calls).
pub fn inspect_addon_dir(addon_dir: &Path) -> MainLuaStatus {
    let mut rel_files: Vec<String> = Vec::new();
    collect_dir_files(addon_dir, "", &mut rel_files);
    rel_files.sort();
    inspect_addon_dir_with_files(addon_dir, &rel_files)
}

/// Like [`inspect_addon_dir`], but reuses a pre-collected list of relative
/// paths under `addon_dir` (already excluding `.data/`, `.git/`, `__MACOSX/`,
/// and symlinks) to avoid walking the directory tree twice.
pub fn inspect_addon_dir_with_files(addon_dir: &Path, rel_files: &[String]) -> MainLuaStatus {
    let main_lua_path = addon_dir.join("main.lua");
    let main_bytes = match read_lua_file_no_symlink(&main_lua_path, "main.lua") {
        Ok(Some(b)) => b,
        Ok(None) => return MainLuaStatus::Missing,
        Err(why) => return MainLuaStatus::Invalid(why),
    };
    let (mut info, main_lint) = match parse_main_lua_with_lint(&main_bytes) {
        Ok(res) => res,
        Err(why) => return MainLuaStatus::Invalid(why),
    };

    let folder_name = addon_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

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
                return MainLuaStatus::InvalidScript {
                    path: rel.clone(),
                    reason,
                    main_info: Box::new(info),
                };
            }
        };
        match parse_lua_ast(&bytes) {
            Ok(ast) => all_lints.push((rel.clone(), lint_ast(&ast))),
            Err(reason) => {
                return MainLuaStatus::InvalidScript {
                    path: rel.clone(),
                    reason,
                    main_info: Box::new(info),
                };
            }
        }
    }

    append_addon_lint_warnings(&mut info.warnings, folder_name, &files_lower, &all_lints);
    MainLuaStatus::Valid(info)
}

/// Validates a `main.lua` plus any additional `.lua` scripts extracted from an
/// archive (e.g. a `.zip` file), returning `MainLuaInfo` with extracted metadata
/// and non-blocking warnings, or an error string if `main.lua` or any `.lua`
/// file fails validation.
pub fn validate_addon_scripts(
    folder_name: &str,
    main_lua_bytes: &[u8],
    all_rel_files: &[String],
    extra_lua_scripts: &[(String, Vec<u8>)],
) -> Result<MainLuaInfo, String> {
    let (mut info, main_lint) = parse_main_lua_with_lint(main_lua_bytes)?;
    let files_lower: HashSet<String> = all_rel_files
        .iter()
        .filter(|rel| !is_skipped_addon_subpath(rel))
        .map(|p| p.to_ascii_lowercase())
        .collect();
    let mut all_lints: Vec<(String, ScriptLint)> = vec![("main.lua".to_string(), main_lint)];

    for (rel, bytes) in extra_lua_scripts {
        if is_skipped_addon_subpath(rel) || rel.eq_ignore_ascii_case("main.lua") {
            continue;
        }
        let ast = parse_lua_ast(bytes).map_err(|why| format!("{rel}: {why}"))?;
        all_lints.push((rel.clone(), lint_ast(&ast)));
    }

    append_addon_lint_warnings(&mut info.warnings, folder_name, &files_lower, &all_lints);
    Ok(info)
}

/// Validates that `bytes` is syntactically valid Lua 5.1 / LuaJIT source
/// (without requiring a top-level `return`, suitable for helper `.lua` files).
pub fn validate_lua_syntax(bytes: &[u8]) -> Result<(), String> {
    parse_lua_ast(bytes).map(|_| ())
}

/// Validates that `bytes` is syntactically valid Lua 5.1 / LuaJIT source that
/// returns an addon table/module, and extracts optional `name`, `author`,
/// `version`, `desc`/`description` metadata, and single-file non-blocking
/// warnings from it.
pub fn parse_and_validate(bytes: &[u8]) -> Result<MainLuaInfo, String> {
    let (mut info, lint) = parse_main_lua_with_lint(bytes)?;
    append_sandbox_warnings(&mut info.warnings, &[("main.lua".to_string(), lint)]);
    cap_warnings(&mut info.warnings);
    Ok(info)
}

fn read_lua_file_no_symlink(path: &Path, label: &str) -> Result<Option<Vec<u8>>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("could not read file: {e}")),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("{label} is a symbolic link"));
    }
    if !meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    if meta.len() as usize > MAX_MAIN_LUA_BYTES {
        return Err(format!(
            "{label} is larger than {} MiB",
            MAX_MAIN_LUA_BYTES / (1024 * 1024)
        ));
    }
    fs::read(path)
        .map(Some)
        .map_err(|e| format!("could not read file: {e}"))
}

fn collect_dir_files(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    if out.len() >= MAX_ADDON_WALK_FILES {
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
            collect_dir_files(&entry.path(), &rel, out);
        } else if ft.is_file() {
            out.push(rel);
        }
    }
}

fn parse_lua_ast(bytes: &[u8]) -> Result<Ast, String> {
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
    let src = lossy.strip_prefix('\u{FEFF}').unwrap_or(&lossy);
    full_moon::parse(src).map_err(format_parse_errors)
}

fn parse_main_lua_with_lint(bytes: &[u8]) -> Result<(MainLuaInfo, ScriptLint), String> {
    if bytes.is_empty() {
        return Err("file is empty".into());
    }
    let ast = parse_lua_ast(bytes)?;
    let root = ast.nodes();
    if root.stmts().next().is_none() && root.last_stmt().is_none() {
        return Err("file contains no Lua code".into());
    }

    let mut state = ChunkAnalyzer::default();
    state.visit_block(root);
    let info = state.finish()?;
    let lint = lint_ast(&ast);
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
struct ScriptLint {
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
        let suffixes: Vec<&Suffix> = call.suffixes().collect();
        match suffixes.as_slice() {
            // Direct call: `require("...")`, `require "..."`, `dofile(...)`, `loadfile(...)`
            [Suffix::Call(Call::AnonymousCall(args)), ..] => {
                if root_name == "require" {
                    if let Some(target) = first_string_arg(args) {
                        self.lint.requires.push(target);
                    }
                } else if matches!(root_name, "dofile" | "loadfile") {
                    self.record_disallowed(root_name);
                }
            }
            // Indexed call: `io.popen(...)`, `os.execute(...)`, `package.loadlib(...)`
            [Suffix::Index(index), Suffix::Call(Call::AnonymousCall(_)), ..] => {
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

fn first_string_arg(args: &FunctionArgs) -> Option<String> {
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

/// Lua standard library calls that are stripped from ArcheAge Classic's sandbox.
/// Safe timing/formatting calls like `os.time`, `os.date`, `os.clock`, and
/// `os.difftime` are deliberately allowed.
fn is_disallowed_sandbox_call(module: &str, member: &str) -> bool {
    match module {
        "io" => matches!(
            member,
            "popen" | "open" | "lines" | "input" | "output" | "tmpfile"
        ),
        "os" => matches!(
            member,
            "execute" | "remove" | "rename" | "exit" | "getenv" | "tmpname" | "setlocale"
        ),
        "package" => member == "loadlib",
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
                    warnings.push(format!(
                        "{file} requires '{target}', which was not found in this addon"
                    ));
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

/// If `target` refers to a file inside this addon's own folder (either
/// `<folder_name>/...`, `<folder_name>.<mod>`, or `./...`), returns the
/// normalized `/`-separated subpath inside the addon. Returns `None` for
/// external/built-in requires such as `"api"`, `"bit"`, or other addons.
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
        if files_lower.contains(&format!("{dotted}.lua"))
            || files_lower.contains(&format!("{dotted}/init.lua"))
        {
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
    /// True once an exact lowercase key set the field (so PascalCase doesn't overwrite it).
    name_exact: bool,
    author_exact: bool,
    version_exact: bool,
    description_exact: bool,
    /// True if this table was constructed from an explicit `{ ... }` literal.
    from_literal: bool,
    /// True if `OnLoad` was defined on this table.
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
            "desc" | "description" => (
                &mut self.description,
                &mut self.description_exact,
                MAX_DESC_FIELD_LEN,
            ),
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

#[derive(Default)]
struct ChunkAnalyzer {
    scalars: HashMap<String, ScalarVal>,
    tables: HashMap<String, TableFields>,
    valid_returns: Vec<ReturnTarget>,
    saw_invalid_return: bool,
}

impl ChunkAnalyzer {
    /// Walks chunk-level statements and control-flow blocks without descending
    /// into nested function bodies.
    fn visit_block(&mut self, block: &Block) {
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
                        if field == "OnLoad" {
                            self.tables.entry(tbl.to_string()).or_default().has_on_load = true;
                        }
                    }
                }
                Stmt::Do(do_stmt) => self.visit_block(do_stmt.block()),
                Stmt::If(if_stmt) => {
                    self.visit_block(if_stmt.block());
                    if let Some(else_ifs) = if_stmt.else_if() {
                        for branch in else_ifs {
                            self.visit_block(branch.block());
                        }
                    }
                    if let Some(else_block) = if_stmt.else_block() {
                        self.visit_block(else_block);
                    }
                }
                Stmt::While(while_stmt) => self.visit_block(while_stmt.block()),
                Stmt::Repeat(repeat_stmt) => self.visit_block(repeat_stmt.block()),
                Stmt::NumericFor(for_stmt) => self.visit_block(for_stmt.block()),
                Stmt::GenericFor(for_stmt) => self.visit_block(for_stmt.block()),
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
            let fields = extract_table_fields(table, &self.scalars);
            self.tables.insert(name.to_string(), fields);
            self.scalars.remove(name);
        } else if let Some(val) = eval_scalar_expr(expr, &self.scalars) {
            self.scalars.insert(name.to_string(), val);
            self.tables.remove(name);
        } else {
            // Unknown runtime expression (e.g. `local addon = require(...)`).
            self.scalars.remove(name);
            self.tables.remove(name);
        }
    }

    fn record_table_field_assignment(
        &mut self,
        var_expr: &full_moon::ast::VarExpression,
        rhs: &Expression,
    ) {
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
            Index::Brackets { expression, .. } => {
                match eval_scalar_expr(expression, &self.scalars) {
                    Some(ScalarVal::Text(s)) => s,
                    _ => return,
                }
            }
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

    /// Inspects the first expression in a chunk-level `return`.
    /// Returns `None` for clearly non-table primitive returns (`nil`, `true`,
    /// `false`, string, number, scalar variable, or string concatenation).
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
                return Err(
                    "does not return an addon table (returns nothing or a primitive value)".into(),
                );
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

        // Fallback when `main.lua` returns an indirect expression (e.g. `return build_addon()`)
        // but defined a clear top-level addon metadata table.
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

fn unwrap_parens(mut expr: &Expression) -> &Expression {
    while let Expression::Parentheses { expression, .. } = expr {
        expr = expression;
    }
    expr
}

fn ident_name(tok: &TokenReference) -> Option<&str> {
    match tok.token_type() {
        TokenType::Identifier { identifier } => Some(identifier.as_str()),
        _ => None,
    }
}

fn extract_table_fields(
    table: &TableConstructor,
    scalars: &HashMap<String, ScalarVal>,
) -> TableFields {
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

/// Evaluates a simple scalar expression (string literal, number literal,
/// `nil`/`true`/`false`, scalar variable reference, or `..` concatenation).
fn eval_scalar_expr(
    expr: &Expression,
    scalars: &HashMap<String, ScalarVal>,
) -> Option<ScalarVal> {
    match unwrap_parens(expr) {
        Expression::String(tok) => decode_string_token(tok).map(ScalarVal::Text),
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
            let left = eval_scalar_expr(lhs, scalars)?;
            let right = eval_scalar_expr(rhs, scalars)?;
            let mut combined = left.as_metadata_str()?.to_string();
            combined.push_str(right.as_metadata_str()?);
            Some(ScalarVal::Text(combined))
        }
        _ => None,
    }
}

fn decode_string_token(tok: &TokenReference) -> Option<String> {
    let TokenType::StringLiteral {
        literal,
        quote_type,
        ..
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
        // Lexical & scope errors
        assert!(parse_and_validate(b"local a = \"unclosed\nreturn {}").is_err());
        assert!(parse_and_validate(b"local function f() return {} -- missing end").is_err());
        assert!(parse_and_validate(b"local t = { a = 1 return t").is_err());
        assert!(parse_and_validate(b"end\nreturn {}").is_err());
        // Full grammar errors (caught by full_moon, missed by simple token balancers)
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

        // `.data/*.lua` holds runtime user data and must NOT fail syntax checks.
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
        // Missing OnLoad warning present for normal addons, suppressed for libraries.
        assert!(info.warnings.iter().any(|w| is_on_load_warning(w)));
        assert!(
            !info.warnings_for(true).iter().any(|w| is_on_load_warning(w)),
            "libraries should suppress OnLoad warning"
        );
        // Missing local require flagged; valid local require & external requires NOT flagged.
        assert!(
            info.warnings
                .iter()
                .any(|w| w.contains("CoolHud/does_not_exist")),
            "expected missing local require warning: {:?}",
            info.warnings
        );
        assert!(
            !info
                .warnings
                .iter()
                .any(|w| w.contains("requires 'coolhud/sub/helper'")
                    || w.contains("requires 'OtherLibrary")
                    || w.contains("requires 'api'")),
            "valid or external requires must not warn: {:?}",
            info.warnings
        );
        // Disallowed sandbox calls flagged; safe `os.time()` NOT flagged.
        assert!(info.warnings.iter().any(|w| w.contains("os.execute")));
        assert!(info.warnings.iter().any(|w| w.contains("io.popen")));
        assert!(!info.warnings.iter().any(|w| w.contains("os.time")));

        // Breaking a helper `.lua` file triggers a hard InvalidScript error while preserving main.lua metadata.
        fs::write(addon.join("sub/helper.lua"), "local x = 1 + * 2\n").unwrap();
        let broken = inspect_addon_dir(&addon);
        assert!(!broken.is_valid());
        let problem = broken.problem().expect("expected hard error");
        assert!(problem.contains("sub/helper.lua"), "{problem}");
        assert!(problem.contains("Lua syntax error"), "{problem}");
        assert_eq!(broken.info().and_then(|i| i.name.as_deref()), Some("Cool HUD"));
    }
}
