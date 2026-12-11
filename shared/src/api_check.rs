//! Optional, non-blocking validator that checks addon Lua files against an ArcheAge Classic
//! `api.lua` specification (bundled default or user-supplied updated file).

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt,
    path::Path,
    sync::OnceLock,
};

use full_moon::{
    ast::{
        Ast, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, Index, LastStmt, Parameter,
        Prefix, Stmt, Suffix, TableConstructor, Var,
    },
    tokenizer::{Symbol, TokenReference, TokenType},
};

use crate::{
    collect_addon_pack_files,
    main_lua::{
        decode_string_token, first_string_arg, ident_name, is_lua_rel_path, is_skipped_addon_subpath, parse_lua_ast,
        unwrap_parens, MAX_MAIN_LUA_BYTES,
    },
    read_bounded_no_symlink, PackSymlinkPolicy, PackWalkOptions,
};

const BUNDLED_API_LUA: &str = include_str!("../assets/aac_api.lua");
pub const MAX_API_SPEC_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_API_FINDINGS: usize = 25;
const MAX_WALK_DEPTH: usize = 96;

/// Built-in runtime events documented on `ADDON_API.On` that are not listed inside `UI_EVENTS`.
const BUILTIN_ON_EVENTS: &[&str] = &["UPDATE", "UI_RELOADED", "UPDATE_PING_INFO"];

/// Signature of one `ADDON_API` function or module method parsed from `api.lua`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiFnSig {
    pub uses_colon: bool,
    pub max_params: usize,
    pub variadic: bool,
}

/// Parsed ArcheAge Classic API surface from `api.lua`.
#[derive(Debug, Clone, Default)]
pub struct ApiSpec {
    /// `ADDON_API.<Module>.<Method>` / `ADDON_API.<Module>:<Method>` signatures.
    pub modules: HashMap<String, HashMap<String, ApiFnSig>>,
    /// Top-level `ADDON_API.<Fn>` / `ADDON_API:<Fn>` signatures.
    pub root_fns: HashMap<String, ApiFnSig>,
    /// Non-function top-level fields on `ADDON_API` (e.g. `baseDir`, `rootWindow`, `timers`) plus module names.
    pub root_fields: HashSet<String>,
    /// Known global tables with explicitly listed keys (e.g. `UIC`, `ALIGN`, `W_CTRL`, `ADDON`, `X2Util`).
    pub globals: HashMap<String, HashSet<String>>,
    /// Known nested global tables (e.g. `("SLOT_STYLE", "SLAVE_EQUIP") -> { "CANNON", ... }`).
    pub nested_globals: HashMap<(String, String), HashSet<String>>,
    /// Known event names accepted by `api.On("EVENT", ...)`.
    pub ui_events: HashSet<String>,
}

impl ApiSpec {
    /// Lazily parses and caches the bundled ArcheAge Classic `api.lua` snapshot.
    pub fn default_bundled() -> &'static Self {
        static BUNDLED: OnceLock<ApiSpec> = OnceLock::new();
        BUNDLED.get_or_init(|| ApiSpec::parse(BUNDLED_API_LUA).expect("bundled aac_api.lua must parse cleanly"))
    }

    /// Loads and parses a user-supplied `api.lua` file (rejecting symlinks and files over 4 MiB).
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let bytes = read_bounded_no_symlink(path, MAX_API_SPEC_BYTES, "AAC api.lua").map_err(|e| format!("{e:#}"))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "api.lua is not valid UTF-8".to_string())?;
        Self::parse(text)
    }

    /// Parses any ArcheAge Classic `api.lua` definition file using `full_moon`.
    pub fn parse(source: &str) -> Result<Self, String> {
        if source.len() as u64 > MAX_API_SPEC_BYTES {
            return Err(format!("api.lua exceeds {} MiB limit", MAX_API_SPEC_BYTES >> 20));
        }
        let ast = parse_lua_ast(source.as_bytes())?;
        let mut spec = ApiSpec::default();
        for ev in BUILTIN_ON_EVENTS {
            spec.ui_events.insert((*ev).to_string());
        }

        for stmt in ast.nodes().stmts() {
            match stmt {
                Stmt::Assignment(assign) => {
                    for (var, expr) in assign.variables().iter().zip(assign.expressions().iter()) {
                        let Var::Name(name_tok) = var else { continue };
                        let Some(global_name) = ident_name(name_tok) else {
                            continue;
                        };
                        let Expression::TableConstructor(table) = unwrap_parens(expr) else {
                            continue;
                        };
                        if global_name == "ADDON_API" {
                            collect_addon_api_table(table, &mut spec);
                        } else {
                            collect_global_table(global_name, table, &mut spec);
                        }
                    }
                }
                Stmt::FunctionDeclaration(fd) => {
                    let names: Vec<&str> = fd.name().names().iter().filter_map(ident_name).collect();
                    let method = fd.name().method_name().and_then(ident_name);
                    if names.first().copied() != Some("ADDON_API") {
                        continue;
                    }
                    let sig = extract_fn_sig(fd.body(), method.is_some());
                    match (names.as_slice(), method) {
                        (["ADDON_API"], Some(fn_name)) => {
                            spec.root_fns.insert(fn_name.to_string(), sig);
                            spec.root_fields.insert(fn_name.to_string());
                        }
                        (["ADDON_API", fn_name], None) => {
                            spec.root_fns.insert((*fn_name).to_string(), sig);
                            spec.root_fields.insert((*fn_name).to_string());
                        }
                        (["ADDON_API", module], Some(fn_name)) => {
                            spec.root_fields.insert((*module).to_string());
                            spec.modules
                                .entry((*module).to_string())
                                .or_default()
                                .insert(fn_name.to_string(), sig);
                        }
                        (["ADDON_API", module, fn_name], None) => {
                            spec.root_fields.insert((*module).to_string());
                            spec.modules
                                .entry((*module).to_string())
                                .or_default()
                                .insert((*fn_name).to_string(), sig);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        if spec.modules.is_empty() && spec.root_fns.is_empty() && spec.globals.is_empty() {
            return Err("no ADDON_API definitions or AAC globals found in api.lua".into());
        }
        Ok(spec)
    }

    pub fn module_count(&self) -> usize {
        self.modules.len()
    }

    pub fn method_count(&self) -> usize {
        self.root_fns.len() + self.modules.values().map(HashMap::len).sum::<usize>()
    }

    pub fn event_count(&self) -> usize {
        self.ui_events.len()
    }

    pub fn summary(&self) -> String {
        format!(
            "{} modules, {} methods, {} events",
            self.module_count(),
            self.method_count(),
            self.event_count()
        )
    }
}

fn collect_addon_api_table(table: &TableConstructor, spec: &mut ApiSpec) {
    for field in table.fields() {
        if let Field::NameKey { key, value, .. } = field {
            let Some(k) = ident_name(key) else { continue };
            spec.root_fields.insert(k.to_string());
            if let Expression::TableConstructor(sub) = unwrap_parens(value) {
                // Only treat capitalized keys (e.g. `Log`, `Unit`) or tables with subkeys as modules.
                let is_module =
                    k.chars().next().is_some_and(|c| c.is_ascii_uppercase()) || sub.fields().iter().next().is_some();
                if is_module {
                    spec.modules.entry(k.to_string()).or_default();
                }
            }
        }
    }
}

fn collect_global_table(global_name: &str, table: &TableConstructor, spec: &mut ApiSpec) {
    let mut keys = HashSet::new();
    for field in table.fields() {
        if let Field::NameKey { key, value, .. } = field {
            let Some(k) = ident_name(key) else { continue };
            keys.insert(k.to_string());
            if global_name == "UI_EVENTS" {
                if let Expression::String(tok) = unwrap_parens(value) {
                    if let Some(ev) = decode_string_token(tok) {
                        spec.ui_events.insert(ev);
                    }
                } else {
                    spec.ui_events.insert(k.to_string());
                }
            }
            if let Expression::TableConstructor(nested) = unwrap_parens(value) {
                let mut nested_keys = HashSet::new();
                for nf in nested.fields() {
                    if let Field::NameKey { key: nk, .. } = nf {
                        if let Some(nk_name) = ident_name(nk) {
                            nested_keys.insert(nk_name.to_string());
                        }
                    }
                }
                if !nested_keys.is_empty() {
                    spec.nested_globals
                        .insert((global_name.to_string(), k.to_string()), nested_keys);
                }
            }
        }
    }
    // Only register tables with concrete members so opaque stubs (`COMBAT_TEXT_COLOR = {}`) never false-positive.
    if !keys.is_empty() {
        spec.globals.insert(global_name.to_string(), keys);
    }
}

fn extract_fn_sig(body: &FunctionBody, uses_colon: bool) -> ApiFnSig {
    let mut max_params = 0usize;
    let mut variadic = false;
    for param in body.parameters() {
        match param {
            Parameter::Ellipsis(_) => variadic = true,
            Parameter::Name(_) => max_params += 1,
            _ => {}
        }
    }
    ApiFnSig {
        uses_colon,
        max_params,
        variadic,
    }
}

/// Confidence level of an `api.lua` advisory finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApiSeverity {
    /// Higher-confidence signature mismatch against a function explicitly defined in `api.lua`
    /// (e.g. wrong `:` vs `.` call style or more arguments than declared).
    Warning,
    /// Calm informational note: symbol/event is not listed in `api.lua` (may still be a valid
    /// call from another AAC API file or newer game update).
    Hint,
}

/// One advisory finding emitted by the optional AAC `api.lua` checker.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApiFinding {
    pub file: String,
    pub line: usize,
    pub severity: ApiSeverity,
    pub message: String,
}

impl Ord for ApiFinding {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.severity
            .cmp(&other.severity)
            .then_with(|| self.file.cmp(&other.file))
            .then_with(|| self.line.cmp(&other.line))
            .then_with(|| self.message.cmp(&other.message))
    }
}

impl PartialOrd for ApiFinding {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ApiFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = match self.severity {
            ApiSeverity::Warning => "api check",
            ApiSeverity::Hint => "api note",
        };
        if self.file.is_empty() {
            write!(f, "[{tag}] {}", self.message)
        } else if self.line > 0 {
            write!(f, "[{tag}] {}:{}: {}", self.file, self.line, self.message)
        } else {
            write!(f, "[{tag}] {}: {}", self.file, self.message)
        }
    }
}

/// Checks one or more `(relative_path, lua_bytes)` files against `spec`.
/// Strictly non-blocking: files with syntax errors are skipped (already reported by `main_lua`).
pub fn check_lua_scripts(scripts: &[(&str, &[u8])], spec: &ApiSpec) -> Vec<ApiFinding> {
    let parsed: Vec<(&str, Ast)> = scripts
        .iter()
        .filter_map(|(rel, bytes)| parse_lua_ast(bytes).ok().map(|ast| (*rel, ast)))
        .collect();
    if parsed.is_empty() {
        return Vec::new();
    }

    // Pass 1: collect custom events emitted via `api:Emit("NAME", ...)` so `api.On("NAME", ...)` stays quiet.
    let mut emitted_events: HashSet<String> = HashSet::new();
    for (_, ast) in &parsed {
        let mut collector = EmitCollector {
            scopes: vec![HashMap::new()],
            emitted: &mut emitted_events,
        };
        collector.visit_block(ast.nodes(), 0);
    }

    // Pass 2: validate calls and global/API accesses against `spec`.
    // Deduplicate unlisted-symbol notes across the whole addon so valid calls from other AAC API
    // files are mentioned at most once instead of repeating on every line.
    let mut dedup: BTreeSet<ApiFinding> = BTreeSet::new();
    let mut seen_unlisted: HashSet<String> = HashSet::new();
    for (rel, ast) in &parsed {
        let mut checker = ApiChecker {
            file: rel,
            spec,
            emitted_events: &emitted_events,
            scopes: vec![HashMap::new()],
            findings: &mut dedup,
            seen_unlisted: &mut seen_unlisted,
        };
        checker.visit_block(ast.nodes(), 0);
    }

    let total = dedup.len();
    let mut out: Vec<ApiFinding> = dedup.into_iter().take(MAX_API_FINDINGS).collect();
    if total > MAX_API_FINDINGS {
        out.push(ApiFinding {
            file: String::new(),
            line: 0,
            severity: ApiSeverity::Hint,
            message: format!("… and {} more advisory api.lua note(s)", total - MAX_API_FINDINGS),
        });
    }
    out
}

/// Checks all non-skipped `.lua` files under `addon_dir` against `spec`.
pub fn check_addon_dir(addon_dir: &Path, spec: &ApiSpec) -> Vec<ApiFinding> {
    let Ok(walk) = collect_addon_pack_files(
        addon_dir,
        &PackWalkOptions {
            max_files: 4096,
            max_depth: 32,
            max_unpacked_bytes: Some(256 * 1024 * 1024),
            symlinks: PackSymlinkPolicy::Skip,
            reject_special_files: false,
        },
    ) else {
        return Vec::new();
    };
    let mut loaded: Vec<(String, Vec<u8>)> = Vec::new();
    for (rel, abs) in walk.files {
        if !is_lua_rel_path(&rel) || is_skipped_addon_subpath(&rel) {
            continue;
        }
        if let Ok(bytes) = read_bounded_no_symlink(&abs, MAX_MAIN_LUA_BYTES as u64, &rel) {
            loaded.push((rel, bytes));
        }
    }
    let refs: Vec<(&str, &[u8])> = loaded.iter().map(|(r, b)| (r.as_str(), b.as_slice())).collect();
    check_lua_scripts(&refs, spec)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Binding {
    ApiRoot,
    ApiModule(String),
    Shadowed,
}

fn lookup_binding<'a>(scopes: &'a [HashMap<String, Binding>], name: &str) -> Option<&'a Binding> {
    for scope in scopes.iter().rev() {
        if let Some(b) = scope.get(name) {
            return Some(b);
        }
    }
    if name == "ADDON_API" {
        return Some(&Binding::ApiRoot);
    }
    None
}

fn infer_binding(scopes: &[HashMap<String, Binding>], expr: &Expression) -> Binding {
    match unwrap_parens(expr) {
        Expression::FunctionCall(call) => {
            if is_require_api_call(call) {
                Binding::ApiRoot
            } else {
                Binding::Shadowed
            }
        }
        Expression::Var(Var::Name(tok)) => ident_name(tok)
            .and_then(|n| lookup_binding(scopes, n))
            .cloned()
            .unwrap_or(Binding::Shadowed),
        Expression::Var(Var::Expression(var_expr)) => {
            if let Prefix::Name(tok) = var_expr.prefix() {
                if let Some(root) = ident_name(tok) {
                    if matches!(lookup_binding(scopes, root), Some(Binding::ApiRoot)) {
                        let suffixes: Vec<&Suffix> = var_expr.suffixes().collect();
                        if let [Suffix::Index(Index::Dot { name, .. })] = suffixes.as_slice() {
                            if let Some(mod_name) = ident_name(name) {
                                return Binding::ApiModule(mod_name.to_string());
                            }
                        }
                    }
                }
            }
            Binding::Shadowed
        }
        _ => Binding::Shadowed,
    }
}

fn is_require_api_call(call: &FunctionCall) -> bool {
    let Prefix::Name(tok) = call.prefix() else {
        return false;
    };
    if ident_name(tok) != Some("require") {
        return false;
    }
    let mut suffixes = call.suffixes();
    let (Some(Suffix::Call(Call::AnonymousCall(args))), None) = (suffixes.next(), suffixes.next()) else {
        return false;
    };
    first_string_arg(args).is_some_and(|s| s == "api")
}

fn token_line(tok: &TokenReference) -> usize {
    tok.start_position().line()
}

fn count_call_args(args: &FunctionArgs) -> (usize, bool) {
    match args {
        FunctionArgs::Parentheses { arguments, .. } => {
            let count = arguments.len();
            let last_may_expand = arguments.iter().last().is_some_and(|expr| match unwrap_parens(expr) {
                Expression::FunctionCall(_) => true,
                Expression::Symbol(tok) => matches!(
                    tok.token_type(),
                    TokenType::Symbol {
                        symbol: Symbol::Ellipsis
                    }
                ),
                _ => false,
            });
            (count, last_may_expand)
        }
        FunctionArgs::String(_) | FunctionArgs::TableConstructor(_) => (1, false),
        _ => (0, true),
    }
}

struct EmitCollector<'a> {
    scopes: Vec<HashMap<String, Binding>>,
    emitted: &'a mut HashSet<String>,
}

impl EmitCollector<'_> {
    fn bind(&mut self, name: String, binding: Binding) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, binding);
        }
    }

    fn visit_block(&mut self, block: &Block, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        self.scopes.push(HashMap::new());
        for stmt in block.stmts() {
            match stmt {
                Stmt::LocalAssignment(la) => {
                    for expr in la.expressions() {
                        self.visit_expr(expr, depth + 1);
                    }
                    let names: Vec<Option<&str>> = la.names().iter().map(ident_name).collect();
                    let exprs: Vec<&Expression> = la.expressions().iter().collect();
                    for (idx, name) in names.into_iter().enumerate() {
                        if let Some(n) = name {
                            let b = exprs
                                .get(idx)
                                .map_or(Binding::Shadowed, |e| infer_binding(&self.scopes, e));
                            self.bind(n.to_string(), b);
                        }
                    }
                }
                Stmt::Assignment(assign) => {
                    for expr in assign.expressions() {
                        self.visit_expr(expr, depth + 1);
                    }
                    for (var, expr) in assign.variables().iter().zip(assign.expressions().iter()) {
                        if let Var::Name(tok) = var {
                            if let Some(n) = ident_name(tok) {
                                let b = infer_binding(&self.scopes, expr);
                                if b != Binding::Shadowed {
                                    self.bind(n.to_string(), b);
                                }
                            }
                        }
                    }
                }
                Stmt::FunctionCall(call) => self.visit_call(call, depth + 1),
                Stmt::FunctionDeclaration(fd) => self.visit_fn_body(fd.body(), depth + 1),
                Stmt::LocalFunction(lf) => {
                    if let Some(n) = ident_name(lf.name()) {
                        self.bind(n.to_string(), Binding::Shadowed);
                    }
                    self.visit_fn_body(lf.body(), depth + 1);
                }
                Stmt::Do(d) => self.visit_block(d.block(), depth + 1),
                Stmt::If(i) => {
                    self.visit_expr(i.condition(), depth + 1);
                    self.visit_block(i.block(), depth + 1);
                    if let Some(eifs) = i.else_if() {
                        for b in eifs {
                            self.visit_expr(b.condition(), depth + 1);
                            self.visit_block(b.block(), depth + 1);
                        }
                    }
                    if let Some(eb) = i.else_block() {
                        self.visit_block(eb, depth + 1);
                    }
                }
                Stmt::While(w) => {
                    self.visit_expr(w.condition(), depth + 1);
                    self.visit_block(w.block(), depth + 1);
                }
                Stmt::Repeat(r) => {
                    self.visit_block(r.block(), depth + 1);
                    self.visit_expr(r.until(), depth + 1);
                }
                Stmt::NumericFor(nf) => {
                    self.visit_block(nf.block(), depth + 1);
                }
                Stmt::GenericFor(gf) => {
                    for e in gf.expressions() {
                        self.visit_expr(e, depth + 1);
                    }
                    self.visit_block(gf.block(), depth + 1);
                }
                _ => {}
            }
        }
        if let Some(LastStmt::Return(ret)) = block.last_stmt() {
            for e in ret.returns() {
                self.visit_expr(e, depth + 1);
            }
        }
        self.scopes.pop();
    }

    fn visit_fn_body(&mut self, body: &FunctionBody, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        self.scopes.push(HashMap::new());
        for p in body.parameters() {
            if let Parameter::Name(tok) = p {
                if let Some(n) = ident_name(tok) {
                    self.bind(n.to_string(), Binding::Shadowed);
                }
            }
        }
        self.visit_block(body.block(), depth + 1);
        self.scopes.pop();
    }

    fn visit_expr(&mut self, expr: &Expression, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        match expr {
            Expression::FunctionCall(call) => self.visit_call(call, depth + 1),
            Expression::Function(f) => self.visit_fn_body(f.body(), depth + 1),
            Expression::TableConstructor(t) => {
                for field in t.fields() {
                    match field {
                        Field::ExpressionKey { key, value, .. } => {
                            self.visit_expr(key, depth + 1);
                            self.visit_expr(value, depth + 1);
                        }
                        Field::NameKey { value, .. } => self.visit_expr(value, depth + 1),
                        Field::NoKey(value) => self.visit_expr(value, depth + 1),
                        _ => {}
                    }
                }
            }
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.visit_expr(lhs, depth + 1);
                self.visit_expr(rhs, depth + 1);
            }
            Expression::UnaryOperator { expression, .. } | Expression::Parentheses { expression, .. } => {
                self.visit_expr(expression, depth + 1);
            }
            _ => {}
        }
    }

    fn visit_call(&mut self, call: &FunctionCall, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        if let Prefix::Name(tok) = call.prefix() {
            if let Some(root) = ident_name(tok) {
                if matches!(lookup_binding(&self.scopes, root), Some(Binding::ApiRoot)) {
                    let suffixes: Vec<&Suffix> = call.suffixes().collect();
                    match suffixes.as_slice() {
                        [Suffix::Call(Call::MethodCall(mc)), ..] if ident_name(mc.name()) == Some("Emit") => {
                            if let Some(ev) = first_string_arg(mc.args()) {
                                self.emitted.insert(ev);
                            }
                        }
                        [Suffix::Index(Index::Dot { name, .. }), Suffix::Call(Call::AnonymousCall(args)), ..]
                            if ident_name(name) == Some("Emit") =>
                        {
                            if let Some(ev) = first_string_arg(args) {
                                self.emitted.insert(ev);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Prefix::Expression(e) = call.prefix() {
            self.visit_expr(e, depth + 1);
        }
        for s in call.suffixes() {
            match s {
                Suffix::Call(Call::AnonymousCall(args)) => self.visit_args(args, depth + 1),
                Suffix::Call(Call::MethodCall(mc)) => self.visit_args(mc.args(), depth + 1),
                Suffix::Index(Index::Brackets { expression, .. }) => self.visit_expr(expression, depth + 1),
                _ => {}
            }
        }
    }

    fn visit_args(&mut self, args: &FunctionArgs, depth: usize) {
        match args {
            FunctionArgs::Parentheses { arguments, .. } => {
                for a in arguments {
                    self.visit_expr(a, depth + 1);
                }
            }
            FunctionArgs::TableConstructor(t) => {
                for field in t.fields() {
                    match field {
                        Field::ExpressionKey { key, value, .. } => {
                            self.visit_expr(key, depth + 1);
                            self.visit_expr(value, depth + 1);
                        }
                        Field::NameKey { value, .. } => self.visit_expr(value, depth + 1),
                        Field::NoKey(value) => self.visit_expr(value, depth + 1),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

struct ApiChecker<'a> {
    file: &'a str,
    spec: &'a ApiSpec,
    emitted_events: &'a HashSet<String>,
    scopes: Vec<HashMap<String, Binding>>,
    findings: &'a mut BTreeSet<ApiFinding>,
    seen_unlisted: &'a mut HashSet<String>,
}

impl ApiChecker<'_> {
    fn bind(&mut self, name: String, binding: Binding) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, binding);
        }
    }

    fn emit(&mut self, line: usize, severity: ApiSeverity, message: String) {
        self.findings.insert(ApiFinding {
            file: self.file.to_string(),
            line,
            severity,
            message,
        });
    }

    fn emit_unlisted(&mut self, line: usize, dedup_key: String, message: String) {
        if self.seen_unlisted.insert(dedup_key) {
            self.emit(line, ApiSeverity::Hint, message);
        }
    }

    fn check_sig(
        &mut self,
        line: usize,
        display_name: &str,
        called_with_colon: bool,
        args: &FunctionArgs,
        sig: &ApiFnSig,
    ) {
        if sig.uses_colon != called_with_colon {
            let expected = if sig.uses_colon {
                display_name.replacen('.', ":", 1)
            } else {
                display_name.replacen(':', ".", 1)
            };
            let op = if sig.uses_colon { ":" } else { "." };
            self.emit(
                line,
                ApiSeverity::Warning,
                format!("`{display_name}` is defined with '{op}' in api.lua (try `{expected}(...)`)"),
            );
            // Skip arg-count check when colon/dot is inverted (arg positions are shifted by `self`).
            return;
        }
        if !sig.variadic {
            let (argc, last_expands) = count_call_args(args);
            if !last_expands && argc > sig.max_params {
                let plural = if sig.max_params == 1 { "argument" } else { "arguments" };
                self.emit(
                    line,
                    ApiSeverity::Warning,
                    format!(
                        "`{display_name}` takes at most {} {plural} in api.lua, got {argc}",
                        sig.max_params
                    ),
                );
            }
        }
    }

    fn check_on_event(&mut self, line: usize, args: &FunctionArgs) {
        let Some(event) = first_string_arg(args) else {
            return;
        };
        if self.spec.ui_events.contains(&event) || self.emitted_events.contains(&event) {
            return;
        }
        let hint = match closest_match(&event, self.spec.ui_events.iter().map(String::as_str)) {
            Some(best) => {
                format!("event `{event}` is not listed in api.lua (similar to `{best}`; ignore if valid in-game)")
            }
            None => format!("event `{event}` is not listed in api.lua (may be a custom or undocumented AAC event)"),
        };
        self.emit_unlisted(line, format!("event:{event}"), hint);
    }

    fn check_api_module_call(
        &mut self,
        line: usize,
        module: &str,
        method: &str,
        called_with_colon: bool,
        args: &FunctionArgs,
    ) {
        let Some(methods) = self.spec.modules.get(module) else {
            let hint = match closest_match(module, self.spec.modules.keys().map(String::as_str)) {
                Some(best) => format!(
                    "`api.{module}` is not listed in api.lua (similar to `api.{best}`; ignore if valid in-game)"
                ),
                None => format!("`api.{module}` is not listed in api.lua (may be a newer or undocumented AAC API)"),
            };
            self.emit_unlisted(line, format!("api.root:{module}"), hint);
            return;
        };
        if let Some(sig) = methods.get(method) {
            let sep = if called_with_colon { ":" } else { "." };
            let label = format!("api.{module}{sep}{method}");
            // Note: `check_sig` replaces the first `.` or `:` — format cleanly for nested `api.Mod:Fn`.
            if sig.uses_colon != called_with_colon {
                let exp_sep = if sig.uses_colon { ":" } else { "." };
                self.emit(
                    line,
                    ApiSeverity::Warning,
                    format!(
                        "`{label}` is defined with '{exp_sep}' in api.lua (try `api.{module}{exp_sep}{method}(...)`)"
                    ),
                );
                return;
            }
            if !sig.variadic {
                let (argc, last_expands) = count_call_args(args);
                if !last_expands && argc > sig.max_params {
                    let plural = if sig.max_params == 1 { "argument" } else { "arguments" };
                    self.emit(
                        line,
                        ApiSeverity::Warning,
                        format!(
                            "`{label}` takes at most {} {plural} in api.lua, got {argc}",
                            sig.max_params
                        ),
                    );
                }
            }
        } else if !methods.is_empty() {
            let sep = if called_with_colon { ":" } else { "." };
            let hint = match closest_match(method, methods.keys().map(String::as_str)) {
                Some(best) => format!(
                    "`api.{module}{sep}{method}` is not listed in api.lua (similar to `{best}`; ignore if valid in-game)"
                ),
                None => format!(
                    "`api.{module}{sep}{method}` is not listed in api.lua (may be a newer or undocumented AAC API)"
                ),
            };
            self.emit_unlisted(line, format!("api.mod:{module}.{method}"), hint);
        }
    }

    fn check_global_access(&mut self, line: usize, global: &str, suffixes: &[&Suffix]) {
        // Respect local shadowing (`local UIC = ...`).
        if lookup_binding(&self.scopes, global).is_some() {
            return;
        }
        let Some(keys) = self.spec.globals.get(global) else {
            return;
        };
        let Some(first_key) = dot_key(suffixes.first().copied()) else {
            return;
        };
        if !keys.contains(first_key) {
            let hint = match closest_match(first_key, keys.iter().map(String::as_str)) {
                Some(best) => format!(
                    "`{global}.{first_key}` is not listed in api.lua (similar to `{global}.{best}`; ignore if valid in-game)"
                ),
                None => format!(
                    "`{global}.{first_key}` is not listed in api.lua (may be a newer or undocumented AAC global)"
                ),
            };
            self.emit_unlisted(line, format!("global:{global}.{first_key}"), hint);
            return;
        }
        if let Some(second_key) = dot_key(suffixes.get(1).copied()) {
            if let Some(nested_keys) = self
                .spec
                .nested_globals
                .get(&(global.to_string(), first_key.to_string()))
            {
                if !nested_keys.contains(second_key) {
                    let hint = match closest_match(second_key, nested_keys.iter().map(String::as_str)) {
                        Some(best) => format!(
                            "`{global}.{first_key}.{second_key}` is not listed in api.lua (similar to `{best}`; ignore if valid in-game)"
                        ),
                        None => format!(
                            "`{global}.{first_key}.{second_key}` is not listed in api.lua (may be a newer or undocumented AAC global)"
                        ),
                    };
                    self.emit_unlisted(line, format!("global:{global}.{first_key}.{second_key}"), hint);
                }
            }
        }
    }

    fn visit_block(&mut self, block: &Block, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        self.scopes.push(HashMap::new());
        for stmt in block.stmts() {
            match stmt {
                Stmt::LocalAssignment(la) => {
                    for expr in la.expressions() {
                        self.visit_expr(expr, depth + 1);
                    }
                    let names: Vec<Option<&str>> = la.names().iter().map(ident_name).collect();
                    let exprs: Vec<&Expression> = la.expressions().iter().collect();
                    for (idx, name) in names.into_iter().enumerate() {
                        if let Some(n) = name {
                            let b = exprs
                                .get(idx)
                                .map_or(Binding::Shadowed, |e| infer_binding(&self.scopes, e));
                            self.bind(n.to_string(), b);
                        }
                    }
                }
                Stmt::Assignment(assign) => {
                    for var in assign.variables() {
                        self.visit_var(var, depth + 1);
                    }
                    for expr in assign.expressions() {
                        self.visit_expr(expr, depth + 1);
                    }
                    for (var, expr) in assign.variables().iter().zip(assign.expressions().iter()) {
                        if let Var::Name(tok) = var {
                            if let Some(n) = ident_name(tok) {
                                let b = infer_binding(&self.scopes, expr);
                                if b != Binding::Shadowed {
                                    self.bind(n.to_string(), b);
                                }
                            }
                        }
                    }
                }
                Stmt::FunctionCall(call) => self.visit_call(call, depth + 1),
                Stmt::FunctionDeclaration(fd) => self.visit_fn_body(fd.body(), depth + 1),
                Stmt::LocalFunction(lf) => {
                    if let Some(n) = ident_name(lf.name()) {
                        self.bind(n.to_string(), Binding::Shadowed);
                    }
                    self.visit_fn_body(lf.body(), depth + 1);
                }
                Stmt::Do(d) => self.visit_block(d.block(), depth + 1),
                Stmt::If(i) => {
                    self.visit_expr(i.condition(), depth + 1);
                    self.visit_block(i.block(), depth + 1);
                    if let Some(eifs) = i.else_if() {
                        for b in eifs {
                            self.visit_expr(b.condition(), depth + 1);
                            self.visit_block(b.block(), depth + 1);
                        }
                    }
                    if let Some(eb) = i.else_block() {
                        self.visit_block(eb, depth + 1);
                    }
                }
                Stmt::While(w) => {
                    self.visit_expr(w.condition(), depth + 1);
                    self.visit_block(w.block(), depth + 1);
                }
                Stmt::Repeat(r) => {
                    self.visit_block(r.block(), depth + 1);
                    self.visit_expr(r.until(), depth + 1);
                }
                Stmt::NumericFor(nf) => {
                    self.visit_expr(nf.start(), depth + 1);
                    self.visit_expr(nf.end(), depth + 1);
                    if let Some(step) = nf.step() {
                        self.visit_expr(step, depth + 1);
                    }
                    self.scopes.push(HashMap::new());
                    if let Some(n) = ident_name(nf.index_variable()) {
                        self.bind(n.to_string(), Binding::Shadowed);
                    }
                    self.visit_block(nf.block(), depth + 1);
                    self.scopes.pop();
                }
                Stmt::GenericFor(gf) => {
                    for e in gf.expressions() {
                        self.visit_expr(e, depth + 1);
                    }
                    self.scopes.push(HashMap::new());
                    for tok in gf.names() {
                        if let Some(n) = ident_name(tok) {
                            self.bind(n.to_string(), Binding::Shadowed);
                        }
                    }
                    self.visit_block(gf.block(), depth + 1);
                    self.scopes.pop();
                }
                _ => {}
            }
        }
        if let Some(LastStmt::Return(ret)) = block.last_stmt() {
            for e in ret.returns() {
                self.visit_expr(e, depth + 1);
            }
        }
        self.scopes.pop();
    }

    fn visit_fn_body(&mut self, body: &FunctionBody, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        self.scopes.push(HashMap::new());
        for p in body.parameters() {
            if let Parameter::Name(tok) = p {
                if let Some(n) = ident_name(tok) {
                    self.bind(n.to_string(), Binding::Shadowed);
                }
            }
        }
        self.visit_block(body.block(), depth + 1);
        self.scopes.pop();
    }

    fn visit_var(&mut self, var: &Var, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        let Var::Expression(ve) = var else { return };
        if let Prefix::Name(tok) = ve.prefix() {
            if let Some(root) = ident_name(tok) {
                let suffixes: Vec<&Suffix> = ve.suffixes().collect();
                let line = token_line(tok);
                match lookup_binding(&self.scopes, root).cloned() {
                    Some(Binding::ApiRoot) => {
                        if let Some(field) = dot_key(suffixes.first().copied()) {
                            if !self.spec.root_fields.contains(field) {
                                let hint = match closest_match(field, self.spec.root_fields.iter().map(String::as_str))
                                {
                                    Some(best) => format!(
                                        "`api.{field}` is not listed in api.lua (similar to `api.{best}`; ignore if valid in-game)"
                                    ),
                                    None => format!(
                                        "`api.{field}` is not listed in api.lua (may be a newer or undocumented AAC API)"
                                    ),
                                };
                                self.emit_unlisted(line, format!("api.root:{field}"), hint);
                            } else if let Some(member) = dot_key(suffixes.get(1).copied()) {
                                if let Some(methods) = self.spec.modules.get(field) {
                                    if !methods.is_empty() && !methods.contains_key(member) {
                                        let hint = match closest_match(member, methods.keys().map(String::as_str)) {
                                            Some(best) => format!(
                                                "`api.{field}.{member}` is not listed in api.lua (similar to `{best}`; ignore if valid in-game)"
                                            ),
                                            None => format!(
                                                "`api.{field}.{member}` is not listed in api.lua (may be a newer or undocumented AAC API)"
                                            ),
                                        };
                                        self.emit_unlisted(line, format!("api.mod:{field}.{member}"), hint);
                                    }
                                }
                            }
                        }
                    }
                    Some(Binding::ApiModule(module)) => {
                        if let Some(member) = dot_key(suffixes.first().copied()) {
                            if let Some(methods) = self.spec.modules.get(&module) {
                                if !methods.is_empty() && !methods.contains_key(member) {
                                    let hint = match closest_match(member, methods.keys().map(String::as_str)) {
                                        Some(best) => format!(
                                            "`api.{module}.{member}` is not listed in api.lua (similar to `{best}`; ignore if valid in-game)"
                                        ),
                                        None => format!(
                                            "`api.{module}.{member}` is not listed in api.lua (may be a newer or undocumented AAC API)"
                                        ),
                                    };
                                    self.emit_unlisted(line, format!("api.mod:{module}.{member}"), hint);
                                }
                            }
                        }
                    }
                    _ => self.check_global_access(line, root, &suffixes),
                }
            }
        } else if let Prefix::Expression(e) = ve.prefix() {
            self.visit_expr(e, depth + 1);
        }
        for s in ve.suffixes() {
            match s {
                Suffix::Index(Index::Brackets { expression, .. }) => self.visit_expr(expression, depth + 1),
                Suffix::Call(Call::AnonymousCall(args)) => self.visit_args(args, depth + 1),
                Suffix::Call(Call::MethodCall(mc)) => self.visit_args(mc.args(), depth + 1),
                _ => {}
            }
        }
    }

    fn visit_expr(&mut self, expr: &Expression, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        match expr {
            Expression::FunctionCall(call) => self.visit_call(call, depth + 1),
            Expression::Var(var) => self.visit_var(var, depth + 1),
            Expression::Function(f) => self.visit_fn_body(f.body(), depth + 1),
            Expression::TableConstructor(t) => {
                for field in t.fields() {
                    match field {
                        Field::ExpressionKey { key, value, .. } => {
                            self.visit_expr(key, depth + 1);
                            self.visit_expr(value, depth + 1);
                        }
                        Field::NameKey { value, .. } => self.visit_expr(value, depth + 1),
                        Field::NoKey(value) => self.visit_expr(value, depth + 1),
                        _ => {}
                    }
                }
            }
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.visit_expr(lhs, depth + 1);
                self.visit_expr(rhs, depth + 1);
            }
            Expression::UnaryOperator { expression, .. } | Expression::Parentheses { expression, .. } => {
                self.visit_expr(expression, depth + 1);
            }
            _ => {}
        }
    }

    fn visit_call(&mut self, call: &FunctionCall, depth: usize) {
        if depth >= MAX_WALK_DEPTH {
            return;
        }
        if let Prefix::Name(tok) = call.prefix() {
            if let Some(root) = ident_name(tok) {
                let suffixes: Vec<&Suffix> = call.suffixes().collect();
                let line = token_line(tok);
                match lookup_binding(&self.scopes, root).cloned() {
                    Some(Binding::ApiRoot) => match suffixes.as_slice() {
                        // `api.Module:Method(...)`
                        [Suffix::Index(Index::Dot { name: mod_tok, .. }), Suffix::Call(Call::MethodCall(mc)), ..] => {
                            if let (Some(module), Some(method)) = (ident_name(mod_tok), ident_name(mc.name())) {
                                self.check_api_module_call(line, module, method, true, mc.args());
                            }
                        }
                        // `api.Module.Method(...)`
                        [Suffix::Index(Index::Dot { name: mod_tok, .. }), Suffix::Index(Index::Dot { name: fn_tok, .. }), Suffix::Call(Call::AnonymousCall(args)), ..] => {
                            if let (Some(module), Some(method)) = (ident_name(mod_tok), ident_name(fn_tok)) {
                                self.check_api_module_call(line, module, method, false, args);
                            }
                        }
                        // `api:Method(...)`
                        [Suffix::Call(Call::MethodCall(mc)), ..] => {
                            if let Some(fn_name) = ident_name(mc.name()) {
                                if let Some(sig) = self.spec.root_fns.get(fn_name).cloned() {
                                    self.check_sig(line, &format!("api:{fn_name}"), true, mc.args(), &sig);
                                    if fn_name == "On" {
                                        self.check_on_event(line, mc.args());
                                    }
                                } else {
                                    let hint =
                                        match closest_match(fn_name, self.spec.root_fns.keys().map(String::as_str)) {
                                            Some(best) => format!(
                                                "`api:{fn_name}` is not listed in api.lua (similar to `{best}`; ignore if valid in-game)"
                                            ),
                                            None => format!(
                                                "`api:{fn_name}` is not listed in api.lua (may be a newer or undocumented AAC API)"
                                            ),
                                        };
                                    self.emit_unlisted(line, format!("api.root:{fn_name}"), hint);
                                }
                            }
                        }
                        // `api.Method(...)`
                        [Suffix::Index(Index::Dot { name: fn_tok, .. }), Suffix::Call(Call::AnonymousCall(args)), ..] => {
                            if let Some(fn_name) = ident_name(fn_tok) {
                                if let Some(sig) = self.spec.root_fns.get(fn_name).cloned() {
                                    self.check_sig(line, &format!("api.{fn_name}"), false, args, &sig);
                                    if fn_name == "On" {
                                        self.check_on_event(line, args);
                                    }
                                } else if !self.spec.root_fields.contains(fn_name) {
                                    let hint = match closest_match(
                                        fn_name,
                                        self.spec.root_fields.iter().map(String::as_str),
                                    ) {
                                        Some(best) => format!(
                                            "`api.{fn_name}` is not listed in api.lua (similar to `api.{best}`; ignore if valid in-game)"
                                        ),
                                        None => format!(
                                            "`api.{fn_name}` is not listed in api.lua (may be a newer or undocumented AAC API)"
                                        ),
                                    };
                                    self.emit_unlisted(line, format!("api.root:{fn_name}"), hint);
                                }
                            }
                        }
                        _ => {}
                    },
                    Some(Binding::ApiModule(module)) => match suffixes.as_slice() {
                        [Suffix::Call(Call::MethodCall(mc)), ..] => {
                            if let Some(method) = ident_name(mc.name()) {
                                self.check_api_module_call(line, &module, method, true, mc.args());
                            }
                        }
                        [Suffix::Index(Index::Dot { name: fn_tok, .. }), Suffix::Call(Call::AnonymousCall(args)), ..] => {
                            if let Some(method) = ident_name(fn_tok) {
                                self.check_api_module_call(line, &module, method, false, args);
                            }
                        }
                        _ => {}
                    },
                    _ => {
                        // Also check global table method calls (`ADDON:GetContent(...)`, `W_CTRL.CreateLabel(...)`, etc.)
                        match suffixes.as_slice() {
                            [Suffix::Call(Call::MethodCall(mc)), ..] => {
                                if let Some(method) = ident_name(mc.name()) {
                                    if lookup_binding(&self.scopes, root).is_none() {
                                        if let Some(keys) = self.spec.globals.get(root) {
                                            if !keys.contains(method) {
                                                let hint = match closest_match(method, keys.iter().map(String::as_str))
                                                {
                                                    Some(best) => format!(
                                                        "`{root}:{method}` is not listed in api.lua (similar to `{best}`; ignore if valid in-game)"
                                                    ),
                                                    None => format!(
                                                        "`{root}:{method}` is not listed in api.lua (may be a newer or undocumented AAC global)"
                                                    ),
                                                };
                                                self.emit_unlisted(line, format!("global:{root}.{method}"), hint);
                                            }
                                        }
                                    }
                                }
                            }
                            _ => self.check_global_access(line, root, &suffixes),
                        }
                    }
                }
            }
        } else if let Prefix::Expression(e) = call.prefix() {
            self.visit_expr(e, depth + 1);
        }
        for s in call.suffixes() {
            match s {
                Suffix::Call(Call::AnonymousCall(args)) => self.visit_args(args, depth + 1),
                Suffix::Call(Call::MethodCall(mc)) => self.visit_args(mc.args(), depth + 1),
                Suffix::Index(Index::Brackets { expression, .. }) => self.visit_expr(expression, depth + 1),
                _ => {}
            }
        }
    }

    fn visit_args(&mut self, args: &FunctionArgs, depth: usize) {
        match args {
            FunctionArgs::Parentheses { arguments, .. } => {
                for a in arguments {
                    self.visit_expr(a, depth + 1);
                }
            }
            FunctionArgs::TableConstructor(t) => {
                for field in t.fields() {
                    match field {
                        Field::ExpressionKey { key, value, .. } => {
                            self.visit_expr(key, depth + 1);
                            self.visit_expr(value, depth + 1);
                        }
                        Field::NameKey { value, .. } => self.visit_expr(value, depth + 1),
                        Field::NoKey(value) => self.visit_expr(value, depth + 1),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn dot_key(suffix: Option<&Suffix>) -> Option<&str> {
    match suffix? {
        Suffix::Index(Index::Dot { name, .. }) => ident_name(name),
        _ => None,
    }
}

/// Finds the closest identifier in `candidates` (exact case-insensitive match or Levenshtein distance <= 2).
fn closest_match<'a>(needle: &str, candidates: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let needle_lower = needle.to_ascii_lowercase();
    let max_dist = if needle.len() <= 4 { 1 } else { 2 };
    let mut best: Option<(usize, &'a str)> = None;
    for cand in candidates {
        let cand_lower = cand.to_ascii_lowercase();
        if cand_lower == needle_lower {
            return Some(cand);
        }
        if cand_lower.len().abs_diff(needle_lower.len()) > max_dist {
            continue;
        }
        let d = levenshtein(&needle_lower, &cand_lower);
        if d <= max_dist && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, cand));
        }
    }
    best.map(|(_, c)| c)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, &ac) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_api_lua_parses_all_modules_methods_and_globals() {
        let spec = ApiSpec::default_bundled();
        assert_eq!(spec.module_count(), 27);
        assert_eq!(spec.method_count(), 168);
        assert!(spec.event_count() >= 225);
        assert!(spec.modules["Log"]["Info"].uses_colon);
        assert_eq!(spec.modules["Log"]["Info"].max_params, 1);
        assert!(spec.modules["Log"]["WriteEventParameters"].variadic);
        assert!(!spec.root_fns["GetSettings"].uses_colon);
        assert!(!spec.root_fns["GetMemoryUsage"].uses_colon);
        assert!(spec.root_fns["DoIn"].uses_colon);
        assert!(spec.root_fields.contains("serialize"));
        assert!(spec.root_fields.contains("profiler"));
        assert!(spec.modules.contains_key("Craft"));
        assert!(spec.modules.contains_key("House"));
        assert_eq!(spec.modules["Nametag"].len(), 10);
        assert_eq!(spec.modules["Voice"].len(), 2);
        assert_eq!(spec.modules["Team"]["MakeTeamOwner"].max_params, 1);
        assert_eq!(spec.modules["Unit"]["SetOverHeadMarker"].max_params, 2);
        assert_eq!(spec.modules["Quest"]["GetQuestJournalObjectiveText"].max_params, 2);
        assert_eq!(spec.modules["Quest"]["GetQuestDirInfo"].max_params, 1);
        assert_eq!(spec.modules["Equipment"]["GetEquippedAttunement"].max_params, 1);
        assert!(spec.globals["UIC"].contains("BAG"));
        assert!(spec.globals["ADDON"].contains("ToggleContent"));
        assert!(spec.globals["X2Hotkey"].contains("ExcuteActionHandler"));
        assert!(spec.globals["TEXTURE_PATH"].contains("QUEST_NOTIFIER"));
        assert!(spec.globals["FONT_COLOR"].contains("WHITE"));
        assert!(spec.globals["BUTTON_BASIC"].contains("DEFAULT"));
        assert!(spec.globals["COMBAT_TEXT_COLOR"].contains("HEAL"));
        assert!(spec.nested_globals[&("SLOT_STYLE".into(), "SLAVE_EQUIP".into())].contains("CANNON"));
        assert!(spec.ui_events.contains("UPDATE"));
        assert!(spec.ui_events.contains("CHAT_MESSAGE"));
        assert!(spec.ui_events.contains("COMBAT_MSG"));
        assert!(spec.ui_events.contains("SPELL_AURA_APPLIED"));
        assert!(spec.ui_events.contains("FACTION_RELATION_ACCEPTED"));
        assert!(spec.ui_events.contains("SECOND_PASSWORD_CHECK_COMPLETED"));
    }

    #[test]
    fn detects_colon_dot_mismatch_excess_args_typos_and_respects_shadowing() {
        let spec = ApiSpec::default_bundled();
        let src = br#"
local api = require("api")
local Log = api.Log
local addon = { name = "Demo", version = "1.0.0" }

function addon.OnLoad()
    -- Valid calls
    api.Log:Info("ok")
    api.Log:WriteEventParameters("CHAT_MESSAGE", 1, 2, 3)
    api.GetSettings("demo")
    api.On("UPDATE", function(dt) end)
    api:Emit("MY_CUSTOM_EVENT", 42)
    api.On("MY_CUSTOM_EVENT", function(v) end)
    local b = UIC.BAG
    local c = SLOT_STYLE.SLAVE_EQUIP.CANNON

    -- High-confidence bugs
    api.Log.Info("forgot colon")
    api:GetSettings("wrong colon")
    Log:Info("a", "b", "c")

    -- Advisory typos
    api.Log:Error("typo")
    api.On("CHAT_MESAGE", function() end)
    local bad_uic = UIC.BAGS
    local bad_equip = SLOT_STYLE.SLAVE_EQUIP.CANON

    -- Local shadowing must not false-positive
    local UIC = { CUSTOM = 1 }
    local ok = UIC.CUSTOM
end

return addon
"#;
        let findings = check_lua_scripts(&[("main.lua", src)], spec);
        let texts: Vec<String> = findings.iter().map(ToString::to_string).collect();
        assert!(
            texts.iter().any(|t| t.contains("api.Log.Info") && t.contains("':'")),
            "expected colon mismatch warning: {texts:?}"
        );
        assert!(
            texts.iter().any(|t| t.contains("api:GetSettings") && t.contains("'.'")),
            "expected dot mismatch warning: {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("api.Log:Info") && t.contains("at most 1 argument in api.lua, got 3")),
            "expected excess args warning: {texts:?}"
        );
        assert!(
            texts.iter().any(|t| t.contains("api.Log:Error") && t.contains("Err")),
            "expected fuzzy method suggestion: {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("CHAT_MESAGE") && t.contains("CHAT_MESSAGE")),
            "expected fuzzy event suggestion: {texts:?}"
        );
        assert!(
            texts.iter().any(|t| t.contains("UIC.BAGS") && t.contains("UIC.BAG")),
            "expected fuzzy UIC suggestion: {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("SLAVE_EQUIP.CANON") && t.contains("CANNON")),
            "expected fuzzy nested global suggestion: {texts:?}"
        );
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("MY_CUSTOM_EVENT") || t.contains("CUSTOM") || t.contains("UPDATE")),
            "unexpected false positive in {texts:?}"
        );
    }

    #[test]
    fn deduplicates_unlisted_symbols_and_orders_signature_checks_first() {
        let spec = ApiSpec::default_bundled();
        let file_a = br#"
local api = require("api")
api.UndocumentedMod:CallOne()
api.UndocumentedMod:CallTwo()
api.On("CUSTOM_AAC_EVENT", function() end)
api.On("CUSTOM_AAC_EVENT", function() end)
return {}
"#;
        let file_b = br#"
local api = require("api")
api.UndocumentedMod:CallThree()
api.Log.Info("wrong dot")
return {}
"#;
        let findings = check_lua_scripts(&[("a.lua", file_a), ("b.lua", file_b)], spec);
        assert_eq!(
            findings.len(),
            3,
            "expected 1 sig check + 2 deduped notes: {findings:?}"
        );
        assert_eq!(
            findings[0].severity,
            ApiSeverity::Warning,
            "high-confidence signature checks should sort ahead of unlisted-API notes"
        );
        assert!(findings[0].to_string().starts_with("[api check]"));
        assert!(findings[1].to_string().starts_with("[api note]"));
        assert!(findings[2].to_string().starts_with("[api note]"));
        assert!(findings[1].to_string().contains("may be a"));
    }

    #[test]
    fn custom_updated_api_spec_clears_newer_method_hint() {
        let custom = ApiSpec::parse(
            r#"
ADDON_API = { NewModule = {} }
function ADDON_API.NewModule:DoThing(a, b) end
return ADDON_API
"#,
        )
        .unwrap();
        let src = br#"
local api = require("api")
api.NewModule:DoThing(1, 2)
return {}
"#;
        assert!(check_lua_scripts(&[("main.lua", src)], &custom).is_empty());
        assert!(!check_lua_scripts(&[("main.lua", src)], ApiSpec::default_bundled()).is_empty());
    }
}
