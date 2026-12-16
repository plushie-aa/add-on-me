//! ArcheAge Classic `api.lua` specification parser and bundled snapshot loader.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::OnceLock,
};

use full_moon::ast::{Expression, Field, FunctionBody, Parameter, Stmt, TableConstructor, Var};

use crate::{
    main_lua::{decode_string_token, ident_name, parse_lua_ast, unwrap_parens},
    read_bounded_no_symlink,
};

const BUNDLED_API_LUA: &str = include_str!("../assets/aac_api.lua");
pub const MAX_API_SPEC_BYTES: u64 = 4 * 1024 * 1024;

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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
