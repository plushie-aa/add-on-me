//! Transitive dependency resolution and ddons.txt load-order sorting.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use anyhow::{bail, Context, Result};

use crate::{
    addons_txt,
    api::{Api, RemoteAddon},
    settings::Source,
    RwLockExt,
};

use super::ops::apply_remote;
use super::rows::same_dir;
use super::Shared;
const MAX_DEPENDENCY_DEPTH: usize = 10;

/// Resolves missing transitive dependencies of `root` deepest-first, skipping `installed`.
pub fn resolve_missing_dependencies(
    root: &RemoteAddon,
    catalog: &[RemoteAddon],
    installed: &HashSet<String>,
) -> Result<Vec<RemoteAddon>> {
    struct Walker<'a> {
        by_name: HashMap<String, &'a RemoteAddon>,
        deps: HashMap<String, (RemoteAddon, usize)>,
        trail: HashSet<String>,
    }
    impl Walker<'_> {
        fn walk(&mut self, name: &str, depth: usize) -> Result<()> {
            if depth > MAX_DEPENDENCY_DEPTH {
                bail!("dependency chain is too deep (at {name})");
            }
            let Some(&entry) = self.by_name.get(&name.to_ascii_lowercase()) else {
                bail!("required dependency {name:?} was not found in the catalog");
            };
            let canonical_id = entry.info.id.clone();
            if self.trail.contains(&canonical_id) {
                bail!("circular dependency detected: {name}");
            }
            let replace = match self.deps.get(&canonical_id) {
                None => true,
                Some((_, d)) => depth > *d,
            };
            if replace {
                self.deps.insert(canonical_id.clone(), (entry.clone(), depth));
            }
            self.trail.insert(canonical_id.clone());
            for child in &entry.info.dependencies {
                self.walk(child, depth + 1)?;
            }
            self.trail.remove(&canonical_id);
            Ok(())
        }
    }
    let mut by_name: HashMap<String, &RemoteAddon> = HashMap::new();
    for a in catalog {
        by_name.insert(a.info.id.to_ascii_lowercase(), a);
        if !a.info.path.is_empty() {
            by_name.entry(a.info.path.to_ascii_lowercase()).or_insert(a);
        }
    }
    let installed_lower: HashSet<String> = installed.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut walker = Walker {
        by_name,
        deps: HashMap::new(),
        trail: HashSet::from([root.info.id.clone()]),
    };
    for dep in &root.info.dependencies {
        walker.walk(dep, 0)?;
    }
    let mut ordered: Vec<(RemoteAddon, usize)> = walker
        .deps
        .into_values()
        .filter(|(a, _)| {
            !installed_lower.contains(&a.info.id.to_ascii_lowercase())
                && !installed_lower.contains(&a.info.path.to_ascii_lowercase())
        })
        .collect();
    ordered.sort_by(|(a, da), (b, db)| db.cmp(da).then_with(|| a.info.id.cmp(&b.info.id)));
    Ok(ordered.into_iter().map(|(a, _)| a).collect())
}

async fn installed_names_in(shared: &Shared, dest: &Path) -> HashSet<String> {
    let mut set: HashSet<String> = shared
        .read_or_recover()
        .settings
        .addons
        .iter()
        .filter(|m| same_dir(&m.install_dir, dest))
        .flat_map(|m| [m.id.to_ascii_lowercase(), m.path.to_ascii_lowercase()])
        .filter(|s| !s.is_empty())
        .collect();
    let d = dest.to_path_buf();
    if let Ok(Ok(lines)) = tokio::task::spawn_blocking(move || addons_txt::list(&d)).await {
        set.extend(lines.into_iter().map(|s| s.to_ascii_lowercase()));
    }
    set
}

/// Best-effort topological sort of `dest/addons.txt` (logs errors without failing installs).
pub(crate) async fn sort_addons_txt_for(shared: &Shared, dest: &Path) {
    let deps_by_name: HashMap<String, Vec<String>> = {
        let app = shared.read_or_recover();
        let in_dir: Vec<_> = app
            .settings
            .addons
            .iter()
            .filter(|m| same_dir(&m.install_dir, dest) && !m.path.is_empty())
            .collect();
        // Resolve dependency IDs/names case-insensitively to their installed folder names.
        let mut id_to_path: HashMap<String, String> = HashMap::new();
        for m in &in_dir {
            id_to_path.insert(m.id.to_ascii_lowercase(), m.path.clone());
            id_to_path.insert(m.path.to_ascii_lowercase(), m.path.clone());
        }
        in_dir
            .iter()
            .filter(|m| !m.dependencies.is_empty())
            .map(|m| {
                let resolved_deps = m
                    .dependencies
                    .iter()
                    .map(|dep| {
                        id_to_path
                            .get(&dep.to_ascii_lowercase())
                            .cloned()
                            .unwrap_or_else(|| dep.clone())
                    })
                    .collect();
                (m.path.clone(), resolved_deps)
            })
            .collect()
    };
    if deps_by_name.is_empty() {
        return;
    }
    let d = dest.to_path_buf();
    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || addons_txt::sort(&d, &deps_by_name)).await {
        eprintln!("could not sort addons.txt: {e:#}");
    }
}

/// Installs missing dependencies before `remote` and returns their display names.
pub(crate) async fn install_missing_dependencies(
    shared: &Shared,
    api: &Api,
    source: &Source,
    remote: &RemoteAddon,
    catalog: &[RemoteAddon],
    dest: &Path,
) -> Result<Vec<String>> {
    if remote.info.dependencies.is_empty() {
        return Ok(Vec::new());
    }
    let installed = installed_names_in(shared, dest).await;
    let missing = resolve_missing_dependencies(remote, catalog, &installed)?;
    let mut installed_deps = Vec::new();
    for dep in missing {
        apply_remote(shared, api, source, &dep, false)
            .await
            .with_context(|| format!("installing dependency {} of {}", dep.info.name, remote.info.name))?;
        installed_deps.push(dep.info.name);
    }
    Ok(installed_deps)
}
