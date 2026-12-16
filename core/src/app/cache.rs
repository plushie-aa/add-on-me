//! Bounded in-memory caches for fetched READMEs, decoded images/icons, AAC `api.lua` checks, and poll jitter.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

use crate::markdown::{DecodedImage, ImageSource};

pub(super) const MAX_CACHED_IMAGES: usize = 256;
pub(super) const MAX_CACHED_IMAGE_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_CACHED_READMES: usize = 16;
pub(super) const MAX_CACHED_README_BYTES: usize = 2 * 1024 * 1024;
const POLL_JITTER_MAX_SECS: u64 = 5 * 60;

/// Separate cache for fetched READMEs and decoded icons/images so background
/// media completions never need a write lock on [`super::App`].
#[derive(Default)]
pub struct MediaCache {
    pub readmes: HashMap<(String, String), ReadmeState>,
    pub images: HashMap<ImageSource, ImageState>,
    readme_meta: HashMap<(String, String), (u64, usize)>,
    image_meta: HashMap<ImageSource, (u64, usize, bool)>,
    readme_bytes: usize,
    image_bytes: usize,
    access_seq: u64,
}

impl MediaCache {
    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    fn sync_image_meta(&mut self) {
        self.image_meta.retain(|k, _| self.images.contains_key(k));
        self.image_bytes = self.image_meta.values().map(|(_, b, _)| *b).sum();
    }

    pub fn clear_readmes(&mut self) {
        self.readmes.clear();
        self.readme_meta.clear();
        self.readme_bytes = 0;
    }

    /// Clears cached READMEs and evicts failed image entries so a refresh retries them,
    /// while preserving in-flight and successfully decoded icons/images.
    pub fn clear_on_refresh(&mut self) {
        self.clear_readmes();
        self.images
            .retain(|_, state| matches!(state, ImageState::Loading | ImageState::Loaded(Some(_))));
        self.sync_image_meta();
    }

    /// Evicts failed (`Loaded(None)`) image entries from both `images` and `image_meta` so a refresh retries them.
    pub fn clear_failed_images(&mut self) {
        self.images
            .retain(|_, state| !matches!(state, ImageState::Loaded(None)));
        self.sync_image_meta();
    }

    /// Removes a pending `Loading` slot (e.g. if an icon fetch is cancelled before completion).
    pub(crate) fn cancel_loading_image(&mut self, key: &ImageSource) {
        if matches!(self.images.get(key), Some(ImageState::Loading)) {
            self.images.remove(key);
            if let Some((_, bytes, _)) = self.image_meta.remove(key) {
                self.image_bytes = self.image_bytes.saturating_sub(bytes);
            }
        }
    }

    /// Removes a pending `Loading` README slot (e.g. if a README fetch is cancelled before completion).
    pub fn cancel_loading_readme(&mut self, key: &(String, String)) {
        if matches!(self.readmes.get(key), Some(ReadmeState::Loading)) {
            self.readmes.remove(key);
            if let Some((_, bytes)) = self.readme_meta.remove(key) {
                self.readme_bytes = self.readme_bytes.saturating_sub(bytes);
            }
        }
    }

    /// Releases all cached READMEs and decoded bitmaps when the window hides to the tray.
    pub fn clear_for_idle(&mut self) {
        self.readmes.clear();
        self.readmes.shrink_to_fit();
        self.images.clear();
        self.images.shrink_to_fit();
        self.readme_meta.clear();
        self.readme_meta.shrink_to_fit();
        self.image_meta.clear();
        self.image_meta.shrink_to_fit();
        self.readme_bytes = 0;
        self.image_bytes = 0;
    }

    pub(crate) fn insert_readme(&mut self, key: (String, String), state: ReadmeState) {
        let new_bytes = match &state {
            ReadmeState::Loaded(Some(s)) => s.len(),
            _ => 0,
        };
        if let Some((_, old_bytes)) = self.readme_meta.remove(&key) {
            self.readme_bytes = self.readme_bytes.saturating_sub(old_bytes);
        }
        let seq = self.next_seq();
        self.readme_bytes = self.readme_bytes.saturating_add(new_bytes);
        self.readme_meta.insert(key.clone(), (seq, new_bytes));
        self.readmes.insert(key.clone(), state);
        self.evict_readmes(&key);
    }

    fn evict_readmes(&mut self, keep: &(String, String)) {
        while self.readmes.len() > MAX_CACHED_READMES || self.readme_bytes > MAX_CACHED_README_BYTES {
            let victim = self
                .readme_meta
                .iter()
                .filter(|(k, _)| *k != keep && !matches!(self.readmes.get(*k), Some(ReadmeState::Loading)))
                .min_by_key(|(k, (seq, _))| {
                    let is_miss = matches!(self.readmes.get(*k), Some(ReadmeState::Loaded(None)));
                    (!is_miss, *seq)
                })
                .map(|(k, _)| k.clone());
            let Some(victim) = victim else {
                break;
            };
            self.readmes.remove(&victim);
            if let Some((_, bytes)) = self.readme_meta.remove(&victim) {
                self.readme_bytes = self.readme_bytes.saturating_sub(bytes);
            }
        }
    }

    pub(crate) fn insert_image(&mut self, key: ImageSource, state: ImageState, is_icon: bool) {
        let new_bytes = match &state {
            ImageState::Loaded(Some(img)) => img.byte_len(),
            _ => 0,
        };
        if let Some((_, old_bytes, _)) = self.image_meta.remove(&key) {
            self.image_bytes = self.image_bytes.saturating_sub(old_bytes);
        }
        let seq = self.next_seq();
        self.image_bytes = self.image_bytes.saturating_add(new_bytes);
        self.image_meta.insert(key.clone(), (seq, new_bytes, is_icon));
        self.images.insert(key.clone(), state);
        self.evict_images(Some(&key), is_icon, MAX_CACHED_IMAGES);
    }

    pub(crate) fn evict_images(&mut self, keep: Option<&ImageSource>, prefer_drop_non_icon: bool, max_entries: usize) {
        while self.images.len() > max_entries || self.image_bytes > MAX_CACHED_IMAGE_BYTES {
            let victim = self
                .image_meta
                .iter()
                .filter(|(k, _)| keep != Some(*k) && !matches!(self.images.get(*k), Some(ImageState::Loading)))
                .min_by_key(|(k, (seq, _, is_icon))| {
                    let is_miss = matches!(self.images.get(*k), Some(ImageState::Loaded(None)));
                    let protect_icon = prefer_drop_non_icon && *is_icon;
                    (!is_miss, protect_icon, *seq)
                })
                .map(|(k, _)| k.clone());
            let Some(victim) = victim else {
                break;
            };
            self.images.remove(&victim);
            if let Some((_, bytes, _)) = self.image_meta.remove(&victim) {
                self.image_bytes = self.image_bytes.saturating_sub(bytes);
            }
        }
    }

    pub(crate) fn begin_image_slot(&mut self, key: ImageSource) -> bool {
        if self.images.contains_key(&key) {
            return false;
        }
        if self.images.len() >= MAX_CACHED_IMAGES {
            self.evict_images(None, true, MAX_CACHED_IMAGES.saturating_sub(1));
        }
        if self.images.len() >= MAX_CACHED_IMAGES {
            return false;
        }
        let seq = self.next_seq();
        self.image_meta.insert(key.clone(), (seq, 0, true));
        self.images.insert(key, ImageState::Loading);
        true
    }

    #[cfg(test)]
    pub fn image_bytes(&self) -> usize {
        self.image_bytes
    }

    #[cfg(test)]
    pub fn readme_bytes(&self) -> usize {
        self.readme_bytes
    }
}

pub(super) fn random_poll_jitter() -> Duration {
    let mut buf = [0u8; 4];
    if getrandom::fill(&mut buf).is_ok() {
        let secs = (u32::from_le_bytes(buf) as u64) % (POLL_JITTER_MAX_SECS + 1);
        Duration::from_secs(secs)
    } else {
        Duration::ZERO
    }
}

/// Cached state of a GitHub `README.md` lookup for `(repo, branch)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadmeState {
    Loading,
    Loaded(Option<String>),
}

/// Cached state of a decoded README image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageState {
    Loading,
    Loaded(Option<Arc<DecodedImage>>),
}

/// One rendered Markdown block inside [`super::Details`], with any resolved/decoded image attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadmeBlock {
    pub kind: &'static str,
    pub text: String,
    pub prefix: String,
    pub indent: i32,
    pub image: Option<Arc<DecodedImage>>,
    pub image_loading: bool,
}

pub(super) struct CachedCustomApiSpec {
    pub(super) path: PathBuf,
    pub(super) modified: Option<SystemTime>,
    pub(super) len: u64,
    pub(super) result: std::result::Result<Arc<addon_shared::api_check::ApiSpec>, String>,
}

/// Cached custom AAC `api.lua` spec and per-folder advisory check results (populated lazily when enabled).
#[derive(Default)]
pub(super) struct AacApiCache {
    pub(super) custom_spec: Option<CachedCustomApiSpec>,
    pub(super) dir_results: HashMap<PathBuf, String>,
}
