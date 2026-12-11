//! Core non-GUI client logic for `add-on-me` (HTTP API, catalog & install engine,
//! publishing, settings, credentials, markdown parsing, and signed self-updates).
//!
//! Kept free of Slint / GUI dependencies so logic and integration tests compile and run
//! without linking the desktop UI crate.

pub mod addons_txt;
pub mod api;
pub mod app;
pub mod autostart;
pub mod credentials;
pub mod detected;
pub mod installer;
pub mod instance;
#[cfg(test)]
mod integration_tests;
pub mod markdown;
pub mod self_update;
pub mod settings;
pub mod spool;

pub use reqwest::Url;

use std::sync::{Mutex, RwLock};

pub trait MutexExt<T> {
    /// Acquires the mutex, recovering the inner guard if a previous holder panicked.
    fn lock_or_recover(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for Mutex<T> {
    fn lock_or_recover(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub trait RwLockExt<T> {
    /// Acquires a read lock, recovering the inner guard if a previous writer panicked.
    fn read_or_recover(&self) -> std::sync::RwLockReadGuard<'_, T>;
    /// Acquires a write lock, recovering the inner guard if a previous writer panicked.
    fn write_or_recover(&self) -> std::sync::RwLockWriteGuard<'_, T>;
}

impl<T> RwLockExt<T> for RwLock<T> {
    fn read_or_recover(&self) -> std::sync::RwLockReadGuard<'_, T> {
        self.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_or_recover(&self) -> std::sync::RwLockWriteGuard<'_, T> {
        self.write().unwrap_or_else(|e| e.into_inner())
    }
}
