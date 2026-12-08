//! Compiled Slint UI components for `add-on-me`.
//!
//! Kept in a dedicated workspace crate so edits to Rust business logic, callbacks,
//! and tests in `client/` do not recompile or re-lint the generated Slint UI code.

slint::include_modules!();
