//! ACTR-CLI Library
//!
//! Provides core functionality modules for the Actr CLI tool

#[cfg(feature = "host")]
pub mod host;

#[cfg(feature = "developer-tools")]
pub mod assets;
#[cfg(feature = "developer-tools")]
pub mod cli;
#[cfg(feature = "developer-tools")]
pub mod commands;
#[cfg(feature = "developer-tools")]
pub mod config;
#[cfg(feature = "developer-tools")]
pub mod core;
#[cfg(feature = "developer-tools")]
pub mod error;
#[cfg(feature = "developer-tools")]
pub mod project_language;
#[cfg(feature = "developer-tools")]
pub mod templates;
#[cfg(feature = "test-utils")]
pub mod test_support;
#[cfg(feature = "developer-tools")]
pub mod web_assets;
#[cfg(feature = "developer-tools")]
pub use templates as template;
#[cfg(feature = "developer-tools")]
pub mod utils;

// Re-export commonly used types
#[cfg(feature = "developer-tools")]
pub use core::*;
