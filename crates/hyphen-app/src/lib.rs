//! Hyphen tray application: the UI-independent core ([`app_core`]: node
//! lifecycle; [`tray_model`]: what the tray shows; [`download`]: the bounded
//! requests of an update) and the Tauri [`shell`] that drives them.

pub mod app_core;
pub mod autostart;
pub mod deskflow;
pub mod download;
pub mod i18n;
pub mod messages;
pub mod network_profile;
pub mod settings;
pub mod shell;
pub mod tray_model;
pub mod update;
