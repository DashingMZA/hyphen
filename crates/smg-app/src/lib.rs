//! Share My Glue tray application: the UI-independent core ([`app_core`]: node
//! lifecycle; [`tray_model`]: what the tray shows) and the Tauri [`shell`] that
//! drives them.

pub mod app_core;
pub mod autostart;
pub mod deskflow;
pub mod messages;
pub mod settings;
pub mod shell;
pub mod tray_model;
pub mod update;
