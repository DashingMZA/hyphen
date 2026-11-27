//! The one settings window, created on demand and destroyed when closed (the tray
//! keeps the application running).

use std::path::{Path, PathBuf};

use tauri::{AppHandle, Emitter, Manager, Runtime, WebviewUrl, WebviewWindowBuilder};

use crate::shell::DataDir;

/// Label of the settings window (the capability file grants permissions to it only).
pub const WINDOW_LABEL: &str = "principale";

/// Event sent to an already open window to show another page (payload: the anchor).
pub const PAGE_EVENT: &str = "smg://page";

const TITLE: &str = "Share My Glue";
const WIDTH: f64 = 720.0;
const HEIGHT: f64 = 560.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Reglages,
    Machines,
    Ajouter,
    Rejoindre,
    APropos,
}

impl Page {
    pub fn anchor(self) -> &'static str {
        match self {
            Page::Reglages => "reglages",
            Page::Machines => "machines",
            Page::Ajouter => "ajouter",
            Page::Rejoindre => "rejoindre",
            Page::APropos => "a-propos",
        }
    }

    pub const ALL: [Page; 5] = [
        Page::Reglages,
        Page::Machines,
        Page::Ajouter,
        Page::Rejoindre,
        Page::APropos,
    ];

    pub fn from_anchor(anchor: &str) -> Option<Page> {
        Page::ALL.into_iter().find(|p| p.anchor() == anchor)
    }
}

/// The WebView2 profile of the window: under the node's data folder (so a
/// `--data-dir` instance is isolated), not Tauri's default
/// `%LOCALAPPDATA%\<identifier>`.
pub fn webview_data_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("webview")
}

/// Creates the window on `index.html#<anchor>` (title « Share My Glue », 720×560,
/// resizable, centered) or, if it exists, emits `smg://page` with the anchor,
/// unminimizes and focuses it.
pub fn open_page<R: Runtime>(app: &AppHandle<R>, page: Page) -> tauri::Result<()> {
    if let Some(window) = app.get_webview_window(WINDOW_LABEL) {
        window.emit(PAGE_EVENT, page.anchor())?;
        if window.is_minimized()? {
            window.unminimize()?;
        }
        window.show()?;
        window.set_focus()?;
        return Ok(());
    }
    let url = WebviewUrl::App(format!("index.html#{}", page.anchor()).into());
    let mut builder = WebviewWindowBuilder::new(app, WINDOW_LABEL, url)
        .title(TITLE)
        .inner_size(WIDTH, HEIGHT)
        .resizable(true)
        .center();
    // Always managed by `shell::run`; absent only in a bare test app.
    if let Some(dir) = app.try_state::<DataDir>() {
        builder = builder.data_directory(webview_data_dir(&dir.0));
    }
    builder.build()?;
    tracing::info!(page = page.anchor(), "settings window opened");
    Ok(())
}
