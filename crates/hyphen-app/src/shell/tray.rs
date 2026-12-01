//! The notification-area icon: three states, a tooltip and the menu, rebuilt from
//! [`AppCore::status`] on every node event.

use tauri::image::Image;
use tauri::menu::{IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

use crate::app_core::{AppCore, Status};
use crate::i18n;
use crate::messages::TITLE;
use crate::shell::updater::ready_version;
use crate::shell::window::{open_page, Page, WINDOW_LABEL};
use crate::tray_model::{menu_labels, menu_model, tooltip, tray_state, MenuModel, TrayState};

/// Id of the one tray icon.
pub const TRAY_ID: &str = "hyphen";

const ID_PAUSE: &str = "pause";
const ID_UPDATE: &str = "mise-a-jour";
const ID_ADD: &str = "ajouter";
const ID_JOIN: &str = "rejoindre";
const ID_SETTINGS: &str = "reglages";
const ID_QUIT: &str = "quitter";

/// Event sent to the settings window when the state it shows may have changed.
pub const STATE_EVENT: &str = "hyphen://etat";

/// Event sent to the settings window when the settings in use were replaced from
/// outside it (a resume read the repaired `config.toml`): the form reloads them, so
/// a save never writes back the defaults it showed.
pub const SETTINGS_EVENT: &str = "hyphen://reglages";

/// Event sent to the settings window when a Hyphen 0.1.x machine tried to pair.
pub const OUTDATED_PAIRING_EVENT: &str = "hyphen://ancienne-version";

/// Event sent to the settings window when the language changed: it reloads its
/// texts.
pub const LANGUAGE_EVENT: &str = "hyphen://langue";

/// What the tray currently shows.
#[derive(PartialEq)]
struct Shown {
    /// The menu's fixed labels follow it.
    language: String,
    state: TrayState,
    tooltip: String,
    model: MenuModel,
}

/// The last applied [`Shown`] (`None` until the first refresh). The lock also
/// serializes the rebuilds: two concurrent refreshes would otherwise race on the
/// icon and the menu, leaving the older status on screen.
static REFRESH: tokio::sync::Mutex<Option<Shown>> = tokio::sync::Mutex::const_new(None);

fn icon(state: TrayState) -> Image<'static> {
    match state {
        TrayState::Actif => tauri::include_image!("icons/tray-actif.png"),
        TrayState::EnPause => tauri::include_image!("icons/tray-pause.png"),
        TrayState::AucunPair => tauri::include_image!("icons/tray-deconnecte.png"),
    }
}

fn build_menu(app: &AppHandle, model: &MenuModel) -> tauri::Result<Menu<tauri::Wry>> {
    // Information only: the machine lines are disabled.
    let machines: Vec<MenuItem<tauri::Wry>> = model
        .machines
        .iter()
        .enumerate()
        .map(|(i, m)| MenuItem::with_id(app, format!("machine-{i}"), &m.label, false, None::<&str>))
        .collect::<tauri::Result<_>>()?;
    let machine_refs: Vec<&dyn IsMenuItem<tauri::Wry>> = machines
        .iter()
        .map(|m| m as &dyn IsMenuItem<tauri::Wry>)
        .collect();
    let labels = menu_labels();
    let machines_menu = Submenu::with_items(app, &labels.machines, true, &machine_refs)?;

    let pause = MenuItem::with_id(app, ID_PAUSE, &model.pause_label, true, None::<&str>)?;
    let add = MenuItem::with_id(app, ID_ADD, &labels.add, true, None::<&str>)?;
    let join = MenuItem::with_id(app, ID_JOIN, &labels.join, true, None::<&str>)?;
    let settings = MenuItem::with_id(app, ID_SETTINGS, &labels.settings, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, ID_QUIT, &labels.quit, true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;

    let menu = Menu::with_items(
        app,
        &[&pause, &sep1, &machines_menu, &sep2, &add, &join, &settings],
    )?;
    if let Some(label) = &model.update {
        menu.append(&MenuItem::with_id(
            app,
            ID_UPDATE,
            label,
            true,
            None::<&str>,
        )?)?;
    }
    menu.append_items(&[&sep3, &quit])?;
    Ok(menu)
}

/// What the tray shows before the first status is read.
fn initial_status() -> Status {
    Status {
        paused: false,
        connected: 0,
        in_group: false,
        members: Vec::new(),
    }
}

pub fn build_tray(app: &AppHandle, core: AppCore) -> tauri::Result<TrayIcon> {
    let status = initial_status();
    let state = tray_state(status.paused, status.connected);
    let menu = build_menu(app, &menu_model(&status, None))?;
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon(state))
        .tooltip(tooltip(state, status.connected))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| on_menu_event(app, &core, event))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if let Err(e) = open_page(tray.app_handle(), Page::Reglages) {
                    tracing::warn!(error = %e, "cannot open the settings window");
                }
            }
        })
        .build(app)
}

fn on_menu_event(app: &AppHandle, core: &AppCore, event: MenuEvent) {
    let page = match event.id().as_ref() {
        ID_PAUSE => {
            let (app, core) = (app.clone(), core.clone());
            tauri::async_runtime::spawn(async move {
                match core.toggle_pause().await {
                    Ok(toggled) => {
                        tracing::info!(paused = toggled.paused, "pause toggled from the tray");
                        if toggled.settings_reloaded {
                            let _ = app.emit_to(WINDOW_LABEL, SETTINGS_EVENT, ());
                        }
                        if let Some(body) = toggled.restart {
                            // The repaired config.toml names another port or device
                            // name: restarted as after a settings save.
                            tracing::info!("repaired settings need a restart");
                            show_notice(&app, &body);
                            crate::shell::commands::restart_soon(&app, &core);
                        }
                    }
                    Err(refused) => {
                        tracing::warn!(
                            settings_reloaded = refused.settings_reloaded,
                            "pause toggle refused"
                        );
                        if refused.settings_reloaded {
                            let _ = app.emit_to(WINDOW_LABEL, SETTINGS_EVENT, ());
                        }
                        show_notice(&app, &refused.message);
                    }
                }
                refresh(&app, &core).await;
            });
            return;
        }
        ID_QUIT => {
            let (app, core) = (app.clone(), core.clone());
            tauri::async_runtime::spawn(async move {
                tracing::info!("quit requested from the tray");
                core.shutdown().await;
                app.exit(0);
            });
            return;
        }
        ID_UPDATE => {
            let (app, core) = (app.clone(), core.clone());
            tauri::async_runtime::spawn(async move {
                tracing::info!("update install requested from the tray");
                crate::shell::updater::install(&app, &core).await;
            });
            return;
        }
        ID_ADD => Page::Ajouter,
        ID_JOIN => Page::Rejoindre,
        ID_SETTINGS => Page::Reglages,
        // Machine lines are disabled.
        _ => return,
    };
    if let Err(e) = open_page(app, page) {
        tracing::warn!(error = %e, "cannot open the settings window");
    }
}

/// Rebuilds icon, tooltip and menu from `AppCore::status()` (+ ready update);
/// called on every node event.
pub async fn refresh(app: &AppHandle, core: &AppCore) {
    let mut shown = REFRESH.lock().await;
    let status = core.status().await;
    let state = tray_state(status.paused, status.connected);
    let next = Shown {
        language: i18n::current_tag(),
        state,
        tooltip: tooltip(state, status.connected),
        model: menu_model(&status, ready_version(app).as_deref()),
    };
    // Most events (a received copy…) change nothing on screen: keep the menu as
    // is (rebuilding it would also close it if open).
    if shown.as_ref() == Some(&next) {
        return;
    }
    if shown.as_ref().is_some_and(|s| s.language != next.language) {
        let _ = app.emit_to(WINDOW_LABEL, LANGUAGE_EVENT, ());
    }
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let result = build_menu(app, &next.model).and_then(|menu| {
        tray.set_menu(Some(menu))?;
        tray.set_icon(Some(icon(next.state)))?;
        tray.set_tooltip(Some(&next.tooltip))
    });
    match result {
        Ok(()) => *shown = Some(next),
        Err(e) => tracing::warn!(error = %e, "cannot update the tray icon"),
    }
    notify_window(app);
}

/// A notification about the pause item; a failure is logged.
fn show_notice(app: &AppHandle, body: &str) {
    if let Err(e) = app.notification().builder().title(TITLE).body(body).show() {
        tracing::warn!(error = %e, "cannot show the pause notice");
    }
}

/// Tells the settings window, if open, to reload its state.
pub fn notify_window(app: &AppHandle) {
    let _ = app.emit_to(WINDOW_LABEL, STATE_EVENT, ());
}

/// Tells the settings window, if open, that a Hyphen 0.1.x machine tried to pair
/// (payload: the text, shown on the « Ajouter une machine » page).
pub fn notify_window_outdated_pairing(app: &AppHandle) {
    let _ = app.emit_to(
        WINDOW_LABEL,
        OUTDATED_PAIRING_EVENT,
        crate::messages::outdated_pairing_attempt(),
    );
}
