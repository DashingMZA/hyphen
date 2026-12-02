//! The commands the settings window invokes: one per `AppCore` method plus
//! `app_info`, `ui_strings`, `set_zoom`, `network_warning`,
//! `make_network_private` and `open_network_settings`. Each returns `Result<T, _>`
//! whose error carries a message in the current language.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::app_core::{AppCore, RotationOutcome, RotationQuestion};
use crate::i18n;
use crate::messages::{bad_request, restarting};
use crate::settings::{
    GroupView, JoinTarget, MemberView, NearbyView, PairingView, SaveResult, SettingsForm,
    SettingsView,
};
use crate::shell::tray;

/// Every registered command (the window's `invoke` names).
pub const COMMANDS: &[&str] = &[
    "get_settings",
    "save_settings",
    "list_members",
    "set_sharing",
    "revoke",
    "group_state",
    "approve_signer",
    "open_pairing",
    "nearby",
    "join",
    "leave_group",
    "identity_rotation_info",
    "reset_identity",
    "old_group_closed",
    "app_info",
    "ui_strings",
    "set_zoom",
    "network_warning",
    "make_network_private",
    "open_network_settings",
];

/// Lets the window receive its answer (and show the message) before the process
/// is replaced.
const RESTART_DELAY: Duration = Duration::from_millis(1500);

/// Whether the organization's policy (`DisableUpdates` = 1 under HKLM or HKCU)
/// locks automatic updates.
fn updates_locked() -> bool {
    crate::shell::updater::updates_locked()
}

/// Arguments the window sent, read here so that a malformed one is a message of
/// ours rather than Tauri's own text. Only the kind and position of the error
/// are logged (never the value, which may be a pairing code).
fn parse<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|e| {
        tracing::warn!(
            category = ?e.classify(),
            line = e.line(),
            column = e.column(),
            "malformed command arguments"
        );
        bad_request()
    })
}

/// Set once a restart is scheduled (managed state): the restart happens once, and
/// later restart-triggering commands are refused.
#[derive(Debug, Default)]
pub struct RestartGuard(AtomicBool);

impl RestartGuard {
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// `true` for the first call only.
    pub fn claim(&self) -> bool {
        !self.0.swap(true, Ordering::SeqCst)
    }
}

/// `Err(restarting)` once a restart is scheduled.
fn refuse_if_restarting(app: &AppHandle) -> Result<(), String> {
    match app.try_state::<RestartGuard>() {
        Some(guard) if guard.is_set() => Err(restarting()),
        _ => Ok(()),
    }
}

/// Restarts the application shortly (it reopens the settings), once.
pub(crate) fn restart_soon(app: &AppHandle, core: &AppCore) {
    if let Some(guard) = app.try_state::<RestartGuard>() {
        if !guard.claim() {
            return;
        }
    }
    let (app, core) = (app.clone(), core.clone());
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(RESTART_DELAY).await;
        crate::shell::restart(&app, &core).await;
    });
}

#[tauri::command]
pub async fn get_settings(core: State<'_, AppCore>) -> Result<SettingsView, String> {
    Ok(core.settings(updates_locked()).await)
}

#[tauri::command]
pub async fn save_settings(
    app: AppHandle,
    core: State<'_, AppCore>,
    form: serde_json::Value,
) -> Result<SaveResult, String> {
    refuse_if_restarting(&app)?;
    let mut form: SettingsForm = parse(form)?;
    if updates_locked() {
        form.keep_stored_updates(&core.node().config().await);
    }
    // The policy as read at start, not now: what the window showed locked.
    if core.large_files_blocked() {
        form.keep_stored_large_files(&core.node().config().await);
    }
    let mut result = core.save_settings(form).await;
    if result.errors.is_empty() {
        // The saved (or kept) setting decides; a failure joins the banner.
        let saved = core.node().config().await;
        // Updates turned off: an update found earlier is no longer offered.
        if !saved.updates_enabled {
            crate::shell::updater::drop_ready(&app);
        }
        // The menu follows the offer and the language; a changed language also
        // reaches the window.
        tray::refresh(&app, &core).await;
        let wanted = saved.autostart;
        if let Err(text) = crate::shell::apply_autostart(&app, wanted) {
            result.message = Some(match result.message.take() {
                Some(m) => format!("{m} {text}"),
                None => text,
            });
        }
    }
    if result.restart {
        tracing::info!("settings need a restart");
        restart_soon(&app, &core);
    }
    Ok(result)
}

#[tauri::command]
pub async fn list_members(core: State<'_, AppCore>) -> Result<Vec<MemberView>, String> {
    Ok(core.member_views().await)
}

#[tauri::command]
pub async fn set_sharing(
    app: AppHandle,
    core: State<'_, AppCore>,
    id: serde_json::Value,
    enabled: serde_json::Value,
) -> Result<(), String> {
    let id: String = parse(id)?;
    let enabled: bool = parse(enabled)?;
    core.set_sharing(&id, enabled).await?;
    tray::refresh(&app, &core).await;
    Ok(())
}

#[tauri::command]
pub async fn revoke(
    app: AppHandle,
    core: State<'_, AppCore>,
    id: serde_json::Value,
) -> Result<(), String> {
    let id: String = parse(id)?;
    core.revoke(&id).await?;
    tray::refresh(&app, &core).await;
    Ok(())
}

/// The banners of the group's states and the changes that wait for approval.
#[tauri::command]
pub async fn group_state(core: State<'_, AppCore>) -> Result<GroupView, String> {
    Ok(core.group_view().await)
}

#[tauri::command]
pub async fn approve_signer(
    app: AppHandle,
    core: State<'_, AppCore>,
    id: serde_json::Value,
) -> Result<(), String> {
    let id: String = parse(id)?;
    core.approve_signer(&id).await?;
    // An approval can apply a removal.
    tray::refresh(&app, &core).await;
    Ok(())
}

#[tauri::command]
pub async fn open_pairing(app: AppHandle, core: State<'_, AppCore>) -> Result<PairingView, String> {
    let view = core.open_pairing().await?;
    // A group may have just been created.
    tray::refresh(&app, &core).await;
    Ok(view)
}

/// Why a join failed.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JoinRefusal {
    pub message: String,
    /// The typed code cannot be used again: the window clears it.
    pub new_code: bool,
}

impl From<String> for JoinRefusal {
    fn from(message: String) -> Self {
        JoinRefusal {
            new_code: crate::messages::needs_new_code(&message),
            message,
        }
    }
}

#[tauri::command]
pub async fn nearby(core: State<'_, AppCore>) -> Result<Vec<NearbyView>, String> {
    Ok(core.nearby().await)
}

#[tauri::command]
pub async fn join(
    app: AppHandle,
    core: State<'_, AppCore>,
    target: serde_json::Value,
    code: serde_json::Value,
) -> Result<(), JoinRefusal> {
    let target: JoinTarget = parse(target)?;
    let code: Zeroizing<String> = Zeroizing::new(parse(code)?);
    core.join(target, &code).await?;
    tray::refresh(&app, &core).await;
    Ok(())
}

#[tauri::command]
pub async fn leave_group(app: AppHandle, core: State<'_, AppCore>) -> Result<(), String> {
    core.leave_group().await?;
    tray::refresh(&app, &core).await;
    Ok(())
}

/// The confirmation « Nouvelle identité » asks now (whether the old identity can
/// be retired, and how).
#[tauri::command]
pub async fn identity_rotation_info(core: State<'_, AppCore>) -> Result<RotationQuestion, String> {
    Ok(core.rotation_question().await)
}

/// What [`reset_identity`] answers: the banner of a rotation done, or the new
/// question when the retirement confirmed is no longer possible (nothing done).
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RotationAnswer {
    pub banner: Option<String>,
    pub again: Option<RotationQuestion>,
}

/// « Nouvelle identité »: the old identity is retired first when a member can
/// acknowledge it (up to `RETIRE_WAIT`), then the application restarts. `retire`,
/// `group`: what the user confirmed (`RotationQuestion::retire` and `::group`).
#[tauri::command]
pub async fn reset_identity(
    app: AppHandle,
    core: State<'_, AppCore>,
    retire: serde_json::Value,
    group: serde_json::Value,
) -> Result<RotationAnswer, String> {
    refuse_if_restarting(&app)?;
    let retire: bool = parse(retire)?;
    let group: Option<String> = parse(group)?;
    let rotated = match core.rotate_identity(retire, group.as_deref()).await? {
        RotationOutcome::AskAgain(question) => {
            tracing::info!("rotation not done: asking again");
            return Ok(RotationAnswer {
                banner: None,
                again: Some(question),
            });
        }
        RotationOutcome::Done(rotated) => rotated,
    };
    tracing::info!(
        unconfirmed = rotated.unconfirmed,
        "identity rotated from the window: restarting"
    );
    if rotated.unconfirmed {
        // What to check from another machine must not vanish with the window.
        restart_after_notice(&app, &core, rotated.banner.clone());
    } else {
        restart_soon(&app, &core);
    }
    Ok(RotationAnswer {
        banner: Some(rotated.banner),
        again: None,
    })
}

/// Like [`restart_soon`], once the user has closed a message box showing `text`.
fn restart_after_notice(app: &AppHandle, core: &AppCore, text: String) {
    if let Some(guard) = app.try_state::<RestartGuard>() {
        if !guard.claim() {
            return;
        }
    }
    let (app, core) = (app.clone(), core.clone());
    tauri::async_runtime::spawn(async move {
        let shown =
            tauri::async_runtime::spawn_blocking(move || crate::shell::message_box(&text, false));
        if shown.await.is_err() {
            tracing::warn!("rotation notice not shown");
        }
        crate::shell::restart(&app, &core).await;
    });
}

/// A Hyphen 0.1.x group was set aside and no group exists yet: the window shows its
/// banner.
#[tauri::command]
pub async fn old_group_closed(core: State<'_, AppCore>) -> Result<bool, String> {
    Ok(core.old_group_closed().await)
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub update_status: String,
}

#[tauri::command]
pub async fn app_info(app: AppHandle, core: State<'_, AppCore>) -> Result<AppInfo, String> {
    Ok(AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        update_status: crate::shell::updater::status(&app, &core).await,
    })
}

/// Gives the window the zoom of the setting and answers the factor it applied.
/// `dpr` is what the page measures (`devicePixelRatio`) divided by the factor it was
/// last told, so the window can take away a scale the page applies and the window
/// system does not know of ([`crate::settings::zoom_factor`]). The window is
/// created again at each opening, so the first call finds a factor of 1.
#[tauri::command]
pub async fn set_zoom(
    app: AppHandle,
    core: State<'_, AppCore>,
    dpr: serde_json::Value,
) -> Result<f64, String> {
    let dpr: f64 = parse(dpr)?;
    let percent = core.node().config().await.zoom_percent;
    let window = app
        .get_webview_window(crate::shell::window::WINDOW_LABEL)
        .ok_or_else(bad_request)?;
    let scale = window.scale_factor().map_err(|e| e.to_string())?;
    let factor = crate::settings::zoom_factor(percent, scale, dpr);
    window.set_zoom(factor).map_err(|e| e.to_string())?;
    tracing::debug!(percent, scale, dpr, factor, "zoom applied");
    Ok(factor)
}

/// Whether a failure to read the network profile was already logged (the window
/// asks every few seconds while a pairing page is shown).
static NETWORK_PROFILE_FAILED: AtomicBool = AtomicBool::new(false);

/// The warning of the two pairing pages while a connected network has the Public
/// profile ([`crate::network_profile`]). `None`: nothing to say, or Windows could
/// not be asked (logged once; the network's name never is).
#[tauri::command]
pub async fn network_warning() -> Result<Option<String>, String> {
    let asked = tauri::async_runtime::spawn_blocking(crate::network_profile::public_networks).await;
    let names = match asked {
        Ok(Ok(names)) => names,
        Ok(Err(e)) => {
            if !NETWORK_PROFILE_FAILED.swap(true, Ordering::Relaxed) {
                tracing::warn!(kind = ?e.kind(), "network profile not read");
            }
            Vec::new()
        }
        Err(_) => {
            if !NETWORK_PROFILE_FAILED.swap(true, Ordering::Relaxed) {
                tracing::warn!("network profile not read: task failed");
            }
            Vec::new()
        }
    };
    Ok(crate::messages::public_network_warning(&names))
}

/// The button of the warning: switches the Public networks it names to Private,
/// after a permission request ([`crate::network_profile::make_public_private`]).
/// Answers what came of it; the window words it. Nothing but the kind of a failure
/// is logged, never a network's name.
#[tauri::command]
pub async fn make_network_private() -> Result<crate::network_profile::MakePrivate, String> {
    use crate::network_profile::MakePrivate;
    let asked =
        tauri::async_runtime::spawn_blocking(crate::network_profile::make_public_private).await;
    let outcome = match asked {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(e)) => {
            tracing::warn!(kind = ?e.kind(), "network profile not changed");
            MakePrivate::Failed
        }
        Err(_) => {
            tracing::warn!("network profile not changed: task failed");
            MakePrivate::Failed
        }
    };
    tracing::info!(
        ?outcome,
        "switch of the network profile to Private requested"
    );
    Ok(outcome)
}

/// The fallback button of the warning: opens the network settings of Windows.
#[tauri::command]
pub async fn open_network_settings() -> Result<(), String> {
    crate::network_profile::open_settings().map_err(|e| {
        tracing::warn!(kind = ?e.kind(), "network settings not opened");
        crate::messages::unexpected()
    })
}

/// The texts of the settings window in the current language.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UiStrings {
    /// The current language's tag (the page's `lang`).
    pub language: String,
    pub texts: BTreeMap<String, String>,
    /// The languages the settings offer.
    pub languages: Vec<i18n::Language>,
}

#[tauri::command]
pub async fn ui_strings() -> Result<UiStrings, String> {
    Ok(UiStrings {
        language: i18n::current_tag(),
        texts: i18n::ui_texts(&i18n::current()),
        languages: i18n::offered().to_vec(),
    })
}

/// The handler registered by the shell (the names of [`COMMANDS`]).
pub fn handler() -> impl Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        get_settings,
        save_settings,
        list_members,
        set_sharing,
        revoke,
        group_state,
        approve_signer,
        open_pairing,
        nearby,
        join,
        leave_group,
        identity_rotation_info,
        reset_identity,
        old_group_closed,
        app_info,
        ui_strings,
        set_zoom,
        network_warning,
        make_network_private,
        open_network_settings,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_arguments_are_a_message_of_ours() {
        let e = parse::<SettingsForm>(serde_json::json!({ "port": null })).unwrap_err();
        assert_eq!(e, bad_request());
        let e = parse::<JoinTarget>(serde_json::json!({ "kind": "autre" })).unwrap_err();
        assert_eq!(e, bad_request());
    }

    #[test]
    fn only_a_spent_code_is_cleared() {
        use hyphen_core::node::NodeError;
        use hyphen_core::pairing::PairError;
        let refusal = |e| JoinRefusal::from(crate::messages::describe_error(&NodeError::Pair(e)));
        for spent in [
            PairError::WrongCode,
            PairError::Expired,
            PairError::TooManyAttempts,
            PairError::Internal,
        ] {
            assert!(refusal(spent).new_code, "{spent:?}");
        }
        for kept in [PairError::Protocol, PairError::Io, PairError::GroupFull] {
            assert!(!refusal(kept).new_code, "{kept:?}");
        }
        assert!(!JoinRefusal::from(crate::messages::bad_address()).new_code);
        let json = serde_json::to_value(refusal(PairError::WrongCode)).unwrap();
        assert!(json.get("newCode").is_some() && json.get("message").is_some());
    }

    #[test]
    fn restart_is_claimed_once() {
        let g = RestartGuard::default();
        assert!(!g.is_set());
        assert!(g.claim());
        assert!(g.is_set());
        assert!(!g.claim());
    }

    #[test]
    fn app_info_is_camel_case() {
        let json = serde_json::to_value(AppInfo {
            version: "1".into(),
            update_status: "x".into(),
        })
        .unwrap();
        assert!(json.get("updateStatus").is_some());
    }
}
