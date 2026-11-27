//! Signed automatic updates: a check `CHECK_DELAY` after start then every
//! `CHECK_INTERVAL`, download and signature verification in the background, and an
//! install only on a click on the tray item (the clipboard owner is never restarted
//! silently). A build without an update source never contacts anything.

use std::sync::Mutex;
use std::time::Duration;

use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_updater::{Error, Update, Updater, UpdaterExt};

use crate::app_core::AppCore;
use crate::shell::{message_box, tray};
use crate::update::{
    build_source, current_policy, is_https, policy_disables, ready_toast, status_text,
    UpdatePolicy, UpdateSource, BLOCKED_BY_POLICY, CHECK_DELAY, CHECK_INTERVAL, INSTALL_FAILED,
};

/// Bound on each request (manifest, then installer).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const TITLE: &str = "Share My Glue";

/// The updater plugin. Its configuration (`tauri.conf.json`) has an empty key and
/// no endpoint: [`updater_for`] sets both from the build.
pub fn plugin<R: Runtime>() -> tauri::plugin::TauriPlugin<R, tauri_plugin_updater::Config> {
    tauri_plugin_updater::Builder::new().build()
}

/// An updater that trusts only `src.pubkey` and asks only `src.endpoint`. Before
/// the installer starts, the plugin runs `on_before_exit` (Tauri's cleanup: tray
/// icon removed, plugins dropped) and then ends the process itself.
pub fn updater_for<R: Runtime>(app: &AppHandle<R>, src: &UpdateSource) -> Result<Updater, Error> {
    let handle = app.clone();
    app.updater_builder()
        .pubkey(src.pubkey.clone())
        .endpoints(vec![src.endpoint.parse::<tauri::Url>()?])?
        .timeout(REQUEST_TIMEOUT)
        .on_before_exit(move || handle.cleanup_before_exit())
        .build()
}

/// The installer must come over https too: the manifest's `url` is not signed
/// (only the package is), and a plain-http download is refused before any request.
/// `Err`: the kind for the logs (« manifest »).
pub fn require_https_download(update: &Update) -> Result<(), &'static str> {
    if is_https(update.download_url.as_str()) {
        Ok(())
    } else {
        Err("manifest")
    }
}

/// Error details for the logs, without any URL (an endpoint or download URL may
/// carry a token): an HTTP error gives its status and class only.
pub fn error_detail(error: &Error) -> String {
    match error {
        Error::Reqwest(e) => format!(
            "http status {}, timeout {}, connect {}",
            e.status()
                .map_or_else(|| "none".to_string(), |s| s.as_u16().to_string()),
            e.is_timeout(),
            e.is_connect()
        ),
        // The plugin's own texts for these can quote the URL.
        Error::UrlParse(_) => "invalid url".to_string(),
        e => e.to_string(),
    }
}

/// What failed, for the logs (« signature »: the package or its signature does not
/// match the trusted key, nothing is installed).
pub fn error_kind(error: &Error) -> &'static str {
    match error {
        Error::Minisign(_)
        | Error::Base64(_)
        | Error::SignatureUtf8(_)
        | Error::SignedVersionMismatch { .. }
        | Error::MissingSignedVersion => "signature",
        Error::Reqwest(_) | Error::Network(_) | Error::Io(_) => "network",
        Error::ReleaseNotFound
        | Error::TargetNotFound(_)
        | Error::TargetsNotFound(_)
        | Error::Serialization(_)
        | Error::Semver(_) => "manifest",
        Error::EmptyEndpoints | Error::UrlParse(_) | Error::InsecureTransportProtocol => {
            "configuration"
        }
        _ => "other",
    }
}

/// An update downloaded and verified, waiting for the click.
struct Ready {
    update: Update,
    bytes: Vec<u8>,
}

/// Managed state: the ready update, if any.
#[derive(Default)]
pub struct UpdateState(Mutex<Option<Ready>>);

impl UpdateState {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Ready>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The version ready to install (shown in the tray menu).
pub fn ready_version(app: &AppHandle) -> Option<String> {
    let state = app.try_state::<UpdateState>()?;
    let ready = state.lock();
    ready.as_ref().map(|r| r.update.version.clone())
}

fn take_ready(app: &AppHandle) -> Option<Ready> {
    app.try_state::<UpdateState>()?.lock().take()
}

/// Whether the window must lock the « mises à jour » setting.
pub fn updates_locked() -> bool {
    policy_disables()
}

/// The status line of the « À propos » page.
pub async fn status(app: &AppHandle, core: &AppCore) -> String {
    let setting = core.node().config().await.updates_enabled;
    let policy = current_policy(setting, build_source().is_some());
    status_text(policy, ready_version(app).as_deref())
}

fn toast(app: &AppHandle, body: &str) {
    if let Err(e) = app.notification().builder().title(TITLE).body(body).show() {
        tracing::warn!(error = %e, "cannot show the update notification");
    }
}

/// Starts the check loop, unless this build has no update source.
pub fn spawn(app: AppHandle, core: AppCore) {
    let Some(src) = build_source() else {
        tracing::info!("updates not configured for this build");
        return;
    };
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(CHECK_DELAY).await;
        loop {
            check_round(&app, &core, &src).await;
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    });
}

/// One round: the policy and the setting are read afresh; an error is logged and
/// the next round tries again.
async fn check_round(app: &AppHandle, core: &AppCore, src: &UpdateSource) {
    let setting = core.node().config().await.updates_enabled;
    let policy = current_policy(setting, true);
    if policy != UpdatePolicy::Enabled {
        tracing::info!(?policy, "update check skipped");
        return;
    }
    if ready_version(app).is_some() {
        return;
    }
    let found = match updater_for(app, src) {
        Ok(updater) => updater.check().await,
        Err(e) => Err(e),
    };
    let update = match found {
        Ok(Some(update)) => update,
        Ok(None) => {
            tracing::info!("no update available");
            return;
        }
        Err(e) => {
            tracing::warn!(
                kind = error_kind(&e),
                detail = %error_detail(&e),
                "update check failed"
            );
            return;
        }
    };
    if let Err(kind) = require_https_download(&update) {
        tracing::warn!(kind, version = %update.version, "update download url is not https");
        return;
    }
    // The plugin verifies the signature against `src.pubkey` before returning.
    let bytes = match update.download(|_, _| {}, || {}).await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(
                kind = error_kind(&e),
                detail = %error_detail(&e),
                version = %update.version,
                "update download refused"
            );
            return;
        }
    };
    let version = update.version.clone();
    tracing::info!(%version, size = bytes.len(), "update downloaded and verified");
    if let Some(state) = app.try_state::<UpdateState>() {
        *state.lock() = Some(Ready { update, bytes });
    }
    toast(app, &ready_toast(&version));
    tray::refresh(app, core).await;
}

/// The click on « Installer la mise à jour »: the policy is checked once more, then
/// the node stops and the installer runs (passive; it restarts the application).
pub async fn install(app: &AppHandle, core: &AppCore) {
    if policy_disables() {
        tracing::info!("update install blocked by policy");
        drop(take_ready(app));
        toast(app, BLOCKED_BY_POLICY);
        tray::refresh(app, core).await;
        return;
    }
    // Taken: a second click does nothing.
    let Some(ready) = take_ready(app) else {
        return;
    };
    tracing::info!(version = %ready.update.version, "installing the update");
    core.shutdown().await;
    match ready.update.install(&ready.bytes) {
        // On Windows the plugin starts the installer, runs `on_before_exit` and ends
        // the process itself: this line is a fallback only.
        Ok(()) => app.exit(0),
        Err(e) => {
            tracing::error!(
                kind = error_kind(&e),
                detail = %error_detail(&e),
                "update install failed"
            );
            // Modal: kept off the async workers.
            let _ =
                tauri::async_runtime::spawn_blocking(|| message_box(INSTALL_FAILED, true)).await;
            crate::shell::restart(app, core).await;
        }
    }
}
