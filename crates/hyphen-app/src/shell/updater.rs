//! Signed automatic updates: a check `CHECK_DELAY` after start then every
//! `CHECK_INTERVAL`, download and signature verification in the background, and an
//! install only on a click on the tray item (the clipboard owner is never restarted
//! silently). A build without an update source never contacts anything. The manifest
//! and the installer are requested here, with size and time limits
//! ([`crate::download`]); the plugin reads the manifest (platform, version
//! comparison), verifies the package and installs it. Neither its `check` nor its
//! `download` is called: both keep an unbounded answer in memory.

use std::path::Path;
use std::sync::Mutex;

use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_updater::{Error, Update, Updater, UpdaterExt};

use crate::app_core::AppCore;
use crate::download::{
    client, client_builder, fetch_bounded, fetch_manifest, read_capped, remove_stale_downloads,
    FetchError, Timeouts, MAX_INSTALLER_BYTES, MAX_MANIFEST_BYTES, STALE_DOWNLOAD_AGE,
};
use crate::shell::{message_box, tray};
use crate::update::{
    build_source, current_policy, download_failed, gated_download, install_failed, is_https,
    policy_disables, ready_toast, status_text, GateOutcome, UpdatePolicy, UpdateSource,
    CHECK_DELAY, CHECK_INTERVAL,
};

const TITLE: &str = "Hyphen";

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
        .on_before_exit(move || handle.cleanup_before_exit())
        .build()
}

/// What the plugin's `check` does, with the manifest requested here: at most
/// [`MAX_MANIFEST_BYTES`], within [`Timeouts::MANIFEST`], under the redirect policy
/// of the downloads. `204 No Content` offers nothing. The plugin then judges the
/// manifest with `restore_update`, the last step of its own `check` (platform entry,
/// « newer than this version »), which also requires the signed version whatever the
/// configuration says. The address is used as it is: unlike `check`, no
/// `{{target}}`-style variable is replaced in it.
pub async fn check_update<R: Runtime>(
    app: &AppHandle<R>,
    src: &UpdateSource,
) -> Result<Option<Update>, UpdateFailure> {
    // Built first: it refuses an address that is not https (release builds).
    let updater = updater_for(app, src)?;
    let client = client(Timeouts::MANIFEST).map_err(FetchError::from)?;
    let Some(body) = fetch_manifest(&client, &src.endpoint, MAX_MANIFEST_BYTES).await? else {
        return Ok(None);
    };
    let manifest = serde_json::from_slice(&body).map_err(Error::from)?;
    Ok(updater.restore_update(manifest)?)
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
        // serde's text quotes the manifest (an unexpected value or field name):
        // only the error class and the position.
        Error::Serialization(e) => format!(
            "invalid json ({}) at line {}, column {}",
            match e.classify() {
                serde_json::error::Category::Io => "io",
                serde_json::error::Category::Syntax => "syntax",
                serde_json::error::Category::Data => "data",
                serde_json::error::Category::Eof => "eof",
            },
            e.line(),
            e.column()
        ),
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

/// Why the manifest or the package was not obtained.
#[derive(Debug)]
pub enum UpdateFailure {
    /// The plugin refused the manifest, the package (signature) or its configuration.
    Plugin(Error),
    /// A request failed or its answer was over the size cap.
    Fetch(FetchError),
}

impl From<Error> for UpdateFailure {
    fn from(e: Error) -> Self {
        Self::Plugin(e)
    }
}

impl From<FetchError> for UpdateFailure {
    fn from(e: FetchError) -> Self {
        Self::Fetch(e)
    }
}

/// What failed, for the logs: « size » (over a size cap), else the kinds of
/// [`error_kind`].
pub fn failure_kind(failure: &UpdateFailure) -> &'static str {
    match failure {
        UpdateFailure::Fetch(FetchError::TooLarge { .. }) => "size",
        UpdateFailure::Fetch(FetchError::Status(_) | FetchError::Http(_) | FetchError::Io(_)) => {
            "network"
        }
        UpdateFailure::Plugin(e) => error_kind(e),
    }
}

/// Details for the logs, without any URL or path.
pub fn failure_detail(failure: &UpdateFailure) -> String {
    match failure {
        UpdateFailure::Fetch(FetchError::TooLarge {
            announced: Some(length),
        }) => format!("announced size {length} over the cap"),
        UpdateFailure::Fetch(FetchError::TooLarge { announced: None }) => {
            "received bytes over the cap".to_string()
        }
        UpdateFailure::Fetch(FetchError::Status(status)) => format!("http status {status}"),
        UpdateFailure::Fetch(FetchError::Http(e)) => format!(
            "timeout {}, connect {}, redirect {}",
            e.is_timeout(),
            e.is_connect(),
            e.is_redirect()
        ),
        // The error's own text can quote the temporary path (the user's name).
        UpdateFailure::Fetch(FetchError::Io(e)) => format!("io error: {:?}", e.kind()),
        UpdateFailure::Plugin(e) => error_detail(e),
    }
}

/// What the shared state holds: the update waiting for the click, and whether a click
/// is installing one (its download may last minutes: a check meanwhile must not
/// offer the same update again).
struct Slot<T> {
    ready: Option<T>,
    installing: bool,
}

impl<T> Slot<T> {
    /// Keeps `update` for the click, unless an install is under way (`false`).
    fn offer(&mut self, update: T) -> bool {
        if self.installing {
            return false;
        }
        self.ready = Some(update);
        true
    }

    /// The click: takes the ready update and marks the install, in one step (a
    /// second click finds nothing).
    fn begin_install(&mut self) -> Option<T> {
        let update = self.ready.take()?;
        self.installing = true;
        Some(update)
    }

    /// Whether a check has nothing to do: an update waits, or one is installing.
    fn busy(&self) -> bool {
        self.ready.is_some() || self.installing
    }
}

/// Managed state: the update found and verified, waiting for the click. Only its
/// descriptor is kept (version, URL, signature), never the installer bytes: the
/// click downloads and verifies the package again before installing it.
pub struct UpdateState(Mutex<Slot<Update>>);

impl Default for UpdateState {
    fn default() -> Self {
        Self(Mutex::new(Slot {
            ready: None,
            installing: false,
        }))
    }
}

impl UpdateState {
    fn lock(&self) -> std::sync::MutexGuard<'_, Slot<Update>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Marks the install as under way until dropped (refused, failed, or done): the
/// checks resume.
struct InstallGuard(AppHandle);

impl Drop for InstallGuard {
    fn drop(&mut self) {
        if let Some(state) = self.0.try_state::<UpdateState>() {
            state.lock().installing = false;
        }
    }
}

/// The version ready to install (shown in the tray menu).
pub fn ready_version(app: &AppHandle) -> Option<String> {
    let state = app.try_state::<UpdateState>()?;
    let ready = state.lock();
    ready.ready.as_ref().map(|u| u.version.clone())
}

fn take_ready(app: &AppHandle) -> Option<Update> {
    app.try_state::<UpdateState>()?.lock().ready.take()
}

/// Forgets the ready update (updates turned off in the settings). `true` if there
/// was one (the tray then needs a refresh).
pub fn drop_ready(app: &AppHandle) -> bool {
    let dropped = take_ready(app).is_some();
    if dropped {
        tracing::info!("ready update dropped (updates turned off)");
    }
    dropped
}

/// The client of one installer download: [`client_builder`], plus what the update
/// says about its requests (headers, proxy), as the plugin's own download applies it.
fn download_client(update: &Update) -> Result<reqwest::Client, FetchError> {
    // The plugin leaves `Update::timeout` unset (its own download then has no time
    // limit): this one is bounded all the same.
    let mut timeouts = Timeouts::INSTALLER;
    if let Some(total) = update.timeout {
        timeouts.total = total;
    }
    // On a redirect to another host the HTTP library drops only `Authorization`,
    // `Cookie`, `Proxy-Authorization` and `WWW-Authenticate`: any other header
    // here follows to the redirect's target (as with the plugin's own download).
    // The application sets none; a secret must never be put in one.
    let mut builder = client_builder(timeouts).default_headers(update.headers.clone());
    if update.no_proxy {
        builder = builder.no_proxy();
    } else if let Some(proxy) = &update.proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy.as_str())?);
    }
    Ok(builder.build()?)
}

/// Downloads the package of `update` and verifies it against the trusted key (the
/// plugin refuses a package that does not match its signature, or a signature
/// that does not carry the announced version). The download stops past
/// [`MAX_INSTALLER_BYTES`]; the plugin's own `download`, unbounded, is not used.
/// Used at each check, the bytes then dropped, and again at the click, just before
/// installing.
pub async fn download_verified(update: &Update) -> Result<Vec<u8>, UpdateFailure> {
    download_verified_in(update, &std::env::temp_dir()).await
}

/// [`download_verified`] through a temporary file in `dir`, removed before returning
/// whatever the outcome.
pub async fn download_verified_in(update: &Update, dir: &Path) -> Result<Vec<u8>, UpdateFailure> {
    let client = download_client(update)?;
    let url = update.download_url.as_str();
    let (mut file, _) = fetch_bounded(&client, url, MAX_INSTALLER_BYTES, dir).await?;
    let bytes = read_capped(file.as_file_mut(), MAX_INSTALLER_BYTES)?;
    drop(file);
    update.verify(&bytes)?;
    Ok(bytes)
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

/// Starts the check loop, unless this build has no update source. Also removes, in
/// the background, the temporary files that interrupted downloads left behind.
pub fn spawn(app: AppHandle, core: AppCore) {
    tauri::async_runtime::spawn_blocking(|| {
        let removed = remove_stale_downloads(&std::env::temp_dir(), STALE_DOWNLOAD_AGE);
        if removed > 0 {
            tracing::info!(removed, "left-over update downloads removed");
        }
    });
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
    if app
        .try_state::<UpdateState>()
        .is_some_and(|state| state.lock().busy())
    {
        return;
    }
    let update = match check_update(app, src).await {
        Ok(Some(update)) => update,
        Ok(None) => {
            tracing::info!("no update available");
            return;
        }
        Err(e) => {
            tracing::warn!(
                kind = failure_kind(&e),
                detail = %failure_detail(&e),
                "update check failed"
            );
            return;
        }
    };
    if let Err(kind) = require_https_download(&update) {
        tracing::warn!(kind, version = %update.version, "update download url is not https");
        return;
    }
    // Verified now so that « prête » is only offered for a package that matches the
    // trusted key; the bytes are not kept.
    let size = match download_verified(&update).await {
        Ok(bytes) => bytes.len(),
        Err(e) => {
            log_refused(&e, &update.version);
            return;
        }
    };
    let version = update.version.clone();
    tracing::info!(%version, size, "update found and verified");
    // The setting may have been turned off during the download.
    if !core.node().config().await.updates_enabled {
        tracing::info!("updates turned off meanwhile: not offered");
        return;
    }
    // Not kept while a click is installing (this check began before it).
    let offered = app
        .try_state::<UpdateState>()
        .is_some_and(|state| state.lock().offer(update));
    if !offered {
        tracing::info!("install under way: not offered");
        return;
    }
    toast(app, &ready_toast(&version));
    tray::refresh(app, core).await;
}

fn log_refused(failure: &UpdateFailure, version: &str) {
    tracing::warn!(
        kind = failure_kind(failure),
        detail = %failure_detail(failure),
        version,
        "update download refused"
    );
}

/// The click on « Installer la mise à jour »: the policy and the setting are read
/// once more, the package is downloaded and verified again, then the node stops and
/// the installer runs (passive; it restarts the application).
pub async fn install(app: &AppHandle, core: &AppCore) {
    // Taken and marked under way: a second click does nothing, and no check offers
    // the same update again until this install ends (refused, failed or done).
    let Some(update) = app
        .try_state::<UpdateState>()
        .and_then(|state| state.lock().begin_install())
    else {
        return;
    };
    let _installing = InstallGuard(app.clone());
    // The offer is gone from the menu from now on, whatever the outcome.
    tray::refresh(app, core).await;
    // Setting and policy are read before the download and again after it (it may
    // last minutes), right before the node stops: turned off meanwhile, nothing is
    // installed. Before the node stops, a failure leaves the application running.
    let download = async {
        require_https_download(&update).map_err(|kind| {
            tracing::warn!(kind, version = %update.version, "update download url is not https");
        })?;
        download_verified(&update)
            .await
            .map_err(|e| log_refused(&e, &update.version))
    };
    let policy = || async {
        let setting = core.node().config().await.updates_enabled;
        current_policy(setting, true)
    };
    let bytes = match gated_download(policy, download).await {
        Ok(bytes) => bytes,
        Err(GateOutcome::Refused(text)) => {
            tracing::info!(policy = text.is_some(), "update install refused");
            if let Some(text) = text {
                toast(app, &text);
            }
            return;
        }
        Err(GateOutcome::Failed(())) => {
            toast(app, &download_failed());
            return;
        }
    };
    tracing::info!(version = %update.version, "installing the update");
    core.shutdown().await;
    match update.install(&bytes) {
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
                tauri::async_runtime::spawn_blocking(|| message_box(&install_failed(), true)).await;
            crate::shell::restart(app, core).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Slot;

    fn slot() -> Slot<u8> {
        Slot {
            ready: None,
            installing: false,
        }
    }

    #[test]
    fn a_check_has_nothing_to_do_while_an_update_waits_or_installs() {
        let mut s = slot();
        assert!(!s.busy());
        assert!(s.offer(1));
        assert!(s.busy());
        // The click: the update leaves the slot but the install keeps the checks off.
        assert_eq!(s.begin_install(), Some(1));
        assert!(s.ready.is_none() && s.busy());
        // A second click finds nothing.
        assert_eq!(s.begin_install(), None);
        // A check that began before the click cannot re-offer the update.
        assert!(!s.offer(1));
        assert!(s.ready.is_none());
        // The install ended (refused or failed): the checks resume.
        s.installing = false;
        assert!(!s.busy());
        assert!(s.offer(2));
    }
}
