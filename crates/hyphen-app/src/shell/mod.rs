//! The Tauri shell: process start-up (single instance, then logs), the tray icon and the
//! on-demand settings window. No WebView exists until a page is opened.

pub mod commands;
pub mod notify;
pub mod tray;
pub mod updater;
pub mod window;

use std::ffi::OsString;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyphen_core::clipboard::windows::WindowsClipboard;
use hyphen_core::clipboard::Clipboard;
use hyphen_core::config::Config;
use hyphen_core::instance::{InstanceLock, START_LOCK_WAIT};
use hyphen_core::node::{NodeError, NodeEvent};
use hyphen_core::store::{default_data_dir, DpapiProtector};
use hyphen_core::transport::TransportError;
use tauri::{AppHandle, Manager, RunEvent};
use tokio::sync::broadcast::error::RecvError;
use tracing_appender::rolling::{RollingFileAppender, Rotation};

use crate::app_core::{AppCore, AppOptions};
use crate::autostart::{reconcile, RunKey};
use crate::messages::{describe_error, AUTOSTART_NOT_CHANGED};
use notify::{names_may_change, Followed, Names, Notifier};
use window::{open_page, Page};

/// Shown when this user's lock on the data folder is held: Hyphen runs in this
/// Windows session or in another one of theirs (whose icon is not visible here).
pub const ALREADY_RUNNING: &str = "Hyphen est déjà lancé pour votre compte Windows : son \
     icône est dans la zone de notification (ou dans une autre de vos sessions Windows).";

/// Daily log files kept in `<data_dir>\journaux`.
const LOG_FILES_KEPT: usize = 7;
const LOG_FILE_NAME: &str = "hyphen-app.log";
/// After a restart, how long the new process waits for the old one to let go.
const RESTART_LOCK_WAIT: Duration = Duration::from_secs(5);
/// Bound on the node shutdown when the process exits.
const EXIT_SHUTDOWN_BOUND: Duration = Duration::from_secs(3);

/// Command line of `hyphen-app`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Args {
    /// Launched by Windows at sign-in: never opens a window.
    pub demarrage: bool,
    /// Launched by [`restart`]: waits for the previous process to release the lock.
    pub apres_redemarrage: bool,
    /// Test instance on another data folder (default: `%LOCALAPPDATA%\HyphenData`).
    pub data_dir: Option<PathBuf>,
    /// `--page <anchor>`: page opened at start (a restart reopens the settings).
    pub page: Option<Page>,
}

/// The data folder in use (managed state): the WebView profile lives under it.
#[derive(Debug, Clone)]
pub struct DataDir(pub PathBuf);

impl Args {
    pub fn from_env() -> Args {
        Args::parse(std::env::args_os().skip(1))
    }

    /// Unknown arguments are ignored (logged once the logs are open).
    pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Args {
        let mut out = Args::default();
        let mut it = args.into_iter();
        while let Some(arg) = it.next() {
            match arg.to_str() {
                Some("--demarrage") => out.demarrage = true,
                Some("--apres-redemarrage") => out.apres_redemarrage = true,
                Some("--data-dir") => out.data_dir = it.next().map(PathBuf::from),
                Some("--page") => {
                    out.page = it
                        .next()
                        .and_then(|a| a.to_str().and_then(Page::from_anchor))
                }
                _ => {}
            }
        }
        out
    }

    /// Arguments for the process started by [`restart`]: it reopens the settings.
    fn restart_args(&self) -> Vec<OsString> {
        let mut out = vec![
            OsString::from("--apres-redemarrage"),
            "--page".into(),
            Page::Reglages.anchor().into(),
        ];
        if let Some(dir) = &self.data_dir {
            out.push("--data-dir".into());
            out.push(dir.clone().into_os_string());
        }
        out
    }
}

/// Daily files `<dir>\hyphen-app.log.<date>`. With `Some(n)` the appender deletes the
/// oldest beyond `n` at start and at each rotation, best-effort: a file it cannot
/// delete stays and logging goes on. With `None` it deletes nothing.
fn log_appender(dir: &Path, max_files: Option<usize>) -> io::Result<RollingFileAppender> {
    std::fs::create_dir_all(dir)?;
    let mut builder = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(LOG_FILE_NAME);
    if let Some(n) = max_files {
        builder = builder.max_log_files(n);
    }
    builder.build(dir).map_err(io::Error::other)
}

/// INFO logs to `<data_dir>\journaux\hyphen-app.log.<date>` (metadata only).
fn init_logs(data_dir: &Path, max_files: Option<usize>) -> io::Result<()> {
    // A blocking writer: the event loop may end the process without unwinding, so a
    // background writer's buffer could be lost.
    let appender = log_appender(&data_dir.join("journaux"), max_files)?;
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(appender)
        .try_init()
        .map_err(io::Error::other)
}

/// A modal message box titled « Hyphen ».
pub fn message_box(text: &str, error: bool) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND,
    };
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let (text, title) = (wide(text), wide("Hyphen"));
    let icon = if error {
        MB_ICONERROR
    } else {
        MB_ICONINFORMATION
    };
    // SAFETY: both strings are NUL-terminated and outlive the call; no owner window.
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | icon | MB_SETFOREGROUND,
        );
    }
}

fn fail(reason: &str) -> ExitCode {
    fail_with(&start_failed(reason))
}

/// Start-up failure text for a short `reason` (lower case, ends with a period).
fn start_failed(reason: &str) -> String {
    format!("Hyphen n'a pas pu démarrer : {reason}")
}

/// Start-up failure text for a node error, in the window's words
/// ([`describe_error`]: complete sentences).
fn start_failed_node(message: &str) -> String {
    format!("Hyphen n'a pas pu démarrer.\n\n{message}")
}

/// Start-up failure text: a bind failure with `AddrInUse` or `PermissionDenied`
/// names the port.
pub fn start_failure_text(e: &NodeError, port: u16, data_dir: &Path) -> String {
    match e {
        NodeError::Transport(TransportError::Bind(bind))
            if matches!(
                bind.kind(),
                io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
            ) =>
        {
            port_in_use(port, data_dir)
        }
        e => describe_error(e),
    }
}

/// `port` is taken. The instance lock is per user, so another Windows user's Hyphen
/// is only met here. Names the `config.toml` of `data_dir`, which a first start may
/// not have written yet.
pub fn port_in_use(port: u16, data_dir: &Path) -> String {
    let config = std::path::absolute(data_dir)
        .unwrap_or_else(|_| data_dir.to_path_buf())
        .join("config.toml");
    // The example is never the taken port.
    let other: u16 = if port == 47_601 { 47_602 } else { 47_601 };
    format!(
        "Le port UDP {port} est déjà utilisé sur cette machine, peut-être par Hyphen ouvert \
         par un autre utilisateur Windows, ou par une autre application. Fermez l'autre \
         instance, ou choisissez un autre port : ajoutez ou modifiez la ligne \
         « port = {other} » dans {} (créez le fichier s'il n'existe pas), puis relancez \
         Hyphen.",
        config.display()
    )
}

/// Logs `text` (metadata only: error kinds and messages, never clipboard content)
/// and shows it.
fn fail_with(text: &str) -> ExitCode {
    tracing::error!(reason = text, "start-up failed");
    message_box(text, true);
    ExitCode::FAILURE
}

/// Restart with the same data folder: stops the node, starts a new process with
/// `--apres-redemarrage` (it waits for this one to release the lock) that reopens
/// the settings, then exits.
pub async fn restart(app: &AppHandle, core: &AppCore) {
    core.shutdown().await;
    let args = app.state::<Args>().restart_args();
    match std::env::current_exe().and_then(|exe| std::process::Command::new(exe).args(args).spawn())
    {
        Ok(_) => {
            tracing::info!("restarting");
            app.exit(0);
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot start the new process");
            message_box(&restart_failed_text(&e), true);
            app.exit(1);
        }
    }
}

fn restart_failed_text(error: &io::Error) -> String {
    format!("Hyphen n'a pas pu redémarrer ({error}). Relancez-le depuis le menu Démarrer.")
}

/// Whether this process owns the per-user Run value: not a test instance on
/// another data folder (`--data-dir`), which must never rewrite it.
#[derive(Debug, Clone, Copy)]
pub struct OwnsAutostart(pub bool);

/// Reconciles `HKCU\…\Run` with `wanted` (`Config::autostart`) for this exe.
/// `Err`: the banner text « Démarrage automatique non modifié. ».
pub fn apply_autostart(app: &AppHandle, wanted: bool) -> Result<(), String> {
    if !app.try_state::<OwnsAutostart>().is_some_and(|o| o.0) {
        tracing::info!("autostart left as is (test instance)");
        return Ok(());
    }
    std::env::current_exe()
        .and_then(|exe| reconcile(&RunKey::user_run(), wanted, &exe))
        .map(|()| tracing::info!(wanted, "autostart reconciled"))
        .map_err(|e| {
            tracing::warn!(kind = ?e.kind(), wanted, "autostart not changed");
            AUTOSTART_NOT_CHANGED.to_string()
        })
}

async fn follow_node_events(app: AppHandle, core: AppCore) {
    // From the start of the node: what it reported before this task ran, too.
    let mut events = notify::subscribe(&core);
    let mut notifier = Notifier::new();
    let mut names = Names::default();
    names.refresh(&core).await;
    tray::refresh(&app, &core).await;
    // Told to the window once the events at hand are read: once for a burst.
    let mut window_stale = false;
    // Events were lost: the states they may have told are to be checked.
    let mut states_to_check = false;
    // A lagged receiver missed events: the status is read afresh anyway. Closed =
    // the node stopped.
    loop {
        // Once the rest is read, so that what it still tells is not told twice.
        if states_to_check && events.is_empty() {
            notify::notify_untold_states(&app, &core, &mut notifier, &mut names).await;
            states_to_check = false;
        }
        match notify::next_followed(&mut events, notifier.summary_due()).await {
            Followed::SummaryDue => notify::notify_summary(&app, &core, &mut notifier).await,
            Followed::Event(Ok(event)) => {
                if names_may_change(&event) {
                    names.refresh(&core).await;
                }
                notify::notify(&app, &core, &mut notifier, &names, &event).await;
                tray::refresh(&app, &core).await;
                // The window shows « {nom} a rejoint le groupe. », the banners
                // and the pending changes even when the tray itself did not change.
                window_stale |= notify::changes_window(&event);
                if window_stale && events.is_empty() {
                    tray::notify_window(&app);
                    window_stale = false;
                }
                // The « Ajouter une machine » page shows it too.
                if event == NodeEvent::OutdatedPairingAttempt {
                    tray::notify_window_outdated_pairing(&app);
                }
            }
            Followed::Event(Err(RecvError::Lagged(missed))) => {
                tracing::info!(missed, "node events missed");
                notifier.missed(Instant::now());
                states_to_check = true;
                names.refresh(&core).await;
                tray::refresh(&app, &core).await;
                tray::notify_window(&app);
            }
            Followed::Event(Err(RecvError::Closed)) => break,
        }
    }
}

/// Why this process must not start.
#[derive(Debug)]
enum Refused {
    /// Another instance holds the lock.
    AlreadyRunning,
    /// The lock itself failed.
    Lock(io::Error),
}

/// Takes the instance lock, then opens the logs: only the holder writes there and
/// prunes old files, so a refused second launch leaves them as they were. A lock
/// that fails is still logged, with nothing deleted. Every start waits a moment for
/// the lock (longer after a restart). Blocks the calling thread.
/// `open_logs(data_dir, max_files)` is [`init_logs`] (a closure in tests: the
/// global subscriber is set once).
fn lock_then_open_logs(
    data_dir: &Path,
    apres_redemarrage: bool,
    open_logs: impl FnOnce(&Path, Option<usize>),
) -> Result<InstanceLock, Refused> {
    let wait = if apres_redemarrage {
        RESTART_LOCK_WAIT
    } else {
        START_LOCK_WAIT
    };
    match InstanceLock::acquire_waiting(data_dir, wait) {
        Ok(Some(lock)) => {
            open_logs(data_dir, Some(LOG_FILES_KEPT));
            Ok(lock)
        }
        Ok(None) => Err(Refused::AlreadyRunning),
        Err(e) => {
            open_logs(data_dir, None);
            Err(Refused::Lock(e))
        }
    }
}

pub fn run(args: Args) -> ExitCode {
    let data_dir = match args.data_dir.clone().map_or_else(default_data_dir, Ok) {
        Ok(d) => d,
        Err(e) => return fail(&format!("dossier des données introuvable ({e}).")),
    };
    // Blocking (sleeps between tries): taken here, before any async runtime.
    let claimed = lock_then_open_logs(&data_dir, args.apres_redemarrage, |dir, max_files| {
        if let Err(e) = init_logs(dir, max_files) {
            // Still usable without logs.
            eprintln!("journaux indisponibles : {e}");
        }
    });
    let _instance = match claimed {
        Ok(lock) => lock,
        Err(Refused::AlreadyRunning) => {
            message_box(ALREADY_RUNNING, false);
            return ExitCode::SUCCESS;
        }
        Err(Refused::Lock(e)) => return fail(&format!("verrou d'instance indisponible ({e}).")),
    };
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        demarrage = args.demarrage,
        apres_redemarrage = args.apres_redemarrage,
        "hyphen-app starting"
    );

    let open_join = !args.demarrage;
    let owns_autostart = OwnsAutostart(args.data_dir.is_none());
    let start_page = args.page;
    let app = tauri::Builder::default()
        .manage(args)
        .manage(DataDir(data_dir.clone()))
        .manage(owns_autostart)
        .manage(commands::RestartGuard::default())
        .manage(updater::UpdateState::default())
        .plugin(tauri_plugin_notification::init())
        .plugin(updater::plugin())
        .invoke_handler(commands::handler())
        .setup(move |app| {
            // Setup runs inside the event loop, where Tauri panics on an error:
            // report it and leave the process here instead.
            if let Err(text) = setup(app.handle(), data_dir, open_join, start_page) {
                let _ = fail_with(&text);
                std::process::exit(1);
            }
            Ok(())
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(app) => app,
        Err(e) => return fail(&format!("{e}.")),
    };

    let code = app.run_return(|app, event| match event {
        // Closing the window keeps the tray; only an explicit exit has a code.
        RunEvent::ExitRequested {
            code: None, api, ..
        } => api.prevent_exit(),
        RunEvent::Exit => {
            if let Some(core) = app.try_state::<AppCore>() {
                let core = core.inner().clone();
                tauri::async_runtime::block_on(async {
                    let _ = tokio::time::timeout(EXIT_SHUTDOWN_BOUND, core.shutdown()).await;
                });
            }
            tracing::info!("hyphen-app stopped");
        }
        _ => {}
    });
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn setup(
    app: &AppHandle,
    data_dir: PathBuf,
    open_join: bool,
    start_page: Option<Page>,
) -> Result<(), String> {
    // `Err`: the complete text of the failure message.
    let clipboard = WindowsClipboard::start()
        .map_err(|e| start_failed(&format!("presse-papiers Windows inaccessible ({e}).")))?;
    let core = tauri::async_runtime::block_on(AppCore::start(AppOptions {
        data_dir: data_dir.clone(),
        mdns: true,
        protector: Arc::new(DpapiProtector),
        clipboard: clipboard as Arc<dyn Clipboard>,
        bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port_override: None,
    }))
    .map_err(|e| {
        // The window wording hides details: the cause goes to the logs.
        tracing::error!(error = %e, "node start failed");
        // Without `port_override`, the port bound is the one in `config.toml`.
        let port = Config::load(&data_dir).port;
        start_failed_node(&start_failure_text(&e, port, &data_dir))
    })?;
    app.manage(core.clone());
    let autostart = tauri::async_runtime::block_on(core.node().config()).autostart;
    // Never fatal: a failure is logged.
    let _ = apply_autostart(app, autostart);
    tray::build_tray(app, core.clone())
        .map_err(|e| start_failed(&format!("icône indisponible ({e}).")))?;
    let in_group = tauri::async_runtime::block_on(core.status()).in_group;
    // Never contacts anything in a build without an update source.
    updater::spawn(app.clone(), core.clone());
    tauri::async_runtime::spawn(notify::startup_notice(app.clone(), core.clone()));
    tauri::async_runtime::spawn(notify::deskflow_reminder(app.clone(), core.clone()));
    tauri::async_runtime::spawn(follow_node_events(app.clone(), core));
    let page = start_page.or((open_join && !in_group).then_some(Page::Rejoindre));
    if let Some(page) = page {
        if let Err(e) = open_page(app, page) {
            tracing::warn!(error = %e, "cannot open the settings window");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyphen_core::instance::INSTANCE_LOCK_FILE;

    fn parse(args: &[&str]) -> Args {
        Args::parse(args.iter().map(OsString::from))
    }

    #[test]
    fn args_are_parsed() {
        assert_eq!(parse(&[]), Args::default());
        let a = parse(&["--demarrage", "--inconnu"]);
        assert!(a.demarrage && !a.apres_redemarrage && a.data_dir.is_none());
        let b = parse(&["--apres-redemarrage", "--data-dir", r"C:\t"]);
        assert!(b.apres_redemarrage && !b.demarrage);
        assert_eq!(b.data_dir.as_deref(), Some(Path::new(r"C:\t")));
        assert_eq!(b.page, None);
        assert_eq!(
            b.restart_args(),
            [
                "--apres-redemarrage",
                "--page",
                "reglages",
                "--data-dir",
                r"C:\t"
            ]
            .map(OsString::from)
        );
        // A restarted process reopens the settings.
        assert_eq!(Args::parse(b.restart_args()).page, Some(Page::Reglages));
        assert_eq!(parse(&["--data-dir"]).data_dir, None);
        assert_eq!(parse(&["--page", "inconnue"]).page, None);
        assert_eq!(parse(&["--page", "a-propos"]).page, Some(Page::APropos));
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    fn old_logs(dir: &Path, n: u32) {
        for day in 1..=n {
            std::fs::write(dir.join(format!("hyphen-app.log.2020-01-{day:02}")), "x").unwrap();
            // Creation times order the files.
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn logs_keep_seven_files() {
        let dir = tempfile::tempdir().unwrap();
        old_logs(dir.path(), 9);
        std::fs::write(dir.path().join("autre.txt"), "x").unwrap();
        let _appender = log_appender(dir.path(), Some(LOG_FILES_KEPT)).unwrap();
        let left = names(dir.path());
        // Today's file + the 6 newest old ones; other files untouched.
        assert_eq!(left.len(), 8, "{left:?}");
        assert!(left.contains(&"autre.txt".to_string()));
        for day in 1..=3 {
            assert!(!left.contains(&format!("hyphen-app.log.2020-01-{day:02}")));
        }
        for day in 4..=9 {
            assert!(left.contains(&format!("hyphen-app.log.2020-01-{day:02}")));
        }
    }

    #[test]
    fn an_undeletable_old_log_never_prevents_logging() {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        use tracing_subscriber::fmt::MakeWriter;

        let dir = tempfile::tempdir().unwrap();
        old_logs(dir.path(), 9);
        // Held open without FILE_SHARE_DELETE: it cannot be deleted.
        let locked = dir.path().join("hyphen-app.log.2020-01-01");
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1) // FILE_SHARE_READ
            .open(&locked)
            .unwrap();
        let appender = log_appender(dir.path(), Some(LOG_FILES_KEPT)).unwrap();
        assert!(locked.exists());
        let mut w = appender.make_writer();
        w.write_all(b"ligne\n").unwrap();
        w.flush().unwrap();
        let today = names(dir.path())
            .into_iter()
            .find(|n| !n.starts_with("hyphen-app.log.2020"))
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join(today)).unwrap(),
            "ligne\n"
        );
    }

    #[test]
    fn restart_failure_text() {
        let t = restart_failed_text(&io::Error::other("x"));
        assert!(t.starts_with("Hyphen n'a pas pu redémarrer"));
    }

    #[test]
    fn already_running_names_both_cases() {
        assert!(ALREADY_RUNNING.contains("déjà lancé"));
        // The lock is per user: the icon is this user's, in this or another session.
        assert!(ALREADY_RUNNING.contains("votre compte Windows"));
        assert!(ALREADY_RUNNING.contains("zone de notification"));
    }

    fn bind_failure(kind: io::ErrorKind) -> NodeError {
        NodeError::Transport(TransportError::Bind(kind.into()))
    }

    #[test]
    fn port_conflict_text_names_the_port() {
        let data = Path::new(r"D:\essai\donnees");
        let failure_text = |e: &NodeError| start_failure_text(e, 47600, data);
        let text = failure_text(&bind_failure(io::ErrorKind::AddrInUse));
        assert_eq!(text, port_in_use(47600, data));
        // The file of the data folder in use (`--data-dir`), which may not exist yet.
        assert_eq!(
            text,
            "Le port UDP 47600 est déjà utilisé sur cette machine, peut-être par Hyphen \
             ouvert par un autre utilisateur Windows, ou par une autre application. Fermez \
             l'autre instance, ou choisissez un autre port : ajoutez ou modifiez la ligne \
             « port = 47601 » dans D:\\essai\\donnees\\config.toml (créez le fichier s'il \
             n'existe pas), puis relancez Hyphen."
        );
        // Held exclusively by another account's socket: Windows answers "access
        // denied" instead.
        assert_eq!(
            failure_text(&bind_failure(io::ErrorKind::PermissionDenied)),
            text
        );
        for other in [
            bind_failure(io::ErrorKind::AddrNotAvailable),
            NodeError::Io(io::ErrorKind::AddrInUse.into()),
        ] {
            assert_eq!(failure_text(&other), describe_error(&other));
        }
    }

    /// The suggested line never names the taken port, and a relative `--data-dir`
    /// is shown as a full path.
    #[test]
    fn port_conflict_text_suggests_another_port_and_a_full_path() {
        let text = port_in_use(47601, Path::new("essai"));
        assert!(text.contains("« port = 47602 »"), "{text}");
        let full = std::env::current_dir()
            .unwrap()
            .join("essai")
            .join("config.toml");
        assert!(text.contains(&full.display().to_string()), "{text}");
    }

    /// What the application does with the logs, without the global subscriber:
    /// opens the real appender and records `max_files`.
    fn claim(data: &Path, opened: &mut Vec<Option<usize>>) -> Result<InstanceLock, Refused> {
        lock_then_open_logs(data, false, |dir, max_files| {
            opened.push(max_files);
            drop(log_appender(&dir.join("journaux"), max_files).unwrap());
        })
    }

    /// A data folder with nine old log files; their names.
    fn data_with_old_logs() -> (tempfile::TempDir, Vec<String>) {
        let data = tempfile::tempdir().unwrap();
        let logs = data.path().join("journaux");
        std::fs::create_dir(&logs).unwrap();
        old_logs(&logs, 9);
        let before = names(&logs);
        (data, before)
    }

    #[test]
    fn a_refused_launch_writes_and_prunes_nothing() {
        let (data, before) = data_with_old_logs();
        let _running = InstanceLock::acquire(data.path()).unwrap().expect("first");
        let mut opened = Vec::new();
        assert!(matches!(
            claim(data.path(), &mut opened),
            Err(Refused::AlreadyRunning)
        ));
        assert!(opened.is_empty(), "{opened:?}");
        assert_eq!(names(&data.path().join("journaux")), before);
    }

    #[test]
    fn a_lock_failure_is_logged_without_pruning() {
        let (data, before) = data_with_old_logs();
        // A folder where the lock file goes: the lock cannot be opened.
        std::fs::create_dir(data.path().join(INSTANCE_LOCK_FILE)).unwrap();
        let mut opened = Vec::new();
        assert!(matches!(
            claim(data.path(), &mut opened),
            Err(Refused::Lock(_))
        ));
        assert_eq!(opened, [None]);
        let after = names(&data.path().join("journaux"));
        // Today's file is added, every old one stays.
        assert_eq!(after.len(), before.len() + 1, "{after:?}");
        assert!(before.iter().all(|n| after.contains(n)), "{after:?}");
    }

    #[test]
    fn the_holder_opens_the_logs_after_the_lock_and_prunes() {
        let (data, _) = data_with_old_logs();
        let mut held_at_open = false;
        let lock = lock_then_open_logs(data.path(), false, |dir, max_files| {
            held_at_open = InstanceLock::acquire(dir).unwrap().is_none();
            drop(log_appender(&dir.join("journaux"), max_files).unwrap());
        });
        assert!(lock.is_ok());
        assert!(held_at_open, "the logs were opened without the lock");
        assert_eq!(names(&data.path().join("journaux")).len(), LOG_FILES_KEPT);
    }

    /// An antivirus or an indexer may hold the file for a moment: no false
    /// « déjà lancé », on an ordinary start too.
    #[test]
    fn a_briefly_held_lock_file_is_waited_for() {
        let data = tempfile::tempdir().unwrap();
        let held = InstanceLock::acquire(data.path()).unwrap().expect("first");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            drop(held);
        });
        let claimed = claim(data.path(), &mut Vec::new());
        release.join().unwrap();
        assert!(claimed.is_ok(), "{claimed:?}");
    }

    /// Multiplier for wall-clock bounds (`HYPHEN_TEST_TIME_SCALE`, at least 1).
    fn time_scale() -> u32 {
        std::env::var("HYPHEN_TEST_TIME_SCALE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
            .max(1)
    }

    /// After a restart the new process waits 5 s for the old one to let go of
    /// the lock: a lock still held gives up no sooner, and not much later.
    #[test]
    fn a_restart_waits_five_seconds_for_the_lock() {
        let data = tempfile::tempdir().unwrap();
        let _old = InstanceLock::acquire(data.path()).unwrap().expect("first");
        let start = std::time::Instant::now();
        let claimed = lock_then_open_logs(data.path(), true, |_, _| {});
        let waited = start.elapsed();
        assert!(
            matches!(claimed, Err(Refused::AlreadyRunning)),
            "{claimed:?}"
        );
        assert!(waited >= Duration::from_secs(5), "{waited:?}");
        assert!(
            waited < Duration::from_secs(5) + Duration::from_secs(2) * time_scale(),
            "{waited:?}"
        );
    }

    /// The old process lets go 2 s after the restart started: later than an
    /// ordinary start waits, well within the restart's wait.
    #[test]
    fn a_restart_gets_a_lock_released_late() {
        let data = tempfile::tempdir().unwrap();
        let old = InstanceLock::acquire(data.path()).unwrap().expect("first");
        assert!(START_LOCK_WAIT < Duration::from_secs(2));
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            drop(old);
        });
        let claimed = lock_then_open_logs(data.path(), true, |_, _| {});
        release.join().unwrap();
        assert!(claimed.is_ok(), "{claimed:?}");
    }
}
