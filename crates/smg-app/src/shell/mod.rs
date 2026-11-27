//! The Tauri shell: process start-up (logs, single instance), the tray icon and the
//! on-demand settings window. No WebView exists until a page is opened.

pub mod tray;
pub mod window;

use std::ffi::OsString;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use smg_core::clipboard::windows::WindowsClipboard;
use smg_core::clipboard::Clipboard;
use smg_core::instance::{InstanceLock, INSTANCE_LOCK_NAME};
use smg_core::node::NodeError;
use smg_core::store::{default_data_dir, DpapiProtector};
use tauri::{AppHandle, Manager, RunEvent};
use tokio::sync::broadcast::error::RecvError;

use crate::app_core::{AppCore, AppOptions};
use window::{open_page, Page};

/// Shown when another instance holds the lock, in this session or in another
/// Windows session (whose icon this user cannot see).
pub const ALREADY_RUNNING: &str = "Share My Glue est déjà lancé sur cette machine : son icône \
     est dans la zone de notification (ou dans la session d'un autre utilisateur Windows).";

/// Daily log files kept in `<data_dir>\journaux`.
const LOG_FILES_KEPT: usize = 7;
const LOG_FILE_NAME: &str = "smg-app.log";
/// After a restart, how long the new process waits for the old one to let go.
const RESTART_LOCK_WAIT: Duration = Duration::from_secs(5);
/// Bound on the node shutdown when the process exits.
const EXIT_SHUTDOWN_BOUND: Duration = Duration::from_secs(3);

/// Command line of `smg-app`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Args {
    /// Launched by Windows at sign-in: never opens a window.
    pub demarrage: bool,
    /// Launched by [`restart`]: waits for the previous process to release the lock.
    pub apres_redemarrage: bool,
    /// Test instance on another data folder (default: `%LOCALAPPDATA%\ShareMyGlue`).
    pub data_dir: Option<PathBuf>,
}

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
                _ => {}
            }
        }
        out
    }

    /// Arguments for the process started by [`restart`].
    fn restart_args(&self) -> Vec<OsString> {
        let mut out = vec![OsString::from("--apres-redemarrage")];
        if let Some(dir) = &self.data_dir {
            out.push("--data-dir".into());
            out.push(dir.clone().into_os_string());
        }
        out
    }
}

/// Keeps the newest `keep` files named `<file_name>*` in `dir` (the daily appender
/// suffixes the date, so the names sort by age) and deletes the others.
pub fn prune_logs(dir: &Path, file_name: &str, keep: usize) -> io::Result<()> {
    let mut logs: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| e.file_name().to_string_lossy().starts_with(file_name))
        .map(|e| e.path())
        .collect();
    logs.sort();
    let excess = logs.len().saturating_sub(keep);
    for old in &logs[..excess] {
        std::fs::remove_file(old)?;
    }
    Ok(())
}

/// INFO logs to `<data_dir>\journaux\smg-app.log.<date>` (metadata only).
fn init_logs(data_dir: &Path) -> io::Result<()> {
    let dir = data_dir.join("journaux");
    std::fs::create_dir_all(&dir)?;
    // Before the appender opens today's file: at most 7 remain with it.
    prune_logs(&dir, LOG_FILE_NAME, LOG_FILES_KEPT - 1)?;
    // A blocking writer: the event loop may end the process without unwinding, so a
    // background writer's buffer could be lost.
    let appender = tracing_appender::rolling::daily(&dir, LOG_FILE_NAME);
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(appender)
        .try_init()
        .map_err(io::Error::other)
}

/// A modal message box titled « Share My Glue ».
pub fn message_box(text: &str, error: bool) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND,
    };
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let (text, title) = (wide(text), wide("Share My Glue"));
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
    tracing::error!(reason, "start-up failed");
    message_box(
        &format!("Share My Glue n'a pas pu démarrer : {reason}"),
        true,
    );
    ExitCode::FAILURE
}

/// Start-up errors in French. (The full GUI wording of node errors lives with the
/// settings commands.)
fn describe_start_error(error: &NodeError) -> String {
    match error {
        NodeError::Transport(e) => format!(
            "le port réseau est indisponible (une autre application l'utilise peut-être) ({e})."
        ),
        // An unreadable identity is already a complete French message.
        NodeError::Io(e) => e.to_string(),
        other => other.to_string(),
    }
}

/// Restart with the same data folder: stops the node, starts a new process with
/// `--apres-redemarrage` (it waits for this one to release the lock), then exits.
pub async fn restart(app: &AppHandle, core: &AppCore) {
    core.shutdown().await;
    let args = app.state::<Args>().restart_args();
    match std::env::current_exe().and_then(|exe| std::process::Command::new(exe).args(args).spawn())
    {
        Ok(_) => tracing::info!("restarting"),
        Err(e) => tracing::error!(error = %e, "cannot start the new process"),
    }
    app.exit(0);
}

async fn follow_node_events(app: AppHandle, core: AppCore) {
    let mut events = core.node().events();
    tray::refresh(&app, &core).await;
    // A lagged receiver missed events: the status is read afresh anyway. Closed =
    // the node stopped.
    while let Ok(_) | Err(RecvError::Lagged(_)) = events.recv().await {
        tray::refresh(&app, &core).await;
    }
}

pub fn run(args: Args) -> ExitCode {
    let data_dir = match args.data_dir.clone().map_or_else(default_data_dir, Ok) {
        Ok(d) => d,
        Err(e) => return fail(&format!("dossier des données introuvable ({e}).")),
    };
    if let Err(e) = init_logs(&data_dir) {
        // Still usable without logs.
        eprintln!("journaux indisponibles : {e}");
    }
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        demarrage = args.demarrage,
        apres_redemarrage = args.apres_redemarrage,
        "smg-app starting"
    );

    // Blocking (sleeps between tries): taken here, before any async runtime.
    let lock = if args.apres_redemarrage {
        InstanceLock::acquire_waiting(INSTANCE_LOCK_NAME, RESTART_LOCK_WAIT)
    } else {
        InstanceLock::acquire(INSTANCE_LOCK_NAME)
    };
    let _instance = match lock {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            tracing::info!("another instance is running");
            message_box(ALREADY_RUNNING, false);
            return ExitCode::SUCCESS;
        }
        Err(e) => return fail(&format!("verrou d'instance indisponible ({e}).")),
    };

    let open_join = !args.demarrage;
    let app = tauri::Builder::default()
        .manage(args)
        .setup(move |app| {
            // Setup runs inside the event loop, where Tauri panics on an error:
            // report it and leave the process here instead.
            if let Err(reason) = setup(app.handle(), data_dir, open_join) {
                let _ = fail(&reason);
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
            tracing::info!("smg-app stopped");
        }
        _ => {}
    });
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn setup(app: &AppHandle, data_dir: PathBuf, open_join: bool) -> Result<(), String> {
    let clipboard = WindowsClipboard::start()
        .map_err(|e| format!("presse-papiers Windows inaccessible ({e})."))?;
    let core = tauri::async_runtime::block_on(AppCore::start(AppOptions {
        data_dir,
        mdns: true,
        protector: Arc::new(DpapiProtector),
        clipboard: clipboard as Arc<dyn Clipboard>,
        bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port_override: None,
    }))
    .map_err(|e| describe_start_error(&e))?;
    app.manage(core.clone());
    tray::build_tray(app, core.clone()).map_err(|e| format!("icône indisponible ({e})."))?;
    let in_group = tauri::async_runtime::block_on(core.status()).in_group;
    tauri::async_runtime::spawn(follow_node_events(app.clone(), core));
    if open_join && !in_group {
        if let Err(e) = open_page(app, Page::Rejoindre) {
            tracing::warn!(error = %e, "cannot open the settings window");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            b.restart_args(),
            ["--apres-redemarrage", "--data-dir", r"C:\t"].map(OsString::from)
        );
        assert_eq!(parse(&["--data-dir"]).data_dir, None);
    }

    #[test]
    fn old_logs_are_pruned() {
        let dir = tempfile::tempdir().unwrap();
        for day in 1..=9 {
            std::fs::write(dir.path().join(format!("smg-app.log.2026-11-0{day}")), "x").unwrap();
        }
        std::fs::write(dir.path().join("autre.txt"), "x").unwrap();
        prune_logs(dir.path(), "smg-app.log", 6).unwrap();
        let mut left: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut expected: Vec<String> = (4..=9)
            .map(|d| format!("smg-app.log.2026-11-0{d}"))
            .collect();
        expected.insert(0, "autre.txt".to_string());
        assert_eq!(left, expected);
        // Fewer than `keep`: nothing deleted.
        prune_logs(dir.path(), "smg-app.log", 10).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 7);
    }

    #[test]
    fn already_running_names_both_cases() {
        assert!(ALREADY_RUNNING.contains("déjà lancé"));
        assert!(ALREADY_RUNNING.contains("zone de notification"));
        assert!(ALREADY_RUNNING.contains("autre utilisateur"));
    }
}
