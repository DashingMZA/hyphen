//! Windows-only application: argument handling, node start-up and the command loop.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use hyphen_core::clipboard::windows::WindowsClipboard;
use hyphen_core::clipboard::Clipboard;
use hyphen_core::config::Config;
use hyphen_core::discovery::DiscoveredPeer;
use hyphen_core::identity::DeviceId;
use hyphen_core::instance::{InstanceLock, START_LOCK_WAIT};
use hyphen_core::membership::GroupId;
use hyphen_core::node::{
    Node, NodeError, NodeEvent, NodeHandle, NodeOptions, Rotation, RotationBlock, RotationExpect,
};
use hyphen_core::store::{default_data_dir, DpapiProtector};
use hyphen_core::transport::TransportError;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use windows_registry::{Key, Type, CURRENT_USER, LOCAL_MACHINE};
use zeroize::Zeroize;

use crate::command::{
    is_confirmation, parse_command, resolve_join_target, resolve_revoke, Command,
};
use crate::display::{
    connect_message, describe_error, describe_event_for, display_name, format_code, format_peers,
    is_silent, join_hint, missed_events, nearby_empty_message, port_in_use, reset_warning,
    restart_for_config, rotation_result, safe_name, stdin_error, AfterRotation, ALREADY_RUNNING,
    CONFIG_RELOADED, HELP, INVALID_CONFIG, OLD_GROUP_NOTICE, RETIRING,
};
use crate::input::ZeroizingLines;

/// The organization's policy key, under `HKEY_LOCAL_MACHINE` or
/// `HKEY_CURRENT_USER`, and its large-files value: the application's
/// (`hyphen-app`, `update.rs`).
const POLICY_SUBKEY: &str = r"Software\Policies\Hyphen";
const LARGE_FILES_POLICY_VALUE: &str = "DisableLargeFiles";

/// Whether the organization's policy (either hive) switches large files off. It
/// binds this tool as it binds the application, and is read once, at start.
fn large_files_blocked() -> bool {
    [LOCAL_MACHINE, CURRENT_USER]
        .into_iter()
        .any(|hive| policy_blocks(hive, POLICY_SUBKEY))
}

/// Whether `hive\subkey` holds the value as a `REG_DWORD` equal to 1.
fn policy_blocks(hive: &Key, subkey: &str) -> bool {
    hive.open(subkey).is_ok_and(|key| {
        // `get_u32` alone would also accept a QWORD.
        key.get_type(LARGE_FILES_POLICY_VALUE)
            .is_ok_and(|t| t == Type::U32)
            && key.get_u32(LARGE_FILES_POLICY_VALUE).is_ok_and(|v| v == 1)
    })
}

/// Clipboard shared between Windows PCs on the local network.
#[derive(Parser, Debug)]
#[command(
    name = "hyphen",
    version,
    disable_help_flag = true,
    disable_version_flag = true,
    help_template = "{about}\n\nUsage: {usage}\n\nOptions:\n{options}",
    override_usage = "hyphen [OPTIONS]"
)]
struct Args {
    /// Data folder (default: %LOCALAPPDATA%\HyphenData)
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
    /// UDP listening port, 1 to 65535 (replaces the one in config.toml for this run
    /// only; default: 47600)
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Turn off automatic discovery (mDNS)
    #[arg(long)]
    no_mdns: bool,
    /// Verbose logs (debug level)
    #[arg(long)]
    verbose: bool,
    /// Show this help
    #[arg(short = 'h', long, action = clap::ArgAction::Help)]
    help: Option<bool>,
    /// Show the version
    #[arg(short = 'V', long, action = clap::ArgAction::Version)]
    version: Option<bool>,
}

pub fn run() -> ExitCode {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_max_level(if args.verbose {
            tracing::Level::DEBUG
        } else {
            tracing::Level::INFO
        })
        .with_writer(std::io::stderr)
        .init();

    let data_dir = match args.data_dir.clone().map_or_else(default_data_dir, Ok) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Could not find the data folder: {e}");
            return ExitCode::FAILURE;
        }
    };
    // One node per data folder, `--data-dir` or not (the default one is shared
    // with the tray application). Waiting for it blocks: taken before the async
    // runtime, held until the end of this function.
    let _instance = match claim_data_folder(&data_dir) {
        Ok(lock) => lock,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Could not start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(main_async(args, data_dir));
    // A pending stdin read sits on a blocking thread that cannot be cancelled:
    // do not wait for it.
    runtime.shutdown_background();
    code
}

/// The instance lock of `data_dir`, waited for [`START_LOCK_WAIT`]. `Err`: the
/// message to print. Blocks the calling thread: never on an async worker.
fn claim_data_folder(data_dir: &Path) -> Result<InstanceLock, String> {
    match InstanceLock::acquire_waiting(data_dir, START_LOCK_WAIT) {
        Ok(Some(lock)) => Ok(lock),
        Ok(None) => Err(ALREADY_RUNNING.to_string()),
        Err(e) => Err(format!("Could not start: instance lock unavailable ({e}).")),
    }
}

async fn main_async(args: Args, data_dir: PathBuf) -> ExitCode {
    let config = Config::load(&data_dir);
    if config.invalid_on_disk {
        println!("{INVALID_CONFIG}");
    }
    let (bind, port_overridden) = bind_for(&config, args.port);
    let mdns = !args.no_mdns;
    let device_name = config.device_name.clone();

    let clipboard = match WindowsClipboard::start() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Could not access the Windows clipboard: {e}");
            return ExitCode::FAILURE;
        }
    };
    let node = match Node::start(NodeOptions {
        data_dir,
        config,
        bind,
        port_overridden,
        large_files_blocked: large_files_blocked(),
        mdns,
        protector: Arc::new(DpapiProtector),
        clipboard: Arc::clone(&clipboard) as Arc<dyn Clipboard>,
    })
    .await
    {
        Ok(node) => node,
        Err(e) => {
            eprintln!("Could not start: {}", start_failure_text(&e, bind.port()));
            return ExitCode::FAILURE;
        }
    };

    println!(
        "Hyphen: {device_name} ({}), listening on {}.",
        node.device_id().short(),
        node.local_addr()
    );
    println!("Type `help` for the list of commands.");
    if node.old_group_closed().await {
        println!("{OLD_GROUP_NOTICE}");
    }

    // The events of the start (a damaged group file, a saturated or overfull
    // group, pending changes) were emitted before anyone could subscribe.
    let printer = tokio::spawn(print_events(node.clone(), node.events_since_start()));
    let result = command_loop(&node, mdns, port_overridden).await;

    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", stdin_error(&e));
            ExitCode::FAILURE
        }
    };
    println!("Shutting down...");
    printer.abort();
    node.shutdown().await;
    drop(clipboard);
    code
}

/// The address to listen on, and whether `--port` chose its port. That port is for
/// this run only: `config.port` is left as read, so it is never saved into
/// `config.toml`, and the node never asks for a restart over the port (one with the
/// same `--port` keeps it).
fn bind_for(config: &Config, port: Option<u16>) -> (SocketAddr, bool) {
    let bound = port.unwrap_or(config.port);
    (SocketAddr::from(([0, 0, 0, 0], bound)), port.is_some())
}

/// Why the node did not start. A bind failure with `AddrInUse` or
/// `PermissionDenied` names `port`, the one bound (see `bind_for`).
fn start_failure_text(e: &NodeError, port: u16) -> String {
    use std::io::ErrorKind::{AddrInUse, PermissionDenied};
    match e {
        NodeError::Transport(TransportError::Bind(bind))
            if matches!(bind.kind(), AddrInUse | PermissionDenied) =>
        {
            port_in_use(port)
        }
        e => describe_error(e),
    }
}

/// Reads commands until `quit`, end of input or Ctrl+C. A console read error is
/// returned (the caller reports it and exits with a failure code).
async fn command_loop(node: &NodeHandle, mdns: bool, port_overridden: bool) -> std::io::Result<()> {
    // Our line buffers are wiped (a line may hold a pairing code), see
    // `ZeroizingLines`; copies in Tokio's stdin buffer and the console are out
    // of our reach.
    let mut lines = ZeroizingLines::new(tokio::io::stdin());
    let mut ctrl_c = pin!(tokio::signal::ctrl_c());
    let mut session = Session {
        node: node.clone(),
        nearby: Vec::new(),
        confirm_reset: None,
        mdns,
        port_overridden,
    };
    loop {
        let line = tokio::select! {
            line = lines.next_line() => line,
            _ = &mut ctrl_c => return Ok(()),
        };
        let Some(line) = line? else {
            return Ok(());
        };
        // An empty answer to a confirmation cancels it.
        if line.trim().is_empty() && session.confirm_reset.is_none() {
            continue;
        }
        let keep_going = tokio::select! {
            keep = session.handle_line(&line) => keep,
            _ = &mut ctrl_c => false,
        };
        if !keep_going {
            return Ok(());
        }
    }
}

/// Prints node events as they arrive. Runs apart from the command loop so a slow
/// command (such as `join`) never delays them.
async fn print_events(node: NodeHandle, mut events: broadcast::Receiver<NodeEvent>) {
    let mut names: HashMap<DeviceId, String> = HashMap::new();
    loop {
        let event = match events.recv().await {
            Ok(event) => event,
            Err(RecvError::Lagged(missed)) => {
                println!("{}", missed_events(missed));
                continue;
            }
            Err(RecvError::Closed) => return,
        };
        if is_silent(&event) {
            continue;
        }
        // Remember names while the member is still listed: a revoked one is not.
        for member in node.members().await {
            names.insert(member.info.id, safe_name(&member.info.name));
        }
        let name = |id: &DeviceId| names.get(id).cloned().unwrap_or_else(|| id.short());
        println!("{}", describe_event_for(&event, &node.device_id(), name));
    }
}

struct Session {
    node: NodeHandle,
    /// The list shown by the most recent `nearby`; `join <n>` indexes into it.
    nearby: Vec<DiscoveredPeer>,
    /// `reset-identity` was typed: the next line is its confirmation, of what the
    /// warning announced (a retirement or not).
    confirm_reset: Option<(RotationExpect, Option<GroupId>)>,
    /// mDNS discovery runs (no `--no-mdns`).
    mdns: bool,
    /// `--port` chose the port (see `bind_for`).
    port_overridden: bool,
}

impl Session {
    /// Prints what `reset-identity` would do now and waits for its confirmation
    /// (of that outcome: see `NodeHandle::rotate_identity_expecting`).
    async fn ask_reset(&mut self) {
        let info = self.node.rotation_info().await;
        println!("{}", reset_warning(&info, &self.own_name().await));
        let expect = match info.will_retire() {
            true => RotationExpect::Retirement,
            false => RotationExpect::NoRetirement,
        };
        // The answer holds for this group only.
        self.confirm_reset = Some((expect, info.group));
    }

    /// This machine's name as the group shows it, else the configured one, else
    /// its short id (never empty).
    async fn own_name(&self) -> String {
        let me = self.node.device_id();
        let raw = match self
            .node
            .members()
            .await
            .into_iter()
            .find(|m| m.info.id == me)
        {
            Some(m) => m.info.name,
            None => self.node.config().await.device_name,
        };
        display_name(&raw, &me.short())
    }

    /// Runs one line. Returns `false` to leave the program.
    async fn handle_line(&mut self, line: &str) -> bool {
        if let Some((expect, group)) = self.confirm_reset.take() {
            if !is_confirmation(line) {
                println!("Reset cancelled.");
                return true;
            }
            // The old identity is retired first when a connected member can confirm
            // it (up to RETIRE_WAIT); names as the group knew them, before leaving it.
            let info = self.node.rotation_info().await;
            let members = self.node.members().await;
            let name_of = |id: DeviceId| {
                let raw = members
                    .iter()
                    .find(|m| m.info.id == id)
                    .map(|m| m.info.name.clone())
                    .unwrap_or_default();
                display_name(&raw, &id.short())
            };
            let own = self.own_name().await;
            let after = match info.blocked {
                _ if !info.in_group => AfterRotation::Plain,
                Some(RotationBlock::Revoked | RotationBlock::NotAdmitted) => AfterRotation::Plain,
                Some(RotationBlock::Saturated | RotationBlock::LogFull) => AfterRotation::NewGroup,
                // The old key may still be accepted somewhere: the user must check.
                Some(RotationBlock::Retired) | None => AfterRotation::Check,
            };
            if info.will_retire() {
                println!("{RETIRING}");
            }
            return match self.node.rotate_identity_expecting(expect, group).await {
                Ok(rotation) => {
                    let machine = match &rotation {
                        Rotation::Retired { acked_by, .. } => name_of(*acked_by),
                        Rotation::NotRetired { .. } => String::new(),
                    };
                    println!("{}", rotation_result(&rotation, after, &machine, &own));
                    false
                }
                Err(e) if e.is_rotation_changed() => {
                    // Nothing was done: what was confirmed is no longer possible.
                    self.ask_reset().await;
                    true
                }
                Err(e) => {
                    println!("{}", describe_error(&e));
                    true
                }
            };
        }
        let command = match parse_command(line) {
            Ok(command) => command,
            Err(message) => {
                println!("{message}");
                return true;
            }
        };
        match command {
            Command::Add => match self.node.open_pairing().await {
                Ok(code) => println!("Code: {} (valid for 2 minutes)", format_code(code.as_str())),
                Err(e) => println!("{}", describe_error(&e)),
            },
            Command::Nearby => {
                self.nearby = self.node.discovered().await;
                if self.nearby.is_empty() {
                    println!("{}", nearby_empty_message(self.mdns));
                }
                for (i, peer) in self.nearby.iter().enumerate() {
                    let addr = peer
                        .addrs
                        .first()
                        .map_or_else(|| "unknown address".to_string(), ToString::to_string);
                    println!(
                        "{}. {} ({}) — {addr}",
                        i + 1,
                        safe_name(&peer.name),
                        peer.id.short()
                    );
                }
            }
            Command::Join { target, mut code } => {
                match resolve_join_target(&target, &self.nearby) {
                    Ok(addr) => match self.node.join(addr, &code).await {
                        Ok(()) => {
                            println!("Group joined. Type `peers` to see the machines.")
                        }
                        Err(e) => {
                            println!("{}", describe_error(&e));
                            if let Some(hint) = join_hint(&e) {
                                println!("{hint}");
                            }
                        }
                    },
                    Err(message) => println!("{message}"),
                }
                code.zeroize();
            }
            Command::Peers => println!("{}", format_peers(&self.node.members().await)),
            Command::Connect(addr) => {
                self.node.add_manual_peer(addr).await;
                let in_group = !self.node.members().await.is_empty();
                println!("{}", connect_message(addr, in_group));
            }
            Command::Revoke(prefix) => {
                let members = self.node.members().await;
                match resolve_revoke(&prefix, &members) {
                    Ok(id) => match self.node.revoke(id).await {
                        Ok(()) => {
                            let name = members
                                .iter()
                                .find(|m| m.info.id == id)
                                .map_or_else(|| id.short(), |m| safe_name(&m.info.name));
                            println!("{name} was revoked from the group.");
                        }
                        Err(e) => println!("{}", describe_error(&e)),
                    },
                    Err(message) => println!("{message}"),
                }
            }
            Command::Leave => match self.node.leave_group().await {
                Ok(()) => println!("You left the group."),
                Err(e) => println!("{}", describe_error(&e)),
            },
            Command::ResetIdentity => {
                self.ask_reset().await;
            }
            Command::Pause => match self.node.set_paused(true).await {
                Ok(_) => println!("Syncing paused."),
                Err(e) => println!("{}", describe_error(&e)),
            },
            Command::Resume => match self.node.set_paused(false).await {
                Ok(reloaded) => {
                    if reloaded.is_some() {
                        println!("{CONFIG_RELOADED}");
                    }
                    if reloaded.is_some_and(|a| a.restart_required) {
                        println!("{}", restart_for_config(self.port_overridden));
                    }
                    println!("Syncing resumed.");
                }
                Err(e) => println!("{}", describe_error(&e)),
            },
            Command::Help => println!("{HELP}"),
            Command::Quit => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// The printer follows the events since the start of the node: those emitted
    /// before the command loop (a damaged group file, saturation, an overfull
    /// group, pending changes) are shown too.
    #[test]
    fn events_of_the_start_are_printed() {
        let source = include_str!("app.rs");
        let call = ["print_events(node.clone(), node.", "events_since_start())"].concat();
        assert!(source.contains(&call));
        let lossy = ["print_events(node.clone(), node.", "events())"].concat();
        assert!(!source.contains(&lossy));
    }

    #[test]
    fn help_is_in_english() {
        let help = Args::command().render_help().to_string();
        for english in [
            "Usage: hyphen",
            "Options:",
            "--data-dir <DIR>",
            "Show this help",
            "Show the version",
        ] {
            assert!(help.contains(english), "{help}");
        }
        // Our own help and version options, not clap's default ones.
        for absent in ["Print help", "Print version"] {
            assert!(!help.contains(absent), "{help}");
        }
        // `--port` is never saved (see `bind_for`).
        assert!(
            help.contains("replaces the one in config.toml for this run only"),
            "{help}"
        );
    }

    #[test]
    fn port_option_binds_for_this_run_only() {
        let config = Config {
            port: 47_610,
            ..Config::default()
        };
        assert_eq!(
            bind_for(&config, None),
            (SocketAddr::from(([0, 0, 0, 0], 47_610)), false)
        );
        // Bound, never written into the settings: a restart with `--port` keeps it.
        assert_eq!(
            bind_for(&config, Some(5000)),
            (SocketAddr::from(([0, 0, 0, 0], 5000)), true)
        );
    }

    /// The port-conflict message names the port that was bound: `--port` when given,
    /// not the one in `config.toml`.
    #[test]
    fn port_conflict_names_the_bound_port() {
        let config = Config {
            port: 47_610,
            ..Config::default()
        };
        let failure = |kind: std::io::ErrorKind| {
            NodeError::Transport(TransportError::Bind(std::io::Error::from(kind)))
        };
        for (option, bound) in [(None, 47_610), (Some(5000), 5000)] {
            let (bind, _) = bind_for(&config, option);
            for kind in [
                std::io::ErrorKind::AddrInUse,
                std::io::ErrorKind::PermissionDenied,
            ] {
                assert_eq!(
                    start_failure_text(&failure(kind), bind.port()),
                    crate::display::port_in_use(bound)
                );
            }
        }
        let other = failure(std::io::ErrorKind::AddrNotAvailable);
        assert_eq!(start_failure_text(&other, 5000), describe_error(&other));
    }

    /// A fresh `HKCU\Software\Hyphen-tests\<random>`, deleted on drop (HKLM is
    /// never written).
    struct ScratchKey(String);

    impl Drop for ScratchKey {
        fn drop(&mut self) {
            let _ = CURRENT_USER.remove_tree(&self.0);
        }
    }

    /// The policy as the application reads it: the same key and value, set only by
    /// a `REG_DWORD` equal to 1.
    #[test]
    fn large_files_policy_is_a_dword_of_one() {
        assert_eq!(POLICY_SUBKEY, r"Software\Policies\Hyphen");
        assert_eq!(LARGE_FILES_POLICY_VALUE, "DisableLargeFiles");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let s = ScratchKey(format!(
            r"Software\Hyphen-tests\cli-policy-{}-{nanos}",
            std::process::id()
        ));
        // Absent key, then absent value.
        assert!(!policy_blocks(CURRENT_USER, &s.0));
        let key = CURRENT_USER.create(&s.0).unwrap();
        assert!(!policy_blocks(CURRENT_USER, &s.0));
        for (value, blocked) in [(1, true), (0, false), (2, false)] {
            key.set_u32(LARGE_FILES_POLICY_VALUE, value).unwrap();
            assert_eq!(policy_blocks(CURRENT_USER, &s.0), blocked, "{value}");
        }
        // Not a DWORD: ignored.
        key.set_string(LARGE_FILES_POLICY_VALUE, "1").unwrap();
        assert!(!policy_blocks(CURRENT_USER, &s.0));
        key.set_u64(LARGE_FILES_POLICY_VALUE, 1).unwrap();
        assert!(!policy_blocks(CURRENT_USER, &s.0));
    }

    /// The node gets the policy read at start, never a fixed value.
    #[test]
    fn the_node_gets_the_large_files_policy() {
        let source = include_str!("app.rs");
        let fixed = ["large_files_blocked: ", "false"].concat();
        assert!(!source.contains(&fixed));
        let read = ["large_files_blocked: ", "large_files_blocked(),"].concat();
        assert!(source.contains(&read));
    }

    /// A data folder removed when dropped (this crate has no `tempfile`).
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> TestDir {
            let dir =
                std::env::temp_dir().join(format!("hyphen-cli-test-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TestDir(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// An antivirus or an indexer may hold the file for a moment: no false
    /// "already running".
    #[test]
    fn a_briefly_held_lock_file_is_waited_for() {
        let dir = TestDir::new("brief");
        let held = InstanceLock::acquire(&dir.0).unwrap().expect("first");
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(250));
            drop(held);
        });
        let claimed = claim_data_folder(&dir.0);
        release.join().unwrap();
        assert!(claimed.is_ok(), "{claimed:?}");
    }

    #[test]
    fn a_held_lock_is_refused_after_the_wait() {
        let dir = TestDir::new("held");
        let _running = InstanceLock::acquire(&dir.0).unwrap().expect("first");
        let start = std::time::Instant::now();
        assert_eq!(
            claim_data_folder(&dir.0).unwrap_err(),
            crate::display::ALREADY_RUNNING
        );
        assert!(start.elapsed() >= START_LOCK_WAIT, "{:?}", start.elapsed());
    }

    #[test]
    fn a_lock_failure_is_not_reported_as_another_instance() {
        let dir = TestDir::new("error");
        std::fs::create_dir(dir.0.join(hyphen_core::instance::INSTANCE_LOCK_FILE)).unwrap();
        let message = claim_data_folder(&dir.0).unwrap_err();
        assert!(
            message.starts_with("Could not start: instance lock unavailable ("),
            "{message}"
        );
    }

    #[test]
    fn port_zero_is_refused() {
        assert!(Args::try_parse_from(["hyphen", "--port", "0"]).is_err());
        let args = Args::try_parse_from(["hyphen", "--port", "5000"]).unwrap();
        assert_eq!(args.port, Some(5000));
    }
}
