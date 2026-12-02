//! Which connected networks Windows classes as **Public**, for the warning of the
//! two pairing pages ([`crate::messages::public_network_warning`]).
//!
//! The firewall rule of the installer covers the Private and Domain profiles only
//! (`windows/hooks.nsh`): on a Public network Windows drops what the other
//! machines send to this one, and all they see is a pairing that gets no answer.
//! Discovery may still work there, so the machines can list each other and yet
//! never connect.
//!
//! Only a network on a **hardware** adapter counts (Ethernet, Wi-Fi, a USB
//! adapter). The networks of a VPN, of Hyper-V or of WSL are often Public while
//! the LAN is Private, and the group does not go through them: naming them would
//! be a false alarm. The cost is a miss when the LAN goes through a virtual
//! adapter (a Hyper-V external switch): no warning then, as before.
//!
//! This is a hint, not a verdict. The firewall rules are not read: a broader rule
//! (see "Broad firewall rules" in `docs/installation.md`) lets Hyphen through on a
//! Public network too, and the warning is shown all the same. When Windows cannot
//! be asked, nothing is shown.
//!
//! A network name is chosen by whoever runs the access point (an SSID): it is
//! cleaned and bounded here, shown as text only, and never logged.
//!
//! # The way out
//!
//! The warning offers two buttons. Neither acts without a click.
//!
//! - [`make_public_private`] switches the networks the warning names to Private.
//!   Windows lets only an administrator do it, and Hyphen never runs elevated: it
//!   starts `powershell.exe` (the one of the system folder, so that nothing the
//!   user can set up picks another) through a UAC prompt, the way the installer
//!   adds its firewall rule. The elevated command is built from the numbers of the
//!   network interfaces (`Set-NetConnectionProfile -InterfaceIndex`) and from
//!   nothing else: no name reaches it. The window passes no argument: the networks
//!   are read again when the button is clicked, with the same rules as the warning,
//!   so a click changes what the warning named and no more. Declining the prompt
//!   changes nothing.
//! - [`open_settings`] opens the Windows network settings, for the user who would
//!   rather do it there.
//!
//! Only this PC is changed: the other machine shows its own warning.

use std::io;

use hyphen_core::discovery::clean_name_chars;
use serde::Serialize;
use windows::core::{w, GUID, HRESULT, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, NO_ERROR, WAIT_OBJECT_0};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceGuidToLuid, GetIfEntry2, MIB_IF_ROW2,
};
use windows::Win32::Networking::NetworkListManager::{
    INetworkConnection, INetworkListManager, NetworkListManager, NLM_NETWORK_CATEGORY_PUBLIC,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
    COINIT_DISABLE_OLE1DDE, COINIT_MULTITHREADED,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

/// Names listed in the warning.
pub const MAX_NAMES: usize = 3;
/// Characters kept of one name (an SSID has at most 32 bytes; a network can be
/// renamed in Windows).
pub const MAX_NAME_CHARS: usize = 64;

/// A connected network, as Windows classes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedNetwork {
    /// The name Windows shows (the SSID, "Network 2"…).
    pub name: String,
    /// Public profile (neither Private nor Domain).
    pub public: bool,
    /// The adapter is a hardware interface, not a virtual one.
    pub hardware: bool,
    /// The number of the adapter's interface (`ifIndex`), what
    /// `Set-NetConnectionProfile -InterfaceIndex` takes. 0 when Windows does not
    /// know the adapter.
    pub interface: u32,
}

/// A network the warning names, with the interfaces it is connected through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicNetwork {
    /// Cleaned and bounded.
    pub name: String,
    /// Sorted, without duplicates.
    pub interfaces: Vec<u32>,
}

/// The networks to warn about: Public networks on a hardware adapter. Names are
/// cleaned and cut to [`MAX_NAME_CHARS`]; one left empty is skipped. Sorted by
/// name, one entry per name, at most [`MAX_NAMES`].
pub fn public_lan(networks: &[ConnectedNetwork]) -> Vec<PublicNetwork> {
    let mut found: Vec<(String, u32)> = networks
        .iter()
        .filter(|n| n.public && n.hardware)
        .map(|n| {
            let name = clean_name_chars(&n.name)
                .trim()
                .chars()
                .take(MAX_NAME_CHARS)
                .collect::<String>();
            (name, n.interface)
        })
        .filter(|(name, _)| !name.is_empty())
        .collect();
    found.sort();
    found.dedup();
    let mut listed: Vec<PublicNetwork> = Vec::new();
    for (name, interface) in found {
        match listed.last_mut() {
            Some(last) if last.name == name => last.interfaces.push(interface),
            _ => listed.push(PublicNetwork {
                name,
                interfaces: vec![interface],
            }),
        }
    }
    listed.truncate(MAX_NAMES);
    listed
}

/// The names of [`public_lan`].
pub fn public_lan_names(networks: &[ConnectedNetwork]) -> Vec<String> {
    public_lan(networks).into_iter().map(|n| n.name).collect()
}

/// The names of [`public_lan_names`] for the networks connected now. Blocking
/// (it asks Windows on a thread of its own): call it off the async threads.
pub fn public_networks() -> io::Result<Vec<String>> {
    Ok(public_lan_names(&asked_networks()?))
}

/// The networks connected now, asked on a thread of its own: COM is initialized
/// and released on it, whatever the caller's thread already is.
fn asked_networks() -> io::Result<Vec<ConnectedNetwork>> {
    let asked = std::thread::Builder::new()
        .name("hyphen-network-profile".to_string())
        .spawn(connected_networks)?;
    asked
        .join()
        .map_err(|_| io::Error::other("network profile thread panicked"))?
}

/// What came of the request to switch the networks to Private. The window gets it
/// as a word and says it in its own texts.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MakePrivate {
    /// Switched (or nothing was Public any more).
    Done,
    /// The permission request was declined: nothing was changed.
    Declined,
    /// The command did not run, or failed.
    Failed,
}

impl MakePrivate {
    /// `run` is what [`run_elevated`] gave: the exit code of the command, `None`
    /// when the permission request was declined, or the error that kept it from
    /// starting.
    fn from_run(run: io::Result<Option<u32>>) -> MakePrivate {
        match run {
            Ok(Some(0)) => MakePrivate::Done,
            Ok(Some(_)) | Err(_) => MakePrivate::Failed,
            Ok(None) => MakePrivate::Declined,
        }
    }
}

/// How long the elevated command is waited for once the prompt was accepted. It
/// takes a second or two.
const ELEVATED_WAIT_MS: u32 = 60_000;

/// The command of the elevated PowerShell: the Public networks of the given
/// interfaces become Private. Numbers only (see the module's header).
fn private_command(interfaces: &[u32]) -> String {
    let numbers: Vec<String> = interfaces.iter().map(u32::to_string).collect();
    format!(
        "$ErrorActionPreference = 'Stop'; foreach ($i in {}) {{ \
         Set-NetConnectionProfile -InterfaceIndex $i -NetworkCategory Private }}",
        numbers.join(",")
    )
}

/// Switches to Private the networks [`public_networks`] names, after a UAC prompt.
/// Blocking, until the prompt is answered and the command done: call it off the
/// async threads. The error is the failure to ask Windows or to start the command.
pub fn make_public_private() -> io::Result<MakePrivate> {
    let interfaces: Vec<u32> = public_lan(&asked_networks()?)
        .into_iter()
        .flat_map(|n| n.interfaces)
        .collect();
    if interfaces.is_empty() {
        // Already done (by the user, or by the other click of a double click).
        return Ok(MakePrivate::Done);
    }
    let powershell = system_directory()?
        .join(r"WindowsPowerShell\v1.0\powershell.exe")
        .into_os_string();
    let arguments = format!(
        "-NoProfile -NonInteractive -Command \"{}\"",
        private_command(&interfaces)
    );
    // A thread of its own: ShellExecuteEx wants COM initialized on it.
    let asked = std::thread::Builder::new()
        .name("hyphen-network-private".to_string())
        .spawn(move || run_elevated(&powershell, &arguments))?;
    let run = asked
        .join()
        .map_err(|_| io::Error::other("network profile thread panicked"))?;
    Ok(MakePrivate::from_run(run))
}

/// The system folder (`C:\Windows\System32`), as Windows gives it: an environment
/// variable is the user's to change, and what runs elevated must not depend on it.
fn system_directory() -> io::Result<std::path::PathBuf> {
    let mut buffer = [0u16; 260];
    // SAFETY: Windows writes at most `buffer.len()` units into `buffer`.
    let len = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(std::path::PathBuf::from(String::from_utf16_lossy(
        &buffer[..len],
    )))
}

/// Runs `program arguments` as administrator (a UAC prompt) and waits for it:
/// its exit code, or `None` when the prompt was declined.
fn run_elevated(program: &std::ffi::OsStr, arguments: &str) -> io::Result<Option<u32>> {
    use std::os::windows::ffi::OsStrExt;
    let file: Vec<u16> = program.encode_wide().chain(Some(0)).collect();
    let parameters: Vec<u16> = arguments.encode_utf16().chain(Some(0)).collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: COM is initialized on this thread, which does nothing else, and
    // released after the call; `info` and the strings it points to outlive it; the
    // process handle Windows gives is closed once.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).ok()?;
        let started = ShellExecuteExW(&mut info);
        let outcome = match started {
            Ok(()) => {
                let process = info.hProcess;
                let waited = WaitForSingleObject(process, ELEVATED_WAIT_MS);
                let mut code = 0u32;
                let exit = if waited == WAIT_OBJECT_0 {
                    GetExitCodeProcess(process, &mut code).map(|()| Some(code))
                } else {
                    // Still running: not known to have worked.
                    Ok(Some(u32::MAX))
                };
                let _ = CloseHandle(process);
                exit.map_err(io::Error::from)
            }
            Err(e) if e.code() == HRESULT::from_win32(ERROR_CANCELLED.0) => Ok(None),
            Err(e) => Err(io::Error::from(e)),
        };
        CoUninitialize();
        outcome
    }
}

/// Opens the network settings of Windows.
pub fn open_settings() -> io::Result<()> {
    // SAFETY: constant strings; the call starts the program registered for the
    // `ms-settings:` links, through the shell.
    let opened = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            w!("ms-settings:network-status"),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    // Windows answers a value above 32 on success.
    if opened.0 as usize > 32 {
        Ok(())
    } else {
        Err(io::Error::other("the Windows settings did not open"))
    }
}

/// Network connections read at most: a PC has a handful.
const MAX_CONNECTIONS: usize = 64;

/// `InterfaceAndOperStatusFlags.HardwareInterface` of `MIB_IF_ROW2`: its first bit.
const HARDWARE_INTERFACE: u8 = 1;

fn connected_networks() -> io::Result<Vec<ConnectedNetwork>> {
    // SAFETY: COM is initialized on this thread, which does nothing else, and
    // released once every interface `enumerate` held has been dropped.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        let networks = enumerate();
        CoUninitialize();
        Ok(networks?)
    }
}

/// The connected networks of the Network List Manager. A connection that cannot
/// be read is skipped.
///
/// # Safety
/// COM must be initialized on the calling thread.
unsafe fn enumerate() -> windows::core::Result<Vec<ConnectedNetwork>> {
    let manager: INetworkListManager =
        unsafe { CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)? };
    let connections = unsafe { manager.GetNetworkConnections()? };
    let mut networks = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut slot = [None];
        let mut fetched = 0u32;
        // The end of the list is a success too (S_FALSE): `fetched` tells.
        unsafe { connections.Next(&mut slot, Some(&mut fetched))? };
        let [Some(connection)] = slot else { break };
        if fetched == 0 {
            break;
        }
        if let Ok(Some(network)) = unsafe { describe(&connection) } {
            networks.push(network);
        }
    }
    Ok(networks)
}

/// `None` for a connection that is not connected.
///
/// # Safety
/// COM must be initialized on the calling thread.
unsafe fn describe(
    connection: &INetworkConnection,
) -> windows::core::Result<Option<ConnectedNetwork>> {
    unsafe {
        if !connection.IsConnected()?.as_bool() {
            return Ok(None);
        }
        let adapter = connection.GetAdapterId()?;
        let network = connection.GetNetwork()?;
        let (hardware, interface) = adapter_row(&adapter);
        Ok(Some(ConnectedNetwork {
            name: network.GetName()?.to_string(),
            public: network.GetCategory()? == NLM_NETWORK_CATEGORY_PUBLIC,
            hardware,
            interface,
        }))
    }
}

/// Whether the adapter is a hardware interface (what `Get-NetAdapter -Physical`
/// lists), and its interface number. `(false, 0)` when Windows does not know it.
fn adapter_row(adapter: &GUID) -> (bool, u32) {
    let mut row = MIB_IF_ROW2::default();
    // SAFETY: both calls write into `row`, which outlives them.
    unsafe {
        if ConvertInterfaceGuidToLuid(adapter, &mut row.InterfaceLuid) != NO_ERROR {
            return (false, 0);
        }
        if GetIfEntry2(&mut row) != NO_ERROR {
            return (false, 0);
        }
    }
    let hardware = row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0;
    (hardware, row.InterfaceIndex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(name: &str, public: bool, hardware: bool) -> ConnectedNetwork {
        ConnectedNetwork {
            name: name.to_string(),
            public,
            hardware,
            interface: 1,
        }
    }

    /// A Public network on a hardware adapter, the one numbered `interface`.
    fn on(name: &str, interface: u32) -> ConnectedNetwork {
        ConnectedNetwork {
            interface,
            ..network(name, true, true)
        }
    }

    #[test]
    fn the_interfaces_to_change_are_those_of_the_named_networks() {
        let networks = [
            on("Hotel", 12),
            on("Hotel", 9),
            ConnectedNetwork {
                interface: 3,
                ..network("Maison", false, true)
            },
            ConnectedNetwork {
                interface: 20,
                ..network("Tailscale", true, false)
            },
        ];
        assert_eq!(
            public_lan(&networks),
            [PublicNetwork {
                name: "Hotel".to_string(),
                interfaces: vec![9, 12],
            }]
        );
    }

    /// What the warning does not name, the button does not change.
    #[test]
    fn a_network_left_out_of_the_warning_is_not_changed() {
        let networks = [on("a", 1), on("b", 2), on("c", 3), on("d", 4), on("e", 5)];
        let listed = public_lan(&networks);
        assert_eq!(listed.len(), MAX_NAMES);
        let all: Vec<u32> = listed.iter().flat_map(|n| n.interfaces.clone()).collect();
        assert_eq!(all, [1, 2, 3]);
    }

    /// The command that runs elevated is built from numbers only: a network's name,
    /// chosen by the access point, never reaches it.
    #[test]
    fn the_elevated_command_holds_numbers_only() {
        assert_eq!(
            private_command(&[12, 9]),
            "$ErrorActionPreference = 'Stop'; foreach ($i in 12,9) { \
             Set-NetConnectionProfile -InterfaceIndex $i -NetworkCategory Private }"
        );
    }

    #[test]
    fn the_outcome_follows_what_the_elevated_command_did() {
        assert_eq!(MakePrivate::from_run(Ok(Some(0))), MakePrivate::Done);
        assert_eq!(MakePrivate::from_run(Ok(Some(1))), MakePrivate::Failed);
        // The permission request was declined: nothing ran.
        assert_eq!(MakePrivate::from_run(Ok(None)), MakePrivate::Declined);
        let broken = io::Error::other("no powershell");
        assert_eq!(MakePrivate::from_run(Err(broken)), MakePrivate::Failed);
    }

    #[test]
    fn the_outcome_reaches_the_window_as_a_word() {
        let words: Vec<String> = [
            MakePrivate::Done,
            MakePrivate::Declined,
            MakePrivate::Failed,
        ]
        .iter()
        .map(|o| serde_json::to_string(o).unwrap())
        .collect();
        assert_eq!(words, [r#""done""#, r#""declined""#, r#""failed""#]);
    }

    #[test]
    fn a_public_network_on_a_hardware_adapter_is_named() {
        let networks = [network("Freebox-21C916", true, true)];
        assert_eq!(public_lan_names(&networks), ["Freebox-21C916"]);
    }

    #[test]
    fn private_and_domain_networks_are_not_named() {
        let networks = [network("Maison", false, true)];
        assert!(public_lan_names(&networks).is_empty());
        assert!(public_lan_names(&[]).is_empty());
    }

    /// A VPN or a Hyper-V switch is often Public while the LAN is Private.
    #[test]
    fn a_public_network_on_a_virtual_adapter_is_not_named() {
        let networks = [
            network("Tailscale", true, false),
            network("Maison", false, true),
        ];
        assert!(public_lan_names(&networks).is_empty());
        let networks = [
            network("vEthernet (Default Switch)", true, false),
            network("Hotel", true, true),
        ];
        assert_eq!(public_lan_names(&networks), ["Hotel"]);
    }

    #[test]
    fn names_are_sorted_without_duplicates_and_bounded() {
        let networks = [
            network("b", true, true),
            network("a", true, true),
            network("b", true, true),
            network("d", true, true),
            network("c", true, true),
        ];
        assert_eq!(public_lan_names(&networks), ["a", "b", "c"]);
        assert_eq!(MAX_NAMES, 3);
    }

    /// A name is chosen by the access point: no control or direction character
    /// reaches the window, and its length is bounded.
    #[test]
    fn a_name_is_cleaned_and_cut() {
        let hostile = format!("  Wi\u{202E}Fi\n\u{200B}{}", "é".repeat(100));
        let names = public_lan_names(&[network(&hostile, true, true)]);
        assert_eq!(names.len(), 1);
        assert!(names[0].starts_with("WiFié"));
        assert_eq!(names[0].chars().count(), MAX_NAME_CHARS);
        // Nothing left to show: skipped.
        let names = public_lan_names(&[network(" \u{200B}\n", true, true)]);
        assert!(names.is_empty());
    }

    /// Asks Windows for real. The answer depends on the PC: only what holds on
    /// every one is checked (no panic, bounded names).
    #[test]
    fn asking_windows_gives_bounded_names() {
        if let Ok(names) = public_networks() {
            assert!(names.len() <= MAX_NAMES);
            for name in &names {
                assert!(!name.is_empty() && name.chars().count() <= MAX_NAME_CHARS);
            }
        }
    }
}
