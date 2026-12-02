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
//!   adds its firewall rule. What runs there is a command built from the numbers of
//!   the network interfaces, the identities (GUIDs) of the networks and the system
//!   folder, and from nothing else: no name reaches it. Three things keep it from
//!   being turned against the user:
//!   - the command looks for its module in the system folder only
//!     (`PSModulePath` is set to it, and the module is imported by its full path),
//!     so a module of the same name in a folder the user can write to is not run
//!     as administrator;
//!   - the window hands back the identities of the networks it showed, and only
//!     those are changed, even if Windows reports another Public network by the
//!     time of the click (a Wi-Fi that roamed);
//!   - the elevated command checks, interface by interface, that the network is
//!     still the one that was approved, and changes nothing otherwise
//!     ([`MakePrivate::Changed`]: the user is shown the new situation and asked
//!     again). The user answers the UAC prompt in seconds, but nothing guarantees
//!     it.
//!
//!   Declining the prompt changes nothing. Giving up on the command does not stop
//!   it (an unelevated process cannot), so one request is under way at a time, and
//!   it is waited for until it ends: a second click cannot start a command beside
//!   the first one.
//! - [`open_settings`] opens the Windows network settings, for the user who would
//!   rather do it there.
//!
//! Only this PC is changed: the other machine shows its own warning.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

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
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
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
    /// The GUID of the adapter. What `Get-NetConnectionProfile` calls `InstanceID`.
    pub adapter: GUID,
    /// The identity of the network: it stays the same while the user stays on that
    /// network, and differs from another network's even on the same adapter. The
    /// window hands it back with the click. (It is not an `InstanceID`: PowerShell
    /// does not show it.)
    pub id: GUID,
}

/// One connection of a Public network: what the elevated command needs to find it
/// again and to be sure it is still the one the user was shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub interface: u32,
    pub adapter: GUID,
    pub id: GUID,
    /// The name Windows gives the network, as it is (not cleaned): PowerShell
    /// compares the profile's name with it. It reaches the command as numbers.
    pub name: String,
}

/// A network the warning names, with the interfaces it is connected through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicNetwork {
    /// Cleaned and bounded.
    pub name: String,
    /// Sorted, without duplicates.
    pub targets: Vec<Target>,
}

/// The networks to warn about: Public networks on a hardware adapter. Names are
/// cleaned and cut to [`MAX_NAME_CHARS`]; one left empty is skipped. Sorted by
/// name, one entry per name, at most [`MAX_NAMES`].
pub fn public_lan(networks: &[ConnectedNetwork]) -> Vec<PublicNetwork> {
    let mut found: Vec<(String, Target)> = networks
        .iter()
        .filter(|n| n.public && n.hardware)
        .map(|n| {
            let name = clean_name_chars(&n.name)
                .trim()
                .chars()
                .take(MAX_NAME_CHARS)
                .collect::<String>();
            let target = Target {
                interface: n.interface,
                adapter: n.adapter,
                id: n.id,
                name: n.name.clone(),
            };
            (name, target)
        })
        .filter(|(name, _)| !name.is_empty())
        .collect();
    found.sort_by_key(|(name, t)| (name.clone(), t.interface, t.id.to_u128()));
    found.dedup();
    let mut listed: Vec<PublicNetwork> = Vec::new();
    for (name, target) in found {
        match listed.last_mut() {
            Some(last) if last.name == name => last.targets.push(target),
            _ => listed.push(PublicNetwork {
                name,
                targets: vec![target],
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

/// The [`public_lan`] networks connected now. Blocking (it asks Windows on a
/// thread of its own): call it off the async threads.
pub fn public_networks() -> io::Result<Vec<PublicNetwork>> {
    Ok(public_lan(&asked_networks()?))
}

/// Of the Public networks of `listed`, the connections of those whose identity is
/// in `approved`: what the user was shown and nothing else.
fn approved_targets(listed: &[PublicNetwork], approved: &[GUID]) -> Vec<Target> {
    listed
        .iter()
        .flat_map(|n| n.targets.iter())
        .filter(|t| approved.contains(&t.id))
        .cloned()
        .collect()
}

/// An identity as Windows writes it: `{B496B58C-9C22-483A-8DD9-07A180E0F10A}`.
pub fn guid_text(id: &GUID) -> String {
    let v = id.to_u128();
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:04X}-{:012X}}}",
        (v >> 96) as u32,
        (v >> 80) as u16,
        (v >> 64) as u16,
        (v >> 48) as u16,
        v & 0xFFFF_FFFF_FFFF
    )
}

/// An identity written like [`guid_text`], with or without the braces, in either
/// case. Nothing else is accepted: what the window sends back is not trusted.
pub fn parse_guid(text: &str) -> Option<GUID> {
    let inner = match text.strip_prefix('{') {
        Some(rest) => rest.strip_suffix('}')?,
        None => text,
    };
    let bytes = inner.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let mut hex = String::with_capacity(32);
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return None;
            }
        } else if b.is_ascii_hexdigit() {
            hex.push(char::from(b));
        } else {
            return None;
        }
    }
    u128::from_str_radix(&hex, 16).ok().map(GUID::from_u128)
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
    /// A network was no longer the one that was approved when the command ran: it
    /// was not changed, and the user is shown the new situation.
    Changed,
}

impl MakePrivate {
    /// `run` is what [`run_elevated`] gave: the exit code of the command, `None`
    /// when the permission request was declined, or the error that kept it from
    /// starting.
    fn from_run(run: io::Result<Option<u32>>) -> MakePrivate {
        match run {
            Ok(Some(0)) => MakePrivate::Done,
            Ok(Some(CHANGED_EXIT)) => MakePrivate::Changed,
            Ok(Some(_)) | Err(_) => MakePrivate::Failed,
            Ok(None) => MakePrivate::Declined,
        }
    }
}

/// The exit code of the elevated command when an interface no longer carries the
/// network that was approved (see [`private_command`]).
const CHANGED_EXIT: u32 = 2;

/// The command of the elevated PowerShell: the Public networks of `targets` become
/// Private, each one only if its interface still carries the adapter and the
/// network (found by its name) that were approved. Exits with [`CHANGED_EXIT`] if
/// one does not, after changing the others. `modules` is the system folder of
/// PowerShell modules, which is the only place the command looks for one. Numbers,
/// identities and that folder only (see the module's header): a name, chosen by the
/// access point, goes in as the code units of its characters, each a number; the
/// caller has checked the folder with [`plain_path`].
fn private_command(modules: &str, targets: &[Target]) -> String {
    let list: Vec<String> = targets
        .iter()
        .map(|t| {
            let units: Vec<String> = t.name.encode_utf16().map(|u| u.to_string()).collect();
            format!(
                "@{{ i = {}; a = '{}'; n = @({}) }}",
                t.interface,
                guid_text(&t.adapter),
                units.join(",")
            )
        })
        .collect();
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $env:PSModulePath = '{modules}'; \
         Import-Module '{modules}\\NetConnection\\NetConnection.psd1'; \
         $result = 0; \
         foreach ($t in @({list})) {{ \
         $p = @(Get-NetConnectionProfile -InterfaceIndex $t.i | Where-Object {{ $_.InstanceID -eq $t.a -and $_.Name -ceq (-join [char[]]$t.n) }}); \
         if ($p.Count -eq 0) {{ $result = {CHANGED_EXIT} }} else {{ $p | Set-NetConnectionProfile -NetworkCategory Private }} }}; \
         exit $result",
        list = list.join(", ")
    )
}

/// `path` as text that can be put between single quotes in a command without
/// being able to leave them: letters, digits, backslash, colon, space, dot,
/// underscore and hyphen only. (PowerShell closes a single-quoted string at its
/// typographic quotes as well.) A system folder always is such a path.
fn plain_path(path: &Path) -> io::Result<String> {
    let text = path.to_str().ok_or_else(odd_path)?;
    let plain =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '\\' | ':' | ' ' | '.' | '_' | '-');
    if text.is_empty() || !text.chars().all(plain) {
        return Err(odd_path());
    }
    Ok(text.to_string())
}

fn odd_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the system folder is not a plain path",
    )
}

/// Whether a request to switch a network is under way. The elevated command cannot
/// be stopped by an unelevated process, so it is not given up on, and no second one
/// starts beside it.
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Holds [`IN_FLIGHT`] while a request is under way.
#[derive(Debug)]
struct InFlight;

impl InFlight {
    /// `WouldBlock` when a request is already under way.
    fn start() -> io::Result<InFlight> {
        if IN_FLIGHT.swap(true, Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "a request to switch a network is already under way",
            ));
        }
        Ok(InFlight)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

/// Switches to Private those of the Public networks connected now whose identity is
/// in `approved` (what the warning showed), after a UAC prompt. Blocking, until the
/// prompt is answered and the command has ended: call it off the async threads. The
/// error is the failure to ask Windows or to start the command, or `WouldBlock`
/// when another request is under way.
pub fn make_public_private(approved: &[GUID]) -> io::Result<MakePrivate> {
    let _under_way = InFlight::start()?;
    let targets = approved_targets(&public_lan(&asked_networks()?), approved);
    if targets.is_empty() {
        // What was shown is no longer Public: done by the user, or by another
        // click.
        return Ok(MakePrivate::Done);
    }
    let system = system_directory()?;
    let modules = plain_path(&system.join(r"WindowsPowerShell\v1.0\Modules"))?;
    let powershell = system
        .join(r"WindowsPowerShell\v1.0\powershell.exe")
        .into_os_string();
    let arguments = format!(
        "-NoProfile -NonInteractive -Command \"{}\"",
        private_command(&modules, &targets)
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
                // Until the command ends (a second or two once the prompt is
                // accepted): it cannot be stopped from here, so no answer is given
                // while it may still change something.
                let waited = WaitForSingleObject(process, INFINITE);
                let mut code = 0u32;
                let exit = if waited == WAIT_OBJECT_0 {
                    GetExitCodeProcess(process, &mut code)
                        .map(|()| Some(code))
                        .map_err(io::Error::from)
                } else {
                    Err(io::Error::last_os_error())
                };
                let _ = CloseHandle(process);
                exit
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
            adapter,
            id: network.GetNetworkId()?,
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
            adapter: GUID::from_u128(0xBB),
            id: GUID::from_u128(0xAA),
        }
    }

    /// A Public network on a hardware adapter, the one numbered `interface`; its
    /// identity and its adapter's are made of that number.
    fn on(name: &str, interface: u32) -> ConnectedNetwork {
        ConnectedNetwork {
            interface,
            adapter: GUID::from_u128(u128::from(interface) << 8),
            id: GUID::from_u128(u128::from(interface)),
            ..network(name, true, true)
        }
    }

    /// What [`on`] gives, as a target.
    fn target(name: &str, interface: u32) -> Target {
        Target {
            interface,
            adapter: GUID::from_u128(u128::from(interface) << 8),
            id: GUID::from_u128(u128::from(interface)),
            name: name.to_string(),
        }
    }

    #[test]
    fn the_targets_are_the_interfaces_and_identities_of_the_named_networks() {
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
                targets: vec![target("Hotel", 9), target("Hotel", 12)],
            }]
        );
    }

    /// What the warning does not name, the button does not change.
    #[test]
    fn a_network_left_out_of_the_warning_is_not_changed() {
        let networks = [on("a", 1), on("b", 2), on("c", 3), on("d", 4), on("e", 5)];
        let listed = public_lan(&networks);
        assert_eq!(listed.len(), MAX_NAMES);
        let all: Vec<u32> = listed
            .iter()
            .flat_map(|n| n.targets.iter().map(|t| t.interface))
            .collect();
        assert_eq!(all, [1, 2, 3]);
    }

    /// The click changes what the user was shown, not what Windows says by then: a
    /// network that came up since (a Wi-Fi that roamed) is left alone.
    #[test]
    fn only_the_networks_the_user_was_shown_are_changed() {
        let now = public_lan(&[on("Hotel", 9), on("Cafe", 12)]);
        let shown = [GUID::from_u128(9)];
        assert_eq!(approved_targets(&now, &shown), [target("Hotel", 9)]);
        // What was shown is no longer Public: nothing to change.
        assert!(approved_targets(&now, &[GUID::from_u128(77)]).is_empty());
        assert!(approved_targets(&now, &[]).is_empty());
    }

    #[test]
    fn an_identity_is_written_and_read_the_way_windows_does() {
        let id = GUID::from_u128(0xB496B58C_9C22_483A_8DD9_07A180E0F10A);
        assert_eq!(guid_text(&id), "{B496B58C-9C22-483A-8DD9-07A180E0F10A}");
        assert_eq!(
            parse_guid("{B496B58C-9C22-483A-8DD9-07A180E0F10A}"),
            Some(id)
        );
        assert_eq!(parse_guid("b496b58c-9c22-483a-8dd9-07a180e0f10a"), Some(id));
        for bad in [
            "",
            "{}",
            "Freebox",
            "{B496B58C-9C22-483A-8DD9-07A180E0F10}",
            "{B496B58C-9C22-483A-8DD9-07A180E0F10A}; x",
        ] {
            assert_eq!(parse_guid(bad), None, "{bad}");
        }
    }

    /// The command that runs elevated holds numbers, identities and the system
    /// folder. It looks for the module in that folder only, and changes a network
    /// only when its interface still carries the adapter and the network (by its
    /// name, which Windows PowerShell shows and the identity does not) that were
    /// approved. (The `InstanceID` of a profile in PowerShell is the GUID of the
    /// adapter, not of the network.)
    #[test]
    fn the_elevated_command_holds_numbers_identities_and_the_system_folder_only() {
        let modules = r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules";
        assert_eq!(
            private_command(modules, &[target("Hotel", 12), target("Cafe", 9)]),
            "$ErrorActionPreference = 'Stop'; \
             $env:PSModulePath = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules'; \
             Import-Module 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules\\NetConnection\\NetConnection.psd1'; \
             $result = 0; \
             foreach ($t in @(@{ i = 12; a = '{00000000-0000-0000-0000-000000000C00}'; n = @(72,111,116,101,108) }, \
             @{ i = 9; a = '{00000000-0000-0000-0000-000000000900}'; n = @(67,97,102,101) })) { \
             $p = @(Get-NetConnectionProfile -InterfaceIndex $t.i | Where-Object { $_.InstanceID -eq $t.a -and $_.Name -ceq (-join [char[]]$t.n) }); \
             if ($p.Count -eq 0) { $result = 2 } else { $p | Set-NetConnectionProfile -NetworkCategory Private } }; \
             exit $result"
        );
    }

    /// A network's name is chosen by the access point: whatever it holds, only the
    /// code units of its characters, as numbers, reach the command.
    #[test]
    fn a_hostile_name_reaches_the_command_as_numbers_only() {
        let modules = r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules";
        let hostile = "x'; Remove-Item -Recurse C:\\ #\u{2019}`\"é";
        let command = private_command(modules, &[target(hostile, 5)]);
        assert!(!command.contains("Remove-Item"), "{command}");
        assert!(command.contains("n = @(120,39,59,32,82,101,"), "{command}");
        // Outside the two quoted paths, the quotes that open and close are ours.
        assert_eq!(command.matches('"').count(), 0);
        assert!(command.ends_with("exit $result"));
    }

    /// What is put between quotes in the command must be a plain path.
    #[test]
    fn only_a_plain_system_folder_is_trusted_with_the_command() {
        let plain = std::path::Path::new(r"C:\Windows\System32");
        assert_eq!(plain_path(plain).unwrap(), r"C:\Windows\System32");
        for odd in [
            r"C:\Win'dows",
            "C:\\Win\u{2019}dows",
            "C:\\Win\"dows",
            "C:\\Win$dows",
            "C:\\Win;dows",
            "C:\\Win\ndows",
        ] {
            assert!(plain_path(std::path::Path::new(odd)).is_err(), "{odd}");
        }
    }

    #[test]
    fn the_outcome_follows_what_the_elevated_command_did() {
        assert_eq!(MakePrivate::from_run(Ok(Some(0))), MakePrivate::Done);
        assert_eq!(MakePrivate::from_run(Ok(Some(1))), MakePrivate::Failed);
        // An interface no longer carries the network that was approved: nothing was
        // changed for it, and the user must be shown the new situation.
        assert_eq!(MakePrivate::from_run(Ok(Some(2))), MakePrivate::Changed);
        // The permission request was declined: nothing ran.
        assert_eq!(MakePrivate::from_run(Ok(None)), MakePrivate::Declined);
        let broken = io::Error::other("no powershell");
        assert_eq!(MakePrivate::from_run(Err(broken)), MakePrivate::Failed);
    }

    #[test]
    fn the_outcome_reaches_the_window_as_a_word() {
        let all = [
            MakePrivate::Done,
            MakePrivate::Declined,
            MakePrivate::Failed,
            MakePrivate::Changed,
        ];
        let words: Vec<String> = all
            .iter()
            .map(|o| serde_json::to_string(o).unwrap())
            .collect();
        assert_eq!(
            words,
            [r#""done""#, r#""declined""#, r#""failed""#, r#""changed""#]
        );
    }

    /// The elevated command is not stopped by giving up on it: a second request
    /// must wait until the first one is over, not run beside it.
    #[test]
    fn a_second_request_is_refused_until_the_first_is_over() {
        let first = InFlight::start().expect("nothing under way");
        let second = InFlight::start().expect_err("one is under way");
        assert_eq!(second.kind(), io::ErrorKind::WouldBlock);
        drop(first);
        assert!(InFlight::start().is_ok());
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
        if let Ok(listed) = public_networks() {
            assert!(listed.len() <= MAX_NAMES);
            for network in &listed {
                let name = &network.name;
                assert!(!name.is_empty() && name.chars().count() <= MAX_NAME_CHARS);
                assert!(!network.targets.is_empty());
            }
        }
    }
}
