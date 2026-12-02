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

use std::io;

use hyphen_core::discovery::clean_name_chars;
use windows::core::GUID;
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceGuidToLuid, GetIfEntry2, MIB_IF_ROW2,
};
use windows::Win32::Networking::NetworkListManager::{
    INetworkConnection, INetworkListManager, NetworkListManager, NLM_NETWORK_CATEGORY_PUBLIC,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
};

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
}

/// The names to warn about: Public networks on a hardware adapter. Names are
/// cleaned and cut to [`MAX_NAME_CHARS`]; one left empty is skipped. Sorted,
/// without duplicates, at most [`MAX_NAMES`].
pub fn public_lan_names(networks: &[ConnectedNetwork]) -> Vec<String> {
    let mut names: Vec<String> = networks
        .iter()
        .filter(|n| n.public && n.hardware)
        .map(|n| {
            clean_name_chars(&n.name)
                .trim()
                .chars()
                .take(MAX_NAME_CHARS)
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .collect();
    names.sort();
    names.dedup();
    names.truncate(MAX_NAMES);
    names
}

/// The names of [`public_lan_names`] for the networks connected now. Blocking
/// (it asks Windows on a thread of its own): call it off the async threads.
pub fn public_networks() -> io::Result<Vec<String>> {
    // A thread of its own: COM is initialized and released on it, whatever the
    // caller's thread already is.
    let asked = std::thread::Builder::new()
        .name("hyphen-network-profile".to_string())
        .spawn(connected_networks)?;
    let networks = asked
        .join()
        .map_err(|_| io::Error::other("network profile thread panicked"))??;
    Ok(public_lan_names(&networks))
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
        Ok(Some(ConnectedNetwork {
            name: network.GetName()?.to_string(),
            public: network.GetCategory()? == NLM_NETWORK_CATEGORY_PUBLIC,
            hardware: is_hardware(&adapter),
        }))
    }
}

/// Whether the adapter is a hardware interface (what `Get-NetAdapter -Physical`
/// lists). `false` when Windows does not know it.
fn is_hardware(adapter: &GUID) -> bool {
    let mut row = MIB_IF_ROW2::default();
    // SAFETY: both calls write into `row`, which outlives them.
    unsafe {
        if ConvertInterfaceGuidToLuid(adapter, &mut row.InterfaceLuid) != NO_ERROR {
            return false;
        }
        if GetIfEntry2(&mut row) != NO_ERROR {
            return false;
        }
    }
    row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(name: &str, public: bool, hardware: bool) -> ConnectedNetwork {
        ConnectedNetwork {
            name: name.to_string(),
            public,
            hardware,
        }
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
