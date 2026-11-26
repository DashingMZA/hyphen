//! LAN discovery over mDNS: each device advertises `_sharemyglue._udp.local.`
//! with its device id in a TXT record, and browses for the others.
//!
//! Everything read from the network is peer-controlled: it is parsed
//! defensively, never trusted for identity (the mutual TLS handshake does
//! that) and never allowed to panic.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::broadcast;

use crate::identity::DeviceId;

/// mDNS service type advertised and browsed by every device.
pub const SERVICE_TYPE: &str = "_sharemyglue._udp.local.";

/// Longest DNS label, in bytes (RFC 1035).
const MAX_LABEL: usize = 63;
/// Protocol version advertised in the TXT record and the only one accepted.
const TXT_VERSION: &str = "1";
/// Upper bound on remembered peers, so a hostile LAN cannot grow the table forever.
const MAX_PEERS: usize = 256;
/// Capacity of the broadcast channel; lagging receivers just miss events.
const EVENT_CAPACITY: usize = 32;

/// A device found on the LAN (never ourselves).
#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveredPeer {
    pub id: DeviceId,
    /// Display name only; carries no authority.
    pub name: String,
    pub addrs: Vec<SocketAddr>,
}

type PeerTable = HashMap<DeviceId, (String, DiscoveredPeer)>;

struct Shared {
    /// Device id -> (instance fullname, peer).
    peers: Mutex<PeerTable>,
    tx: broadcast::Sender<DiscoveredPeer>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, PeerTable> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Advertises this device and tracks the others. Stops on `shutdown` or drop.
pub struct Discovery {
    daemon: ServiceDaemon,
    fullname: String,
    shared: Arc<Shared>,
}

impl Discovery {
    /// Starts advertising `device_name` on `port` and browsing for other devices.
    pub fn start(me: DeviceId, device_name: &str, port: u16) -> io::Result<Self> {
        let daemon = ServiceDaemon::new().map_err(io::Error::other)?;
        let instance = instance_name(device_name, &me);
        let props = txt_properties(&me);
        let info = ServiceInfo::new(
            SERVICE_TYPE,
            &instance,
            &host_name(device_name, &me),
            "",
            port,
            &props[..],
        )
        .map_err(io::Error::other)?
        .enable_addr_auto();
        let fullname = info.get_fullname().to_string();

        let events = daemon.browse(SERVICE_TYPE).map_err(io::Error::other)?;
        daemon.register(info).map_err(io::Error::other)?;

        let (tx, _) = broadcast::channel(EVENT_CAPACITY);
        let shared = Arc::new(Shared {
            peers: Mutex::new(HashMap::new()),
            tx,
        });
        let worker = Arc::clone(&shared);
        // Ends by itself once the daemon shuts down and closes the channel.
        std::thread::Builder::new()
            .name("smg-discovery".into())
            .spawn(move || {
                while let Ok(event) = events.recv() {
                    handle_event(&worker, &me, event);
                }
            })?;

        tracing::debug!(id = %me.short(), port, "mDNS discovery started");
        Ok(Self {
            daemon,
            fullname,
            shared,
        })
    }

    /// Snapshot of the known peers (never ourselves), sorted by name then id.
    pub fn peers(&self) -> Vec<DiscoveredPeer> {
        let mut peers: Vec<_> = self
            .shared
            .lock()
            .values()
            .map(|(_, p)| p.clone())
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        peers
    }

    /// New or updated peers, as they are resolved. Receivers may lag and miss events.
    pub fn subscribe(&self) -> broadcast::Receiver<DiscoveredPeer> {
        self.shared.tx.subscribe()
    }

    /// Withdraws our advertisement and stops the mDNS daemon (see `Drop`).
    pub fn shutdown(self) {}
}

impl Drop for Discovery {
    fn drop(&mut self) {
        if let Err(e) = self.daemon.unregister(&self.fullname) {
            tracing::debug!(error = %e, "mDNS unregister failed");
        }
        if let Err(e) = self.daemon.shutdown() {
            tracing::debug!(error = %e, "mDNS shutdown failed");
        }
    }
}

fn handle_event(shared: &Shared, me: &DeviceId, event: ServiceEvent) {
    match event {
        ServiceEvent::ServiceResolved(info) => {
            // An absent "v" is tolerated; anything but "1" is not.
            match info.get_property_val("v") {
                None | Some(Some(b"1")) => {}
                Some(_) => return,
            }
            let port = info.get_port();
            let mut addrs: Vec<SocketAddr> = info
                .get_addresses_v4()
                .into_iter()
                .map(|ip| SocketAddr::new(IpAddr::V4(ip), port))
                .collect();
            if addrs.is_empty() {
                return;
            }
            addrs.sort();
            let instance = mdns_sd::instance_name_unescaped(&info.fullname);
            let Some(peer) = peer_from_txt(&instance, info.get_property_val_str("id"), addrs)
            else {
                return;
            };
            if peer.id == *me {
                return;
            }
            {
                let mut peers = shared.lock();
                if !peers.contains_key(&peer.id) && peers.len() >= MAX_PEERS {
                    tracing::debug!("mDNS peer table full, ignoring new peer");
                    return;
                }
                // One advertised instance maps to one device id: drop a stale
                // entry that used the same instance name for another id.
                peers.retain(|id, (full, _)| *full != info.fullname || *id == peer.id);
                peers.insert(peer.id, (info.fullname.clone(), peer.clone()));
            }
            tracing::debug!(peer = %peer.id.short(), "mDNS peer resolved");
            // No receiver is not an error.
            let _ = shared.tx.send(peer);
        }
        ServiceEvent::ServiceRemoved(_, fullname) => {
            shared.lock().retain(|_, (full, _)| *full != fullname);
        }
        _ => {}
    }
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// Longest prefix of `s` that fits in `max` bytes without splitting a character.
fn truncate_utf8(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// mDNS instance name `"<name> (<short id>)"`, at most 63 bytes. The id suffix
/// is always kept whole; the name is cut on a character boundary.
pub fn instance_name(device_name: &str, id: &DeviceId) -> String {
    let suffix = format!(" ({})", id.short());
    let cleaned = clean(device_name);
    let name = if cleaned.trim().is_empty() {
        "device"
    } else {
        cleaned.as_str()
    };
    let name = truncate_utf8(name, MAX_LABEL - suffix.len());
    format!("{name}{suffix}")
}

/// DNS-safe host name `"<name>-<short id>.local."`.
fn host_name(device_name: &str, id: &DeviceId) -> String {
    let safe: String = device_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let safe = if safe.trim_matches('-').is_empty() {
        "device"
    } else {
        &safe
    };
    // ASCII only; leave room for "-<short id>" in the 63-byte label.
    let safe = truncate_utf8(safe, MAX_LABEL - 1 - 8);
    format!("{safe}-{}.local.", id.short())
}

/// TXT record advertised by every device.
pub fn txt_properties(id: &DeviceId) -> Vec<(&'static str, String)> {
    vec![("id", id.to_hex()), ("v", TXT_VERSION.to_string())]
}

/// Builds a peer from an instance name and the TXT `id` value. Returns `None`
/// when the id is missing or malformed. The name is display-only: the
/// `" (xxxxxxxx)"` suffix is removed and control characters are stripped.
pub fn peer_from_txt(
    name: &str,
    id_hex: Option<&str>,
    addrs: Vec<SocketAddr>,
) -> Option<DiscoveredPeer> {
    let id = DeviceId::from_hex(id_hex?)?;
    Some(DiscoveredPeer {
        id,
        name: clean(strip_id_suffix(name)),
        addrs,
    })
}

/// Removes a trailing `" (xxxxxxxx)"` (8 hex digits), if present.
fn strip_id_suffix(name: &str) -> &str {
    let b = name.as_bytes();
    let n = b.len();
    if n >= 11
        && b[n - 1] == b')'
        && b[n - 10] == b'('
        && b[n - 11] == b' '
        && b[n - 9..n - 1].iter().all(u8::is_ascii_hexdigit)
    {
        &name[..n - 11]
    } else {
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_name_fits_a_dns_label_without_splitting_utf8() {
        let id = DeviceId([0xab; 32]);
        assert_eq!(instance_name("pc-a", &id), "pc-a (abababab)");
        let long = "é".repeat(100);
        let n = instance_name(&long, &id);
        assert!(n.len() <= 63 && n.ends_with(" (abababab)") && n.is_char_boundary(n.len() - 11));
    }

    #[test]
    fn txt_roundtrip_and_rejects_bad_ids() {
        let id = DeviceId([1; 32]);
        let props = txt_properties(&id);
        assert_eq!(
            peer_from_txt("pc", Some(&props[0].1), vec![]).unwrap().id,
            id
        );
        assert_eq!(peer_from_txt("pc", Some("nothex"), vec![]), None);
        assert_eq!(peer_from_txt("pc", None, vec![]), None);
    }

    #[test]
    fn peer_name_loses_the_id_suffix_and_control_chars() {
        let id = DeviceId([0xcd; 32]);
        let hex = id.to_hex();
        let p = peer_from_txt("pc-a (cdcdcdcd)", Some(&hex), vec![]).unwrap();
        assert_eq!(p.name, "pc-a");
        let p = peer_from_txt("a\u{0}b\u{7}c\n", Some(&hex), vec![]).unwrap();
        assert_eq!(p.name, "abc");
        let p = peer_from_txt("pc (not-an-id)", Some(&hex), vec![]).unwrap();
        assert_eq!(p.name, "pc (not-an-id)");
    }

    #[test]
    fn instance_name_never_exceeds_63_bytes_and_strips_control_chars() {
        let id = DeviceId([0x01; 32]);
        for len in 0..80 {
            let n = instance_name(&"ab\u{1f600}".repeat(len), &id);
            assert!(n.len() <= 63 && n.ends_with(" (01010101)"), "{n:?}");
        }
        assert_eq!(instance_name("a\nb", &id), "ab (01010101)");
    }

    #[test]
    fn hostname_is_dns_safe() {
        let id = DeviceId([0xef; 32]);
        assert_eq!(host_name("PC de Jé", &id), "PC-de-J--efefefef.local.");
        let h = host_name(&"x".repeat(200), &id);
        assert!(h.len() <= 63 + ".local.".len() && h.ends_with("-efefefef.local."));
        assert_eq!(host_name("", &id), "device-efefefef.local.");
    }

    #[tokio::test]
    #[ignore = "depends on the machine's network (multicast)"]
    async fn two_instances_see_each_other_within_5s() {
        let a_id = DeviceId([0x0a; 32]);
        let b_id = DeviceId([0x0b; 32]);
        let a = Discovery::start(a_id, "pc-a", 47601).unwrap();
        let b = Discovery::start(b_id, "pc-b", 47602).unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let a_sees_b = a.peers().iter().any(|p| p.id == b_id && p.name == "pc-b");
            let b_sees_a = b.peers().iter().any(|p| p.id == a_id && p.name == "pc-a");
            if a_sees_b && b_sees_a {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "peers not discovered in 5 s"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(a.peers().iter().all(|p| p.id != a_id));
        assert!(b.peers().iter().all(|p| p.id != b_id));
        let pb = a.peers().into_iter().find(|p| p.id == b_id).unwrap();
        assert!(pb.addrs.iter().all(|s| s.port() == 47602 && s.is_ipv4()));
        a.shutdown();
        b.shutdown();
    }
}
