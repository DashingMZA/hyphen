//! LAN discovery over mDNS: each device advertises `_hyphen._udp.local.`
//! with its device id in a TXT record, and browses for the others.
//!
//! Everything read from the network is peer-controlled: it is parsed
//! defensively, never trusted for identity (the mutual TLS handshake does
//! that) and never allowed to panic.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::broadcast;

use crate::identity::DeviceId;

/// mDNS service type advertised and browsed by every device.
pub const SERVICE_TYPE: &str = "_hyphen._udp.local.";

/// Longest DNS label, in bytes (RFC 1035).
const MAX_LABEL: usize = 63;
/// Protocol version advertised in the TXT record and the only one accepted: Hyphen
/// 0.2.0 advertises "2" (0.1.x advertised "1" and accepts only "1", so neither
/// version dials the other).
const TXT_VERSION: &str = "2";
/// Upper bound on remembered announcements, so a hostile LAN cannot grow the table forever.
const MAX_PEERS: usize = 256;
/// Addresses kept per device.
const MAX_ADDRS_PER_PEER: usize = 8;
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

/// What one advertised instance (one fullname) claims.
struct Entry {
    id: DeviceId,
    name: String,
    addrs: Vec<SocketAddr>,
    /// Resolution order, for "most recent name" and least-recently-resolved eviction.
    seq: u64,
}

/// Announcements keyed by instance fullname, never by claimed device id: any
/// host can announce any id, so an id's state must survive one announcement
/// disappearing (a spoofed goodbye must not erase the real peer).
#[derive(Default)]
struct PeerTable {
    entries: HashMap<String, Entry>,
    next_seq: u64,
}

impl PeerTable {
    /// The peer for `id`: the addresses of its announcements and the name of the
    /// most recent one.
    ///
    /// At most [`MAX_ADDRS_PER_PEER`] addresses are kept, picked round-robin
    /// across announcements (most recently resolved first): every announcement
    /// gets its first address in before any gets a second, so a host announcing
    /// many addresses for someone else's id cannot crowd the real ones out (many
    /// spoofed *announcements* still can; TLS refuses them anyway). The result is
    /// sorted.
    fn merged(&self, id: &DeviceId) -> Option<DiscoveredPeer> {
        let mut mine: Vec<&Entry> = self.entries.values().filter(|e| e.id == *id).collect();
        mine.sort_by_key(|e| std::cmp::Reverse(e.seq));
        let newest = mine.first()?;
        let mut addrs: Vec<SocketAddr> = Vec::with_capacity(MAX_ADDRS_PER_PEER);
        let longest = mine.iter().map(|e| e.addrs.len()).max().unwrap_or(0);
        'pick: for rank in 0..longest {
            for entry in &mine {
                if let Some(addr) = entry.addrs.get(rank) {
                    if !addrs.contains(addr) {
                        if addrs.len() == MAX_ADDRS_PER_PEER {
                            break 'pick;
                        }
                        addrs.push(*addr);
                    }
                }
            }
        }
        addrs.sort();
        Some(DiscoveredPeer {
            id: *id,
            name: newest.name.clone(),
            addrs,
        })
    }

    fn snapshot(&self) -> Vec<DiscoveredPeer> {
        let mut ids: Vec<DeviceId> = self.entries.values().map(|e| e.id).collect();
        ids.sort();
        ids.dedup();
        let mut peers: Vec<_> = ids.iter().filter_map(|id| self.merged(id)).collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        peers
    }
}

/// Addresses worth dialing: no loopback, unspecified, multicast or broadcast.
/// Link-local 169.254/16 is kept (LANs without DHCP use it).
fn usable_v4(ip: &Ipv4Addr) -> bool {
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
}

/// Applies a resolved announcement. Returns the merged peer for its id when
/// that peer is new or changed (so the caller can broadcast it).
#[allow(clippy::too_many_arguments)]
fn apply_resolved(
    table: &mut PeerTable,
    me: &DeviceId,
    fullname: &str,
    version: Option<Option<&[u8]>>,
    id_hex: Option<&str>,
    instance: &str,
    port: u16,
    ipv4s: &[Ipv4Addr],
) -> Option<DiscoveredPeer> {
    // Only "2": an absent "v", "1" (Hyphen 0.1.x) or any other value is skipped.
    if version != Some(Some(TXT_VERSION.as_bytes())) {
        return None;
    }
    if port == 0 {
        return None;
    }
    let mut addrs: Vec<SocketAddr> = ipv4s
        .iter()
        .filter(|ip| usable_v4(ip))
        .map(|ip| SocketAddr::new(IpAddr::V4(*ip), port))
        .collect();
    addrs.sort();
    addrs.dedup();
    addrs.truncate(MAX_ADDRS_PER_PEER);
    if addrs.is_empty() {
        return None;
    }
    let peer = peer_from_txt(instance, id_hex, addrs)?;
    if peer.id == *me {
        return None;
    }

    let before = table.merged(&peer.id);
    if !table.entries.contains_key(fullname) && table.entries.len() >= MAX_PEERS {
        // Full: evict the least recently resolved announcement.
        let oldest = table
            .entries
            .iter()
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            table.entries.remove(&k);
        }
    }
    let seq = table.next_seq;
    table.next_seq += 1;
    // Re-resolving a fullname replaces its previous claim (addresses included).
    table.entries.insert(
        fullname.to_string(),
        Entry {
            id: peer.id,
            name: peer.name,
            addrs: peer.addrs,
            seq,
        },
    );
    let after = table.merged(&peer.id)?;
    (before.as_ref() != Some(&after)).then_some(after)
}

/// Forgets one announcement. When that changes the peer it claimed, returns the
/// peer as it is now: fewer addresses, or none at all once no announcement is
/// left for its id.
fn apply_removed(table: &mut PeerTable, fullname: &str) -> Option<DiscoveredPeer> {
    let id = table.entries.get(fullname)?.id;
    let before = table.merged(&id);
    table.entries.remove(fullname);
    let after = table.merged(&id).unwrap_or_else(|| DiscoveredPeer {
        id,
        name: before.as_ref().map(|p| p.name.clone()).unwrap_or_default(),
        addrs: Vec::new(),
    });
    (before.as_ref() != Some(&after)).then_some(after)
}

struct Shared {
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
            peers: Mutex::new(PeerTable::default()),
            tx,
        });
        let worker = Arc::clone(&shared);
        // Ends by itself once the daemon shuts down and closes the channel.
        std::thread::Builder::new()
            .name("hyphen-discovery".into())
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
        self.shared.lock().snapshot()
    }

    /// New or updated peers, as they are resolved or as announcements disappear (an
    /// empty `addrs` means the peer is no longer announced at all). Receivers may lag
    /// and miss events.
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
            let instance = mdns_sd::instance_name_unescaped(&info.fullname);
            let ipv4s: Vec<Ipv4Addr> = info.get_addresses_v4().into_iter().collect();
            let changed = apply_resolved(
                &mut shared.lock(),
                me,
                &info.fullname,
                info.get_property_val("v"),
                info.get_property_val_str("id"),
                &instance,
                info.get_port(),
                &ipv4s,
            );
            if let Some(peer) = changed {
                tracing::debug!(peer = %peer.id.short(), "mDNS peer resolved");
                // No receiver is not an error.
                let _ = shared.tx.send(peer);
            }
        }
        ServiceEvent::ServiceRemoved(_, fullname) => {
            let changed = apply_removed(&mut shared.lock(), &fullname);
            if let Some(peer) = changed {
                tracing::debug!(
                    peer = %peer.id.short(),
                    addrs = peer.addrs.len(),
                    "mDNS announcement removed"
                );
                let _ = shared.tx.send(peer);
            }
        }
        _ => {}
    }
}

/// True for characters that must never appear in a displayed device name:
/// control characters, the bidirectional and direction-mark format controls
/// (U+202A–U+202E, U+2066–U+2069, U+200E, U+200F, U+061C), the other invisible
/// format characters (zero-width space/joiners U+200B–U+200D, word joiner and
/// invisible operators U+2060–U+2064, deprecated format controls U+206A–U+206F,
/// BOM U+FEFF, soft hyphen U+00AD, Mongolian vowel separator U+180E,
/// interlinear annotation controls U+FFF9–U+FFFB, language tag U+E0001 and the
/// tag characters U+E0020–U+E007F) and the line/paragraph separators
/// U+2028/U+2029. They could reorder, hide or split the text around them.
pub fn is_unsafe_name_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
}

/// `s` without the characters of [`is_unsafe_name_char`].
pub fn clean_name_chars(s: &str) -> String {
    s.chars().filter(|c| !is_unsafe_name_char(*c)).collect()
}

fn clean(s: &str) -> String {
    clean_name_chars(s)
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
    let name = truncate_utf8(&cleaned, MAX_LABEL - suffix.len()).trim_end();
    let name = if name.trim_start().is_empty() {
        "device"
    } else {
        name
    };
    format!("{name}{suffix}")
}

/// DNS-safe host name `"<name>-<short id>.local."`.
fn host_name(device_name: &str, id: &DeviceId) -> String {
    let safe: String = device_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    // ASCII only; leave room for "-<short id>" in the 63-byte label. A DNS
    // label must not start or end with '-', so trim after truncating.
    let safe = truncate_utf8(&safe, MAX_LABEL - 1 - 8).trim_matches('-');
    let safe = if safe.is_empty() { "pc" } else { safe };
    format!("{safe}-{}.local.", id.short())
}

/// TXT record advertised by every device.
pub fn txt_properties(id: &DeviceId) -> Vec<(&'static str, String)> {
    vec![("id", id.to_hex()), ("v", TXT_VERSION.to_string())]
}

/// Builds a peer from an instance name and the TXT `id` value. Returns `None`
/// when the id is missing or malformed. The name is display-only: the
/// `" (xxxxxxxx)"` suffix is removed and control and bidi format characters are
/// stripped (see [`is_unsafe_name_char`]).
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
    fn bidi_controls_are_stripped_from_names() {
        let hex = DeviceId([3; 32]).to_hex();
        let p =
            peer_from_txt("evil\u{202E}txt.exe\u{2066} (03030303)", Some(&hex), vec![]).unwrap();
        assert_eq!(p.name, "eviltxt.exe");
        assert_eq!(clean_name_chars("a\u{200E}b\u{200F}c\u{061C}d"), "abcd");
        assert!(!instance_name("x\u{202D}y", &DeviceId([3; 32])).contains('\u{202D}'));
    }

    #[test]
    fn invisible_format_and_separator_chars_are_stripped() {
        let hidden = [
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{2061}',
            '\u{2062}',
            '\u{2063}',
            '\u{2064}',
            '\u{206A}',
            '\u{206B}',
            '\u{206C}',
            '\u{206D}',
            '\u{206E}',
            '\u{206F}',
            '\u{FEFF}',
            '\u{00AD}',
            '\u{180E}',
            '\u{FFF9}',
            '\u{FFFA}',
            '\u{FFFB}',
            '\u{E0001}',
            '\u{E0020}',
            '\u{E0041}',
            '\u{E007F}',
        ];
        for c in hidden {
            assert!(is_unsafe_name_char(c), "U+{:04X}", c as u32);
            assert_eq!(
                clean_name_chars(&format!("p{c}c")),
                "pc",
                "U+{:04X}",
                c as u32
            );
        }
        // Visible text, accents included, is kept.
        assert_eq!(clean_name_chars("Poste de Zoé-2"), "Poste de Zoé-2");
    }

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
        assert_eq!(instance_name("", &id), "device (01010101)");
        // Truncation landing right after a space must not leave a double space.
        let n = instance_name(&format!("{} tail", "x".repeat(51)), &id);
        assert_eq!(n, format!("{} (01010101)", "x".repeat(51)));
    }

    const ME: DeviceId = DeviceId([0x11; 32]);
    const PEER: DeviceId = DeviceId([0x22; 32]);

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, last)
    }

    fn sa(last: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(ip(last)), port)
    }

    /// Resolves `fullname` claiming `id`, with TXT v=2 and the given IPv4s.
    fn resolve(
        t: &mut PeerTable,
        fullname: &str,
        id: &DeviceId,
        port: u16,
        ips: &[Ipv4Addr],
    ) -> Option<DiscoveredPeer> {
        apply_resolved(
            t,
            &ME,
            fullname,
            Some(Some(b"2")),
            Some(&id.to_hex()),
            "pc",
            port,
            ips,
        )
    }

    #[test]
    fn resolved_peer_is_stored_and_reported() {
        let mut t = PeerTable::default();
        let p = resolve(&mut t, "a._x", &PEER, 47600, &[ip(5), ip(4)]).unwrap();
        assert_eq!(p.id, PEER);
        assert_eq!(p.addrs, vec![sa(4, 47600), sa(5, 47600)]);
        assert_eq!(t.snapshot(), vec![p]);
    }

    #[test]
    fn only_version_2_announcements_are_used() {
        let mut t = PeerTable::default();
        let hex = PEER.to_hex();
        let mut go = |v: Option<Option<&[u8]>>| {
            apply_resolved(&mut t, &ME, "a._x", v, Some(&hex), "pc", 1, &[ip(1)])
        };
        assert!(go(Some(Some(b"1"))).is_none(), "Hyphen 0.1.x");
        assert!(go(None).is_none(), "absent");
        assert!(go(Some(Some(b"3"))).is_none());
        assert!(go(Some(None)).is_none(), "present without a value");
        assert!(go(Some(Some(b"\xff\xfe"))).is_none());
        assert!(go(Some(Some(b"2"))).is_some());
        assert_eq!(
            txt_properties(&PEER),
            vec![("id", PEER.to_hex()), ("v", "2".to_string())]
        );
    }

    #[test]
    fn unusable_announcements_are_ignored() {
        let mut t = PeerTable::default();
        assert!(resolve(&mut t, "a._x", &PEER, 47600, &[]).is_none());
        assert!(resolve(&mut t, "a._x", &PEER, 0, &[ip(1)]).is_none());
        let bad = [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 251),
        ];
        assert!(resolve(&mut t, "a._x", &PEER, 47600, &bad).is_none());
        assert!(t.entries.is_empty());
        // Link-local is kept, bad addresses are filtered out of a mixed list.
        let ll = Ipv4Addr::new(169, 254, 3, 4);
        let p = resolve(&mut t, "a._x", &PEER, 47600, &[Ipv4Addr::LOCALHOST, ll]).unwrap();
        assert_eq!(p.addrs, vec![SocketAddr::new(IpAddr::V4(ll), 47600)]);
        // Bad id.
        let v2: Option<Option<&[u8]>> = Some(Some(b"2"));
        let r = apply_resolved(&mut t, &ME, "b._x", v2, Some("zz"), "pc", 1, &[ip(1)]);
        assert!(r.is_none());
    }

    #[test]
    fn ourselves_are_skipped() {
        let mut t = PeerTable::default();
        assert!(resolve(&mut t, "me._x", &ME, 47600, &[ip(1)]).is_none());
        assert!(t.snapshot().is_empty());
    }

    #[test]
    fn removal_is_by_fullname() {
        let mut t = PeerTable::default();
        resolve(&mut t, "a._x", &PEER, 47600, &[ip(1)]).unwrap();
        assert_eq!(apply_removed(&mut t, "other._x"), None);
        assert_eq!(t.snapshot().len(), 1);
        assert_eq!(apply_removed(&mut t, "a._x").map(|p| p.id), Some(PEER));
        assert!(t.snapshot().is_empty());
        assert_eq!(apply_removed(&mut t, "a._x"), None);
    }

    #[test]
    fn spoofed_announcement_cannot_evict_or_replace_the_real_peer() {
        let mut t = PeerTable::default();
        resolve(&mut t, "real._x", &PEER, 47600, &[ip(1)]).unwrap();
        // A hostile host claims the same id with its own address, then leaves.
        resolve(&mut t, "evil._x", &PEER, 9, &[ip(66)]).unwrap();
        let both = t.snapshot();
        assert_eq!(both.len(), 1);
        assert_eq!(both[0].addrs, vec![sa(1, 47600), sa(66, 9)]);
        assert_eq!(apply_removed(&mut t, "evil._x").map(|p| p.id), Some(PEER));
        let after = t.snapshot();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].addrs, vec![sa(1, 47600)]);
    }

    #[test]
    fn same_fullname_re_resolve_replaces_its_addresses() {
        let mut t = PeerTable::default();
        resolve(&mut t, "a._x", &PEER, 47600, &[ip(1)]).unwrap();
        let p = resolve(&mut t, "a._x", &PEER, 47600, &[ip(2)]).unwrap();
        assert_eq!(p.addrs, vec![sa(2, 47600)]);
        assert_eq!(t.entries.len(), 1);
        // The same fullname may change the id it claims: the old id is gone.
        let other = DeviceId([0x33; 32]);
        resolve(&mut t, "a._x", &other, 47600, &[ip(2)]).unwrap();
        assert_eq!(
            t.snapshot().iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![other]
        );
    }

    #[test]
    fn unchanged_resolution_is_not_reported_again() {
        let mut t = PeerTable::default();
        assert!(resolve(&mut t, "a._x", &PEER, 47600, &[ip(1)]).is_some());
        assert!(resolve(&mut t, "a._x", &PEER, 47600, &[ip(1)]).is_none());
        // A second announcement adding nothing new to the merged peer is quiet too.
        assert!(resolve(&mut t, "b._x", &PEER, 47600, &[ip(1)]).is_none());
        assert!(resolve(&mut t, "b._x", &PEER, 47600, &[ip(2)]).is_some());
    }

    #[test]
    fn merged_addresses_are_capped_and_sorted() {
        let mut t = PeerTable::default();
        for i in 0..5u8 {
            let ips = [ip(10 + 2 * i), ip(11 + 2 * i)];
            resolve(&mut t, &format!("f{i}._x"), &PEER, 1, &ips);
        }
        let p = &t.snapshot()[0];
        assert_eq!(p.addrs.len(), MAX_ADDRS_PER_PEER);
        assert!(p.addrs.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn spoofed_sources_cannot_crowd_out_the_real_address() {
        let mut t = PeerTable::default();
        resolve(&mut t, "real._x", &PEER, 47600, &[ip(250)]).unwrap();
        // Three hostile announcements, each with 8 addresses sorting first.
        for s in 0..3u8 {
            let ips: Vec<Ipv4Addr> = (1..=8).map(|i| ip(10 * s + i)).collect();
            resolve(&mut t, &format!("evil{s}._x"), &PEER, 47600, &ips);
        }
        let p = &t.snapshot()[0];
        assert_eq!(p.addrs.len(), MAX_ADDRS_PER_PEER);
        assert!(p.addrs.contains(&sa(250, 47600)), "{:?}", p.addrs);
        assert!(p.addrs.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn removal_reports_the_shrunk_or_emptied_peer() {
        let mut t = PeerTable::default();
        resolve(&mut t, "a._x", &PEER, 1, &[ip(1)]).unwrap();
        resolve(&mut t, "b._x", &PEER, 1, &[ip(2)]).unwrap();
        let shrunk = apply_removed(&mut t, "b._x").unwrap();
        assert_eq!((shrunk.id, shrunk.addrs), (PEER, vec![sa(1, 1)]));
        let gone = apply_removed(&mut t, "a._x").unwrap();
        assert_eq!(gone.id, PEER);
        assert!(gone.addrs.is_empty());
        assert_eq!(apply_removed(&mut t, "a._x"), None);
        // Removing a duplicate announcement that changes nothing is quiet.
        resolve(&mut t, "a._x", &PEER, 1, &[ip(1)]).unwrap();
        resolve(&mut t, "c._x", &PEER, 1, &[ip(1)]);
        assert_eq!(apply_removed(&mut t, "c._x"), None);
    }

    #[test]
    fn name_comes_from_the_most_recent_announcement() {
        let mut t = PeerTable::default();
        let hex = PEER.to_hex();
        for (full, name) in [("a._x", "old"), ("b._x", "new")] {
            apply_resolved(
                &mut t,
                &ME,
                full,
                Some(Some(b"2")),
                Some(&hex),
                name,
                1,
                &[ip(1)],
            );
        }
        assert_eq!(t.snapshot()[0].name, "new");
    }

    #[test]
    fn full_table_evicts_the_least_recently_resolved() {
        let mut t = PeerTable::default();
        let id = |i: usize| {
            let mut b = [0x44u8; 32];
            b[0] = (i % 256) as u8;
            b[1] = (i / 256) as u8;
            DeviceId(b)
        };
        for i in 0..MAX_PEERS {
            resolve(&mut t, &format!("n{i}._x"), &id(i), 1, &[ip(1)]).unwrap();
        }
        assert_eq!(t.entries.len(), MAX_PEERS);
        // Refresh n0 so n1 becomes the oldest.
        resolve(&mut t, "n0._x", &id(0), 1, &[ip(2)]).unwrap();
        resolve(&mut t, "new._x", &id(1000), 1, &[ip(1)]).unwrap();
        assert_eq!(t.entries.len(), MAX_PEERS);
        assert!(t.entries.contains_key("n0._x"));
        assert!(t.entries.contains_key("new._x"));
        assert!(!t.entries.contains_key("n1._x"));
    }

    #[test]
    fn hostname_is_dns_safe() {
        let id = DeviceId([0xef; 32]);
        assert_eq!(host_name("PC de Jé", &id), "PC-de-J-efefefef.local.");
        assert_eq!(host_name("  --pc--  ", &id), "pc-efefefef.local.");
        let h = host_name(&"x".repeat(200), &id);
        assert!(h.len() <= 63 + ".local.".len() && h.ends_with("-efefefef.local."));
        assert_eq!(host_name("", &id), "pc-efefefef.local.");
        let h = host_name(&format!("{}-tail", "x".repeat(53)), &id);
        assert!(!h.contains("--"), "{h}");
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
