//! Sans-I/O synchronization engine: pure decisions from inputs to effects.
//!
//! The engine performs no I/O and never reads the clock: time only comes from the
//! `now` argument. The single side effect is drawing random offer ids (if the OS
//! generator fails, the local copy is not shared and a warning is logged).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use smg_proto::v1::Offer;

use crate::clipboard::{ClipboardContent, ClipboardSnapshot, OfferId};
use crate::config::MAX_INLINE_BYTES;
use crate::identity::DeviceId;

/// Maximum number of remote offers accepted from one peer per window.
pub const RATE_LIMIT_OFFERS: usize = 20;
pub const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
/// A remote offer (or an observed `Hello` clock) further than this ahead of our wall
/// clock is refused, so one faulty peer cannot push the clock to the end of time. The
/// bound is against wall time only: accepting a value at the bound never raises it.
pub const MAX_CLOCK_SKEW_MS: u64 = 30 * 24 * 3600 * 1000;
/// Most peers tracked by the rate limit; past it the least recently active is
/// forgotten (only group members reach the engine, at most 10 at a time).
pub const MAX_TRACKED_PEERS: usize = 64;

pub struct SyncConfig {
    pub me: DeviceId,
    pub text_expiry: Option<Duration>,
    pub excluded_apps: Vec<String>,
}

pub enum SyncInput {
    Local(ClipboardSnapshot),
    Remote {
        from: DeviceId,
        offer: Offer,
    },
    WriteDone {
        offer: OfferId,
        seq: u32,
    },
    ExpiryDue(OfferId),
    SetPaused(bool),
    /// A peer's logical clock (from its `Hello`): our next copy must order after it.
    /// Values beyond the skew bound are ignored.
    ObserveClock(u64),
}

#[derive(Debug, PartialEq)]
pub enum SyncEffect {
    Broadcast(Offer),
    Write {
        offer: OfferId,
        content: ClipboardContent,
    },
    ArmExpiry {
        offer: OfferId,
        after: Duration,
    },
    Clear {
        offer: OfferId,
    },
    Notify(SkipReason),
}

#[derive(Clone, Debug, PartialEq)]
pub enum SkipReason {
    TooLarge,
    RateLimited(DeviceId),
    Malformed(DeviceId),
}

/// Current logical content. `(clock, author, id)` is a total order used to resolve
/// conflicts; `live` tells whether that offer is still what sits on the clipboard
/// (only then may an expiry clear it). Clearing `live` never changes the key.
struct Current {
    clock: u64,
    author: DeviceId,
    id: [u8; 16],
    live: bool,
}

#[derive(Default)]
struct PeerWindow {
    accepted: VecDeque<Instant>,
    notified: bool,
}

pub struct SyncEngine {
    cfg: SyncConfig,
    paused: bool,
    clock: u64,
    current: Option<Current>,
    last_write_seq: Option<u32>,
    peers: HashMap<DeviceId, PeerWindow>,
}

impl SyncEngine {
    pub fn new(cfg: SyncConfig) -> Self {
        Self {
            cfg,
            paused: false,
            clock: 0,
            current: None,
            last_write_seq: None,
            peers: HashMap::new(),
        }
    }

    /// `now` drives the rate limit; `wall_ms` is the Unix time in milliseconds. Both are
    /// supplied by the caller: the engine never reads a clock.
    pub fn handle(&mut self, input: SyncInput, now: Instant, wall_ms: u64) -> Vec<SyncEffect> {
        match input {
            SyncInput::Local(snapshot) => self.on_local(snapshot, wall_ms),
            SyncInput::Remote { from, offer } => self.on_remote(from, offer, now, wall_ms),
            SyncInput::WriteDone { seq, .. } => {
                self.last_write_seq = Some(seq);
                vec![]
            }
            SyncInput::ExpiryDue(offer) => {
                let still_current = self
                    .current
                    .as_ref()
                    .is_some_and(|c| c.live && c.id == offer.0);
                if still_current {
                    // The clipboard is about to be emptied: nothing known remains on it.
                    self.forget_current_offer();
                    vec![SyncEffect::Clear { offer }]
                } else {
                    vec![]
                }
            }
            SyncInput::SetPaused(paused) => {
                self.paused = paused;
                vec![]
            }
            SyncInput::ObserveClock(clock) => {
                if !clock_too_far(clock, wall_ms) {
                    self.clock = self.clock.max(clock);
                }
                vec![]
            }
        }
    }

    /// Current logical clock (sent in our `Hello`).
    pub fn clock(&self) -> u64 {
        self.clock
    }

    /// True while a received offer may still be on the clipboard (not replaced by a
    /// local copy, not expired). Its id is returned.
    pub fn live_remote_offer(&self) -> Option<OfferId> {
        self.current
            .as_ref()
            .filter(|c| c.live && c.author != self.cfg.me)
            .map(|c| OfferId(c.id))
    }

    /// The clipboard no longer holds the current offer (the user copied something else).
    /// The ordering key is kept: only expiry/clear stop acting on it.
    fn forget_current_offer(&mut self) {
        if let Some(c) = &mut self.current {
            c.live = false;
        }
    }

    fn is_excluded(&self, exe: &str) -> bool {
        self.cfg
            .excluded_apps
            .iter()
            .any(|app| app.eq_ignore_ascii_case(exe))
    }

    fn on_local(&mut self, mut snapshot: ClipboardSnapshot, wall_ms: u64) -> Vec<SyncEffect> {
        // Echo of our own write: neither broadcast nor a change of current content.
        if snapshot.origin.is_some() || self.last_write_seq == Some(snapshot.seq) {
            return vec![];
        }
        // From here on the user changed the clipboard: a pending expiry must not clear it.
        self.forget_current_offer();

        if self.paused {
            return vec![];
        }
        if snapshot.markers.any() {
            return vec![];
        }
        if snapshot
            .owner_exe
            .as_deref()
            .is_some_and(|exe| self.is_excluded(exe))
        {
            return vec![];
        }
        if snapshot.oversized {
            return vec![SyncEffect::Notify(SkipReason::TooLarge)];
        }
        let len = match snapshot.content.text.as_deref() {
            None | Some("") => return vec![],
            Some(text) => text.len(),
        };
        if len > MAX_INLINE_BYTES {
            return vec![SyncEffect::Notify(SkipReason::TooLarge)];
        }

        let id = match new_offer_id() {
            Ok(id) => id,
            Err(e) => {
                // Only the local user's copy is lost; a peer cannot trigger this.
                tracing::warn!(error = %e, "OS random generator unavailable: copy not shared");
                return vec![];
            }
        };
        self.clock = self.clock.saturating_add(1).max(wall_ms);
        self.current = Some(Current {
            clock: self.clock,
            author: self.cfg.me,
            id: id.0,
            live: true,
        });
        vec![SyncEffect::Broadcast(Offer {
            id: id.0.to_vec(),
            clock: self.clock,
            // Moved out (not copied) so the snapshot's Drop has nothing left to wipe.
            text: snapshot.content.text.take(),
            ..Default::default()
        })]
    }

    fn on_remote(
        &mut self,
        from: DeviceId,
        mut offer: Offer,
        now: Instant,
        wall_ms: u64,
    ) -> Vec<SyncEffect> {
        let (id, text) = match self.validate_remote(from, &mut offer, wall_ms) {
            Ok(valid) => valid,
            Err(reason) => {
                wipe_text(&mut offer);
                // Pause produces no effects at all, not even notifications.
                if self.paused {
                    return vec![];
                }
                return vec![SyncEffect::Notify(reason)];
            }
        };
        // Every well-formed, in-bound offer advances the logical clock, even when it is
        // then ignored (paused, rate limited, stale): our next copy must order after it.
        self.clock = self.clock.max(offer.clock);
        if self.paused {
            wipe_string(text);
            return vec![];
        }
        if let Some(effects) = self.rate_limit(from, now) {
            wipe_string(text);
            return effects;
        }

        let newer = self
            .current
            .as_ref()
            .is_none_or(|c| (offer.clock, from, id) > (c.clock, c.author, c.id));
        if !newer {
            wipe_string(text);
            return vec![];
        }
        let offer_id = OfferId(id);
        self.current = Some(Current {
            clock: offer.clock,
            author: from,
            id,
            live: true,
        });
        let mut effects = vec![SyncEffect::Write {
            offer: offer_id,
            content: ClipboardContent::from_text(text),
        }];
        if let Some(after) = self.cfg.text_expiry {
            effects.push(SyncEffect::ArmExpiry {
                offer: offer_id,
                after,
            });
        }
        effects
    }

    /// Structural checks on a remote offer; on success the text is moved out of it.
    fn validate_remote(
        &self,
        from: DeviceId,
        offer: &mut Offer,
        wall_ms: u64,
    ) -> Result<([u8; 16], String), SkipReason> {
        let id =
            <[u8; 16]>::try_from(offer.id.as_slice()).map_err(|_| SkipReason::Malformed(from))?;
        let len = match offer.text.as_ref().map(String::len) {
            None | Some(0) => return Err(SkipReason::Malformed(from)),
            Some(len) => len,
        };
        if clock_too_far(offer.clock, wall_ms) {
            return Err(SkipReason::Malformed(from));
        }
        if len > MAX_INLINE_BYTES {
            return Err(SkipReason::TooLarge);
        }
        Ok((id, offer.text.take().unwrap_or_default()))
    }

    #[cfg(test)]
    fn current_key(&self) -> Option<(u64, DeviceId, [u8; 16])> {
        self.current.as_ref().map(|c| (c.clock, c.author, c.id))
    }

    /// Sliding-window rate limit. Returns `Some(effects)` when the offer must be dropped.
    fn rate_limit(&mut self, from: DeviceId, now: Instant) -> Option<Vec<SyncEffect>> {
        if self.peers.len() >= MAX_TRACKED_PEERS && !self.peers.contains_key(&from) {
            // Forget the least recently active peer (an empty window counts as oldest).
            let stalest = self
                .peers
                .iter()
                .min_by_key(|(_, w)| w.accepted.back().copied())
                .map(|(id, _)| *id);
            if let Some(id) = stalest {
                self.peers.remove(&id);
            }
        }
        let window = self.peers.entry(from).or_default();
        while window
            .accepted
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= RATE_LIMIT_WINDOW)
        {
            window.accepted.pop_front();
        }
        if window.accepted.len() >= RATE_LIMIT_OFFERS {
            if window.notified {
                return Some(vec![]);
            }
            window.notified = true;
            return Some(vec![SyncEffect::Notify(SkipReason::RateLimited(from))]);
        }
        window.accepted.push_back(now);
        window.notified = false;
        None
    }
}

/// True when a peer-supplied clock is beyond the skew bound of our wall clock.
fn clock_too_far(clock: u64, wall_ms: u64) -> bool {
    clock > wall_ms.saturating_add(MAX_CLOCK_SKEW_MS)
}

#[cfg(test)]
thread_local! {
    /// Test hook: makes [`new_offer_id`] fail as if the OS generator were unavailable.
    static FAIL_RNG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn new_offer_id() -> Result<OfferId, getrandom::Error> {
    #[cfg(test)]
    if FAIL_RNG.with(std::cell::Cell::get) {
        return Err(getrandom::Error::UNSUPPORTED);
    }
    let mut id = [0u8; 16];
    getrandom::fill(&mut id)?;
    Ok(OfferId(id))
}

/// Drops the text of a refused offer after wiping its bytes.
fn wipe_text(offer: &mut Offer) {
    if let Some(text) = offer.text.take() {
        wipe_string(text);
    }
}

/// Wipes and drops text of a valid offer that is not written (paused, stale,
/// rate limited).
fn wipe_string(mut text: String) {
    #[cfg(test)]
    let len = text.len();
    zeroize::Zeroize::zeroize(&mut text);
    #[cfg(test)]
    WIPED.with(|w| w.set(text.is_empty().then_some(len)));
}

#[cfg(test)]
thread_local! {
    /// Test hook: length of the last text wiped by [`wipe_string`] (after a
    /// successful wipe the buffer is empty).
    static WIPED: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::{ClipboardContent, ClipboardSnapshot, Markers, OfferId};
    use crate::config::MAX_INLINE_BYTES;
    use crate::identity::DeviceId;
    use smg_proto::v1::Offer;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    const ME: DeviceId = DeviceId([5; 32]);
    const PEER_LO: DeviceId = DeviceId([1; 32]);
    const PEER_HI: DeviceId = DeviceId([9; 32]);
    const WALL: u64 = 1_800_000_000_000;

    fn t0() -> Instant {
        static T0: OnceLock<Instant> = OnceLock::new();
        *T0.get_or_init(Instant::now)
    }

    fn engine() -> SyncEngine {
        SyncEngine::new(SyncConfig {
            me: ME,
            text_expiry: Some(Duration::from_secs(60)),
            excluded_apps: vec!["KeePass.exe".to_string()],
        })
    }

    fn local(seq: u32, text: &str) -> ClipboardSnapshot {
        ClipboardSnapshot {
            seq,
            content: ClipboardContent::from_text(text),
            ..Default::default()
        }
    }

    fn remote(clock: u64, text: &str) -> Offer {
        let mut id = vec![0u8; 16];
        id[..8].copy_from_slice(&clock.to_be_bytes());
        id[8] = text.len() as u8;
        Offer {
            id,
            clock,
            text: Some(text.to_string()),
            ..Default::default()
        }
    }

    fn written_offer(fx: &[SyncEffect]) -> OfferId {
        let SyncEffect::Write { offer, .. } = &fx[0] else {
            panic!("expected a Write effect")
        };
        *offer
    }

    #[test]
    fn plain_local_copy_is_broadcast_with_wall_clock() {
        let fx = engine().handle(SyncInput::Local(local(1, "hi")), t0(), WALL);
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL && o.text.as_deref() == Some("hi") && o.id.len() == 16)
        );
    }

    #[test]
    fn filtered_copies_are_not_broadcast() {
        for snap in [
            ClipboardSnapshot {
                markers: Markers {
                    exclude_monitor: true,
                    ..Default::default()
                },
                ..local(1, "pw")
            },
            ClipboardSnapshot {
                markers: Markers {
                    viewer_ignore: true,
                    ..Default::default()
                },
                ..local(1, "pw")
            },
            ClipboardSnapshot {
                markers: Markers {
                    history_disabled: true,
                    ..Default::default()
                },
                ..local(1, "pw")
            },
            ClipboardSnapshot {
                markers: Markers {
                    cloud_disabled: true,
                    ..Default::default()
                },
                ..local(1, "pw")
            },
            ClipboardSnapshot {
                owner_exe: Some("keepass.EXE".into()),
                ..local(1, "pw")
            },
            ClipboardSnapshot {
                origin: Some(OfferId([7; 16])),
                ..local(1, "echo")
            },
            local(1, ""),
        ] {
            assert_eq!(engine().handle(SyncInput::Local(snap), t0(), WALL), vec![]);
        }
    }

    #[test]
    fn oversized_local_text_notifies_instead_of_broadcasting() {
        let big = "a".repeat(MAX_INLINE_BYTES + 1);
        assert_eq!(
            engine().handle(SyncInput::Local(local(1, &big)), t0(), WALL),
            vec![SyncEffect::Notify(SkipReason::TooLarge)]
        );
        let ok = "a".repeat(MAX_INLINE_BYTES);
        assert!(matches!(
            &engine().handle(SyncInput::Local(local(1, &ok)), t0(), WALL)[..],
            [SyncEffect::Broadcast(_)]
        ));
    }

    #[test]
    fn rate_limit_table_is_bounded() {
        let mut e = engine();
        for i in 0..200u32 {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            let later = t0() + Duration::from_millis(u64::from(i));
            e.handle(
                SyncInput::Remote {
                    from: DeviceId(id),
                    offer: remote(u64::from(i) + 1, "x"),
                },
                later,
                WALL,
            );
            assert!(e.peers.len() <= MAX_TRACKED_PEERS);
        }
        // The most recent senders are the ones kept.
        let mut last = [0u8; 32];
        last[..4].copy_from_slice(&199u32.to_be_bytes());
        assert!(e.peers.contains_key(&DeviceId(last)));
        let mut first = [0u8; 32];
        first[..4].copy_from_slice(&0u32.to_be_bytes());
        assert!(!e.peers.contains_key(&DeviceId(first)));
    }

    #[test]
    fn unavailable_rng_drops_the_local_copy_without_panicking() {
        FAIL_RNG.with(|f| f.set(true));
        let fx = engine().handle(SyncInput::Local(local(1, "hi")), t0(), WALL);
        FAIL_RNG.with(|f| f.set(false));
        assert_eq!(fx, vec![]);
        assert!(matches!(
            &engine().handle(SyncInput::Local(local(1, "hi")), t0(), WALL)[..],
            [SyncEffect::Broadcast(_)]
        ));
    }

    #[test]
    fn rejected_offer_text_is_wiped() {
        let mut offer = remote(1, "s3cret");
        wipe_text(&mut offer);
        assert_eq!(offer.text, None);
    }

    #[test]
    fn refused_remote_offers_are_wiped_by_the_engine() {
        let big = "a".repeat(MAX_INLINE_BYTES + 1);
        let far = WALL + MAX_CLOCK_SKEW_MS + 1;
        for (offer, paused) in [
            (remote(1, &big), false),
            (remote(far, "s3cret"), false),
            (remote(1, &big), true),
        ] {
            let len = offer.text.as_ref().map_or(0, String::len);
            WIPED.with(|w| w.set(None));
            let mut e = engine();
            e.handle(SyncInput::SetPaused(paused), t0(), WALL);
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer,
                },
                t0(),
                WALL,
            );
            assert_eq!(WIPED.with(|w| w.get()), Some(len), "paused: {paused}");
        }
        // Valid offers that are dropped (paused, stale, rate limited) are wiped too.
        let mut paused = engine();
        paused.handle(SyncInput::SetPaused(true), t0(), WALL);
        let mut stale = engine();
        stale.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(50, "newer"),
            },
            t0(),
            WALL,
        );
        let mut limited = engine();
        for i in 0..RATE_LIMIT_OFFERS as u64 {
            limited.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(100 + i, "ok"),
                },
                t0(),
                WALL,
            );
        }
        for (name, mut e, offer) in [
            ("paused", paused, remote(1, "dropped1")),
            ("stale", stale, remote(10, "dropped22")),
            ("rate limited", limited, remote(1000, "dropped333")),
        ] {
            let len = offer.text.as_ref().map_or(0, String::len);
            WIPED.with(|w| w.set(None));
            let fx = e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer,
                },
                t0(),
                WALL,
            );
            assert!(
                !fx.iter().any(|f| matches!(f, SyncEffect::Write { .. })),
                "{name}: written"
            );
            assert_eq!(WIPED.with(|w| w.get()), Some(len), "{name}");
        }
        // An accepted offer is moved to the clipboard write, not wiped here.
        WIPED.with(|w| w.set(None));
        engine().handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
            WALL,
        );
        assert_eq!(WIPED.with(|w| w.get()), None);
    }

    #[test]
    fn remote_offer_is_written_and_armed_for_expiry() {
        let fx = engine().handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
            WALL,
        );
        assert!(
            matches!(&fx[..], [SyncEffect::Write { content, .. }, SyncEffect::ArmExpiry { after, .. }]
                if content.text.as_deref() == Some("yo") && *after == Duration::from_secs(60))
        );
    }

    #[test]
    fn echo_of_our_own_write_is_ignored_by_sequence_number() {
        let mut e = engine();
        let fx = e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
            WALL,
        );
        let offer = written_offer(&fx);
        e.handle(SyncInput::WriteDone { offer, seq: 42 }, t0(), WALL);
        assert_eq!(
            e.handle(SyncInput::Local(local(42, "yo")), t0(), WALL),
            vec![]
        );
    }

    #[test]
    fn echo_does_not_cancel_expiry() {
        let mut e = engine();
        let fx = e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
            WALL,
        );
        let offer = written_offer(&fx);
        e.handle(SyncInput::WriteDone { offer, seq: 42 }, t0(), WALL);
        let echo = ClipboardSnapshot {
            origin: Some(offer),
            ..local(42, "yo")
        };
        assert_eq!(e.handle(SyncInput::Local(echo), t0(), WALL), vec![]);
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0(), WALL),
            vec![SyncEffect::Clear { offer }]
        );
    }

    #[test]
    fn crossing_offers_converge() {
        // ME and PEER_HI copy at the same time: both offers have clock == WALL.
        let mut me = engine();
        me.handle(SyncInput::Local(local(1, "mine")), t0(), WALL);
        let fx = me.handle(
            SyncInput::Remote {
                from: PEER_HI,
                offer: remote(WALL, "theirs"),
            },
            t0(),
            WALL,
        );
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }, ..])); // the greater id wins
        let mut me2 = engine();
        me2.handle(SyncInput::Local(local(1, "mine")), t0(), WALL);
        assert_eq!(
            me2.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(WALL, "theirs"),
                },
                t0(),
                WALL
            ),
            vec![]
        );
    }

    #[test]
    fn stale_remote_offer_is_ignored_and_next_local_copy_wins() {
        let mut e = engine();
        e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(WALL + 5, "new"),
            },
            t0(),
            WALL,
        );
        assert_eq!(
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(WALL + 3, "old"),
                },
                t0(),
                WALL
            ),
            vec![]
        );
        let fx = e.handle(SyncInput::Local(local(9, "mine")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL + 6));
    }

    #[test]
    fn expiry_clears_the_current_remote_content() {
        let mut e = engine();
        let fx = e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
            WALL,
        );
        let offer = written_offer(&fx);
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0(), WALL),
            vec![SyncEffect::Clear { offer }]
        );
    }

    #[test]
    fn expiry_does_nothing_after_a_local_copy() {
        let mut e = engine();
        let fx = e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
            WALL,
        );
        let offer = written_offer(&fx);
        e.handle(SyncInput::Local(local(2, "recopied")), t0(), WALL);
        assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0(), WALL), vec![]);
    }

    #[test]
    fn expiry_does_nothing_after_a_filtered_local_copy() {
        let mut e = engine();
        let fx = e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
            WALL,
        );
        let offer = written_offer(&fx);
        let secret = ClipboardSnapshot {
            owner_exe: Some("KeePass.exe".into()),
            ..local(2, "pw")
        };
        assert_eq!(e.handle(SyncInput::Local(secret), t0(), WALL), vec![]);
        assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0(), WALL), vec![]);
    }

    #[test]
    fn disabled_expiry_arms_nothing() {
        let mut e = SyncEngine::new(SyncConfig {
            me: ME,
            text_expiry: None,
            excluded_apps: vec![],
        });
        let fx = e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
            WALL,
        );
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }]));
    }

    #[test]
    fn pause_blocks_both_directions() {
        let mut e = engine();
        e.handle(SyncInput::SetPaused(true), t0(), WALL);
        assert_eq!(
            e.handle(SyncInput::Local(local(1, "x")), t0(), WALL),
            vec![]
        );
        assert_eq!(
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(1, "y"),
                },
                t0(),
                WALL
            ),
            vec![]
        );
        e.handle(SyncInput::SetPaused(false), t0(), WALL);
        assert!(!e
            .handle(SyncInput::Local(local(2, "x")), t0(), WALL)
            .is_empty());
    }

    #[test]
    fn malformed_and_oversized_remote_offers_are_refused() {
        let bad_id = Offer {
            id: vec![1; 3],
            clock: 1,
            text: Some("x".into()),
            ..Default::default()
        };
        assert_eq!(
            engine().handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: bad_id,
                },
                t0(),
                WALL
            ),
            vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]
        );
        let no_text = Offer {
            id: vec![1; 16],
            clock: 1,
            text: None,
            ..Default::default()
        };
        assert_eq!(
            engine().handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: no_text,
                },
                t0(),
                WALL
            ),
            vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]
        );
        let big = remote(1, &"a".repeat(MAX_INLINE_BYTES + 1));
        assert_eq!(
            engine().handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: big,
                },
                t0(),
                WALL
            ),
            vec![SyncEffect::Notify(SkipReason::TooLarge)]
        );
    }

    #[test]
    fn twenty_first_offer_in_ten_seconds_is_rate_limited_once() {
        let mut e = engine();
        for c in 1..=20 {
            assert!(!e
                .handle(
                    SyncInput::Remote {
                        from: PEER_LO,
                        offer: remote(c, "x"),
                    },
                    t0(),
                    WALL
                )
                .is_empty());
        }
        assert_eq!(
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(21, "x"),
                },
                t0(),
                WALL
            ),
            vec![SyncEffect::Notify(SkipReason::RateLimited(PEER_LO))]
        );
        assert_eq!(
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(22, "x"),
                },
                t0(),
                WALL
            ),
            vec![]
        );
        assert!(!e
            .handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(23, "x"),
                },
                t0() + Duration::from_secs(11),
                WALL
            )
            .is_empty());
    }

    #[test]
    fn rate_limit_is_per_peer_and_ignores_paused_offers() {
        let mut e = engine();
        e.handle(SyncInput::SetPaused(true), t0(), WALL);
        for c in 1..=30 {
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(c, "x"),
                },
                t0(),
                WALL,
            );
        }
        e.handle(SyncInput::SetPaused(false), t0(), WALL);
        // Paused offers were not counted: 20 more are still accepted.
        for c in 31..=50 {
            assert!(!e
                .handle(
                    SyncInput::Remote {
                        from: PEER_LO,
                        offer: remote(c, "x"),
                    },
                    t0(),
                    WALL
                )
                .is_empty());
        }
        // Another peer has its own window.
        assert!(!e
            .handle(
                SyncInput::Remote {
                    from: PEER_HI,
                    offer: remote(60, "x"),
                },
                t0(),
                WALL
            )
            .is_empty());
    }

    fn remote_from(e: &mut SyncEngine, from: DeviceId, offer: Offer) -> Vec<SyncEffect> {
        e.handle(SyncInput::Remote { from, offer }, t0(), WALL)
    }

    fn offer_with(clock: u64, id: u8) -> Offer {
        Offer {
            id: vec![id; 16],
            clock,
            text: Some(format!("t{clock}-{id}")),
            ..Default::default()
        }
    }

    #[test]
    fn huge_remote_clock_is_malformed_and_does_not_panic() {
        let mut e = engine();
        let fx = remote_from(&mut e, PEER_LO, offer_with(u64::MAX, 1));
        assert_eq!(fx, vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]);
        let fx = e.handle(SyncInput::Local(local(1, "still works")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL));
    }

    #[test]
    fn clock_at_skew_bound_is_accepted() {
        let mut e = engine();
        let fx = remote_from(&mut e, PEER_LO, offer_with(WALL + MAX_CLOCK_SKEW_MS, 1));
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }, ..]));
        let mut e = engine();
        let fx = remote_from(&mut e, PEER_LO, offer_with(WALL + MAX_CLOCK_SKEW_MS + 1, 1));
        assert_eq!(fx, vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]);
    }

    #[test]
    fn paused_offers_still_advance_the_clock() {
        let mut e = engine();
        e.handle(SyncInput::SetPaused(true), t0(), WALL);
        assert_eq!(
            remote_from(&mut e, PEER_LO, offer_with(WALL + 5000, 1)),
            vec![]
        );
        e.handle(SyncInput::SetPaused(false), t0(), WALL);
        let fx = e.handle(SyncInput::Local(local(1, "x")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL + 5001));
    }

    #[test]
    fn restarted_engine_beats_old_content_via_wall_clock() {
        // A fresh engine (logical clock back to 0) still orders after older content.
        let mut fresh = engine();
        let fx = fresh.handle(SyncInput::Local(local(1, "after restart")), t0(), WALL + 10);
        let [SyncEffect::Broadcast(o)] = &fx[..] else {
            panic!("expected a broadcast")
        };
        assert_eq!(o.clock, WALL + 10);
        let mut holder = engine();
        remote_from(&mut holder, PEER_HI, offer_with(WALL, 3));
        let fx = remote_from(&mut holder, ME, o.clone());
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }, ..]));
    }

    #[test]
    fn same_clock_same_author_tiebreaks_on_offer_id() {
        let (a, b) = (offer_with(WALL, 1), offer_with(WALL, 2));
        let mut e1 = engine();
        assert!(!remote_from(&mut e1, PEER_LO, a.clone()).is_empty());
        assert!(!remote_from(&mut e1, PEER_LO, b.clone()).is_empty());
        let mut e2 = engine();
        assert!(!remote_from(&mut e2, PEER_LO, b).is_empty());
        assert_eq!(remote_from(&mut e2, PEER_LO, a), vec![]);
        assert_eq!(e1.current_key(), e2.current_key());
        assert_eq!(e1.current_key().map(|k| k.2), Some([2; 16]));
    }

    #[test]
    fn filtered_local_copy_keeps_the_ordering_key() {
        let mut e = engine();
        remote_from(&mut e, PEER_HI, offer_with(WALL + 10, 1));
        let secret = ClipboardSnapshot {
            owner_exe: Some("KeePass.exe".into()),
            ..local(2, "pw")
        };
        e.handle(SyncInput::Local(secret), t0(), WALL);
        assert_eq!(
            remote_from(&mut e, PEER_LO, offer_with(WALL + 9, 1)),
            vec![]
        );
    }

    #[test]
    fn observed_clock_orders_the_next_local_copy_after_it() {
        // A restarted engine (clock 0) learns a peer's clock from its Hello.
        let mut e = engine();
        assert_eq!(
            e.handle(SyncInput::ObserveClock(WALL + 5000), t0(), WALL),
            vec![]
        );
        let fx = e.handle(SyncInput::Local(local(1, "x")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL + 5001));
        // An older observed clock never moves it back.
        e.handle(SyncInput::ObserveClock(3), t0(), WALL);
        let fx = e.handle(SyncInput::Local(local(2, "y")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL + 5002));
    }

    #[test]
    fn copy_after_restart_wins() {
        // a (clock ahead of b's wall clock) copied "one"; b restarts with a fresh engine.
        let mut a = engine();
        a.handle(SyncInput::Local(local(1, "one")), t0(), WALL + 5000);
        let mut b = engine();
        // Without the Hello clock, b's copy (wall clock WALL) would lose on a.
        b.handle(SyncInput::ObserveClock(a.clock()), t0(), WALL);
        let fx = b.handle(SyncInput::Local(local(1, "two")), t0(), WALL);
        let [SyncEffect::Broadcast(o)] = &fx[..] else {
            panic!("expected a broadcast")
        };
        let fx = remote_from(&mut a, PEER_HI, o.clone());
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }, ..]), "{fx:?}");
    }

    #[test]
    fn live_remote_offer_tracks_what_sits_on_the_clipboard() {
        let mut e = engine();
        assert_eq!(e.live_remote_offer(), None);
        e.handle(SyncInput::Local(local(1, "mine")), t0(), WALL);
        assert_eq!(e.live_remote_offer(), None, "local content is not remote");
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(WALL + 1, "yo")));
        assert_eq!(e.live_remote_offer(), Some(offer));
        e.handle(SyncInput::ExpiryDue(offer), t0(), WALL);
        assert_eq!(e.live_remote_offer(), None);
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(WALL + 2, "yo")));
        assert_eq!(e.live_remote_offer(), Some(offer));
        e.handle(SyncInput::Local(local(5, "recopied")), t0(), WALL);
        assert_eq!(e.live_remote_offer(), None);
    }

    #[test]
    fn observed_clock_beyond_the_skew_bound_is_ignored() {
        let mut e = engine();
        e.handle(
            SyncInput::ObserveClock(WALL + MAX_CLOCK_SKEW_MS + 1),
            t0(),
            WALL,
        );
        let fx = e.handle(SyncInput::Local(local(1, "x")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL));
        e.handle(
            SyncInput::ObserveClock(WALL + MAX_CLOCK_SKEW_MS),
            t0(),
            WALL,
        );
        let fx = e.handle(SyncInput::Local(local(2, "y")), t0(), WALL);
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL + MAX_CLOCK_SKEW_MS + 1)
        );
    }

    #[test]
    fn skew_bound_is_against_wall_time_only() {
        // An accepted offer at the bound must not raise the bound for the next one
        // (no +30-day ratchet through our own logical clock).
        let mut e = engine();
        let fx = remote_from(&mut e, PEER_LO, offer_with(WALL + MAX_CLOCK_SKEW_MS, 1));
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }, ..]));
        let fx = remote_from(
            &mut e,
            PEER_LO,
            offer_with(WALL + MAX_CLOCK_SKEW_MS + 10, 2),
        );
        assert_eq!(fx, vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]);
    }

    #[test]
    fn remote_offer_with_empty_text_is_malformed() {
        let fx = remote_from(&mut engine(), PEER_LO, remote(1, ""));
        assert_eq!(fx, vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]);
    }

    #[test]
    fn oversized_snapshot_notifies_without_broadcast() {
        let snap = ClipboardSnapshot {
            seq: 1,
            oversized: true,
            ..Default::default()
        };
        assert_eq!(
            engine().handle(SyncInput::Local(snap), t0(), WALL),
            vec![SyncEffect::Notify(SkipReason::TooLarge)]
        );
        // Filters still win: an oversized copy from an excluded app stays silent.
        let secret = ClipboardSnapshot {
            seq: 1,
            oversized: true,
            owner_exe: Some("KeePass.exe".into()),
            ..Default::default()
        };
        assert_eq!(
            engine().handle(SyncInput::Local(secret), t0(), WALL),
            vec![]
        );
        // And it cancels a pending expiry like any local copy.
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        let big = ClipboardSnapshot {
            seq: 2,
            oversized: true,
            ..Default::default()
        };
        e.handle(SyncInput::Local(big), t0(), WALL);
        assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0(), WALL), vec![]);
    }

    #[test]
    fn engines_converge_whatever_the_delivery_order() {
        let offers = [
            (PEER_LO, offer_with(WALL + 3, 1)),
            (PEER_HI, offer_with(WALL + 3, 1)),
            (PEER_LO, offer_with(WALL + 5, 4)),
            (PEER_LO, offer_with(WALL + 5, 2)),
            (PEER_HI, offer_with(WALL + 2, 9)),
        ];
        let orders: [[usize; 5]; 4] = [
            [0, 1, 2, 3, 4],
            [4, 3, 2, 1, 0],
            [2, 0, 4, 3, 1],
            [3, 2, 1, 4, 0],
        ];
        let mut finals = vec![];
        for order in orders {
            let mut e = engine();
            for i in order {
                let (from, offer) = offers[i].clone();
                remote_from(&mut e, from, offer);
            }
            finals.push(e.current_key());
        }
        assert!(finals.iter().all(|k| *k == finals[0]));
        assert_eq!(finals[0], Some((WALL + 5, PEER_LO, [4; 16])));
    }
}
