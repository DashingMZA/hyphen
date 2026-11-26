//! Sans-I/O synchronization engine: pure decisions from inputs to effects.
//!
//! The engine performs no I/O and never reads the clock: time only comes from the
//! `now` argument. The single side effect is drawing random offer ids.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use smg_proto::v1::Offer;

use crate::clipboard::{ClipboardContent, ClipboardSnapshot, OfferId};
use crate::config::MAX_INLINE_BYTES;
use crate::identity::DeviceId;

/// Maximum number of remote offers accepted from one peer per window.
pub const RATE_LIMIT_OFFERS: usize = 20;
pub const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);

pub struct SyncConfig {
    pub me: DeviceId,
    pub text_expiry: Option<Duration>,
    pub excluded_apps: Vec<String>,
}

pub enum SyncInput {
    Local(ClipboardSnapshot),
    Remote { from: DeviceId, offer: Offer },
    WriteDone { offer: OfferId, seq: u32 },
    ExpiryDue(OfferId),
    SetPaused(bool),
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

/// Current logical content: ordering key `(clock, author)` and, when it is a known
/// offer that is still on the clipboard, its id.
struct Current {
    clock: u64,
    author: DeviceId,
    offer: Option<OfferId>,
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

    pub fn handle(&mut self, input: SyncInput, now: Instant) -> Vec<SyncEffect> {
        match input {
            SyncInput::Local(snapshot) => self.on_local(snapshot),
            SyncInput::Remote { from, offer } => self.on_remote(from, offer, now),
            SyncInput::WriteDone { seq, .. } => {
                self.last_write_seq = Some(seq);
                vec![]
            }
            SyncInput::ExpiryDue(offer) => {
                let still_current = self
                    .current
                    .as_ref()
                    .is_some_and(|c| c.offer == Some(offer));
                if still_current {
                    // The clipboard is about to be emptied: nothing known remains on it.
                    if let Some(c) = &mut self.current {
                        c.offer = None;
                    }
                    vec![SyncEffect::Clear { offer }]
                } else {
                    vec![]
                }
            }
            SyncInput::SetPaused(paused) => {
                self.paused = paused;
                vec![]
            }
        }
    }

    /// The current content is no longer a known offer (the user copied something else).
    fn forget_current_offer(&mut self) {
        if let Some(c) = &mut self.current {
            c.offer = None;
        }
    }

    fn is_excluded(&self, exe: &str) -> bool {
        self.cfg
            .excluded_apps
            .iter()
            .any(|app| app.eq_ignore_ascii_case(exe))
    }

    fn on_local(&mut self, mut snapshot: ClipboardSnapshot) -> Vec<SyncEffect> {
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
        let len = match snapshot.content.text.as_deref() {
            None | Some("") => return vec![],
            Some(text) => text.len(),
        };
        if len > MAX_INLINE_BYTES {
            return vec![SyncEffect::Notify(SkipReason::TooLarge)];
        }

        self.clock += 1;
        let id = new_offer_id();
        self.current = Some(Current {
            clock: self.clock,
            author: self.cfg.me,
            offer: Some(id),
        });
        vec![SyncEffect::Broadcast(Offer {
            id: id.0.to_vec(),
            clock: self.clock,
            // Moved out (not copied) so the snapshot's Drop has nothing left to wipe.
            text: snapshot.content.text.take(),
        })]
    }

    fn on_remote(&mut self, from: DeviceId, mut offer: Offer, now: Instant) -> Vec<SyncEffect> {
        if self.paused {
            return vec![];
        }
        let Ok(id) = <[u8; 16]>::try_from(offer.id.as_slice()) else {
            return vec![SyncEffect::Notify(SkipReason::Malformed(from))];
        };
        let Some(text) = offer.text.take() else {
            return vec![SyncEffect::Notify(SkipReason::Malformed(from))];
        };
        if text.len() > MAX_INLINE_BYTES {
            return vec![SyncEffect::Notify(SkipReason::TooLarge)];
        }
        if let Some(effects) = self.rate_limit(from, now) {
            return effects;
        }

        let newer = self
            .current
            .as_ref()
            .is_none_or(|c| (offer.clock, from) > (c.clock, c.author));
        if !newer {
            return vec![];
        }
        let offer_id = OfferId(id);
        self.clock = self.clock.max(offer.clock);
        self.current = Some(Current {
            clock: offer.clock,
            author: from,
            offer: Some(offer_id),
        });
        let mut effects = vec![SyncEffect::Write {
            offer: offer_id,
            content: ClipboardContent { text: Some(text) },
        }];
        if let Some(after) = self.cfg.text_expiry {
            effects.push(SyncEffect::ArmExpiry {
                offer: offer_id,
                after,
            });
        }
        effects
    }

    /// Sliding-window rate limit. Returns `Some(effects)` when the offer must be dropped.
    fn rate_limit(&mut self, from: DeviceId, now: Instant) -> Option<Vec<SyncEffect>> {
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

fn new_offer_id() -> OfferId {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).expect("OS random number generator unavailable");
    OfferId(id)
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
            content: ClipboardContent {
                text: Some(text.to_string()),
            },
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
        }
    }

    fn written_offer(fx: &[SyncEffect]) -> OfferId {
        let SyncEffect::Write { offer, .. } = &fx[0] else {
            panic!("expected a Write effect")
        };
        *offer
    }

    #[test]
    fn plain_local_copy_is_broadcast_with_clock_1() {
        let fx = engine().handle(SyncInput::Local(local(1, "hi")), t0());
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == 1 && o.text.as_deref() == Some("hi") && o.id.len() == 16)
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
            assert_eq!(engine().handle(SyncInput::Local(snap), t0()), vec![]);
        }
    }

    #[test]
    fn oversized_local_text_notifies_instead_of_broadcasting() {
        let big = "a".repeat(MAX_INLINE_BYTES + 1);
        assert_eq!(
            engine().handle(SyncInput::Local(local(1, &big)), t0()),
            vec![SyncEffect::Notify(SkipReason::TooLarge)]
        );
        let ok = "a".repeat(MAX_INLINE_BYTES);
        assert!(matches!(
            &engine().handle(SyncInput::Local(local(1, &ok)), t0())[..],
            [SyncEffect::Broadcast(_)]
        ));
    }

    #[test]
    fn remote_offer_is_written_and_armed_for_expiry() {
        let fx = engine().handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(1, "yo"),
            },
            t0(),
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
        );
        let offer = written_offer(&fx);
        e.handle(SyncInput::WriteDone { offer, seq: 42 }, t0());
        assert_eq!(e.handle(SyncInput::Local(local(42, "yo")), t0()), vec![]);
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
        );
        let offer = written_offer(&fx);
        e.handle(SyncInput::WriteDone { offer, seq: 42 }, t0());
        let echo = ClipboardSnapshot {
            origin: Some(offer),
            ..local(42, "yo")
        };
        assert_eq!(e.handle(SyncInput::Local(echo), t0()), vec![]);
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0()),
            vec![SyncEffect::Clear { offer }]
        );
    }

    #[test]
    fn crossing_offers_converge() {
        // ME and PEER_HI copy at the same time: both offers have clock == 1.
        let mut me = engine();
        me.handle(SyncInput::Local(local(1, "mine")), t0());
        let fx = me.handle(
            SyncInput::Remote {
                from: PEER_HI,
                offer: remote(1, "theirs"),
            },
            t0(),
        );
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }, ..])); // the greater id wins
        let mut me2 = engine();
        me2.handle(SyncInput::Local(local(1, "mine")), t0());
        assert_eq!(
            me2.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(1, "theirs"),
                },
                t0()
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
                offer: remote(5, "new"),
            },
            t0(),
        );
        assert_eq!(
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(3, "old"),
                },
                t0()
            ),
            vec![]
        );
        let fx = e.handle(SyncInput::Local(local(9, "mine")), t0());
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == 6));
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
        );
        let offer = written_offer(&fx);
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0()),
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
        );
        let offer = written_offer(&fx);
        e.handle(SyncInput::Local(local(2, "recopied")), t0());
        assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0()), vec![]);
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
        );
        let offer = written_offer(&fx);
        let secret = ClipboardSnapshot {
            owner_exe: Some("KeePass.exe".into()),
            ..local(2, "pw")
        };
        assert_eq!(e.handle(SyncInput::Local(secret), t0()), vec![]);
        assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0()), vec![]);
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
        );
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }]));
    }

    #[test]
    fn pause_blocks_both_directions() {
        let mut e = engine();
        e.handle(SyncInput::SetPaused(true), t0());
        assert_eq!(e.handle(SyncInput::Local(local(1, "x")), t0()), vec![]);
        assert_eq!(
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(1, "y"),
                },
                t0()
            ),
            vec![]
        );
        e.handle(SyncInput::SetPaused(false), t0());
        assert!(!e.handle(SyncInput::Local(local(2, "x")), t0()).is_empty());
    }

    #[test]
    fn malformed_and_oversized_remote_offers_are_refused() {
        let bad_id = Offer {
            id: vec![1; 3],
            clock: 1,
            text: Some("x".into()),
        };
        assert_eq!(
            engine().handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: bad_id,
                },
                t0()
            ),
            vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]
        );
        let no_text = Offer {
            id: vec![1; 16],
            clock: 1,
            text: None,
        };
        assert_eq!(
            engine().handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: no_text,
                },
                t0()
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
                t0()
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
                    t0()
                )
                .is_empty());
        }
        assert_eq!(
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(21, "x"),
                },
                t0()
            ),
            vec![SyncEffect::Notify(SkipReason::RateLimited(PEER_LO))]
        );
        assert_eq!(
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(22, "x"),
                },
                t0()
            ),
            vec![]
        );
        assert!(!e
            .handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(23, "x"),
                },
                t0() + Duration::from_secs(11)
            )
            .is_empty());
    }

    #[test]
    fn rate_limit_is_per_peer_and_ignores_paused_offers() {
        let mut e = engine();
        e.handle(SyncInput::SetPaused(true), t0());
        for c in 1..=30 {
            e.handle(
                SyncInput::Remote {
                    from: PEER_LO,
                    offer: remote(c, "x"),
                },
                t0(),
            );
        }
        e.handle(SyncInput::SetPaused(false), t0());
        // Paused offers were not counted: 20 more are still accepted.
        for c in 31..=50 {
            assert!(!e
                .handle(
                    SyncInput::Remote {
                        from: PEER_LO,
                        offer: remote(c, "x"),
                    },
                    t0()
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
                t0()
            )
            .is_empty());
    }
}
