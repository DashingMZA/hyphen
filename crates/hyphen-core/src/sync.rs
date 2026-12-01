//! Sans-I/O synchronization engine: pure decisions from inputs to effects.
//!
//! The engine performs no I/O and never reads the clock: time only comes from the
//! `now` argument. The single side effect is drawing random offer ids (if the OS
//! generator fails, the local copy is not shared and a warning is logged).
//!
//! ## File offers: the version 1 way, or large
//!
//! Each side decides with its own user cap (`max_transfer_bytes`) and its own
//! large-files switch (`large_files`: the setting and the organization's
//! policy). The version 1 way (hashed files, one checked download within the
//! cap) takes a manifest whose files carry hashes and whose total is within the
//! cap. Anything else is a large offer, taken only with large files on:
//! - a local copy over the cap, or listed without hashes (at any total: files
//!   that shrank during the scan can leave such a manifest within the cap), is
//!   broadcast as scanned (a manifest hashed under an older, higher cap keeps its
//!   hashes) and served as large (`Served::large`); with large files off it is
//!   not shared (`FilesTooLarge`);
//! - a received offer over the cap, or without hashes, is to be placed as large
//!   (`RemoteParts::large`); with large files off it is ignored
//!   (`OverUserCap`).
//!
//! So a manifest without hashes never takes the version 1 way, on either side,
//! and with large files off the rules are those of version 1. A large offer has
//! no size cap (only `MAX_ENTRIES`): a lowered user cap does not touch one
//! already served or received, while switching large files off stops serving it
//! and withdraws it. On-demand images are never large.
//!
//! A received manifest without hashes that breaks only a size rule (more than
//! `MAX_ENTRIES` entries, a total past a `u64`) is `TooLarge`, and a valid one
//! with large files off is `OverUserCap`: both show a notice, where version 1
//! took any manifest without hashes for a silent `Malformed`. Accepted: a member
//! could already cause these notices with hashed offers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyphen_proto::v1::{self, Offer};
use hyphen_proto::{FILE_TRANSFER_MINOR, RICH_FORMATS_MINOR};
use prost::bytes::Bytes;

use crate::clipboard::image::{dimensions_allowed, png_dimensions};
use crate::clipboard::{
    is_rtf, wiped_bytes, ClipboardContent, ClipboardSnapshot, Html, LargePng, OfferId,
};
use crate::config::{Config, FileTransfer, MAX_INLINE_BYTES};
use crate::identity::DeviceId;
use crate::transfer::manifest::{FileManifest, ManifestError};
use crate::transfer::source::{FilesRefusal, LocalFiles};
use crate::transfer::{ImageRef, MAX_TRANSFER_BYTES};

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
    /// `immediat` mode: an offer with on-demand parts is written only once they are
    /// downloaded, so its text expiry is armed then (`WriteStarting`), not at
    /// reception: a download longer than the expiry would otherwise lose the offer.
    pub immediate_transfers: bool,
    /// Share text only: a local copy offers its text alone (nothing else is shared),
    /// a remote offer is reduced to its text.
    pub text_only: bool,
    /// Files and on-demand images above this are refused on both sides (<= MAX_TRANSFER_BYTES).
    pub max_transfer_bytes: u64,
    /// Large files are on (`Config::large_files_on`: the setting and the
    /// organization's policy).
    pub large_files: bool,
    /// Offers from these peers are ignored entirely (no effect, no clock change).
    pub disabled_peers: HashSet<DeviceId>,
}

impl SyncConfig {
    /// `large_files_blocked`: the organization's policy switches large files off.
    pub fn from_config(me: DeviceId, c: &Config, large_files_blocked: bool) -> SyncConfig {
        SyncConfig {
            me,
            text_expiry: c.text_expiry(),
            excluded_apps: c.excluded_apps.clone(),
            immediate_transfers: c.file_transfer == FileTransfer::Immediat,
            text_only: c.text_only,
            max_transfer_bytes: c.file_cap_bytes(),
            large_files: c.large_files_on(large_files_blocked),
            disabled_peers: c.disabled_peer_ids(),
        }
    }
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
    /// The clipboard write of `offer` failed. `outcome_unknown` (timed out, task
    /// failed): it may still land later, so its expiry stays armed (see
    /// `SyncEngine::unsettled_remote_offer`).
    WriteFailed {
        offer: OfferId,
        outcome_unknown: bool,
    },
    /// The `WriteOnDemand` of `offer` is not written now (`immediat`: its parts are
    /// downloaded first). The engine stops waiting for it: the write emitted before
    /// it, if still unreported, is the one awaited again; else a snapshot held
    /// meanwhile is judged now. Ignored unless `offer` is the awaited write.
    WriteDeferred(OfferId),
    /// The deferred write of `offer` is about to be sent: awaited again (snapshots
    /// are held until it is reported), if `offer` is still the live remote offer.
    WriteStarting(OfferId),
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
    /// Removes the text-like parts of the offer (the node calls
    /// `Clipboard::expire_text_if_origin`; an image part is kept).
    ExpireText {
        offer: OfferId,
    },
    Notify(SkipReason),
    /// Our new current offer has on-demand parts (replaces any previous `Served`).
    Serve(Served),
    /// What was served is no longer to be served to new requests. `retire`: newer
    /// content (a local copy or a received offer) replaced it on the clipboard;
    /// `false`: its sharing stops (pause, new settings).
    StopServing {
        retire: bool,
    },
    /// Like `Write`, for an offer with on-demand parts (`content` holds its inline
    /// parts, possibly none).
    WriteOnDemand {
        offer: OfferId,
        from: DeviceId,
        content: ClipboardContent,
        parts: RemoteParts,
    },
    /// Emitted by `reconfigure` only: the live received offer `offer` had on-demand
    /// parts (files or image) and is no longer accepted (its author was disabled,
    /// text-only mode was switched on, or it was large and large files were
    /// switched off). The engine forgot it as current; the node
    /// removes its parts not yet rendered (`clear_unrendered`, nothing pasted is
    /// touched) and aborts its download (`immediat`). Its text, if any, is left to
    /// its expiry; a write already in flight is still reported as usual.
    WithdrawRemote {
        offer: OfferId,
    },
}

/// What the node may serve for our current offer.
#[derive(Clone, PartialEq)]
pub struct Served {
    pub offer: OfferId,
    /// A large offer: its files are served one at a time, with no total
    /// deadline (their manifest may carry hashes all the same).
    pub large: bool,
    pub files: Option<Arc<LocalFiles>>,
    pub png: Option<Bytes>,
    pub image: Option<ImageRef>,
}

impl fmt::Debug for Served {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Served")
            .field("large", &self.large)
            .field("files", &self.files)
            .field("png_len", &self.png.as_ref().map(Bytes::len))
            .field("image", &self.image)
            .finish_non_exhaustive()
    }
}

/// On-demand parts of a remote offer, validated.
#[derive(Clone, PartialEq)]
pub struct RemoteParts {
    pub files: Option<FileManifest>,
    pub image: Option<ImageRef>,
    /// The files are a large offer, to be placed as virtual files: never by the
    /// download that needs hashes and the user cap.
    pub large: bool,
}

impl RemoteParts {
    fn is_empty(&self) -> bool {
        self.files.is_none() && self.image.is_none()
    }
}

impl fmt::Debug for RemoteParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteParts")
            .field("large", &self.large)
            .field("files", &self.files)
            .field("image", &self.image)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum SkipReason {
    TooLarge,
    /// A local image was not shared: over the user cap (`max_transfer_bytes`; smaller
    /// ones beyond the inline budget are sent on demand).
    ImageTooLarge,
    /// A local file copy was not shared: over the user cap (`max_transfer_bytes`) or
    /// `MAX_ENTRIES`.
    FilesTooLarge,
    /// A local copy was not shared: text-only mode and nothing but text is shared
    /// (files, or no text).
    TextOnly,
    /// A received file list or image reference is over the user cap
    /// (`max_transfer_bytes`, below the protocol cap).
    OverUserCap,
    /// A local file copy was not shared: a link, a name or path that cannot be sent,
    /// or an unreadable file.
    FilesUnsupported,
    /// A local copy is not shared yet: the cap on preparations is reached (a disk or
    /// a network share does not answer). Raised by the node, never by the engine.
    SourceUnresponsive,
    RateLimited(DeviceId),
    Malformed(DeviceId),
}

/// What the local-copy filters look at in a snapshot, also before it is prepared.
/// Metadata only.
pub(crate) struct LocalCopy {
    owner_exe: Option<String>,
    /// It carries a privacy marker.
    marked: bool,
    /// It holds a file list, scanned or not.
    files: bool,
    /// It holds a text, possibly one too large to be shared.
    text: bool,
    /// Its text is too large to be shared.
    oversized: bool,
}

impl LocalCopy {
    pub(crate) fn of(snapshot: &ClipboardSnapshot) -> LocalCopy {
        LocalCopy {
            owner_exe: snapshot.owner_exe.clone(),
            marked: snapshot.markers.any(),
            files: snapshot.files.is_some() || snapshot.file_drop.is_some(),
            text: snapshot.oversized
                || snapshot
                    .content
                    .text
                    .as_deref()
                    .is_some_and(|t| !t.is_empty()),
            oversized: snapshot.oversized,
        }
    }
}

/// What the filters decide about a local copy.
enum LocalFilter {
    Pass,
    /// Not shared, and nothing is said.
    Silent,
    /// Not shared: nothing of it that text-only mode lets through.
    TextOnly,
}

/// Current logical content. `(clock, author, id)` is a total order used to resolve
/// conflicts; `live` tells whether that offer is still what sits on the clipboard
/// (only then may an expiry clear it). Clearing `live` never changes the key.
struct Current {
    clock: u64,
    author: DeviceId,
    id: [u8; 16],
    live: bool,
    /// A received offer with on-demand parts (files or image reference).
    on_demand: bool,
    /// A received large file offer (`RemoteParts::large`).
    large: bool,
    /// A received offer with text-like parts (its text expiry, if any, was armed).
    text_like: bool,
}

/// What bounds the offer being served, as far as `reconfigure` needs it.
#[derive(Clone, Copy)]
enum Serving {
    /// An image or a version 1 file offer: bound by the user cap. Holds its size
    /// (image size or file list total).
    Capped(u64),
    /// A large file offer: bound by the large-files switch, not by the cap.
    Large,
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
    /// The last `Write` effect not yet reported done or failed.
    pending_write: Option<OfferId>,
    /// `pending_write` as it was when the last remote write was emitted: awaited
    /// again if that write is deferred (`WriteDeferred`).
    pending_before: Option<OfferId>,
    /// Newest local snapshot handled while `pending_write` was set: judged once that
    /// write is reported (last change wins, older ones are dropped and wiped).
    held_local: Option<ClipboardSnapshot>,
    /// A received offer whose write timed out (it may land later) and whose expiry
    /// is still due, even if a local copy replaced it meanwhile: `ExpireText` only
    /// removes that offer's own content (the adapter checks the origin), so the
    /// local copy is never touched. One slot: a later timeout replaces it.
    unsettled: Option<OfferId>,
    /// The received offer last reported written (`WriteDone`), until a later write
    /// is reported done, a local copy replaces it, or its expiry runs. Its expiry is
    /// honoured even when a newer offer became current meanwhile: that offer's write
    /// may still be in flight or have failed without touching the clipboard (A's text
    /// would otherwise stay forever). It is set on every `WriteDone`, even when that
    /// offer is no longer current (withdrawn by `reconfigure`, or a local copy held
    /// during the write and judged at its report, which then clears it): safe, since
    /// `ExpireText` only removes that offer's own content (the adapter checks the
    /// exact origin). `reconfigure` keeps it when the expiry is switched off, like
    /// the current offer: an expiry already armed still runs, one never armed never
    /// comes.
    written: Option<OfferId>,
    /// Set while the node serves the on-demand parts of our offer (last `Serve`
    /// not yet followed by `StopServing`).
    serving: Option<Serving>,
    /// `immediat`: the received offer whose text expiry is armed by `WriteStarting`.
    expiry_on_write: Option<OfferId>,
    /// A received offer withdrawn by `reconfigure` whose text expiry may still be due
    /// (its text stays on the clipboard until then). One slot.
    withdrawn: Option<OfferId>,
    /// Received offers whose expiry ran while their write was still in flight
    /// (`in_flight`: a slow write, possibly overtaken by a newer offer). Their
    /// `WriteDone`, if it comes, expires them at once. Bounded by
    /// [`MAX_EARLY_EXPIRIES`] (a write the worker skips is never reported): the
    /// oldest is dropped.
    early_expiries: VecDeque<OfferId>,
    /// Remote writes emitted (or restarted by `WriteStarting`) and not yet reported,
    /// oldest first. A report also drops the older ones (the worker handles writes
    /// in order and reports only the last of those it skips). Bounded by
    /// [`MAX_EARLY_EXPIRIES`]: only these offers' expiries are remembered early.
    in_flight: VecDeque<OfferId>,
    peers: HashMap<DeviceId, PeerWindow>,
}

/// Bound on [`SyncEngine`]'s expiries remembered until their write is reported,
/// and on the writes tracked as in flight.
const MAX_EARLY_EXPIRIES: usize = 8;

/// The user cap is clamped once, here: the engine then compares against it directly.
fn checked(mut cfg: SyncConfig) -> SyncConfig {
    debug_assert!(
        cfg.max_transfer_bytes <= MAX_TRANSFER_BYTES,
        "user cap above the protocol cap"
    );
    cfg.max_transfer_bytes = cfg.max_transfer_bytes.min(MAX_TRANSFER_BYTES);
    cfg
}

impl SyncEngine {
    pub fn new(cfg: SyncConfig) -> Self {
        Self {
            cfg: checked(cfg),
            paused: false,
            clock: 0,
            current: None,
            last_write_seq: None,
            pending_write: None,
            pending_before: None,
            held_local: None,
            unsettled: None,
            written: None,
            serving: None,
            expiry_on_write: None,
            withdrawn: None,
            early_expiries: VecDeque::new(),
            in_flight: VecDeque::new(),
            peers: HashMap::new(),
        }
    }

    /// `now` drives the rate limit; `wall_ms` is the Unix time in milliseconds. Both are
    /// supplied by the caller: the engine never reads a clock.
    pub fn handle(&mut self, input: SyncInput, now: Instant, wall_ms: u64) -> Vec<SyncEffect> {
        match input {
            SyncInput::Local(snapshot) => self.on_local(snapshot, wall_ms),
            SyncInput::Remote { from, offer } => self.on_remote(from, offer, now, wall_ms),
            SyncInput::WriteDone { offer, seq } => {
                self.last_write_seq = Some(seq);
                self.reported(offer);
                let expired = self.early_expiries.iter().position(|o| *o == offer);
                if let Some(i) = expired {
                    // Landed after its expiry ran: its text goes now (the adapter
                    // checks the origin), and it is no longer kept as written.
                    self.early_expiries.remove(i);
                    self.written = None;
                    let mut effects = vec![SyncEffect::ExpireText { offer }];
                    effects.extend(self.write_settled(offer, wall_ms));
                    return effects;
                }
                self.written = Some(offer);
                self.write_settled(offer, wall_ms)
            }
            SyncInput::WriteFailed {
                offer,
                outcome_unknown,
            } => {
                self.reported(offer);
                if outcome_unknown {
                    self.unsettled = Some(offer);
                }
                self.write_settled(offer, wall_ms)
            }
            SyncInput::WriteDeferred(offer) => {
                // Not sent now: `WriteStarting` puts it in flight again.
                self.in_flight.retain(|o| *o != offer);
                if self.pending_write != Some(offer) {
                    return vec![];
                }
                // An earlier write still in flight: its report judges the held
                // snapshot (it may be older than that write, hence stale).
                if let Some(before) = self.pending_before.take() {
                    self.pending_write = Some(before);
                    return vec![];
                }
                self.write_settled(offer, wall_ms)
            }
            SyncInput::WriteStarting(offer) => {
                if self.live_remote_offer() != Some(offer) {
                    return vec![];
                }
                self.pending_write = Some(offer);
                self.pending_before = None;
                self.sent(offer);
                // `immediat`: the text expiry starts with the actual write.
                match (self.expiry_on_write.take(), self.cfg.text_expiry) {
                    (Some(o), Some(after)) if o == offer => {
                        vec![SyncEffect::ArmExpiry { offer, after }]
                    }
                    _ => vec![],
                }
            }
            SyncInput::ExpiryDue(offer) => {
                let still_current = self
                    .current
                    .as_ref()
                    .is_some_and(|c| c.live && c.id == offer.0);
                let unsettled = self.unsettled == Some(offer);
                if unsettled {
                    self.unsettled = None;
                }
                // A withdrawn offer's text stays until its expiry (the adapter checks
                // the origin: a later local copy is never touched).
                let withdrawn = self.withdrawn == Some(offer);
                if withdrawn {
                    self.withdrawn = None;
                }
                // Written, and possibly still there although no longer current (the
                // newer offer's write is in flight or failed).
                let written = self.written == Some(offer);
                if written {
                    self.written = None;
                } else if self.in_flight.contains(&offer) && !self.early_expiries.contains(&offer) {
                    // Its write is not reported yet (slow, possibly overtaken by a
                    // newer offer): its report then expires it (see `WriteDone`).
                    // Offers already reported (written then replaced, cleared by a
                    // local copy) have nothing left to expire: not remembered.
                    if self.early_expiries.len() == MAX_EARLY_EXPIRIES {
                        self.early_expiries.pop_front();
                    }
                    self.early_expiries.push_back(offer);
                }
                if still_current || unsettled || withdrawn || written {
                    // The text-like parts are about to be removed: this offer can no
                    // longer be expired (an image of the offer may remain).
                    if still_current {
                        self.forget_current_offer();
                    }
                    vec![SyncEffect::ExpireText { offer }]
                } else {
                    vec![]
                }
            }
            SyncInput::SetPaused(paused) => {
                self.paused = paused;
                // Pausing stops sharing, including serving our current offer.
                if paused {
                    self.stop_serving(false).into_iter().collect()
                } else {
                    vec![]
                }
            }
            SyncInput::ObserveClock(clock) => {
                if !clock_too_far(clock, wall_ms) {
                    self.clock = self.clock.max(clock);
                }
                vec![]
            }
        }
    }

    /// Replaces the settings, keeps clock, current offer, rate windows and serving state,
    /// then applies the new settings to what is shared now:
    /// - `StopServing` (not retiring) when we serve an offer and text-only mode is
    ///   on, or what we serve is no longer allowed: a large offer with large files
    ///   off, anything else over the (lowered) user cap;
    /// - `WithdrawRemote` when the live received offer has on-demand parts and its
    ///   author is now disabled, or text-only mode is on, or it is large and large
    ///   files are off.
    ///
    /// Panics in debug if `cfg.me` differs.
    pub fn reconfigure(&mut self, cfg: SyncConfig) -> Vec<SyncEffect> {
        debug_assert!(cfg.me == self.cfg.me, "reconfigure cannot change identity");
        // Expiries already armed were armed under the old settings: they still run
        // (current, `written`, `unsettled` and `withdrawn` are kept whatever the new
        // `text_expiry`).
        let expiry_was_on = self.cfg.text_expiry.is_some();
        self.cfg = checked(cfg);
        let mut effects = Vec::new();
        let serving_refused = self.serving.is_some_and(|serving| {
            self.cfg.text_only
                || match serving {
                    Serving::Capped(bytes) => bytes > self.cfg.max_transfer_bytes,
                    Serving::Large => !self.cfg.large_files,
                }
        });
        if serving_refused {
            effects.extend(self.stop_serving(false));
        }
        let withdraw = self.current.as_ref().and_then(|c| {
            let refused = self.cfg.text_only
                || self.cfg.disabled_peers.contains(&c.author)
                || (c.large && !self.cfg.large_files);
            (c.live && c.on_demand && c.author != self.cfg.me && refused)
                .then_some((OfferId(c.id), c.text_like))
        });
        if let Some((offer, text_like)) = withdraw {
            // No longer current: a later `WriteStarting` for it is ignored and its
            // expiry is not cleared by the current-offer path. A write already in
            // flight stays awaited (its report still comes).
            self.forget_current_offer();
            if self.expiry_on_write == Some(offer) {
                // `immediat`, not written yet: the download is aborted, nothing of
                // it reaches the clipboard, so nothing is to expire.
                self.expiry_on_write = None;
            } else if text_like && expiry_was_on {
                // Its expiry is outstanding: still honoured (once).
                self.withdrawn = Some(offer);
            }
            effects.push(SyncEffect::WithdrawRemote { offer });
        }
        effects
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

    /// A received offer whose write timed out and whose text expiry is still due (it
    /// may sit on the clipboard although a local copy replaced it logically).
    /// A local snapshot waits for an earlier write's report (judged then). A write
    /// about to be sent should wait for that judgement: the snapshot may be the
    /// user's newer copy.
    pub fn has_held_local(&self) -> bool {
        self.held_local.is_some()
    }

    pub fn unsettled_remote_offer(&self) -> Option<OfferId> {
        self.unsettled
    }

    /// Every received offer whose text may still sit on the clipboard and is due to
    /// expire: the live one, one whose write timed out, the one last written (a newer
    /// offer's write may have failed), one withdrawn by `reconfigure` and those whose
    /// expiry ran before their write was reported. Without
    /// duplicates. The node expires them all at shutdown; the adapter only removes
    /// the one the clipboard actually holds (exact origin).
    pub fn expirable_remote_offers(&self) -> Vec<OfferId> {
        let mut offers = Vec::with_capacity(4 + self.early_expiries.len());
        for offer in [
            self.live_remote_offer(),
            self.unsettled,
            self.written,
            self.withdrawn,
        ]
        .into_iter()
        .flatten()
        // Expired before their write was reported: it may still have landed.
        .chain(self.early_expiries.iter().copied())
        {
            if !offers.contains(&offer) {
                offers.push(offer);
            }
        }
        offers
    }

    /// A remote write of `offer` is emitted (or restarted): in flight until reported.
    fn sent(&mut self, offer: OfferId) {
        self.in_flight.retain(|o| *o != offer);
        if self.in_flight.len() == MAX_EARLY_EXPIRIES {
            self.in_flight.pop_front();
        }
        self.in_flight.push_back(offer);
    }

    /// The write of `offer` was reported: it and the older ones (skipped by the
    /// worker, which handles writes in order) are no longer in flight. A report of a
    /// write not tracked changes nothing.
    fn reported(&mut self, offer: OfferId) {
        if let Some(i) = self.in_flight.iter().position(|o| *o == offer) {
            self.in_flight.drain(..=i);
        }
    }

    /// The clipboard no longer holds the current offer (the user copied something else).
    /// The ordering key is kept: only expiry/clear stop acting on it.
    fn forget_current_offer(&mut self) {
        if let Some(c) = &mut self.current {
            c.live = false;
        }
    }

    /// The write of `offer` was reported (done or failed). If it is the last write
    /// emitted, the snapshot held meanwhile is judged now: after a `WriteDone` one
    /// older than that write is stale and dropped; after a failure it is a local copy.
    /// Reports of earlier writes (possibly skipped by the clipboard worker, which then
    /// reports only the last one) release nothing.
    fn write_settled(&mut self, offer: OfferId, wall_ms: u64) -> Vec<SyncEffect> {
        if self.pending_write != Some(offer) {
            return vec![];
        }
        self.pending_write = None;
        self.pending_before = None;
        match self.held_local.take() {
            Some(snapshot) => self.on_local(snapshot, wall_ms),
            None => vec![],
        }
    }

    /// The filters of a local copy: pause, privacy markers, excluded application,
    /// text-only mode.
    fn filter_local(&self, copy: &LocalCopy) -> LocalFilter {
        let excluded = |exe: &str| self.is_excluded(exe);
        if self.paused || copy.marked || copy.owner_exe.as_deref().is_some_and(excluded) {
            LocalFilter::Silent
        } else if self.cfg.text_only && (copy.files || !copy.text) {
            LocalFilter::TextOnly
        } else {
            LocalFilter::Pass
        }
    }

    /// Whether this local copy would be shared once prepared, as far as can be told
    /// before: it passes the filters, and no oversized text drops it (a file list
    /// goes before the text). What only the preparation tells (sizes, unreadable
    /// files) is not known yet.
    pub(crate) fn would_share(&self, copy: &LocalCopy) -> bool {
        matches!(self.filter_local(copy), LocalFilter::Pass) && (copy.files || !copy.oversized)
    }

    fn is_excluded(&self, exe: &str) -> bool {
        self.cfg
            .excluded_apps
            .iter()
            .any(|app| app.eq_ignore_ascii_case(exe))
    }

    fn on_local(&mut self, snapshot: ClipboardSnapshot, wall_ms: u64) -> Vec<SyncEffect> {
        // Echo of our own write: neither broadcast nor a change of current content.
        // A snapshot older than our last write (Windows sequence numbers only grow
        // within a session) was read before it and handled late (e.g. after a long
        // image normalization): stale, it must not cancel the live offer's expiry.
        if snapshot.origin.is_some() || self.last_write_seq.is_some_and(|w| snapshot.seq <= w) {
            return vec![];
        }
        // While a write is in flight its sequence number is unknown: stale or not
        // cannot be told yet. The newest such snapshot waits for the write's report
        // (see `write_settled`).
        if self.pending_write.is_some() {
            self.held_local = Some(snapshot);
            return vec![];
        }
        // From here on the user changed the clipboard: a pending expiry must not clear it,
        // and our served offer (if any) is no longer what sits on it.
        self.forget_current_offer();
        self.written = None;
        let mut effects: Vec<SyncEffect> = self.stop_serving(true).into_iter().collect();
        effects.extend(self.share_local(snapshot, wall_ms));
        effects
    }

    /// `StopServing` if something is served (once); `retire` as in the effect.
    fn stop_serving(&mut self, retire: bool) -> Option<SyncEffect> {
        self.serving
            .take()
            .map(|_| SyncEffect::StopServing { retire })
    }

    /// The local-copy rules after the echo check: filters, then files, then the inline
    /// budget with an on-demand image.
    fn share_local(&mut self, mut snapshot: ClipboardSnapshot, wall_ms: u64) -> Vec<SyncEffect> {
        match self.filter_local(&LocalCopy::of(&snapshot)) {
            LocalFilter::Pass => {}
            LocalFilter::Silent => return vec![],
            LocalFilter::TextOnly => return vec![SyncEffect::Notify(SkipReason::TextOnly)],
        }
        if self.cfg.text_only {
            // Only the text is offered: every other part is wiped now.
            let content = &mut snapshot.content;
            drop(ClipboardContent {
                text: None,
                html: content.html.take(),
                rtf: content.rtf.take(),
                png: content.png.take(),
            });
            snapshot.large_png = None;
            snapshot.image_oversized = false;
        }
        match snapshot.files.take() {
            Some(Err(FilesRefusal::TooLarge)) => {
                return vec![SyncEffect::Notify(SkipReason::FilesTooLarge)];
            }
            Some(Err(FilesRefusal::Unsupported)) => {
                return vec![SyncEffect::Notify(SkipReason::FilesUnsupported)];
            }
            Some(Ok(local)) => {
                let large = is_large_offer(&local.manifest, self.cfg.max_transfer_bytes);
                if large && !self.cfg.large_files {
                    return vec![SyncEffect::Notify(SkipReason::FilesTooLarge)];
                }
                // An offer with files carries nothing else: the other parts of the
                // snapshot are wiped with it.
                let Some(id) = self.next_local_offer(wall_ms) else {
                    return vec![];
                };
                self.serving = Some(if large {
                    Serving::Large
                } else {
                    Serving::Capped(local.manifest.total_bytes())
                });
                return vec![
                    SyncEffect::Broadcast(Offer {
                        id: id.0.to_vec(),
                        clock: self.clock,
                        files: Some(local.manifest.to_proto()),
                        ..Default::default()
                    }),
                    SyncEffect::Serve(Served {
                        offer: id,
                        large,
                        files: Some(Arc::new(local)),
                        png: None,
                        image: None,
                    }),
                ];
            }
            None => {}
        }
        if snapshot.oversized {
            return vec![SyncEffect::Notify(SkipReason::TooLarge)];
        }
        let content = &mut snapshot.content;
        if content.text.as_deref() == Some("") {
            content.text = None;
        }
        if content
            .text
            .as_ref()
            .is_some_and(|t| t.len() > MAX_INLINE_BYTES)
        {
            return vec![SyncEffect::Notify(SkipReason::TooLarge)];
        }
        discard_invalid_local_parts(content);
        let pushed_out = fit_budget(content);
        let large = snapshot.large_png.take();
        // At most one image: an inline PNG wins over a large one (not expected together).
        let (on_demand, over_cap) = if content.png.is_some() {
            (None, false)
        } else if let Some(large) = large {
            on_demand_image(large, self.cfg.max_transfer_bytes)
        } else if let Some(png) = pushed_out {
            pushed_out_image(png, self.cfg.max_transfer_bytes)
        } else {
            (None, false)
        };
        let image_notice = (over_cap || snapshot.image_oversized)
            .then_some(SyncEffect::Notify(SkipReason::ImageTooLarge));
        if snapshot.content.is_empty() && on_demand.is_none() {
            return image_notice.into_iter().collect();
        }

        let Some(id) = self.next_local_offer(wall_ms) else {
            return vec![];
        };
        // Moved out (not copied) so the snapshot's Drop has nothing left to wipe.
        let (text, html, rtf, png) = offer_parts(&mut snapshot.content);
        let mut effects = vec![SyncEffect::Broadcast(Offer {
            id: id.0.to_vec(),
            clock: self.clock,
            text,
            html,
            rtf,
            png,
            image: on_demand.as_ref().map(|l| l.image.to_proto()),
            ..Default::default()
        })];
        if let Some(LargePng { png, image }) = on_demand {
            self.serving = Some(Serving::Capped(image.size));
            effects.push(SyncEffect::Serve(Served {
                offer: id,
                large: false,
                files: None,
                png: Some(png),
                image: Some(image),
            }));
        }
        effects.extend(image_notice);
        effects
    }

    /// Draws the id of a new local offer, advances the clock and makes it current.
    /// `None` (logged) when the OS generator fails: the copy is not shared.
    fn next_local_offer(&mut self, wall_ms: u64) -> Option<OfferId> {
        let id = match new_offer_id() {
            Ok(id) => id,
            Err(e) => {
                // Only the local user's copy is lost; a peer cannot trigger this.
                tracing::warn!(error = %e, "OS random generator unavailable: copy not shared");
                return None;
            }
        };
        self.clock = self.clock.saturating_add(1).max(wall_ms);
        self.current = Some(Current {
            clock: self.clock,
            author: self.cfg.me,
            id: id.0,
            live: true,
            on_demand: false,
            large: false,
            text_like: false,
        });
        Some(id)
    }

    fn on_remote(
        &mut self,
        from: DeviceId,
        mut offer: Offer,
        now: Instant,
        wall_ms: u64,
    ) -> Vec<SyncEffect> {
        // Sharing with this peer is switched off: as if the offer never arrived (no
        // clock change, no rate-window entry, no notification).
        if self.cfg.disabled_peers.contains(&from) {
            wipe_content(content_from_offer(&mut offer));
            return vec![];
        }
        if self.cfg.text_only {
            let reduced = downgrade_offer(&offer);
            let content = content_from_offer(&mut offer);
            if reduced.is_none()
                && validate_remote(
                    from,
                    &offer,
                    &content,
                    MAX_TRANSFER_BYTES,
                    self.cfg.large_files,
                    wall_ms,
                )
                .is_ok()
            {
                // Nothing we share: ignored silently, but a well-formed, in-bound
                // offer still orders our next copy (a malformed one does not).
                self.clock = self.clock.max(offer.clock);
            }
            wipe_content(content);
            match reduced {
                Some(reduced) => offer = reduced,
                None => return vec![],
            }
        }
        // Text, HTML and RTF are moved out first (no copy), so each refusal path below
        // wipes them. The PNG stays in the wire offer until the offer is accepted: it
        // is checked in place and copied only to be written.
        let mut content = content_from_offer(&mut offer);
        let (cap, large_files) = (self.cfg.max_transfer_bytes, self.cfg.large_files);
        let valid = validate_remote(from, &offer, &content, cap, large_files, wall_ms);
        let (id, parts) = match valid {
            Ok(valid) => valid,
            Err(reason) => {
                wipe_content(content);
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
            wipe_content(content);
            return vec![];
        }
        // Only parts unknown to this version (a newer peer): nothing to write.
        if content.is_empty() && offer.png.is_none() && parts.is_empty() {
            return vec![];
        }
        if let Some(effects) = self.rate_limit(from, now) {
            wipe_content(content);
            return effects;
        }

        let newer = self
            .current
            .as_ref()
            .is_none_or(|c| (offer.clock, from, id) > (c.clock, c.author, c.id));
        if !newer {
            wipe_content(content);
            return vec![];
        }
        #[cfg(test)]
        if offer.png.is_some() {
            PNG_COPIES.with(|c| c.set(c.get() + 1));
        }
        content.png = offer.png.take().map(Vec::from);
        let text_like = content.has_text_like();
        let offer_id = OfferId(id);
        let (on_demand, large) = (!parts.is_empty(), parts.large);
        self.current = Some(Current {
            clock: offer.clock,
            author: from,
            id,
            live: true,
            on_demand,
            large,
            text_like,
        });
        self.pending_before = self.pending_write.replace(offer_id);
        self.sent(offer_id);
        // Our served offer is replaced on the clipboard.
        let mut effects: Vec<SyncEffect> = self.stop_serving(true).into_iter().collect();
        effects.push(if !on_demand {
            SyncEffect::Write {
                offer: offer_id,
                content,
            }
        } else {
            SyncEffect::WriteOnDemand {
                offer: offer_id,
                from,
                content,
                parts,
            }
        });
        // Expiry only removes text-like parts: an image alone, or files (which carry
        // nothing else), are never expired. Text with an on-demand image is.
        self.expiry_on_write = None;
        if let Some(after) = self.cfg.text_expiry.filter(|_| text_like) {
            if on_demand && self.cfg.immediate_transfers {
                // Armed when the write is sent (`WriteStarting`).
                self.expiry_on_write = Some(offer_id);
            } else {
                effects.push(SyncEffect::ArmExpiry {
                    offer: offer_id,
                    after,
                });
            }
        }
        effects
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

/// Offer for a peer below `RICH_FORMATS_MINOR`: id, clock and text only; `None` when
/// there is no text. The text is copied (like the broadcast offer, the wire `Offer`
/// is not wiped on drop).
pub fn downgrade_offer(offer: &Offer) -> Option<Offer> {
    let text = offer.text.as_ref().filter(|t| !t.is_empty())?;
    Some(Offer {
        id: offer.id.clone(),
        clock: offer.clock,
        text: Some(text.clone()),
        ..Default::default()
    })
}

/// Structural checks on a remote offer whose text, HTML and RTF were moved into
/// `content` (the PNG is still in `offer` and is checked in place, without a copy).
/// Returns the id and the validated on-demand parts. An offer with files carries
/// nothing else, and a PNG excludes an image reference. Every `Malformed` check
/// comes before the size checks (a manifest mixing files with and without hashes
/// is one: `ManifestError::Invalid`). Then the files are classified (see the
/// module header): hashed and within the user `cap`, the version 1 way; anything
/// else is a large offer with `large_files`, and `OverUserCap` without, as is an
/// image over the cap.
fn validate_remote(
    from: DeviceId,
    offer: &Offer,
    content: &ClipboardContent,
    cap: u64,
    large_files: bool,
    wall_ms: u64,
) -> Result<([u8; 16], RemoteParts), SkipReason> {
    let malformed = SkipReason::Malformed(from);
    let id = <[u8; 16]>::try_from(offer.id.as_slice()).map_err(|_| malformed.clone())?;
    let image = match &offer.image {
        Some(w) => Some(ImageRef::from_proto(w).ok_or_else(|| malformed.clone())?),
        None => None,
    };
    let files = offer.files.as_ref().map(FileManifest::from_proto);
    if clock_too_far(offer.clock, wall_ms)
        || content.text.as_deref() == Some("")
        || content.html.as_ref().is_some_and(|h| !h.is_valid())
        || content.rtf.as_deref().is_some_and(|r| !is_rtf(r))
        || offer.png.as_deref().is_some_and(|p| !png_ok(p))
        || (offer.png.is_some() && image.is_some())
        || (files.is_some() && (!content.is_empty() || offer.png.is_some() || image.is_some()))
        || matches!(files, Some(Err(ManifestError::Invalid)))
    {
        return Err(malformed);
    }
    let png_len = offer.png.as_ref().map_or(0, |p| p.len());
    if content.inline_len().saturating_add(png_len) > MAX_INLINE_BYTES {
        return Err(SkipReason::TooLarge);
    }
    let files = match files {
        Some(Ok(manifest)) => Some(manifest),
        Some(Err(_)) => return Err(SkipReason::TooLarge),
        None => None,
    };
    let large = files.as_ref().is_some_and(|m| is_large_offer(m, cap));
    if (large && !large_files) || image.as_ref().is_some_and(|i| i.size > cap) {
        return Err(SkipReason::OverUserCap);
    }
    Ok((
        id,
        RemoteParts {
            files,
            image,
            large,
        },
    ))
}

/// Whether the files of `manifest` make a large offer for a machine whose user
/// cap is `cap`: the version 1 way takes only hashed files within it, so a
/// manifest without hashes is large whatever its total.
fn is_large_offer(manifest: &FileManifest, cap: u64) -> bool {
    manifest.is_large() || manifest.total_bytes() > cap
}

/// Valid signature and IHDR, dimensions within bounds (the pixels are not decoded).
fn png_ok(png: &[u8]) -> bool {
    png_dimensions(png).is_some_and(|(w, h)| dimensions_allowed(w, h))
}

/// Moves text, HTML and RTF out of a wire offer without copying them. The PNG stays in
/// the offer (converting `Bytes` to a `Vec` may copy it): the caller moves it in once
/// the offer is accepted.
fn content_from_offer(offer: &mut Offer) -> ClipboardContent {
    ClipboardContent {
        text: offer.text.take(),
        html: offer.html.take().map(|h| Html {
            markup: h.markup,
            fragment: h.fragment_start as usize..h.fragment_end as usize,
            source_url: h.source_url,
        }),
        rtf: offer.rtf.take(),
        png: None,
    }
}

/// Moves every part of `content` into wire form (nothing is left to wipe in it).
fn offer_parts(
    content: &mut ClipboardContent,
) -> (
    Option<String>,
    Option<v1::Html>,
    Option<Vec<u8>>,
    Option<Bytes>,
) {
    let html = content.html.take().and_then(|h| {
        match (
            u32::try_from(h.fragment.start),
            u32::try_from(h.fragment.end),
        ) {
            (Ok(fragment_start), Ok(fragment_end)) => Some(v1::Html {
                markup: h.markup,
                fragment_start,
                fragment_end,
                source_url: h.source_url,
            }),
            // Unreachable within the inline budget; dropped (wiped) rather than truncated.
            _ => {
                wipe_content(only_html(h));
                None
            }
        }
    });
    (
        content.text.take(),
        html,
        content.rtf.take(),
        content.png.take().map(Bytes::from),
    )
}

fn only_html(html: Html) -> ClipboardContent {
    ClipboardContent {
        text: None,
        html: Some(html),
        rtf: None,
        png: None,
    }
}

/// Drops local parts a peer would refuse as malformed (the whole offer would be lost).
fn discard_invalid_local_parts(content: &mut ClipboardContent) {
    let mut invalid = ClipboardContent::default();
    if content.html.as_ref().is_some_and(|h| !h.is_valid()) {
        invalid.html = content.html.take();
    }
    if content.rtf.as_deref().is_some_and(|r| !is_rtf(r)) {
        invalid.rtf = content.rtf.take();
    }
    if content.png.as_deref().is_some_and(|p| !png_ok(p)) {
        invalid.png = content.png.take();
    }
    if !invalid.is_empty() {
        tracing::debug!(?invalid, "invalid local clipboard parts not shared");
    }
    // `invalid` is wiped on drop.
}

/// A large local image to offer on demand, checked as a peer will check its reference
/// (an invalid one is dropped: the whole offer would be refused). The flag is true when
/// it is over `cap` (the user cap, at most `MAX_TRANSFER_BYTES`; the user is told).
fn on_demand_image(large: LargePng, cap: u64) -> (Option<LargePng>, bool) {
    if large.image.size > cap {
        return (None, true);
    }
    let valid = large.png.len() as u64 == large.image.size
        && ImageRef::from_proto(&large.image.to_proto()) == Some(large.image);
    if !valid {
        tracing::debug!(image = ?large.image, "invalid local image reference not shared");
        return (None, false);
    }
    (Some(large), false)
}

/// An inline PNG pushed out of the budget, offered on demand instead (its hash is
/// computed here). Over `cap` (at most `MAX_TRANSFER_BYTES`) it is wiped and the flag
/// is true.
fn pushed_out_image(mut png: Vec<u8>, cap: u64) -> (Option<LargePng>, bool) {
    use zeroize::Zeroize;
    let dims = png_dimensions(&png);
    let (Some((width, height)), Ok(size)) = (dims, u64::try_from(png.len())) else {
        // Unreachable: `discard_invalid_local_parts` kept only valid PNGs.
        png.zeroize();
        return (None, false);
    };
    if size > cap {
        png.zeroize();
        return (None, true);
    }
    let image = ImageRef {
        size,
        width,
        height,
        hash: *blake3::hash(&png).as_bytes(),
    };
    on_demand_image(
        LargePng {
            png: wiped_bytes(png),
            image,
        },
        cap,
    )
}

/// The offer as a peer speaking `minor` may receive it: at `FILE_TRANSFER_MINOR` or
/// above as is; at `RICH_FORMATS_MINOR` without files or image (`None` if nothing is
/// left); below, [`downgrade_offer`]. The kept parts are copied.
pub fn offer_for_minor(offer: &Offer, minor: u32) -> Option<Offer> {
    if minor >= FILE_TRANSFER_MINOR {
        return Some(offer.clone());
    }
    if minor < RICH_FORMATS_MINOR {
        return downgrade_offer(offer);
    }
    if offer.text.is_none() && offer.html.is_none() && offer.rtf.is_none() && offer.png.is_none() {
        return None;
    }
    Some(Offer {
        id: offer.id.clone(),
        clock: offer.clock,
        text: offer.text.clone(),
        html: offer.html.clone(),
        rtf: offer.rtf.clone(),
        png: offer.png.clone(),
        files: None,
        image: None,
    })
}

/// Keeps the text, then HTML, RTF and PNG while the running total stays within
/// `MAX_INLINE_BYTES`; a skipped part does not stop the next ones. Skipped HTML and RTF
/// are wiped; a skipped PNG is returned (to be offered on demand).
fn fit_budget(content: &mut ClipboardContent) -> Option<Vec<u8>> {
    fn fits(total: &mut usize, len: usize) -> bool {
        match total.checked_add(len) {
            Some(t) if t <= MAX_INLINE_BYTES => {
                *total = t;
                true
            }
            _ => false,
        }
    }
    let mut total = content.text.as_ref().map_or(0, String::len);
    let mut skipped = ClipboardContent::default();
    let html_len = content.html.as_ref().map_or(0, |h| {
        h.markup.len() + h.source_url.as_ref().map_or(0, String::len)
    });
    if !fits(&mut total, html_len) {
        skipped.html = content.html.take();
    }
    if !fits(&mut total, content.rtf.as_ref().map_or(0, Vec::len)) {
        skipped.rtf = content.rtf.take();
    }
    let pushed_out = if fits(&mut total, content.png.as_ref().map_or(0, Vec::len)) {
        None
    } else {
        content.png.take()
    };
    // `skipped` is wiped on drop.
    pushed_out
}

/// Wipes and drops every part of a remote offer that is not written (refused, paused,
/// stale, rate limited).
fn wipe_content(mut content: ClipboardContent) {
    use zeroize::Zeroize;
    #[cfg(test)]
    let len = content.inline_len();
    if let Some(text) = &mut content.text {
        text.zeroize();
    }
    if let Some(html) = &mut content.html {
        html.markup.zeroize();
        if let Some(url) = &mut html.source_url {
            url.zeroize();
        }
    }
    if let Some(rtf) = &mut content.rtf {
        rtf.zeroize();
    }
    if let Some(png) = &mut content.png {
        png.zeroize();
    }
    #[cfg(test)]
    WIPED.with(|w| w.set((content.inline_len() == 0).then_some(len)));
}

#[cfg(test)]
thread_local! {
    /// Test hook: number of remote PNGs converted from the wire buffer.
    static PNG_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// Test hook: total length of the parts of the last content wiped by
    /// [`wipe_content`] (after a successful wipe every buffer is empty).
    static WIPED: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::{ClipboardContent, ClipboardSnapshot, Markers, OfferId};
    use crate::config::MAX_INLINE_BYTES;
    use crate::identity::DeviceId;
    use hyphen_proto::v1::Offer;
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
        engine_with(|_| {})
    }

    fn immediate_engine() -> SyncEngine {
        engine_with(|c| {
            c.excluded_apps.clear();
            c.immediate_transfers = true;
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
        let content = content_from_offer(&mut offer);
        assert_eq!(offer.text, None);
        WIPED.with(|w| w.set(None));
        wipe_content(content);
        assert_eq!(WIPED.with(|w| w.get()), Some(6));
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
    fn local_snapshot_older_than_our_last_write_is_stale() {
        // Read before a remote write (e.g. delayed by an image normalization), handled
        // after it: it is not what sits on the clipboard and must not cancel expiry.
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        e.handle(SyncInput::WriteDone { offer, seq: 11 }, t0(), WALL);
        assert_eq!(
            e.handle(SyncInput::Local(local(10, "old")), t0(), WALL),
            vec![]
        );
        assert_eq!(e.live_remote_offer(), Some(offer));
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0(), WALL),
            vec![SyncEffect::ExpireText { offer }]
        );
        // A later local copy is still shared.
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        e.handle(SyncInput::WriteDone { offer, seq: 11 }, t0(), WALL);
        let fx = e.handle(SyncInput::Local(local(12, "new")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");
        assert_eq!(e.live_remote_offer(), None);
    }

    #[test]
    fn local_snapshot_during_an_inflight_write_is_held_then_judged() {
        // Stale: read before the write, handled before its WriteDone.
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        assert_eq!(
            e.handle(SyncInput::Local(local(10, "old")), t0(), WALL),
            vec![]
        );
        assert_eq!(e.live_remote_offer(), Some(offer));
        assert_eq!(
            e.handle(SyncInput::WriteDone { offer, seq: 11 }, t0(), WALL),
            vec![]
        );
        assert_eq!(e.live_remote_offer(), Some(offer));
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0(), WALL),
            vec![SyncEffect::ExpireText { offer }]
        );

        // Newer than the write: replayed once it is done; the newest held one wins.
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        e.handle(SyncInput::Local(local(12, "a")), t0(), WALL);
        e.handle(SyncInput::Local(local(13, "b")), t0(), WALL);
        let fx = e.handle(SyncInput::WriteDone { offer, seq: 11 }, t0(), WALL);
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.text.as_deref() == Some("b")),
            "{fx:?}"
        );
        assert_eq!(e.live_remote_offer(), None);
    }

    #[test]
    fn held_local_snapshot_is_replayed_when_the_write_fails() {
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        assert_eq!(
            e.handle(SyncInput::Local(local(10, "mine")), t0(), WALL),
            vec![]
        );
        let fx = e.handle(
            SyncInput::WriteFailed {
                offer,
                outcome_unknown: false,
            },
            t0(),
            WALL,
        );
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.text.as_deref() == Some("mine")),
            "{fx:?}"
        );
        assert_eq!(e.live_remote_offer(), None);
        // Nothing pending any more: the next local copy is handled at once.
        assert!(matches!(
            &e.handle(SyncInput::Local(local(11, "x")), t0(), WALL)[..],
            [SyncEffect::Broadcast(_)]
        ));
    }

    #[test]
    fn a_timed_out_write_keeps_its_expiry_armed() {
        // Outcome unknown: the write may still land after the local copy. The local
        // copy is shared (last copy wins) and the offer's expiry still runs; it only
        // removes the offer's own content (the adapter checks the origin).
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        e.handle(SyncInput::Local(local(10, "mine")), t0(), WALL);
        let fx = e.handle(
            SyncInput::WriteFailed {
                offer,
                outcome_unknown: true,
            },
            t0(),
            WALL,
        );
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");
        assert_eq!(e.live_remote_offer(), None);
        assert_eq!(e.unsettled_remote_offer(), Some(offer));
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0(), WALL),
            vec![SyncEffect::ExpireText { offer }]
        );
        assert_eq!(e.unsettled_remote_offer(), None);
        assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0(), WALL), vec![]);

        // A write that surely failed leaves nothing to expire once replaced.
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        e.handle(SyncInput::Local(local(10, "mine")), t0(), WALL);
        e.handle(
            SyncInput::WriteFailed {
                offer,
                outcome_unknown: false,
            },
            t0(),
            WALL,
        );
        assert_eq!(e.unsettled_remote_offer(), None);
        assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0(), WALL), vec![]);
    }

    #[test]
    fn a_failed_write_keeps_the_expiry_of_what_stays_on_the_clipboard() {
        // A is written and its expiry armed; B replaces it logically, but B's write
        // fails without touching the clipboard (e.g. an undecodable PNG): A's text
        // stays there, so A's expiry must still remove it (the adapter checks the
        // origin: only A's own content is touched).
        let mut e = engine();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        e.handle(SyncInput::WriteDone { offer: a, seq: 5 }, t0(), WALL);
        let b = written_offer(&remote_from(&mut e, PEER_LO, remote(2, "b")));
        e.handle(
            SyncInput::WriteFailed {
                offer: b,
                outcome_unknown: false,
            },
            t0(),
            WALL,
        );
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(a), t0(), WALL),
            vec![SyncEffect::ExpireText { offer: a }]
        );
        // Once.
        assert_eq!(e.handle(SyncInput::ExpiryDue(a), t0(), WALL), vec![]);

        // Due while B's write is still in flight: honoured too (if B lands first,
        // the adapter finds B's origin and touches nothing).
        let mut e = engine();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        e.handle(SyncInput::WriteDone { offer: a, seq: 5 }, t0(), WALL);
        remote_from(&mut e, PEER_LO, remote(2, "b"));
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(a), t0(), WALL),
            vec![SyncEffect::ExpireText { offer: a }]
        );

        // B written: A is gone from the clipboard, its expiry does nothing.
        let mut e = engine();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        e.handle(SyncInput::WriteDone { offer: a, seq: 5 }, t0(), WALL);
        let b = written_offer(&remote_from(&mut e, PEER_LO, remote(2, "b")));
        e.handle(SyncInput::WriteDone { offer: b, seq: 6 }, t0(), WALL);
        assert_eq!(e.handle(SyncInput::ExpiryDue(a), t0(), WALL), vec![]);
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(b), t0(), WALL),
            vec![SyncEffect::ExpireText { offer: b }]
        );

        // B failed, then a local copy replaced A: nothing of A to expire.
        let mut e = engine();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        e.handle(SyncInput::WriteDone { offer: a, seq: 5 }, t0(), WALL);
        let b = written_offer(&remote_from(&mut e, PEER_LO, remote(2, "b")));
        e.handle(
            SyncInput::WriteFailed {
                offer: b,
                outcome_unknown: false,
            },
            t0(),
            WALL,
        );
        e.handle(SyncInput::Local(local(7, "mine")), t0(), WALL);
        assert_eq!(e.handle(SyncInput::ExpiryDue(a), t0(), WALL), vec![]);
    }

    #[test]
    fn an_expiry_due_before_the_write_is_reported_expires_it_on_its_report() {
        // A's write is slow: B becomes current, A's expiry runs before A's write is
        // reported (A then is neither current nor written), then A lands and B's
        // write fails without touching the clipboard. A's text must still go.
        let mut e = engine();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        let b = written_offer(&remote_from(&mut e, PEER_LO, remote(2, "b")));
        assert_eq!(e.handle(SyncInput::ExpiryDue(a), t0(), WALL), vec![]);
        assert_eq!(
            e.handle(SyncInput::WriteDone { offer: a, seq: 5 }, t0(), WALL),
            vec![SyncEffect::ExpireText { offer: a }]
        );
        e.handle(
            SyncInput::WriteFailed {
                offer: b,
                outcome_unknown: false,
            },
            t0(),
            WALL,
        );
        // Once: A is no longer kept as written, nor as expired early.
        assert!(!e.expirable_remote_offers().contains(&a));
        // B's own expiry still runs.
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(b), t0(), WALL),
            vec![SyncEffect::ExpireText { offer: b }]
        );

        // Due while A is still current but its write not reported: expired now and
        // again when it lands.
        let mut e = engine();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(a), t0(), WALL),
            vec![SyncEffect::ExpireText { offer: a }]
        );
        assert_eq!(
            e.handle(SyncInput::WriteDone { offer: a, seq: 5 }, t0(), WALL),
            vec![SyncEffect::ExpireText { offer: a }]
        );
    }

    #[test]
    fn expiries_of_settled_offers_never_evict_an_early_one() {
        // Offers written and reported, then replaced: their expiries are moot and
        // are not remembered, so A (whose write is in flight) keeps its slot.
        let mut e = engine();
        let settled: Vec<OfferId> = (1..=MAX_EARLY_EXPIRIES as u64 + 2)
            .map(|clock| {
                let o = written_offer(&remote_from(&mut e, PEER_LO, remote(clock, "old")));
                e.handle(
                    SyncInput::WriteDone {
                        offer: o,
                        seq: clock as u32,
                    },
                    t0(),
                    WALL,
                );
                o
            })
            .collect();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(100, "a")));
        remote_from(&mut e, PEER_LO, remote(101, "b"));
        assert_eq!(e.handle(SyncInput::ExpiryDue(a), t0(), WALL), vec![]);
        for o in &settled {
            e.handle(SyncInput::ExpiryDue(*o), t0(), WALL);
        }
        assert_eq!(e.early_expiries, VecDeque::from([a]));
        assert_eq!(
            e.handle(SyncInput::WriteDone { offer: a, seq: 200 }, t0(), WALL),
            vec![SyncEffect::ExpireText { offer: a }]
        );
    }

    #[test]
    fn early_expiries_are_bounded() {
        // Expiries of offers whose write is never reported (skipped by the worker)
        // are remembered in a bounded set: the oldest is dropped.
        let mut e = engine();
        let mut expired = Vec::new();
        for i in 0..=MAX_EARLY_EXPIRIES as u64 {
            let o = written_offer(&remote_from(&mut e, PEER_LO, remote(2 * i + 1, "x")));
            remote_from(&mut e, PEER_LO, remote(2 * i + 2, "y"));
            assert_eq!(e.handle(SyncInput::ExpiryDue(o), t0(), WALL), vec![]);
            expired.push(o);
        }
        assert_eq!(e.early_expiries.len(), MAX_EARLY_EXPIRIES);
        assert_eq!(
            e.handle(
                SyncInput::WriteDone {
                    offer: expired[0],
                    seq: 5
                },
                t0(),
                WALL
            ),
            vec![]
        );
        let last = *expired.last().unwrap();
        assert_eq!(
            e.handle(
                SyncInput::WriteDone {
                    offer: last,
                    seq: 6
                },
                t0(),
                WALL
            ),
            vec![SyncEffect::ExpireText { offer: last }]
        );
    }

    #[test]
    fn only_the_last_write_releases_a_held_snapshot() {
        // Two writes in flight (the first may be skipped by the clipboard worker):
        // the first one's report does not release the held snapshot.
        let mut e = engine();
        let first = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        let last = written_offer(&remote_from(&mut e, PEER_LO, remote(2, "b")));
        e.handle(SyncInput::Local(local(20, "mine")), t0(), WALL);
        assert_eq!(
            e.handle(
                SyncInput::WriteDone {
                    offer: first,
                    seq: 5
                },
                t0(),
                WALL
            ),
            vec![]
        );
        let fx = e.handle(
            SyncInput::WriteDone {
                offer: last,
                seq: 6,
            },
            t0(),
            WALL,
        );
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");
        // A failure report for an older write releases nothing either.
        let mut e = engine();
        let first = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        let last = written_offer(&remote_from(&mut e, PEER_LO, remote(2, "b")));
        e.handle(SyncInput::Local(local(20, "mine")), t0(), WALL);
        assert_eq!(
            e.handle(
                SyncInput::WriteFailed {
                    offer: first,
                    outcome_unknown: false,
                },
                t0(),
                WALL
            ),
            vec![]
        );
        assert_eq!(e.live_remote_offer(), Some(last));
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
            vec![SyncEffect::ExpireText { offer }]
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
        let fx = e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(WALL + 5, "new"),
            },
            t0(),
            WALL,
        );
        let offer = written_offer(&fx);
        e.handle(SyncInput::WriteDone { offer, seq: 1 }, t0(), WALL);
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
            vec![SyncEffect::ExpireText { offer }]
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
        e.handle(SyncInput::WriteDone { offer, seq: 1 }, t0(), WALL);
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
        e.handle(SyncInput::WriteDone { offer, seq: 1 }, t0(), WALL);
        let secret = ClipboardSnapshot {
            owner_exe: Some("KeePass.exe".into()),
            ..local(2, "pw")
        };
        assert_eq!(e.handle(SyncInput::Local(secret), t0(), WALL), vec![]);
        assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0(), WALL), vec![]);
    }

    #[test]
    fn disabled_expiry_arms_nothing() {
        let mut e = engine_with(|c| {
            c.text_expiry = None;
            c.excluded_apps.clear();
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
        e.handle(SyncInput::WriteDone { offer, seq: 4 }, t0(), WALL);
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
        e.handle(SyncInput::WriteDone { offer, seq: 1 }, t0(), WALL);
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

    // --- Rich formats ---

    fn rich(
        seq: u32,
        text: Option<&str>,
        html: Option<Html>,
        rtf: Option<Vec<u8>>,
        png: Option<Vec<u8>>,
    ) -> ClipboardSnapshot {
        ClipboardSnapshot {
            seq,
            content: ClipboardContent {
                text: text.map(Into::into),
                html,
                rtf,
                png,
            },
            ..Default::default()
        }
    }

    fn tiny_png() -> Vec<u8> {
        let img = crate::clipboard::image::Rgba {
            width: 1,
            height: 1,
            pixels: vec![1, 2, 3, 255],
        };
        crate::clipboard::image::encode_png(&img, usize::MAX).unwrap()
    }

    /// Signature + IHDR only (CRC not checked by `png_dimensions`).
    fn png_with_ihdr(w: u32, h: u32) -> Vec<u8> {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        p.extend_from_slice(&13u32.to_be_bytes());
        p.extend_from_slice(b"IHDR");
        p.extend_from_slice(&w.to_be_bytes());
        p.extend_from_slice(&h.to_be_bytes());
        p.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        p
    }

    /// A 1x1 PNG header padded with trailing bytes to `len` bytes.
    fn png_of(len: usize) -> Vec<u8> {
        let mut p = png_with_ihdr(1, 1);
        p.resize(len, 0);
        p
    }

    fn html_of(len: usize) -> Html {
        Html {
            markup: "h".repeat(len),
            fragment: 0..len,
            source_url: None,
        }
    }

    fn rtf_of(len: usize) -> Vec<u8> {
        let mut r = b"{\\rtf".to_vec();
        r.resize(len, b'r');
        r
    }

    fn wire_html(markup: &str, start: u32, end: u32) -> v1::Html {
        v1::Html {
            markup: markup.into(),
            fragment_start: start,
            fragment_end: end,
            source_url: None,
        }
    }

    fn remote_rich(
        clock: u64,
        text: Option<&str>,
        html: Option<v1::Html>,
        rtf: Option<&[u8]>,
        png: Option<Vec<u8>>,
    ) -> Offer {
        let mut id = vec![0u8; 16];
        id[..8].copy_from_slice(&clock.to_be_bytes());
        id[15] = 0xAA;
        Offer {
            id,
            clock,
            text: text.map(Into::into),
            html,
            rtf: rtf.map(<[u8]>::to_vec),
            png: png.map(Bytes::from),
            ..Default::default()
        }
    }

    fn local_fx(snap: ClipboardSnapshot) -> Vec<SyncEffect> {
        engine().handle(SyncInput::Local(snap), t0(), WALL)
    }

    /// (text, html, rtf, png) presence of a broadcast offer.
    fn parts(o: &Offer) -> (bool, bool, bool, bool) {
        (
            o.text.is_some(),
            o.html.is_some(),
            o.rtf.is_some(),
            o.png.is_some(),
        )
    }

    #[test]
    fn rich_local_copy_carries_every_part() {
        let html = Html {
            markup: "<b>t</b>".into(),
            fragment: 0..8,
            source_url: None,
        };
        let png = tiny_png();
        let fx = local_fx(rich(
            1,
            Some("t"),
            Some(html),
            Some(b"{\\rtf1 t}".to_vec()),
            Some(png.clone()),
        ));
        let [SyncEffect::Broadcast(o)] = &fx[..] else {
            panic!("expected a broadcast: {fx:?}")
        };
        assert_eq!(o.text.as_deref(), Some("t"));
        let h = o.html.as_ref().unwrap();
        assert_eq!(
            (h.markup.as_str(), h.fragment_start, h.fragment_end),
            ("<b>t</b>", 0, 8)
        );
        assert_eq!(o.rtf.as_deref(), Some(&b"{\\rtf1 t}"[..]));
        assert_eq!(o.png.as_deref(), Some(&png[..]));
        assert_eq!((o.clock, o.id.len()), (WALL, 16));
    }

    #[test]
    fn image_or_html_alone_is_broadcast() {
        let fx = local_fx(rich(1, None, None, None, Some(tiny_png())));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if parts(o) == (false, false, false, true))
        );
        let fx = local_fx(rich(1, None, Some(html_of(4)), None, None));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if parts(o) == (false, true, false, false))
        );
        assert_eq!(local_fx(rich(1, None, None, None, None)), vec![]);
        assert_eq!(local_fx(rich(1, Some(""), None, None, None)), vec![]);
    }

    #[test]
    fn parts_that_do_not_fit_are_skipped_in_order() {
        let m = MAX_INLINE_BYTES;
        let t = "t".repeat(m / 2);
        // The HTML does not fit, the parts after it still do (total exactly m).
        let fx = local_fx(rich(
            1,
            Some(&t),
            Some(html_of(m / 2 + 1)),
            Some(rtf_of(m / 4)),
            Some(png_of(m / 4)),
        ));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if parts(o) == (true, false, true, true)),
            "{fx:?}"
        );
        // The PNG is the one that does not fit: it is offered on demand instead.
        let fx = local_fx(rich(
            1,
            Some(&t),
            Some(html_of(m / 4)),
            Some(rtf_of(m / 4)),
            Some(png_of(m / 4 + 1)),
        ));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Serve(_)]
                if parts(o) == (true, true, true, false) && o.image.is_some()),
            "{fx:?}"
        );
        let fx = local_fx(rich(1, None, None, None, Some(png_of(m + 1))));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Serve(_)]
                if parts(o) == (false, false, false, false)
                    && o.image.as_ref().is_some_and(|i| i.size == m as u64 + 1)),
            "{fx:?}"
        );
        let fx = local_fx(ClipboardSnapshot {
            image_oversized: true,
            ..local(1, "x")
        });
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Notify(SkipReason::ImageTooLarge)]
                if parts(o) == (true, false, false, false)),
            "{fx:?}"
        );
        // An oversized image alone is only a notification.
        assert_eq!(
            local_fx(ClipboardSnapshot {
                seq: 1,
                image_oversized: true,
                ..Default::default()
            }),
            vec![SyncEffect::Notify(SkipReason::ImageTooLarge)]
        );
        // Text over the budget is still refused as a whole.
        let big = "a".repeat(m + 1);
        assert_eq!(
            local_fx(rich(1, Some(&big), None, None, Some(tiny_png()))),
            vec![SyncEffect::Notify(SkipReason::TooLarge)]
        );
    }

    #[test]
    fn invalid_local_parts_are_not_shared() {
        let fx = local_fx(rich(
            1,
            Some("t"),
            Some(html_of(0)),
            Some(b"nope".to_vec()),
            Some(b"\x89PNG garbage".to_vec()),
        ));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)] if parts(o) == (true, false, false, false)),
            "{fx:?}"
        );
    }

    #[test]
    fn expiry_is_armed_only_for_text_like_parts() {
        let mut e = engine();
        let fx = remote_from(
            &mut e,
            PEER_LO,
            remote_rich(1, Some("t"), None, None, Some(tiny_png())),
        );
        let [SyncEffect::Write { offer, content }, SyncEffect::ArmExpiry { .. }] = &fx[..] else {
            panic!("expected Write + ArmExpiry: {fx:?}")
        };
        assert_eq!(content.text.as_deref(), Some("t"));
        assert_eq!(content.png.as_deref(), Some(&tiny_png()[..]));
        let offer = *offer;
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0(), WALL),
            vec![SyncEffect::ExpireText { offer }]
        );

        let fx = remote_from(
            &mut engine(),
            PEER_LO,
            remote_rich(1, None, Some(wire_html("<i>x</i>", 3, 4)), None, None),
        );
        assert!(
            matches!(&fx[..], [SyncEffect::Write { content, .. }, SyncEffect::ArmExpiry { .. }]
                if content.html.as_ref().is_some_and(|h| h.fragment == (3..4)))
        );
        let fx = remote_from(
            &mut engine(),
            PEER_LO,
            remote_rich(1, None, None, Some(b"{\\rtf1 x}"), None),
        );
        assert!(matches!(
            &fx[..],
            [SyncEffect::Write { .. }, SyncEffect::ArmExpiry { .. }]
        ));

        let mut e = engine();
        let fx = remote_from(
            &mut e,
            PEER_LO,
            remote_rich(1, None, None, None, Some(tiny_png())),
        );
        assert!(matches!(&fx[..], [SyncEffect::Write { .. }]), "{fx:?}");
        assert_eq!(e.live_remote_offer(), Some(written_offer(&fx)));
    }

    #[test]
    fn invalid_remote_parts_are_malformed() {
        for offer in [
            remote_rich(1, Some(""), None, None, None),
            remote_rich(1, None, Some(wire_html("<b>x</b>", 5, 2)), None, None),
            remote_rich(1, None, Some(wire_html("<b>x</b>", 0, 9)), None, None),
            remote_rich(1, Some("t"), None, Some(b"nope"), None),
            remote_rich(1, None, None, None, Some(b"\x89PNG garbage".to_vec())),
            remote_rich(1, None, None, None, Some(png_with_ihdr(16_385, 1))),
        ] {
            let fx = remote_from(&mut engine(), PEER_LO, offer);
            assert_eq!(fx, vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]);
        }
        // Every part of a refused offer is wiped.
        WIPED.with(|w| w.set(None));
        let offer = remote_rich(
            1,
            Some("s3cret"),
            Some(wire_html("<b>x</b>", 0, 8)),
            Some(b"nope"),
            None,
        );
        remote_from(&mut engine(), PEER_LO, offer);
        assert_eq!(WIPED.with(|w| w.get()), Some(6 + 8 + 4));
    }

    #[test]
    fn oversized_rich_remote_offer_is_too_large() {
        let m = MAX_INLINE_BYTES;
        let t = "t".repeat(m / 2);
        PNG_COPIES.with(|c| c.set(0));
        WIPED.with(|w| w.set(None));
        let fx = remote_from(
            &mut engine(),
            PEER_LO,
            remote_rich(1, Some(&t), None, None, Some(png_of(m / 2 + 1))),
        );
        assert_eq!(fx, vec![SyncEffect::Notify(SkipReason::TooLarge)]);
        // Refused from the wire lengths: the PNG was never copied, only the text wiped.
        assert_eq!(PNG_COPIES.with(|c| c.get()), 0);
        assert_eq!(WIPED.with(|w| w.get()), Some(m / 2));
        // A PNG-only offer over the budget, too.
        let fx = remote_from(
            &mut engine(),
            PEER_LO,
            remote_rich(1, None, None, None, Some(png_of(m + 1))),
        );
        assert_eq!(fx, vec![SyncEffect::Notify(SkipReason::TooLarge)]);
        assert_eq!(PNG_COPIES.with(|c| c.get()), 0);
        // Dropped valid offers (stale here) do not copy it either.
        let mut e = engine();
        remote_from(&mut e, PEER_LO, remote(50, "newer"));
        let fx = remote_from(
            &mut e,
            PEER_LO,
            remote_rich(10, None, None, None, Some(tiny_png())),
        );
        assert_eq!(fx, vec![]);
        assert_eq!(PNG_COPIES.with(|c| c.get()), 0);
        // Exactly at the budget it is accepted, and copied once to be written.
        let fx = remote_from(
            &mut engine(),
            PEER_LO,
            remote_rich(1, Some(&t), None, None, Some(png_of(m / 2))),
        );
        assert!(
            matches!(&fx[..], [SyncEffect::Write { content, .. }, ..] if content.png.as_ref().map(Vec::len) == Some(m / 2))
        );
        assert_eq!(PNG_COPIES.with(|c| c.get()), 1);
    }

    #[test]
    fn offer_without_known_parts_is_ignored_but_orders_the_clock() {
        let mut e = engine();
        let unknown = Offer {
            id: vec![3; 16],
            clock: WALL + 5,
            ..Default::default()
        };
        assert_eq!(remote_from(&mut e, PEER_LO, unknown), vec![]);
        let fx = e.handle(SyncInput::Local(local(1, "x")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == WALL + 6));
    }

    #[test]
    fn downgrade_keeps_only_text() {
        let full = remote_rich(
            7,
            Some("t"),
            Some(wire_html("<b>t</b>", 0, 8)),
            Some(b"{\\rtf1 t}"),
            Some(tiny_png()),
        );
        assert_eq!(
            downgrade_offer(&full),
            Some(Offer {
                id: full.id.clone(),
                clock: 7,
                text: Some("t".into()),
                html: None,
                rtf: None,
                png: None,
                ..Default::default()
            })
        );
        assert_eq!(
            downgrade_offer(&remote_rich(7, None, None, None, Some(tiny_png()))),
            None
        );
        assert_eq!(
            downgrade_offer(&remote_rich(7, Some(""), None, None, None)),
            None
        );
    }

    // --- Files and on-demand images ---

    use crate::clipboard::LargePng;
    use crate::transfer::manifest::{EntryKind, FileEntry, FileManifest};
    use crate::transfer::source::{FilesRefusal, LocalFiles};
    use crate::transfer::{ImageRef, MAX_ENTRIES, MAX_TRANSFER_BYTES};
    use hyphen_proto::v1::{FileEntry as WireEntry, FileList, ImageRef as WireImage};

    const MIB: usize = 1024 * 1024;

    fn file_entry(path: &[&str], size: u64) -> FileEntry {
        FileEntry {
            path: path.iter().map(|c| c.to_string()).collect(),
            kind: EntryKind::File {
                size,
                hash: Some([3; 32]),
            },
        }
    }

    fn dir_entry(path: &[&str]) -> FileEntry {
        FileEntry {
            path: path.iter().map(|c| c.to_string()).collect(),
            kind: EntryKind::Dir,
        }
    }

    /// A folder with one file and a top-level file. The engine never looks at the
    /// sources (only the node serves them): none are listed.
    fn local_files() -> LocalFiles {
        LocalFiles {
            manifest: FileManifest::new(vec![
                dir_entry(&["Photos"]),
                file_entry(&["Photos", "a.jpg"], 10),
                file_entry(&["notes.txt"], 5),
            ])
            .unwrap(),
            sources: vec![],
        }
    }

    /// A file copy (with the text Explorer may also put on the clipboard).
    fn files_snapshot(seq: u32, files: Result<LocalFiles, FilesRefusal>) -> ClipboardSnapshot {
        ClipboardSnapshot {
            files: Some(files),
            ..local(seq, "t")
        }
    }

    fn image_ref_of(png: &[u8]) -> ImageRef {
        ImageRef {
            size: png.len() as u64,
            width: 1,
            height: 1,
            hash: *blake3::hash(png).as_bytes(),
        }
    }

    /// A snapshot with a normalized PNG of `n` bytes over the inline budget, plus text "t".
    fn large(seq: u32, n: usize) -> ClipboardSnapshot {
        let png = png_of(n);
        ClipboardSnapshot {
            large_png: Some(LargePng {
                image: image_ref_of(&png),
                png: Bytes::from(png),
            }),
            ..local(seq, "t")
        }
    }

    fn wire_file(path: &[&str], size: u64, hash_len: usize) -> WireEntry {
        WireEntry {
            path: path.iter().map(|c| c.to_string()).collect(),
            dir: false,
            size,
            blake3: vec![3; hash_len],
        }
    }

    fn wire_dir(path: &[&str]) -> WireEntry {
        WireEntry {
            path: path.iter().map(|c| c.to_string()).collect(),
            dir: true,
            size: 0,
            blake3: vec![],
        }
    }

    fn remote_files(clock: u64, list: Vec<WireEntry>) -> Offer {
        let mut id = vec![0u8; 16];
        id[..8].copy_from_slice(&clock.to_be_bytes());
        id[15] = 0xF1;
        Offer {
            id,
            clock,
            files: Some(FileList { entries: list }),
            ..Default::default()
        }
    }

    fn wire_image(size: u64, width: u32) -> WireImage {
        WireImage {
            size,
            width,
            height: 1,
            blake3: vec![4; 32],
        }
    }

    fn served(fx: &[SyncEffect]) -> Option<&Served> {
        fx.iter().find_map(|f| match f {
            SyncEffect::Serve(s) => Some(s),
            _ => None,
        })
    }

    #[test]
    fn file_copy_is_broadcast_alone_and_served() {
        let fx = local_fx(files_snapshot(1, Ok(local_files())));
        let [SyncEffect::Broadcast(o), SyncEffect::Serve(s)] = &fx[..] else {
            panic!("expected Broadcast + Serve: {fx:?}")
        };
        assert_eq!(o.files, Some(local_files().manifest.to_proto()));
        assert_eq!(parts(o), (false, false, false, false));
        assert_eq!(o.image, None);
        assert_eq!((o.clock, o.id.len()), (WALL, 16));
        assert_eq!(s.offer.0[..], o.id[..]);
        assert_eq!(s.files.as_deref(), Some(&local_files()));
        assert_eq!((s.png.as_ref(), s.image), (None, None));
        // Kinds and sizes only.
        let d = format!("{s:?}");
        assert!(!d.contains("Photos") && !d.contains("notes"), "{d}");
    }

    #[test]
    fn source_refusals_notify() {
        assert_eq!(
            local_fx(files_snapshot(1, Err(FilesRefusal::TooLarge))),
            vec![SyncEffect::Notify(SkipReason::FilesTooLarge)]
        );
        assert_eq!(
            local_fx(files_snapshot(1, Err(FilesRefusal::Unsupported))),
            vec![SyncEffect::Notify(SkipReason::FilesUnsupported)]
        );
        // Filters still win: a marked file copy stays silent.
        let marked = ClipboardSnapshot {
            markers: Markers {
                exclude_monitor: true,
                ..Default::default()
            },
            ..files_snapshot(1, Err(FilesRefusal::TooLarge))
        };
        assert_eq!(local_fx(marked), vec![]);
    }

    #[test]
    fn large_or_pushed_out_png_goes_on_demand() {
        let fx = local_fx(large(1, 3 * MIB));
        let [SyncEffect::Broadcast(o), SyncEffect::Serve(s)] = &fx[..] else {
            panic!("expected Broadcast + Serve: {fx:?}")
        };
        assert_eq!(parts(o), (true, false, false, false));
        let image = o.image.as_ref().expect("image ref");
        assert_eq!(
            (image.size, image.width, image.height),
            (3 * MIB as u64, 1, 1)
        );
        assert_eq!(o.files, None);
        assert_eq!(s.offer.0[..], o.id[..]);
        assert_eq!(s.png.as_ref().map(Bytes::len), Some(3 * MIB));
        assert_eq!(s.image.map(|i| i.size), Some(3 * MIB as u64));
        assert_eq!(s.files, None);
        assert_eq!(ImageRef::from_proto(image), s.image);

        // An inline PNG pushed out of the budget by the text.
        let png = png_of(100);
        let t = "t".repeat(MAX_INLINE_BYTES - 10);
        let fx = local_fx(rich(1, Some(&t), None, None, Some(png.clone())));
        let [SyncEffect::Broadcast(o), SyncEffect::Serve(s)] = &fx[..] else {
            panic!("expected Broadcast + Serve: {fx:?}")
        };
        assert_eq!(parts(o), (true, false, false, false));
        let image = o.image.as_ref().expect("image ref");
        assert_eq!(image.blake3, blake3::hash(&png).as_bytes().to_vec());
        assert_eq!(image.size, 100);
        assert_eq!(s.png.as_deref(), Some(&png[..]));
        assert_eq!(s.image, Some(image_ref_of(&png)));

        // A pushed-out PNG over MAX_TRANSFER_BYTES (not produced by `prepare`, which
        // sets `image_oversized` instead): dropped with a notification, text still sent.
        let fx = local_fx(rich(
            1,
            Some("t"),
            None,
            None,
            Some(png_of(MAX_TRANSFER_BYTES as usize + 1)),
        ));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Notify(SkipReason::ImageTooLarge)]
                if parts(o) == (true, false, false, false) && o.image.is_none()),
            "{fx:?}"
        );

        // Over MAX_TRANSFER_BYTES: still a notification.
        let fx = local_fx(ClipboardSnapshot {
            image_oversized: true,
            ..local(1, "x")
        });
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Notify(SkipReason::ImageTooLarge)]
                if parts(o) == (true, false, false, false) && o.image.is_none()),
            "{fx:?}"
        );
    }

    #[test]
    fn serving_stops_when_our_offer_is_no_longer_current() {
        // A filtered local copy stops serving, once.
        let mut e = engine();
        let fx = e.handle(
            SyncInput::Local(files_snapshot(1, Ok(local_files()))),
            t0(),
            WALL,
        );
        assert!(served(&fx).is_some());
        let marked = ClipboardSnapshot {
            markers: Markers {
                history_disabled: true,
                ..Default::default()
            },
            ..local(2, "pw")
        };
        assert_eq!(
            e.handle(SyncInput::Local(marked), t0(), WALL),
            vec![SyncEffect::StopServing { retire: true }]
        );
        let fx = e.handle(SyncInput::Local(local(3, "plain")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");

        // A broadcast without on-demand parts stops it too.
        let mut e = engine();
        e.handle(SyncInput::Local(large(1, 3 * MIB)), t0(), WALL);
        let fx = e.handle(SyncInput::Local(local(2, "plain")), t0(), WALL);
        assert!(
            matches!(
                &fx[..],
                [
                    SyncEffect::StopServing { retire: true },
                    SyncEffect::Broadcast(_)
                ]
            ),
            "{fx:?}"
        );

        // A newer remote offer replaces it.
        let mut e = engine();
        e.handle(
            SyncInput::Local(files_snapshot(1, Ok(local_files()))),
            t0(),
            WALL,
        );
        let fx = remote_from(&mut e, PEER_LO, remote(WALL + 1, "yo"));
        assert!(
            matches!(
                &fx[..],
                [
                    SyncEffect::StopServing { retire: true },
                    SyncEffect::Write { .. },
                    SyncEffect::ArmExpiry { .. }
                ]
            ),
            "{fx:?}"
        );
        // Not twice.
        let fx = remote_from(&mut e, PEER_LO, remote(WALL + 2, "yo2"));
        assert!(
            matches!(
                &fx[..],
                [SyncEffect::Write { .. }, SyncEffect::ArmExpiry { .. }]
            ),
            "{fx:?}"
        );

        // Pausing stops serving, once; resuming serves nothing again by itself.
        let mut e = engine();
        e.handle(SyncInput::Local(large(1, 3 * MIB)), t0(), WALL);
        assert_eq!(
            e.handle(SyncInput::SetPaused(true), t0(), WALL),
            vec![SyncEffect::StopServing { retire: false }]
        );
        assert_eq!(e.handle(SyncInput::SetPaused(true), t0(), WALL), vec![]);
        assert_eq!(e.handle(SyncInput::SetPaused(false), t0(), WALL), vec![]);
        // A paused local copy then has nothing left to stop.
        e.handle(SyncInput::SetPaused(true), t0(), WALL);
        assert_eq!(
            e.handle(SyncInput::Local(local(2, "x")), t0(), WALL),
            vec![]
        );
        // Pausing with nothing served emits nothing.
        assert_eq!(
            engine().handle(SyncInput::SetPaused(true), t0(), WALL),
            vec![]
        );
    }

    fn on_demand_offer(fx: &[SyncEffect]) -> OfferId {
        match fx {
            [SyncEffect::WriteOnDemand { offer, .. }, ..] => *offer,
            _ => panic!("expected a WriteOnDemand: {fx:?}"),
        }
    }

    #[test]
    fn a_copy_during_a_late_immediate_write_is_held_and_judged_by_seq() {
        for (copy_seq, shared) in [(5, true), (3, false)] {
            let mut e = engine();
            let o = on_demand_offer(&remote_from(
                &mut e,
                PEER_LO,
                remote_files(WALL + 10, vec![wire_file(&["a"], 1, 32)]),
            ));
            // Downloading: nothing is written, local copies are not held.
            assert_eq!(e.handle(SyncInput::WriteDeferred(o), t0(), WALL), vec![]);
            // Downloaded: the write is about to be sent.
            assert_eq!(e.handle(SyncInput::WriteStarting(o), t0(), WALL), vec![]);
            assert_eq!(
                e.handle(SyncInput::Local(local(copy_seq, "mine")), t0(), WALL),
                vec![],
                "not held during the write"
            );
            let fx = e.handle(SyncInput::WriteDone { offer: o, seq: 4 }, t0(), WALL);
            assert_eq!(
                matches!(&fx[..], [SyncEffect::Broadcast(b)] if b.text.as_deref() == Some("mine")),
                shared,
                "seq {copy_seq}: {fx:?}"
            );
            assert_eq!(e.live_remote_offer().is_some(), !shared);
        }

        // A copy made while downloading replaces the offer at once; the write is
        // then no longer awaited.
        let mut e = engine();
        let o = on_demand_offer(&remote_from(
            &mut e,
            PEER_LO,
            remote_files(WALL + 10, vec![wire_file(&["a"], 1, 32)]),
        ));
        e.handle(SyncInput::WriteDeferred(o), t0(), WALL);
        let fx = e.handle(SyncInput::Local(local(2, "mine")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");
        e.handle(SyncInput::WriteStarting(o), t0(), WALL);
        let fx = e.handle(SyncInput::Local(local(3, "again")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");
    }

    #[test]
    fn immediate_text_expiry_starts_with_the_write() {
        let text_and_image = || {
            let mut o = remote(WALL + 10, "t");
            o.image = Some(wire_image(3 * MIB as u64, 1));
            o
        };
        // immediat: nothing armed at reception, armed once the write is sent.
        let mut e = immediate_engine();
        let fx = remote_from(&mut e, PEER_LO, text_and_image());
        assert!(
            matches!(&fx[..], [SyncEffect::WriteOnDemand { .. }]),
            "{fx:?}"
        );
        let o = on_demand_offer(&fx);
        assert_eq!(e.handle(SyncInput::WriteDeferred(o), t0(), WALL), vec![]);
        assert_eq!(
            e.handle(SyncInput::WriteStarting(o), t0(), WALL),
            vec![SyncEffect::ArmExpiry {
                offer: o,
                after: Duration::from_secs(60)
            }]
        );
        // Once only.
        e.handle(SyncInput::WriteDone { offer: o, seq: 1 }, t0(), WALL);
        assert_eq!(e.handle(SyncInput::WriteStarting(o), t0(), WALL), vec![]);
        // Plain text is still armed at reception in immediat mode.
        let fx = remote_from(&mut immediate_engine(), PEER_LO, remote(WALL + 10, "t"));
        assert!(matches!(
            &fx[..],
            [SyncEffect::Write { .. }, SyncEffect::ArmExpiry { .. }]
        ));
        // differe: armed at reception, as the text is written then.
        let fx = remote_from(&mut engine(), PEER_LO, text_and_image());
        assert!(
            matches!(
                &fx[..],
                [
                    SyncEffect::WriteOnDemand { .. },
                    SyncEffect::ArmExpiry { .. }
                ]
            ),
            "{fx:?}"
        );
    }

    #[test]
    fn a_deferred_write_does_not_release_a_snapshot_held_for_an_earlier_write() {
        for (copy_seq, shared) in [(3, false), (6, true)] {
            let mut e = engine();
            // W1, a plain write, is in flight; a local snapshot waits for it.
            let w1 = written_offer(&remote_from(&mut e, PEER_LO, remote(WALL + 10, "w1")));
            assert_eq!(
                e.handle(SyncInput::Local(local(copy_seq, "mine")), t0(), WALL),
                vec![]
            );
            // W2 (immediat) is deferred: the snapshot still waits for W1's report.
            let w2 = on_demand_offer(&remote_from(
                &mut e,
                PEER_LO,
                remote_files(WALL + 20, vec![wire_file(&["a"], 1, 32)]),
            ));
            assert_eq!(e.handle(SyncInput::WriteDeferred(w2), t0(), WALL), vec![]);
            // A failure of another offer releases nothing either.
            let other = SyncInput::WriteFailed {
                offer: OfferId([0xEE; 16]),
                outcome_unknown: false,
            };
            assert_eq!(e.handle(other, t0(), WALL), vec![]);
            // The node can see a snapshot is held (it holds its immediate write).
            assert!(e.has_held_local());
            // W1 lands with seq 5: the snapshot is judged against it.
            let fx = e.handle(SyncInput::WriteDone { offer: w1, seq: 5 }, t0(), WALL);
            assert!(!e.has_held_local());
            assert_eq!(
                matches!(&fx[..], [SyncEffect::Broadcast(b)] if b.text.as_deref() == Some("mine")),
                shared,
                "seq {copy_seq}: {fx:?}"
            );
        }
    }

    #[test]
    fn remote_files_are_validated_and_placed_on_demand() {
        let list = vec![
            wire_dir(&["Photos"]),
            wire_file(&["Photos", "a.jpg"], 10, 32),
            wire_file(&["notes.txt"], 5, 32),
        ];
        let mut e = engine();
        let fx = remote_from(&mut e, PEER_LO, remote_files(1, list.clone()));
        let [SyncEffect::WriteOnDemand {
            offer,
            from,
            content,
            parts,
        }] = &fx[..]
        else {
            panic!("expected a lone WriteOnDemand: {fx:?}")
        };
        assert_eq!(*from, PEER_LO);
        assert!(content.is_empty());
        assert_eq!(
            parts.files,
            Some(FileManifest::from_proto(&FileList { entries: list }).unwrap())
        );
        assert_eq!(parts.image, None);
        assert_eq!(e.live_remote_offer(), Some(*offer));

        // Text with an on-demand image keeps its expiry (the image formats remain).
        let mut with_image = remote(2, "t");
        with_image.image = Some(wire_image(3 * MIB as u64, 1));
        let fx = remote_from(&mut engine(), PEER_LO, with_image);
        let [SyncEffect::WriteOnDemand { content, parts, .. }, SyncEffect::ArmExpiry { .. }] =
            &fx[..]
        else {
            panic!("expected WriteOnDemand + ArmExpiry: {fx:?}")
        };
        assert_eq!(content.text.as_deref(), Some("t"));
        assert_eq!(parts.files, None);
        assert_eq!(parts.image.map(|i| i.size), Some(3 * MIB as u64));

        // An image reference alone (no text, no PNG): placed, never expired.
        let mut image_only = remote_rich(2, None, None, None, None);
        image_only.image = Some(wire_image(3 * MIB as u64, 1));
        let mut e = engine();
        let fx = remote_from(&mut e, PEER_LO, image_only);
        let [SyncEffect::WriteOnDemand {
            offer,
            content,
            parts,
            ..
        }] = &fx[..]
        else {
            panic!("expected a lone WriteOnDemand: {fx:?}")
        };
        assert!(content.is_empty());
        assert_eq!(
            (parts.files.as_ref(), parts.image.map(|i| i.size)),
            (None, Some(3 * MIB as u64))
        );
        assert_eq!(e.live_remote_offer(), Some(*offer));

        let malformed = vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))];
        let mut files_and_text = remote_files(3, vec![wire_file(&["a"], 1, 32)]);
        files_and_text.text = Some("t".into());
        let mut files_and_image = remote_files(3, vec![wire_file(&["a"], 1, 32)]);
        files_and_image.image = Some(wire_image(10, 1));
        let mut png_and_image = remote_rich(3, None, None, None, Some(tiny_png()));
        png_and_image.image = Some(wire_image(10, 1));
        let mut wide_image = remote(3, "t");
        wide_image.image = Some(wire_image(10, 16_385));
        for (name, offer) in [
            ("dot-dot", remote_files(3, vec![wire_file(&[".."], 1, 32)])),
            (
                "short hash",
                remote_files(3, vec![wire_file(&["a"], 1, 31)]),
            ),
            (
                "orphan",
                remote_files(3, vec![wire_file(&["d", "a"], 1, 32)]),
            ),
            ("files + text", files_and_text),
            ("files + image", files_and_image),
            ("png + image", png_and_image),
            ("wide image", wide_image),
        ] {
            WIPED.with(|w| w.set(None));
            assert_eq!(
                remote_from(&mut engine(), PEER_LO, offer),
                malformed,
                "{name}"
            );
        }
        // The text of a refused offer is wiped.
        let mut files_and_text = remote_files(3, vec![wire_file(&["a"], 1, 32)]);
        files_and_text.text = Some("s3cret".into());
        WIPED.with(|w| w.set(None));
        remote_from(&mut engine(), PEER_LO, files_and_text);
        assert_eq!(WIPED.with(|w| w.get()), Some(6));

        let too_large = remote_files(
            3,
            vec![
                wire_file(&["a"], MAX_TRANSFER_BYTES, 32),
                wire_file(&["b"], 1, 32),
            ],
        );
        assert_eq!(
            remote_from(&mut engine(), PEER_LO, too_large),
            vec![SyncEffect::Notify(SkipReason::TooLarge)]
        );
    }

    /// A file without a hash is accepted as a large offer only, with large files
    /// on; whatever else is wrong with such an offer, it is still refused and does
    /// not move our clock.
    #[test]
    fn remote_files_without_a_hash_are_only_accepted_as_large_offers() {
        let many = (0..=MAX_ENTRIES)
            .map(|i| wire_file(&[&format!("f{i:05}")], 0, 0))
            .collect();
        let alone = |list| remote_files(7, list);
        let small = || alone(vec![wire_file(&["a"], 1, 0)]);
        let mut with_text = small();
        with_text.text = Some("t".into());
        let mut with_image = small();
        with_image.image = Some(wire_image(10, 1));
        let mut with_png = small();
        with_png.png = Some(Bytes::from(tiny_png()));
        let mut short_id = small();
        short_id.id.truncate(3);
        let hashed_dir = WireEntry {
            blake3: vec![3; 32],
            ..wire_dir(&["d"])
        };
        let malformed = SkipReason::Malformed(PEER_LO);
        let refused = [
            (
                "mixed",
                alone(vec![wire_file(&["a"], 1, 32), wire_file(&["b"], 1, 0)]),
                malformed.clone(),
            ),
            (
                "empty and short hashes",
                alone(vec![wire_file(&["a"], 1, 0), wire_file(&["b"], 1, 31)]),
                malformed.clone(),
            ),
            (
                "hashed folder",
                alone(vec![hashed_dir, wire_file(&["d", "a"], 1, 0)]),
                malformed.clone(),
            ),
            (
                "bad name",
                alone(vec![wire_file(&[".."], 1, 0)]),
                malformed.clone(),
            ),
            (
                "orphan",
                alone(vec![wire_file(&["d", "a"], 1, 0)]),
                malformed.clone(),
            ),
            (
                "clock too far",
                remote_files(u64::MAX, vec![wire_file(&["a"], 1, 0)]),
                malformed.clone(),
            ),
            ("short id", short_id, malformed.clone()),
            ("with an image", with_image, malformed.clone()),
            ("with a PNG", with_png, malformed.clone()),
            (
                "total overflow",
                alone(vec![
                    wire_file(&["a"], u64::MAX, 0),
                    wire_file(&["b"], 1, 0),
                ]),
                SkipReason::TooLarge,
            ),
            ("too many entries", alone(many), SkipReason::TooLarge),
        ];
        for large_files in [false, true] {
            for text_only in [false, true] {
                let fresh = || {
                    engine_with(|c| {
                        c.large_files = large_files;
                        c.text_only = text_only;
                    })
                };
                let case = format!("large_files {large_files}, text_only {text_only}");
                for (name, offer, reason) in &refused {
                    let mut e = fresh();
                    let fx = remote_from(&mut e, PEER_LO, offer.clone());
                    // In text-only mode an offer without text is dropped in silence.
                    let want = if text_only {
                        vec![]
                    } else {
                        vec![SyncEffect::Notify(reason.clone())]
                    };
                    assert_eq!(fx, want, "{name}, {case}");
                    assert_eq!(e.current_key(), None, "{name}, {case}");
                    assert_eq!(e.clock, 0, "{name}, {case}");
                }
                // Text beside unhashed files: refused whole (in text-only mode
                // the text alone is taken, as from any offer reduced to its text).
                let mut e = fresh();
                let fx = remote_from(&mut e, PEER_LO, with_text.clone());
                if text_only {
                    assert!(matches!(&fx[0], SyncEffect::Write { .. }), "{fx:?}");
                } else {
                    assert_eq!(fx, vec![SyncEffect::Notify(malformed.clone())], "{case}");
                    assert_eq!((e.current_key(), e.clock), (None, 0), "{case}");
                }

                for (name, list) in [
                    ("one small file", vec![wire_file(&["a"], 1, 0)]),
                    (
                        "in a folder",
                        vec![wire_dir(&["d"]), wire_file(&["d", "a"], 6 << 30, 0)],
                    ),
                ] {
                    let name = format!("{name}, {case}");
                    let mut e = fresh();
                    let fx = remote_from(&mut e, PEER_LO, remote_files(7, list));
                    if text_only {
                        assert_eq!(fx, vec![], "{name}");
                        assert_eq!(e.current_key(), None, "{name}");
                        // Well formed with large files on: it orders our next copy.
                        assert_eq!(e.clock, if large_files { 7 } else { 0 }, "{name}");
                    } else if large_files {
                        assert!(
                            matches!(&fx[..], [SyncEffect::WriteOnDemand { parts, .. }] if parts.large),
                            "{name}: {fx:?}"
                        );
                        assert_eq!(e.clock, 7, "{name}");
                    } else {
                        let over = vec![SyncEffect::Notify(SkipReason::OverUserCap)];
                        assert_eq!(fx, over, "{name}");
                        assert_eq!((e.current_key(), e.clock), (None, 0), "{name}");
                    }
                }
            }
        }
    }

    #[test]
    fn offer_for_minor_strips_what_older_peers_cannot_read() {
        let files_only = remote_files(7, vec![wire_file(&["a"], 1, 32)]);
        assert_eq!(offer_for_minor(&files_only, 3), Some(files_only.clone()));
        assert_eq!(offer_for_minor(&files_only, 2), None);
        assert_eq!(offer_for_minor(&files_only, 1), None);

        let mut with_image =
            remote_rich(7, Some("t"), Some(wire_html("<b>t</b>", 0, 8)), None, None);
        with_image.image = Some(wire_image(10, 1));
        assert_eq!(offer_for_minor(&with_image, 3), Some(with_image.clone()));
        let mut stripped = with_image.clone();
        stripped.image = None;
        assert_eq!(offer_for_minor(&with_image, 2), Some(stripped));
        assert_eq!(
            offer_for_minor(&with_image, 1),
            downgrade_offer(&with_image)
        );
        assert!(offer_for_minor(&with_image, 1).is_some_and(|o| o.html.is_none()));

        let mut image_only = remote_rich(7, None, None, None, None);
        image_only.image = Some(wire_image(10, 1));
        assert_eq!(offer_for_minor(&image_only, 2), None);
    }

    // --- Large file offers ---

    const SMALL_CAP: u64 = MIB as u64;

    /// A 1 MiB user cap, large files on or off.
    fn small_cap_config(large_files: bool) -> SyncConfig {
        config_with(|c| {
            c.max_transfer_bytes = SMALL_CAP;
            c.large_files = large_files;
        })
    }

    fn small_cap_engine(large_files: bool) -> SyncEngine {
        SyncEngine::new(small_cap_config(large_files))
    }

    /// A local manifest of one file without a hash, as a large copy is scanned.
    fn unhashed_files_of(size: u64) -> LocalFiles {
        let file = FileEntry {
            path: vec!["a.bin".to_string()],
            kind: EntryKind::File { size, hash: None },
        };
        LocalFiles {
            manifest: FileManifest::new(vec![file]).unwrap(),
            sources: vec![],
        }
    }

    /// The parts of the lone `WriteOnDemand` of `fx`.
    fn placed_parts(fx: &[SyncEffect]) -> &RemoteParts {
        match fx {
            [SyncEffect::WriteOnDemand { parts, .. }] => parts,
            _ => panic!("expected a lone WriteOnDemand: {fx:?}"),
        }
    }

    fn copy_files(e: &mut SyncEngine, local: LocalFiles) -> Vec<SyncEffect> {
        e.handle(SyncInput::Local(files_snapshot(1, Ok(local))), t0(), WALL)
    }

    /// `fx` shares `local` whole: its manifest broadcast as scanned, then served,
    /// as a large offer or not.
    fn assert_shared(fx: &[SyncEffect], local: &LocalFiles, large: bool) {
        let [SyncEffect::Broadcast(o), SyncEffect::Serve(s)] = fx else {
            panic!("expected Broadcast + Serve: {fx:?}")
        };
        assert_eq!(o.files, Some(local.manifest.to_proto()));
        assert_eq!(s.offer.0[..], o.id[..]);
        assert_eq!(s.files.as_deref(), Some(local));
        assert_eq!(s.large, large);
    }

    #[test]
    fn hashed_offer_within_cap_is_classic() {
        for large_files in [false, true] {
            for list in [
                vec![wire_file(&["a"], SMALL_CAP, 32)],
                // Folders alone have no file without a hash.
                vec![wire_dir(&["d"])],
            ] {
                let mut e = small_cap_engine(large_files);
                let fx = remote_from(&mut e, PEER_LO, remote_files(1, list));
                let parts = placed_parts(&fx);
                assert!(parts.files.is_some() && !parts.large, "{large_files}");
            }
        }
        // An on-demand image is never large.
        let image_of = |size| {
            let mut offer = remote_rich(1, None, None, None, None);
            offer.image = Some(wire_image(size, 1));
            offer
        };
        let fx = remote_from(&mut small_cap_engine(true), PEER_LO, image_of(SMALL_CAP));
        assert!(!placed_parts(&fx).large);
        // And one over the cap is still refused, large files or not.
        assert_eq!(
            remote_from(
                &mut small_cap_engine(true),
                PEER_LO,
                image_of(SMALL_CAP + 1)
            ),
            vec![SyncEffect::Notify(SkipReason::OverUserCap)]
        );
    }

    #[test]
    fn hashed_offer_over_receiver_cap_is_virtual() {
        for size in [SMALL_CAP + 1, 2 * SMALL_CAP] {
            let list = vec![wire_file(&["a"], size, 32)];
            let fx = remote_from(&mut small_cap_engine(true), PEER_LO, remote_files(1, list));
            let parts = placed_parts(&fx);
            assert!(parts.large, "{size}");
            // Its hashes are kept, to be checked.
            let files = parts.files.as_ref().expect("files");
            assert!(!files.is_large());
            assert_eq!(files.total_bytes(), size);
        }
    }

    #[test]
    fn unhashed_offer_under_receiver_cap_is_virtual() {
        for size in [0, 1, SMALL_CAP, 6 << 30] {
            let list = vec![wire_file(&["a"], size, 0)];
            let fx = remote_from(&mut small_cap_engine(true), PEER_LO, remote_files(1, list));
            assert!(placed_parts(&fx).large, "{size}");
        }
    }

    #[test]
    fn large_offer_refused_when_large_files_off() {
        let over = vec![SyncEffect::Notify(SkipReason::OverUserCap)];
        for (name, file) in [
            ("hashed over the cap", wire_file(&["a"], SMALL_CAP + 1, 32)),
            ("unhashed under the cap", wire_file(&["a"], 1, 0)),
            ("unhashed over the cap", wire_file(&["a"], 6 << 30, 0)),
        ] {
            let mut e = small_cap_engine(false);
            let fx = remote_from(&mut e, PEER_LO, remote_files(1, vec![file]));
            assert_eq!(fx, over, "{name}");
            assert_eq!((e.current_key(), e.clock), (None, 0), "{name}");
        }
    }

    #[test]
    fn local_large_copy_is_broadcast_and_served_large() {
        // Over the cap, and (files that shrank during the scan) at or under it:
        // without hashes there is no version 1 way.
        for size in [6 << 30, SMALL_CAP + 1, SMALL_CAP, 1, 0] {
            let local = unhashed_files_of(size);
            let fx = copy_files(&mut small_cap_engine(true), local.clone());
            assert_shared(&fx, &local, true);
            let SyncEffect::Broadcast(o) = &fx[0] else {
                unreachable!("checked above")
            };
            let wire = o.files.as_ref().expect("files");
            assert!(wire.entries.iter().all(|f| f.blake3.is_empty()), "{size}");
        }
        // Within the cap and hashed: version 1.
        let local = files_of(SMALL_CAP);
        let fx = copy_files(&mut small_cap_engine(true), local.clone());
        assert_shared(&fx, &local, false);
        // An on-demand image is never served large.
        let snapshot = large(1, SMALL_CAP as usize);
        let fx = small_cap_engine(true).handle(SyncInput::Local(snapshot), t0(), WALL);
        assert!(served(&fx).is_some_and(|s| !s.large), "{fx:?}");
    }

    #[test]
    fn local_large_copy_refused_when_off() {
        for (name, local) in [
            ("hashed over the cap", files_of(SMALL_CAP + 1)),
            ("unhashed over the cap", unhashed_files_of(6 << 30)),
            ("unhashed under the cap", unhashed_files_of(1)),
        ] {
            assert_eq!(
                copy_files(&mut small_cap_engine(false), local),
                vec![SyncEffect::Notify(SkipReason::FilesTooLarge)],
                "{name}"
            );
        }
    }

    #[test]
    fn hashed_copy_over_a_lowered_cap_is_broadcast_large() {
        // Scanned under an older, higher cap: sent as it is, hashes included.
        let local = files_of(2 * SMALL_CAP);
        let fx = copy_files(&mut small_cap_engine(true), local.clone());
        assert!(!local.manifest.is_large());
        assert_shared(&fx, &local, true);
    }

    /// An engine serving a large offer.
    fn serving_large() -> SyncEngine {
        let mut e = small_cap_engine(true);
        let fx = copy_files(&mut e, unhashed_files_of(6 << 30));
        assert!(served(&fx).is_some_and(|s| s.large));
        e
    }

    #[test]
    fn replaced_offer_stops_serving_with_retire() {
        // A local copy.
        let fx = serving_large().handle(SyncInput::Local(local(2, "plain")), t0(), WALL);
        assert!(
            matches!(
                &fx[..],
                [
                    SyncEffect::StopServing { retire: true },
                    SyncEffect::Broadcast(_)
                ]
            ),
            "{fx:?}"
        );
        // A received offer.
        let fx = remote_from(&mut serving_large(), PEER_LO, remote(WALL + 1, "yo"));
        assert!(
            matches!(
                &fx[..],
                [
                    SyncEffect::StopServing { retire: true },
                    SyncEffect::Write { .. },
                    SyncEffect::ArmExpiry { .. }
                ]
            ),
            "{fx:?}"
        );
    }

    #[test]
    fn pause_stops_serving_without_retire() {
        assert_eq!(
            serving_large().handle(SyncInput::SetPaused(true), t0(), WALL),
            vec![SyncEffect::StopServing { retire: false }]
        );
    }

    #[test]
    fn switching_large_files_off_stops_serving_a_large_offer() {
        let stopped = vec![SyncEffect::StopServing { retire: false }];
        for local in [unhashed_files_of(6 << 30), files_of(2 * SMALL_CAP)] {
            let mut e = small_cap_engine(true);
            assert!(served(&copy_files(&mut e, local)).is_some_and(|s| s.large));
            // A lowered cap says nothing about a large offer.
            let lower = config_with(|c| c.max_transfer_bytes = 1);
            assert_eq!(e.reconfigure(lower), vec![]);
            assert_eq!(e.reconfigure(small_cap_config(false)), stopped);
            assert_eq!(e.reconfigure(small_cap_config(false)), vec![]);
        }
        // Text-only mode stops it too.
        let mut e = serving_large();
        assert_eq!(e.reconfigure(config_with(|c| c.text_only = true)), stopped);
        // A version 1 offer and an image go on.
        let mut e = small_cap_engine(true);
        assert!(served(&copy_files(&mut e, files_of(SMALL_CAP))).is_some());
        assert_eq!(e.reconfigure(small_cap_config(false)), vec![]);
        let mut e = small_cap_engine(true);
        let image = SyncInput::Local(large(1, SMALL_CAP as usize));
        assert!(served(&e.handle(image, t0(), WALL)).is_some());
        assert_eq!(e.reconfigure(small_cap_config(false)), vec![]);
    }

    #[test]
    fn switching_large_files_off_withdraws_a_received_large_offer() {
        for file in [
            wire_file(&["a"], 2 * SMALL_CAP, 32),
            wire_file(&["a"], 1, 0),
        ] {
            let mut e = small_cap_engine(true);
            let fx = remote_from(&mut e, PEER_LO, remote_files(1, vec![file]));
            let offer = on_demand_offer(&fx);
            e.handle(SyncInput::WriteDone { offer, seq: 1 }, t0(), WALL);
            // Still on: kept.
            assert_eq!(e.reconfigure(small_cap_config(true)), vec![]);
            assert_eq!(
                e.reconfigure(small_cap_config(false)),
                vec![SyncEffect::WithdrawRemote { offer }]
            );
            assert_eq!(e.live_remote_offer(), None);
            assert_eq!(e.reconfigure(small_cap_config(false)), vec![]);
        }
        // A version 1 offer stays.
        let mut e = small_cap_engine(true);
        let list = vec![wire_file(&["a"], SMALL_CAP, 32)];
        let offer = on_demand_offer(&remote_from(&mut e, PEER_LO, remote_files(1, list)));
        assert_eq!(e.reconfigure(small_cap_config(false)), vec![]);
        assert_eq!(e.live_remote_offer(), Some(offer));
    }

    // --- Plan 4 settings ---

    fn config_with(f: impl FnOnce(&mut SyncConfig)) -> SyncConfig {
        let mut cfg = SyncConfig {
            me: ME,
            text_expiry: Some(Duration::from_secs(60)),
            excluded_apps: vec!["KeePass.exe".to_string()],
            immediate_transfers: false,
            text_only: false,
            max_transfer_bytes: MAX_TRANSFER_BYTES,
            large_files: true,
            disabled_peers: HashSet::new(),
        };
        f(&mut cfg);
        cfg
    }

    fn engine_with(f: impl FnOnce(&mut SyncConfig)) -> SyncEngine {
        SyncEngine::new(config_with(f))
    }

    fn text_only_engine() -> SyncEngine {
        engine_with(|c| c.text_only = true)
    }

    fn files_of(size: u64) -> LocalFiles {
        LocalFiles {
            manifest: FileManifest::new(vec![file_entry(&["a.bin"], size)]).unwrap(),
            sources: vec![],
        }
    }

    /// What the node asks before it says that a copy waiting to be prepared will
    /// be shared.
    #[test]
    fn would_share_follows_the_local_filters() {
        let files = || ClipboardSnapshot {
            file_drop: Some(crate::clipboard::FileDrop {
                paths: vec!["a".into()],
                truncated: false,
            }),
            ..Default::default()
        };
        let image = || ClipboardSnapshot {
            image: Some(crate::clipboard::RawImage::Dib(vec![0; 4])),
            ..Default::default()
        };
        let image_and_text = || ClipboardSnapshot {
            content: ClipboardContent::from_text("t"),
            ..image()
        };
        let oversized = |mut s: ClipboardSnapshot| {
            s.oversized = true;
            s
        };
        let owned_by = |exe: &str, mut s: ClipboardSnapshot| {
            s.owner_exe = Some(exe.to_string());
            s
        };
        let marked = || {
            let mut s = files();
            s.markers.exclude_monitor = true;
            s
        };
        let would = |e: &SyncEngine, s: ClipboardSnapshot| e.would_share(&LocalCopy::of(&s));

        let mut e = engine_with(|c| c.excluded_apps = vec!["KeePass.exe".into()]);
        assert!(would(&e, files()));
        assert!(would(&e, image()));
        assert!(would(&e, owned_by("other.exe", files())));
        assert!(!would(&e, owned_by("keepass.EXE", files())));
        assert!(!would(&e, marked()));
        // An oversized text drops the whole copy, unless it holds files.
        assert!(!would(&e, oversized(image())));
        assert!(would(&e, oversized(files())));
        e.handle(SyncInput::SetPaused(true), t0(), WALL);
        assert!(!would(&e, files()));
        assert!(!would(&e, image()));

        let e = text_only_engine();
        assert!(!would(&e, files()));
        assert!(!would(&e, image()));
        assert!(would(&e, image_and_text()));
        assert!(!would(&e, oversized(image())));
    }

    #[test]
    fn text_only_strips_everything_but_text() {
        let html = Html {
            markup: "<b>t</b>".into(),
            fragment: 0..8,
            source_url: None,
        };
        let mut e = text_only_engine();
        let fx = e.handle(
            SyncInput::Local(rich(
                1,
                Some("t"),
                Some(html),
                Some(rtf_of(10)),
                Some(tiny_png()),
            )),
            t0(),
            WALL,
        );
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)]
                if parts(o) == (true, false, false, false)
                    && o.text.as_deref() == Some("t")
                    && o.image.is_none() && o.files.is_none()),
            "{fx:?}"
        );
        // A large image with its text: the text alone, nothing served.
        let fx = e.handle(SyncInput::Local(large(2, 3 * MIB)), t0(), WALL);
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o)]
                if parts(o) == (true, false, false, false) && o.image.is_none()),
            "{fx:?}"
        );
        // An image over the cap is not reported: images are not shared at all.
        let fx = e.handle(
            SyncInput::Local(ClipboardSnapshot {
                image_oversized: true,
                ..local(3, "x")
            }),
            t0(),
            WALL,
        );
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");

        let text_only = vec![SyncEffect::Notify(SkipReason::TextOnly)];
        assert_eq!(
            e.handle(
                SyncInput::Local(files_snapshot(4, Ok(local_files()))),
                t0(),
                WALL
            ),
            text_only
        );
        assert_eq!(
            e.handle(
                SyncInput::Local(files_snapshot(5, Err(FilesRefusal::TooLarge))),
                t0(),
                WALL
            ),
            text_only
        );
        let unscanned = ClipboardSnapshot {
            file_drop: Some(crate::clipboard::FileDrop {
                paths: vec![],
                truncated: false,
            }),
            ..local(6, "t")
        };
        assert_eq!(e.handle(SyncInput::Local(unscanned), t0(), WALL), text_only);
        assert_eq!(
            e.handle(
                SyncInput::Local(rich(7, None, None, None, Some(tiny_png()))),
                t0(),
                WALL
            ),
            text_only
        );
        assert_eq!(
            e.handle(
                SyncInput::Local(rich(8, Some(""), Some(html_of(4)), None, None)),
                t0(),
                WALL
            ),
            text_only
        );
        // Filters still win.
        let marked = ClipboardSnapshot {
            markers: Markers {
                exclude_monitor: true,
                ..Default::default()
            },
            ..files_snapshot(9, Ok(local_files()))
        };
        assert_eq!(e.handle(SyncInput::Local(marked), t0(), WALL), vec![]);
        // Oversized text is still reported as such.
        assert_eq!(
            e.handle(
                SyncInput::Local(ClipboardSnapshot {
                    oversized: true,
                    ..local(10, "")
                }),
                t0(),
                WALL
            ),
            vec![SyncEffect::Notify(SkipReason::TooLarge)]
        );

        // Serving, then text-only: reconfigure stops serving, once.
        for snap in [files_snapshot(1, Ok(local_files())), large(1, 3 * MIB)] {
            let mut e = engine();
            let fx = e.handle(SyncInput::Local(snap), t0(), WALL);
            assert!(served(&fx).is_some());
            assert_eq!(
                e.reconfigure(config_with(|c| c.text_only = true)),
                vec![SyncEffect::StopServing { retire: false }]
            );
            assert_eq!(e.reconfigure(config_with(|c| c.text_only = true)), vec![]);
            assert_eq!(
                e.handle(
                    SyncInput::Local(files_snapshot(2, Ok(local_files()))),
                    t0(),
                    WALL
                ),
                vec![SyncEffect::Notify(SkipReason::TextOnly)]
            );
        }
    }

    #[test]
    fn lowered_cap_stops_serving_what_exceeds_it() {
        const CAP: u64 = 4 * MIB as u64;
        let snaps: [fn() -> ClipboardSnapshot; 2] = [
            || files_snapshot(1, Ok(files_of(CAP + 1))),
            || large(1, CAP as usize + 1),
        ];
        for snap in snaps {
            // Still within the new cap: kept.
            let mut e = engine();
            assert!(served(&e.handle(SyncInput::Local(snap()), t0(), WALL)).is_some());
            assert_eq!(
                e.reconfigure(config_with(|c| c.max_transfer_bytes = CAP + 1)),
                vec![]
            );
            // Below it: stopped, once.
            assert_eq!(
                e.reconfigure(config_with(|c| c.max_transfer_bytes = CAP)),
                vec![SyncEffect::StopServing { retire: false }]
            );
            assert_eq!(
                e.reconfigure(config_with(|c| c.max_transfer_bytes = 1)),
                vec![]
            );
        }
        // Disabling a peer does not touch what we serve.
        let mut e = engine();
        e.handle(SyncInput::Local(large(1, 3 * MIB)), t0(), WALL);
        assert_eq!(
            e.reconfigure(config_with(|c| c.disabled_peers = HashSet::from([PEER_LO]))),
            vec![]
        );
    }

    #[test]
    fn expirable_offers_cover_every_text_that_may_remain() {
        let text_and_image = || {
            let mut o = remote(WALL + 10, "t");
            o.image = Some(wire_image(3 * MIB as u64, 1));
            o
        };
        // Live.
        let mut e = engine();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        assert_eq!(e.expirable_remote_offers(), vec![a]);
        // Written, then a newer write failed: both (the adapter keeps to the origin).
        e.handle(SyncInput::WriteDone { offer: a, seq: 5 }, t0(), WALL);
        let b = written_offer(&remote_from(&mut e, PEER_LO, remote(2, "b")));
        e.handle(
            SyncInput::WriteFailed {
                offer: b,
                outcome_unknown: false,
            },
            t0(),
            WALL,
        );
        assert_eq!(e.expirable_remote_offers(), vec![b, a]);
        // A local copy replaces them: nothing.
        e.handle(SyncInput::Local(local(7, "mine")), t0(), WALL);
        assert_eq!(e.expirable_remote_offers(), vec![]);
        // Withdrawn while its write is in flight: still due to expire.
        let mut e = engine();
        let o = on_demand_offer(&remote_from(&mut e, PEER_LO, text_and_image()));
        e.reconfigure(config_with(|c| c.text_only = true));
        assert_eq!(e.live_remote_offer(), None);
        assert_eq!(e.expirable_remote_offers(), vec![o]);
        // Timed out, then replaced by a local copy: still due.
        let mut e = engine();
        let a = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "a")));
        e.handle(SyncInput::Local(local(10, "mine")), t0(), WALL);
        e.handle(
            SyncInput::WriteFailed {
                offer: a,
                outcome_unknown: true,
            },
            t0(),
            WALL,
        );
        assert_eq!(e.expirable_remote_offers(), vec![a]);
    }

    #[test]
    fn echo_numbered_above_the_reported_write_is_dropped_by_its_origin() {
        // The Windows adapter reports the number read in its own session; Windows
        // raises it again at CloseClipboard, so the echo carries a greater one. It is
        // still our own write: recognized by its origin, neither shared nor a reason
        // to cancel the expiry.
        let mut e = engine();
        let offer = written_offer(&remote_from(&mut e, PEER_LO, remote(1, "yo")));
        e.handle(SyncInput::WriteDone { offer, seq: 42 }, t0(), WALL);
        let echo = ClipboardSnapshot {
            origin: Some(offer),
            ..local(45, "yo")
        };
        assert_eq!(e.handle(SyncInput::Local(echo), t0(), WALL), vec![]);
        assert_eq!(e.live_remote_offer(), Some(offer));
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(offer), t0(), WALL),
            vec![SyncEffect::ExpireText { offer }]
        );
    }

    #[test]
    fn reconfigure_withdraws_a_refused_on_demand_offer() {
        let files = || remote_files(WALL + 10, vec![wire_file(&["a"], 1, 32)]);
        let text_and_image = || {
            let mut o = remote(WALL + 10, "t");
            o.image = Some(wire_image(3 * MIB as u64, 1));
            o
        };
        let disable_lo = || config_with(|c| c.disabled_peers = HashSet::from([PEER_LO]));
        let text_only = || config_with(|c| c.text_only = true);

        // Delayed mode, both triggers, files and image.
        for (offer, cfg) in [
            (files(), disable_lo()),
            (files(), text_only()),
            (text_and_image(), disable_lo()),
            (text_and_image(), text_only()),
        ] {
            let mut e = engine();
            let o = on_demand_offer(&remote_from(&mut e, PEER_LO, offer));
            e.handle(SyncInput::WriteDone { offer: o, seq: 1 }, t0(), WALL);
            assert_eq!(
                e.reconfigure(cfg),
                vec![SyncEffect::WithdrawRemote { offer: o }]
            );
            assert_eq!(e.live_remote_offer(), None);
            // Once only.
            assert_eq!(e.reconfigure(text_only()), vec![]);
        }

        // The withdrawn offer's text still expires, once.
        let mut e = engine();
        let o = on_demand_offer(&remote_from(&mut e, PEER_LO, text_and_image()));
        e.handle(SyncInput::WriteDone { offer: o, seq: 1 }, t0(), WALL);
        e.reconfigure(text_only());
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(o), t0(), WALL),
            vec![SyncEffect::ExpireText { offer: o }]
        );
        assert_eq!(e.handle(SyncInput::ExpiryDue(o), t0(), WALL), vec![]);

        // A write in flight is still awaited: a local copy waits for its report.
        let mut e = engine();
        let o = on_demand_offer(&remote_from(&mut e, PEER_LO, files()));
        assert_eq!(
            e.reconfigure(disable_lo()),
            vec![SyncEffect::WithdrawRemote { offer: o }]
        );
        assert_eq!(
            e.handle(SyncInput::Local(local(5, "mine")), t0(), WALL),
            vec![]
        );
        let fx = e.handle(SyncInput::WriteDone { offer: o, seq: 4 }, t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");

        // immediat, downloading: withdrawn; its later WriteStarting arms nothing.
        let mut e = immediate_engine();
        let o = on_demand_offer(&remote_from(&mut e, PEER_LO, text_and_image()));
        e.handle(SyncInput::WriteDeferred(o), t0(), WALL);
        assert_eq!(
            e.reconfigure(config_with(|c| {
                c.immediate_transfers = true;
                c.disabled_peers = HashSet::from([PEER_LO]);
            })),
            vec![SyncEffect::WithdrawRemote { offer: o }]
        );
        assert_eq!(e.handle(SyncInput::WriteStarting(o), t0(), WALL), vec![]);
        assert_eq!(e.handle(SyncInput::ExpiryDue(o), t0(), WALL), vec![]);
        assert!(!e.has_held_local());
        let fx = e.handle(SyncInput::Local(local(2, "mine")), t0(), WALL);
        assert!(matches!(&fx[..], [SyncEffect::Broadcast(_)]), "{fx:?}");

        // immediat, WriteStarting already fired (expiry armed then): withdrawn with
        // its expiry outstanding, exactly one ExpireText.
        let mut e = immediate_engine();
        let o = on_demand_offer(&remote_from(&mut e, PEER_LO, text_and_image()));
        e.handle(SyncInput::WriteDeferred(o), t0(), WALL);
        assert_eq!(
            e.handle(SyncInput::WriteStarting(o), t0(), WALL),
            vec![SyncEffect::ArmExpiry {
                offer: o,
                after: Duration::from_secs(60)
            }]
        );
        assert_eq!(
            e.reconfigure(config_with(|c| {
                c.immediate_transfers = true;
                c.text_only = true;
            })),
            vec![SyncEffect::WithdrawRemote { offer: o }]
        );
        assert_eq!(e.withdrawn, Some(o));
        assert_eq!(
            e.handle(SyncInput::ExpiryDue(o), t0(), WALL),
            vec![SyncEffect::ExpireText { offer: o }]
        );
        assert_eq!(e.handle(SyncInput::ExpiryDue(o), t0(), WALL), vec![]);
        assert_eq!(e.withdrawn, None);

        // No expiry outstanding, no bookkeeping: files alone (nothing text-like),
        // or expiry disabled.
        let mut e = engine();
        let o = on_demand_offer(&remote_from(&mut e, PEER_LO, files()));
        assert_eq!(
            e.reconfigure(disable_lo()),
            vec![SyncEffect::WithdrawRemote { offer: o }]
        );
        assert_eq!(e.withdrawn, None);
        let mut e = engine_with(|c| c.text_expiry = None);
        let o = on_demand_offer(&remote_from(&mut e, PEER_LO, text_and_image()));
        assert_eq!(
            e.reconfigure(config_with(|c| c.text_only = true)),
            vec![SyncEffect::WithdrawRemote { offer: o }]
        );
        assert_eq!(e.withdrawn, None);

        // Not withdrawn: an inline offer, another author, or a local copy since.
        let mut e = engine();
        remote_from(&mut e, PEER_LO, remote(WALL + 10, "t"));
        assert_eq!(e.reconfigure(disable_lo()), vec![]);
        assert_eq!(e.reconfigure(text_only()), vec![]);
        let mut e = engine();
        let o = on_demand_offer(&remote_from(&mut e, PEER_HI, files()));
        assert_eq!(e.reconfigure(disable_lo()), vec![]);
        assert_eq!(e.live_remote_offer(), Some(o));
        let mut e = engine();
        let o = on_demand_offer(&remote_from(&mut e, PEER_LO, files()));
        e.handle(SyncInput::WriteDone { offer: o, seq: 1 }, t0(), WALL);
        e.handle(SyncInput::Local(local(2, "mine")), t0(), WALL);
        assert_eq!(e.reconfigure(disable_lo()), vec![]);
    }

    #[test]
    fn text_only_reduces_remote_offers() {
        let mut e = text_only_engine();
        let fx = remote_from(
            &mut e,
            PEER_LO,
            remote_rich(
                WALL + 1,
                Some("t"),
                Some(wire_html("<b>t</b>", 0, 8)),
                Some(b"{\\rtf1}"),
                None,
            ),
        );
        let [SyncEffect::Write { offer, content }, SyncEffect::ArmExpiry { .. }] = &fx[..] else {
            panic!("expected Write + ArmExpiry: {fx:?}")
        };
        assert_eq!(content.text.as_deref(), Some("t"));
        assert_eq!(
            (
                content.html.as_ref(),
                content.rtf.as_ref(),
                content.png.as_ref()
            ),
            (None, None, None)
        );
        let live = *offer;
        assert_eq!(e.live_remote_offer(), Some(live));

        // Text with an on-demand image: written inline, no download.
        let mut with_image = remote(WALL + 2, "u");
        with_image.image = Some(wire_image(3 * MIB as u64, 1));
        let fx = remote_from(&mut e, PEER_LO, with_image);
        assert!(
            matches!(&fx[..], [SyncEffect::Write { content, .. }, SyncEffect::ArmExpiry { .. }]
                if content.text.as_deref() == Some("u")),
            "{fx:?}"
        );
        let live = e.live_remote_offer();

        // Nothing left: ignored, the current offer is unchanged, the clock still orders.
        let key = e.current_key();
        WIPED.with(|w| w.set(None));
        assert_eq!(
            remote_from(
                &mut e,
                PEER_LO,
                remote_files(WALL + 3, vec![wire_file(&["a"], 1, 32)])
            ),
            vec![]
        );
        assert_eq!(
            remote_from(
                &mut e,
                PEER_LO,
                remote_rich(
                    WALL + 4,
                    None,
                    Some(wire_html("<b>s3</b>", 0, 9)),
                    None,
                    None
                )
            ),
            vec![]
        );
        assert_eq!(WIPED.with(|w| w.get()), Some(9), "refused HTML is wiped");
        let mut image_only = remote_rich(WALL + 5, None, None, None, None);
        image_only.image = Some(wire_image(10, 1));
        assert_eq!(remote_from(&mut e, PEER_LO, image_only), vec![]);
        assert_eq!(e.current_key(), key);
        assert_eq!(e.live_remote_offer(), live);
        assert_eq!(e.clock(), WALL + 5);
        // A malformed one does not order anything, and is not reported.
        for bad in [
            remote_files(WALL + 100, vec![wire_file(&["d", "a"], 1, 32)]),
            remote_rich(WALL + 100, None, Some(wire_html("<b>", 0, 99)), None, None),
            Offer {
                id: vec![1; 3],
                ..remote_files(WALL + 100, vec![wire_file(&["a"], 1, 32)])
            },
        ] {
            assert_eq!(remote_from(&mut e, PEER_LO, bad), vec![]);
        }
        assert_eq!(e.clock(), WALL + 5);
    }

    #[test]
    fn disabled_peer_is_ignored_entirely() {
        let mut e = engine_with(|c| c.disabled_peers = HashSet::from([PEER_LO]));
        WIPED.with(|w| w.set(None));
        assert_eq!(
            remote_from(&mut e, PEER_LO, remote(WALL + 10, "s3cret")),
            vec![]
        );
        assert_eq!(WIPED.with(|w| w.get()), Some(6), "ignored text is wiped");
        assert_eq!(e.clock(), 0);
        assert_eq!(e.current_key(), None);
        assert_eq!(e.live_remote_offer(), None);
        // A malformed offer from it is not even reported.
        assert_eq!(remote_from(&mut e, PEER_LO, remote(WALL + 10, "")), vec![]);
        // The same clock from another peer is accepted.
        let fx = remote_from(&mut e, PEER_HI, remote(WALL + 10, "s3cret"));
        assert!(matches!(
            &fx[..],
            [SyncEffect::Write { .. }, SyncEffect::ArmExpiry { .. }]
        ));
        assert_eq!(e.clock(), WALL + 10);
        // Never rate limited, never tracked.
        for i in 0..100 {
            assert_eq!(
                remote_from(&mut e, PEER_LO, remote(WALL + 20 + i, "x")),
                vec![],
                "offer {i}"
            );
        }
        assert!(!e.peers.contains_key(&PEER_LO));
        assert_eq!(e.clock(), WALL + 10);
    }

    /// With large files off, the version 1 rules: over the cap, refused on both
    /// sides.
    #[test]
    fn user_cap_applies_on_both_sides() {
        const CAP: u64 = 10 * MIB as u64;
        let capped = || {
            engine_with(|c| {
                c.max_transfer_bytes = CAP;
                c.large_files = false;
            })
        };
        let local_on = |e: &mut SyncEngine, snap| e.handle(SyncInput::Local(snap), t0(), WALL);

        // Local files.
        assert_eq!(
            local_on(&mut capped(), files_snapshot(1, Ok(files_of(CAP + 1)))),
            vec![SyncEffect::Notify(SkipReason::FilesTooLarge)]
        );
        let fx = local_on(&mut capped(), files_snapshot(1, Ok(files_of(CAP))));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Serve(_)] if o.files.is_some()),
            "{fx:?}"
        );
        // Local images: the text still goes out.
        let fx = local_on(&mut capped(), large(1, CAP as usize + 1));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Notify(SkipReason::ImageTooLarge)]
                if parts(o) == (true, false, false, false) && o.image.is_none()),
            "{fx:?}"
        );
        let fx = local_on(&mut capped(), large(1, CAP as usize));
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Serve(_)] if o.image.is_some()),
            "{fx:?}"
        );
        let fx = local_on(
            &mut capped(),
            rich(1, Some("t"), None, None, Some(png_of(CAP as usize + 1))),
        );
        assert!(
            matches!(&fx[..], [SyncEffect::Broadcast(o), SyncEffect::Notify(SkipReason::ImageTooLarge)]
                if o.image.is_none()),
            "{fx:?}"
        );

        // Remote: refused over the cap, accepted at the cap.
        let over = vec![SyncEffect::Notify(SkipReason::OverUserCap)];
        let mut e = capped();
        assert_eq!(
            remote_from(
                &mut e,
                PEER_LO,
                remote_files(WALL + 1, vec![wire_file(&["a"], CAP + 1, 32)])
            ),
            over
        );
        let mut with_image = remote(WALL + 2, "t");
        with_image.image = Some(wire_image(CAP + 1, 1));
        WIPED.with(|w| w.set(None));
        assert_eq!(remote_from(&mut e, PEER_LO, with_image), over);
        assert_eq!(WIPED.with(|w| w.get()), Some(1), "refused text is wiped");
        assert_eq!(e.current_key(), None);
        let fx = remote_from(
            &mut e,
            PEER_LO,
            remote_files(WALL + 3, vec![wire_file(&["a"], CAP, 32)]),
        );
        assert!(
            matches!(&fx[..], [SyncEffect::WriteOnDemand { .. }]),
            "{fx:?}"
        );
        let mut with_image = remote(WALL + 4, "t");
        with_image.image = Some(wire_image(CAP, 1));
        let fx = remote_from(&mut e, PEER_LO, with_image);
        assert!(
            matches!(
                &fx[..],
                [
                    SyncEffect::WriteOnDemand { .. },
                    SyncEffect::ArmExpiry { .. }
                ]
            ),
            "{fx:?}"
        );
        // Paused: no notification.
        let mut e = capped();
        e.handle(SyncInput::SetPaused(true), t0(), WALL);
        assert_eq!(
            remote_from(
                &mut e,
                PEER_LO,
                remote_files(WALL + 1, vec![wire_file(&["a"], CAP + 1, 32)])
            ),
            vec![]
        );
        // Over the protocol cap: unchanged.
        assert_eq!(
            remote_from(
                &mut capped(),
                PEER_LO,
                remote_files(
                    WALL + 1,
                    vec![
                        wire_file(&["a"], MAX_TRANSFER_BYTES, 32),
                        wire_file(&["b"], 1, 32)
                    ]
                )
            ),
            vec![SyncEffect::Notify(SkipReason::TooLarge)]
        );
    }

    #[test]
    fn reconfigure_keeps_state() {
        // Small wall time so the logical clock, not the wall clock, orders the copy.
        let wall = 1;
        let mut e = engine();
        let fx = e.handle(
            SyncInput::Remote {
                from: PEER_LO,
                offer: remote(7, "r"),
            },
            t0(),
            wall,
        );
        let written = written_offer(&fx);
        e.handle(
            SyncInput::WriteDone {
                offer: written,
                seq: 1,
            },
            t0(),
            wall,
        );
        assert_eq!(e.live_remote_offer(), Some(written));
        e.reconfigure(config_with(|c| c.text_only = true));
        assert_eq!(e.live_remote_offer(), Some(written));
        assert_eq!(e.clock(), 7);
        assert!(e.peers.contains_key(&PEER_LO), "rate windows kept");

        let html = Html {
            markup: "<b>t</b>".into(),
            fragment: 0..8,
            source_url: None,
        };
        let fx = e.handle(
            SyncInput::Local(rich(2, Some("t"), Some(html), None, None)),
            t0(),
            wall,
        );
        let [SyncEffect::Broadcast(o)] = &fx[..] else {
            panic!("expected a Broadcast: {fx:?}")
        };
        assert!(o.clock > 7, "clock {}", o.clock);
        assert_eq!(
            parts(o),
            (true, false, false, false),
            "the new settings apply"
        );
        // The echo filter (last write seq) survived too.
        assert_eq!(
            e.handle(SyncInput::Local(local(1, "old")), t0(), wall),
            vec![]
        );

        // Serving and pause survive a reconfigure.
        let mut e2 = engine();
        e2.handle(SyncInput::Local(large(1, 3 * MIB)), t0(), WALL);
        e2.handle(SyncInput::SetPaused(true), t0(), WALL);
        e2.reconfigure(config_with(|_| {}));
        assert_eq!(
            e2.handle(SyncInput::Local(local(2, "x")), t0(), WALL),
            vec![],
            "still paused"
        );
        let mut e = engine();
        e.handle(SyncInput::Local(large(1, 3 * MIB)), t0(), WALL);
        e.reconfigure(config_with(|_| {}));
        assert_eq!(
            e.handle(SyncInput::SetPaused(true), t0(), WALL),
            vec![SyncEffect::StopServing { retire: false }],
            "still serving"
        );
    }

    #[test]
    #[should_panic]
    #[cfg(debug_assertions)]
    fn reconfigure_refuses_another_identity() {
        engine().reconfigure(config_with(|c| c.me = PEER_HI));
    }

    #[test]
    fn sync_config_from_config() {
        let mut c = Config {
            text_only: true,
            file_cap_mib: 10,
            excluded_apps: vec!["a.exe".into()],
            file_transfer: crate::config::FileTransfer::Immediat,
            ..Config::default()
        };
        c.disabled_peers = vec![PEER_LO.to_hex(), "not hex".into()];
        let s = SyncConfig::from_config(ME, &c, false);
        assert_eq!(s.me, ME);
        assert_eq!(s.text_expiry, c.text_expiry());
        assert_eq!(s.excluded_apps, vec!["a.exe".to_string()]);
        assert!(s.immediate_transfers && s.text_only);
        assert_eq!(s.max_transfer_bytes, 10 * MIB as u64);
        assert_eq!(s.disabled_peers, HashSet::from([PEER_LO]));
        let d = SyncConfig::from_config(ME, &Config::default(), false);
        assert!(!d.immediate_transfers && !d.text_only);
        // Large files: the setting, unless the policy blocks them.
        assert!(d.large_files);
        assert!(!SyncConfig::from_config(ME, &Config::default(), true).large_files);
        let off = Config {
            large_files: false,
            ..Config::default()
        };
        assert!(!SyncConfig::from_config(ME, &off, false).large_files);
        assert_eq!(d.max_transfer_bytes, MAX_TRANSFER_BYTES);
        assert!(d.disabled_peers.is_empty());
    }
}
