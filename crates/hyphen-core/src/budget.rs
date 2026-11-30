//! Inbound budgets of the node: bytes and frames received but not yet handled,
//! incoming handshakes, presenting connections per address, and the queue of
//! membership merges run off the central task.
//!
//! Frames. Each connection's reader reads a frame's length prefix, applies its
//! frame limit, then takes a [`FramePermit`] for that frame:
//! - always from its connection's [`ConnBudget`] (`CONN_INBOUND_BYTES` bytes and
//!   `CONN_INBOUND_FRAMES` frames not yet handled by the central task); waiting on
//!   it is bounded (`INBOUND_STALL`: the peer sends faster than its earlier frames
//!   are handled, it is closed with `CLOSE_SLOW`);
//! - frames up to `SMALL_FRAME_BYTES` (`Hello`, texts, small offers and logs) take
//!   nothing else;
//! - frames up to `RESERVED_FRAME_BYTES` (1 MiB: every membership log, every
//!   presentation, ordinary offers) also take bytes of the node's reserve pool
//!   (`RESERVE_INBOUND_BYTES`), never of the large-frame pool, so large frames,
//!   honest or not, cannot starve them;
//! - larger frames first take their peer identity's large-frame slot (one large
//!   frame in flight per identity across all its connections; connections not
//!   admitted yet share one slot together), waiting for it while holding nothing of
//!   the node's pools, then bytes of the large-frame pool (`LARGE_INBOUND_BYTES`).
//!
//! Waiting on the node's pools or on a slot is backpressure (no close), bounded in
//! practice because every holder reads its body under its deadline
//! ([`frame_body_deadline`]: 5 s plus 1 s per MiB, at most 30 s) and the central
//! task never blocks. The permit travels with the frame to the central task and is
//! released (dropped) once the frame was handled (or parked frames dropped).
//!
//! What one hostile member can hold (review I1): one unfinished frame per
//! connection it has (in use, standby, two awaiting `Hello`), so at most one large
//! frame (16 MiB of the 32 MiB large pool) and four reserved ones (4 MiB of the
//! 16 MiB reserve): an honest large offer still finds room. Two colluding members
//! can fill the large pool for up to 21 s (two 16 MiB frames): an honest offer over
//! 1 MiB then waits, and its sender, whose write times out after 5 s once the QUIC
//! stream window (about 1.25 MB) is full, closes the connection (`CLOSE_SLOW`) and
//! reconnects. That offer is lost: a reconnection sends the log and `Hello`, never
//! an earlier offer, so the copy reaches this machine only if it is copied again
//! (accepted).
//!
//! Every permit, slot and queued byte is held by a guard released on drop, so it
//! is released on every path: handled, refused, timed out, cancelled, connection
//! dropped, leave, shutdown (the tasks holding them are aborted).
//!
//! Merges. At most `MAX_MERGE_JOBS` (one) membership merge (a member's log or a
//! presentation) runs at a time, on the blocking pool ([`MergeQueue`]). Member
//! logs wait at most one per peer (the newest by reception number), served in
//! reception order of the peers; presentations wait in order; `done()` alternates
//! between the two kinds when both wait. Both are bounded in count and bytes,
//! counting the running job.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyphen_proto::v1::SignedEntry;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::identity::DeviceId;

/// Bytes of large frames (over `RESERVED_FRAME_BYTES`) received and not yet
/// handled, all connections together.
pub(crate) const LARGE_INBOUND_BYTES: usize = 32 * 1024 * 1024;
/// Bytes of reserved frames (over `SMALL_FRAME_BYTES`, up to
/// `RESERVED_FRAME_BYTES`) received and not yet handled, all connections together.
pub(crate) const RESERVE_INBOUND_BYTES: usize = 16 * 1024 * 1024;
/// Bytes of frames received and not yet handled, per connection.
pub(crate) const CONN_INBOUND_BYTES: usize = hyphen_proto::MAX_FRAME_LEN;
/// Frames received and not yet handled, per connection. Larger than what an
/// honest peer can have waiting before its `Hello` is handled (amendment 4): its
/// log and its `Hello` (2 frames), or, presenting, its log plus at most
/// `MAX_EARLY_FRAMES` (8) frames parked while the log is verified (9 frames).
pub(crate) const CONN_INBOUND_FRAMES: usize = 64;
/// Frames up to this size take only the per-connection budget: `Hello`, texts,
/// small offers and logs never wait for any other connection (Codex #7).
pub(crate) const SMALL_FRAME_BYTES: usize = 64 * 1024;
/// Frames up to this size draw from the reserve pool, never from the large-frame
/// pool: every membership log and presentation fits (review I1).
pub(crate) const RESERVED_FRAME_BYTES: usize = 1024 * 1024;
const _: () = assert!(crate::membership::MAX_LOG_BYTES <= RESERVED_FRAME_BYTES);
/// How long a connection may wait on its own budget (its earlier frames not
/// handled) before it is closed with `CLOSE_SLOW`; 2 s under `test-util`.
#[cfg(not(feature = "test-util"))]
pub(crate) const INBOUND_STALL: Duration = Duration::from_secs(10);
#[cfg(feature = "test-util")]
pub(crate) const INBOUND_STALL: Duration = Duration::from_secs(2);
/// Body deadline of a frame: this, plus 1 s per `FRAME_BODY_RATE` bytes... Equal
/// to the sender's write timeout (`node::WRITE_TIMEOUT`, asserted there), so the
/// receiver never gives up on a frame before its sender would. A member the
/// receiver knows, whose first frame is a log near 1 MiB, connects on links down to
/// about 1.4 Mbit/s (6 s; with 2 s, about 3 Mbit/s was needed). A machine the
/// receiver does not know yet presents that log under `node::PRESENTATION_TIMEOUT`
/// (5 s for its whole first frame), so it needs about 1.7 Mbit/s.
pub(crate) const FRAME_BODY_BASE: Duration = Duration::from_secs(5);
/// ...(1 MiB/s, a slow LAN link)...
pub(crate) const FRAME_BODY_RATE: usize = 1024 * 1024;
/// ...and never more than this.
pub(crate) const FRAME_BODY_MAX: Duration = Duration::from_secs(30);

/// Longest time from the length prefix to the last body byte of one frame of `len`
/// bytes once its permits are granted: `min(30 s, 5 s + len / (1 MiB/s))`. Past it
/// the connection is closed with `CLOSE_SLOW` and the permits are released. Also
/// the bound on sending a saturated log of `len` bytes.
pub(crate) fn frame_body_deadline(len: usize) -> Duration {
    let transfer = Duration::from_secs_f64(len as f64 / FRAME_BODY_RATE as f64);
    (FRAME_BODY_BASE + transfer).min(FRAME_BODY_MAX)
}

/// `bound` as used at run time: under `test-util` it is multiplied by
/// `HYPHEN_TEST_TIME_SCALE` (every wall-clock bound of the tests is; a larger
/// scale only lengthens the deadlines), else as is.
pub(crate) fn scaled(bound: Duration) -> Duration {
    #[cfg(feature = "test-util")]
    {
        let scale = std::env::var("HYPHEN_TEST_TIME_SCALE")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1)
            .max(1);
        bound * scale
    }
    #[cfg(not(feature = "test-util"))]
    bound
}

/// Most incoming handshakes in progress at once.
pub(crate) const MAX_HANDSHAKES: usize = 32;
/// Most incoming handshakes in progress at once from one address (an IPv4 address
/// or an IPv6 /64), counted only once the address is validated (transport.rs).
pub(crate) const MAX_HANDSHAKES_PER_IP: usize = 8;
/// Bound on one incoming handshake.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// One membership merge (member log or presentation) runs at a time on the blocking
/// pool: no two merges ever race on the same version, and a merge evaluates at most
/// `2 × MAX_STORED_ENTRIES` entries.
pub(crate) const MAX_MERGE_JOBS: usize = 1;
/// Presentations alive in the queue (waiting or running).
pub(crate) const MAX_QUEUED_PRESENTATIONS: usize = 8;
/// Bytes of the presentations alive in the queue (each is at most 1 MiB).
pub(crate) const MAX_QUEUED_PRESENTATION_BYTES: usize = 8 * 1024 * 1024;
/// Bytes of the member logs in the queue (waiting or running), all peers.
pub(crate) const MAX_QUEUED_LOG_BYTES: usize = 16 * 1024 * 1024;
/// Connections being sent the saturated log at once (each bounded by the body
/// deadline of that log); beyond, a new connection is closed with
/// `CLOSE_SATURATED` at once, without the log (the peer retries later).
pub(crate) const MAX_SATURATED_SENDS: usize = 4;

// --- Frames ---

/// The node's pools of inbound frames (shared by every connection) and the
/// large-frame slots of the peer identities.
pub(crate) struct InboundBudget {
    large: Arc<Semaphore>,
    reserve: Arc<Semaphore>,
    /// One large frame in flight per key: a peer identity, or `None` for every
    /// connection not admitted yet. An entry lives while someone holds or waits.
    slots: Mutex<HashMap<Option<DeviceId>, Arc<Semaphore>>>,
    /// Test hook: replaces [`frame_body_deadline`].
    #[cfg(feature = "test-util")]
    deadline: Mutex<Option<Duration>>,
}

/// One connection's inbound budget.
pub(crate) struct ConnBudget {
    bytes: Arc<Semaphore>,
    bytes_cap: usize,
    frames: Arc<Semaphore>,
    pools: Arc<InboundBudget>,
    /// The peer, and whether it is admitted now (its large-frame slot is its own
    /// only once admitted).
    peer: Option<(DeviceId, Arc<AtomicBool>)>,
}

/// The large-frame slot of one key, held (or waited for); released when dropped,
/// and the slot entry removed once nobody holds or waits for it.
struct LargeSlot {
    pools: Arc<InboundBudget>,
    key: Option<DeviceId>,
    sem: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for LargeSlot {
    fn drop(&mut self) {
        drop(self.permit.take());
        let mut slots = lock(&self.pools.slots);
        // The map's reference and ours: nobody else holds or waits.
        if Arc::strong_count(&self.sem) == 2 {
            slots.remove(&self.key);
        }
    }
}

/// The budget held by one received frame; released when dropped.
pub(crate) struct FramePermit {
    _bytes: OwnedSemaphorePermit,
    _frame: OwnedSemaphorePermit,
    _pool: Option<OwnedSemaphorePermit>,
    _slot: Option<LargeSlot>,
}

impl std::fmt::Debug for FramePermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FramePermit")
    }
}

/// The outcome of [`ConnBudget::acquire`].
pub(crate) enum Wait {
    Granted(FramePermit),
    /// The connection's own budget was not freed within the stall time.
    Stalled,
    /// Larger than the connection's whole byte budget.
    TooLarge,
}

fn permits(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl InboundBudget {
    pub(crate) fn new(large: usize, reserve: usize) -> Arc<Self> {
        Arc::new(Self {
            large: Arc::new(Semaphore::new(large)),
            reserve: Arc::new(Semaphore::new(reserve)),
            slots: Mutex::new(HashMap::new()),
            #[cfg(feature = "test-util")]
            deadline: Mutex::new(None),
        })
    }

    /// A connection budget whose large frames share the "not admitted" slot.
    pub(crate) fn conn(self: &Arc<Self>, bytes: usize, frames: usize) -> ConnBudget {
        ConnBudget {
            bytes: Arc::new(Semaphore::new(bytes)),
            bytes_cap: bytes,
            frames: Arc::new(Semaphore::new(frames)),
            pools: Arc::clone(self),
            peer: None,
        }
    }

    /// A connection budget of `peer`: its large frames use `peer`'s slot once
    /// `admitted` is set, the shared "not admitted" slot before.
    pub(crate) fn conn_of(
        self: &Arc<Self>,
        bytes: usize,
        frames: usize,
        peer: DeviceId,
        admitted: Arc<AtomicBool>,
    ) -> ConnBudget {
        ConnBudget {
            peer: Some((peer, admitted)),
            ..self.conn(bytes, frames)
        }
    }

    /// Bytes of the large-frame pool free now (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn available(&self) -> usize {
        self.large.available_permits()
    }

    /// Bytes of the reserve pool free now (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn reserve_available(&self) -> usize {
        self.reserve.available_permits()
    }

    /// Slot entries alive (tests: none once nobody holds or waits).
    #[cfg(test)]
    fn slot_entries(&self) -> usize {
        lock(&self.slots).len()
    }

    /// Test hook: every body deadline is `deadline` (`None`: the formula).
    #[cfg(feature = "test-util")]
    pub(crate) fn set_body_deadline(&self, deadline: Option<Duration>) {
        *lock(&self.deadline) = deadline;
    }

    fn slot(self: &Arc<Self>, key: Option<DeviceId>) -> LargeSlot {
        let sem = Arc::clone(
            lock(&self.slots)
                .entry(key)
                .or_insert_with(|| Arc::new(Semaphore::new(1))),
        );
        LargeSlot {
            pools: Arc::clone(self),
            key,
            sem,
            permit: None,
        }
    }
}

impl ConnBudget {
    /// The body deadline of a frame of `len` bytes (scaled in tests).
    pub(crate) fn body_deadline(&self, len: usize) -> Duration {
        #[cfg(feature = "test-util")]
        if let Some(d) = *lock(&self.pools.deadline) {
            return scaled(d);
        }
        scaled(frame_body_deadline(len))
    }

    /// Takes the budget of a frame of `len` bytes: the connection's own budget first
    /// (waiting at most `stall`), then the node's pool for its size (see the module
    /// header; waiting as long as it takes: backpressure, never a close).
    pub(crate) async fn acquire(&self, len: usize, stall: Duration) -> Wait {
        if len > self.bytes_cap {
            return Wait::TooLarge;
        }
        let own = async {
            let frame = Arc::clone(&self.frames).acquire_owned().await.ok()?;
            let bytes = Arc::clone(&self.bytes)
                .acquire_many_owned(permits(len))
                .await
                .ok()?;
            Some((frame, bytes))
        };
        let Ok(Some((frame, bytes))) = tokio::time::timeout(stall, own).await else {
            return Wait::Stalled;
        };
        let (pool, slot) = if len <= SMALL_FRAME_BYTES {
            (None, None)
        } else if len <= RESERVED_FRAME_BYTES {
            let Ok(p) = Arc::clone(&self.pools.reserve)
                .acquire_many_owned(permits(len))
                .await
            else {
                return Wait::Stalled; // never closed
            };
            (Some(p), None)
        } else {
            // The identity's slot first, holding nothing of the node's pools.
            let key = self
                .peer
                .as_ref()
                .filter(|(_, admitted)| admitted.load(Ordering::SeqCst))
                .map(|(peer, _)| *peer);
            let mut slot = self.pools.slot(key);
            let Ok(p) = Arc::clone(&slot.sem).acquire_owned().await else {
                return Wait::Stalled; // never closed
            };
            slot.permit = Some(p);
            let Ok(p) = Arc::clone(&self.pools.large)
                .acquire_many_owned(permits(len))
                .await
            else {
                return Wait::Stalled; // never closed
            };
            (Some(p), Some(slot))
        };
        Wait::Granted(FramePermit {
            _bytes: bytes,
            _frame: frame,
            _pool: pool,
            _slot: slot,
        })
    }
}

// --- Per-address quotas (handshakes, presenting connections) ---

/// Bounded counts in total and per IP address. Used for incoming handshakes
/// (`MAX_HANDSHAKES`, `MAX_HANDSHAKES_PER_IP`) and for the presenting connections
/// of one address (`MAX_PRESENTING_PER_ADDR`, node.rs).
pub(crate) struct HandshakeQuota {
    total: usize,
    per_ip: Mutex<usize>,
    counts: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

/// One unit of a [`HandshakeQuota`]; released when dropped.
pub(crate) struct HandshakeGuard {
    quota: Arc<HandshakeQuota>,
    ip: IpAddr,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The unit an address counts in: an IPv4 address (IPv4-mapped IPv6 addresses
/// count as their IPv4 address), or an IPv6 /64 (a host picks any address of its
/// /64 freely, SLAAC privacy addresses included).
fn canonical(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(octets.into())
        }
        v4 => v4,
    }
}

impl HandshakeQuota {
    pub(crate) fn new(total: usize, per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_ip: Mutex::new(per_ip),
            counts: Mutex::new((0, HashMap::new())),
        })
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<HandshakeGuard> {
        let ip = canonical(ip);
        let per_ip = *lock(&self.per_ip);
        let mut counts = lock(&self.counts);
        let (total, by_ip) = &mut *counts;
        let here = by_ip.get(&ip).copied().unwrap_or(0);
        if *total >= self.total || here >= per_ip {
            return None;
        }
        *total += 1;
        by_ip.insert(ip, here + 1);
        Some(HandshakeGuard {
            quota: Arc::clone(self),
            ip,
        })
    }

    /// Units held now from `ip` (tests).
    #[cfg(test)]
    pub(crate) fn held(&self, ip: IpAddr) -> usize {
        lock(&self.counts)
            .1
            .get(&canonical(ip))
            .copied()
            .unwrap_or(0)
    }

    /// Test hook: replaces the per-address bound.
    #[cfg(feature = "test-util")]
    pub(crate) fn set_per_ip(&self, per_ip: usize) {
        *lock(&self.per_ip) = per_ip;
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        let mut counts = lock(&self.quota.counts);
        let (total, by_ip) = &mut *counts;
        *total = total.saturating_sub(1);
        if let Some(n) = by_ip.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                by_ip.remove(&self.ip);
            }
        }
    }
}

// --- Merge queue ---

/// The queue refused a job: its bound would be exceeded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Busy;

/// Size of a queued log, for the queue's byte bound.
pub(crate) trait Weighed {
    fn weight(&self) -> usize;
}

impl Weighed for Vec<SignedEntry> {
    fn weight(&self) -> usize {
        self.iter().map(prost::Message::encoded_len).sum()
    }
}

/// A job to run now (`MAX_MERGE_JOBS` at a time).
pub(crate) enum MergeJob<L, P> {
    Log { peer: DeviceId, seq: u64, log: L },
    Presentation { gen: u64, item: P },
}

/// Counts and bytes of the presentations alive (waiting or running).
#[derive(Default)]
struct PresentationLoad {
    count: usize,
    bytes: usize,
}

/// Holds a presentation's place in the queue's bounds; released when dropped.
struct PresentationHeld {
    load: Arc<Mutex<PresentationLoad>>,
    bytes: usize,
}

impl Drop for PresentationHeld {
    fn drop(&mut self) {
        let mut load = lock(&self.load);
        load.count = load.count.saturating_sub(1);
        load.bytes = load.bytes.saturating_sub(self.bytes);
    }
}

/// A presented log waiting for (or in) its merge. It owns the presenting
/// connection's slot (`MAX_PRESENTING_PER_ADDR`) and its bytes in the queue's
/// bounds: both are released only when the item is destroyed (merged, dropped by
/// `forget`, or by `clear`), never when the connection alone closes.
pub(crate) struct PresentationItem {
    pub(crate) entries: Vec<SignedEntry>,
    /// Merges already redone because the log changed meanwhile.
    pub(crate) reruns: u8,
    bytes: usize,
    _slot: Option<HandshakeGuard>,
    held: Option<PresentationHeld>,
}

impl PresentationItem {
    pub(crate) fn new(entries: Vec<SignedEntry>, slot: Option<HandshakeGuard>) -> Self {
        let bytes = entries.weight();
        Self {
            entries,
            reruns: 0,
            bytes,
            _slot: slot,
            held: None,
        }
    }
}

struct PendingLog<L> {
    seq: u64,
    log: L,
    bytes: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Log,
    Presentation,
}

/// The merge jobs waiting to run, one running at a time (see the module header).
pub(crate) struct MergeQueue<L> {
    logs: HashMap<DeviceId, PendingLog<L>>,
    /// Peers with a pending log, in the order their first pending log arrived.
    log_order: VecDeque<DeviceId>,
    presentations: VecDeque<(u64, PresentationItem)>,
    /// Bytes of the pending logs plus the running one.
    log_bytes: usize,
    log_cap: usize,
    load: Arc<Mutex<PresentationLoad>>,
    /// The running job (`MAX_MERGE_JOBS` = 1) and, for a log, its bytes.
    running: Option<(Kind, usize)>,
    /// The peer and reception number of the log being merged.
    running_log: Option<(DeviceId, u64)>,
    last: Kind,
    /// Jobs refused as `Busy` so far (tests).
    busy: usize,
}

impl<L: Weighed> Default for MergeQueue<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: Weighed> MergeQueue<L> {
    pub(crate) fn new() -> Self {
        const _: () = assert!(MAX_MERGE_JOBS == 1);
        Self {
            logs: HashMap::new(),
            log_order: VecDeque::new(),
            presentations: VecDeque::new(),
            log_bytes: 0,
            log_cap: MAX_QUEUED_LOG_BYTES,
            load: Arc::default(),
            running: None,
            running_log: None,
            last: Kind::Presentation,
            busy: 0,
        }
    }

    /// A member's log received with reception number `seq`. Kept only if no newer
    /// log of `peer` is pending (a re-queued older log never replaces a newer one:
    /// Codex N7). `Some(job)`: nothing was running, start it now.
    /// `Err(Busy)` when the log-bytes bound would be exceeded: the connection is
    /// closed with `CLOSE_BUSY` (the peer resends its whole log when it reconnects).
    pub(crate) fn push_log(
        &mut self,
        peer: DeviceId,
        seq: u64,
        log: L,
    ) -> Result<Option<MergeJob<L, PresentationItem>>, Busy> {
        let bytes = log.weight();
        // Not older than (or the same as) the log of that peer being merged now.
        if self.running_log.is_some_and(|(p, s)| p == peer && s >= seq) {
            return Ok(None);
        }
        if let Some(pending) = self.logs.get_mut(&peer) {
            if pending.seq >= seq {
                return Ok(None);
            }
            let total = self.log_bytes - pending.bytes + bytes;
            if total > self.log_cap {
                self.busy += 1;
                return Err(Busy);
            }
            self.log_bytes = total;
            *pending = PendingLog { seq, log, bytes };
            return Ok(None);
        }
        if self.log_bytes + bytes > self.log_cap {
            self.busy += 1;
            return Err(Busy);
        }
        self.log_bytes += bytes;
        if self.running.is_none() {
            self.running = Some((Kind::Log, bytes));
            self.running_log = Some((peer, seq));
            self.last = Kind::Log;
            return Ok(Some(MergeJob::Log { peer, seq, log }));
        }
        self.logs.insert(peer, PendingLog { seq, log, bytes });
        self.log_order.push_back(peer);
        Ok(None)
    }

    /// A presented log of connection `gen`. `Err(Busy)` beyond
    /// `MAX_QUEUED_PRESENTATIONS` or `MAX_QUEUED_PRESENTATION_BYTES` (the item is
    /// dropped, its slot with it): the presenter is closed with `CLOSE_BUSY` at
    /// once. An item pushed back for a re-run keeps its place in the bounds.
    pub(crate) fn push_presentation(
        &mut self,
        gen: u64,
        mut item: PresentationItem,
    ) -> Result<Option<MergeJob<L, PresentationItem>>, Busy> {
        if item.held.is_none() {
            let mut load = lock(&self.load);
            if load.count >= MAX_QUEUED_PRESENTATIONS
                || load.bytes + item.bytes > MAX_QUEUED_PRESENTATION_BYTES
            {
                drop(load);
                self.busy += 1;
                return Err(Busy);
            }
            load.count += 1;
            load.bytes += item.bytes;
            drop(load);
            item.held = Some(PresentationHeld {
                load: Arc::clone(&self.load),
                bytes: item.bytes,
            });
        }
        if self.running.is_none() {
            self.running = Some((Kind::Presentation, 0));
            self.last = Kind::Presentation;
            return Ok(Some(MergeJob::Presentation { gen, item }));
        }
        self.presentations.push_back((gen, item));
        Ok(None)
    }

    /// Drops the pending presentation of connection `gen` (called when it closes).
    pub(crate) fn forget(&mut self, gen: u64) {
        self.presentations.retain(|(g, _)| *g != gen);
    }

    /// The running job ended (its result was received): its log bytes are released
    /// and the next job to start is returned (and marked running).
    pub(crate) fn done(&mut self) -> Option<MergeJob<L, PresentationItem>> {
        if let Some((Kind::Log, bytes)) = self.running.take() {
            self.log_bytes = self.log_bytes.saturating_sub(bytes);
        }
        self.running_log = None;
        let log_waits = !self.log_order.is_empty();
        let presentation_waits = !self.presentations.is_empty();
        let kind = match (log_waits, presentation_waits) {
            (false, false) => return None,
            (true, false) => Kind::Log,
            (false, true) => Kind::Presentation,
            // Both wait: the other kind than the last one started.
            (true, true) if self.last == Kind::Log => Kind::Presentation,
            (true, true) => Kind::Log,
        };
        self.last = kind;
        match kind {
            Kind::Log => {
                let peer = self.log_order.pop_front()?;
                let pending = self.logs.remove(&peer)?;
                self.running = Some((Kind::Log, pending.bytes));
                self.running_log = Some((peer, pending.seq));
                Some(MergeJob::Log {
                    peer,
                    seq: pending.seq,
                    log: pending.log,
                })
            }
            Kind::Presentation => {
                let (gen, item) = self.presentations.pop_front()?;
                self.running = Some((Kind::Presentation, 0));
                Some(MergeJob::Presentation { gen, item })
            }
        }
    }

    /// Drops every pending job (leave, identity reset, new group). The running one
    /// finishes and its result is judged stale by its generation.
    pub(crate) fn clear(&mut self) {
        self.logs.clear();
        self.log_order.clear();
        self.presentations.clear();
        self.log_bytes = match self.running {
            Some((Kind::Log, bytes)) => bytes,
            _ => 0,
        };
    }

    /// Pending presentations (the running one excluded): count and bytes.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn queued_presentations(&self) -> (usize, usize) {
        (
            self.presentations.len(),
            self.presentations.iter().map(|(_, i)| i.bytes).sum(),
        )
    }

    /// Presentations alive (pending and running): count and bytes.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn live_presentations(&self) -> (usize, usize) {
        let load = lock(&self.load);
        (load.count, load.bytes)
    }

    /// Pending member logs (the running one excluded): `(peer, seq)` in queue
    /// order, and the bytes counted against the bound (the running log included).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn queued_logs(&self) -> (Vec<(DeviceId, u64)>, usize) {
        (
            self.log_order
                .iter()
                .filter_map(|p| self.logs.get(p).map(|l| (*p, l.seq)))
                .collect(),
            self.log_bytes,
        )
    }

    /// The pending log of `peer`, if any (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn pending_log(&self, peer: &DeviceId) -> Option<&L> {
        self.logs.get(peer).map(|p| &p.log)
    }

    /// A job is running (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Jobs refused `Busy` so far (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn busy_count(&self) -> usize {
        self.busy
    }

    /// Test hook: replaces `MAX_QUEUED_LOG_BYTES`.
    #[cfg(feature = "test-util")]
    pub(crate) fn set_log_cap(&mut self, cap: usize) {
        self.log_cap = cap;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STALL: Duration = Duration::from_millis(300);

    fn granted(w: Wait) -> FramePermit {
        match w {
            Wait::Granted(p) => p,
            Wait::Stalled => panic!("stalled"),
            Wait::TooLarge => panic!("too large"),
        }
    }

    fn pools() -> Arc<InboundBudget> {
        InboundBudget::new(LARGE_INBOUND_BYTES, RESERVE_INBOUND_BYTES)
    }

    /// A connection of `peer`, admitted (its large frames use its own slot).
    fn admitted(pools: &Arc<InboundBudget>, peer: u8) -> ConnBudget {
        pools.conn_of(
            CONN_INBOUND_BYTES,
            64,
            DeviceId([peer; 32]),
            Arc::new(AtomicBool::new(true)),
        )
    }

    /// `fut` is still pending after `d`.
    async fn waits<F: std::future::Future + Unpin>(fut: &mut F, d: Duration) -> bool {
        tokio::time::timeout(d, fut).await.is_err()
    }

    #[tokio::test]
    async fn connection_bytes_block_until_released() {
        let global = pools();
        let conn = global.conn(16, 64);
        let first = granted(conn.acquire(10, STALL).await);
        assert!(matches!(conn.acquire(10, STALL).await, Wait::Stalled));
        // Released while the second one waits: granted.
        let waiting = conn.acquire(10, Duration::from_secs(5));
        let release = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(first);
        };
        let (second, ()) = tokio::join!(waiting, release);
        granted(second);
        assert!(matches!(conn.acquire(17, STALL).await, Wait::TooLarge));
    }

    #[tokio::test]
    async fn frames_are_counted_per_connection() {
        let global = pools();
        let a = global.conn(1024, 2);
        let b = global.conn(1024, 2);
        let a1 = granted(a.acquire(1, STALL).await);
        let _a2 = granted(a.acquire(1, STALL).await);
        assert!(matches!(a.acquire(1, STALL).await, Wait::Stalled));
        // Another connection is not affected.
        let _b1 = granted(b.acquire(1, STALL).await);
        drop(a1);
        granted(a.acquire(1, STALL).await);
    }

    #[tokio::test]
    async fn global_bytes_are_shared_between_connections() {
        let big = RESERVED_FRAME_BYTES + 1;
        let global = InboundBudget::new(big, RESERVE_INBOUND_BYTES);
        let a = admitted(&global, 1);
        let b = admitted(&global, 2);
        let held = granted(a.acquire(big, STALL).await);
        assert_eq!(global.available(), 0);
        // B's large frame waits (no stall: the large pool is backpressure)...
        let mut waiting = Box::pin(b.acquire(big, STALL));
        assert!(
            waits(&mut waiting, STALL * 3).await,
            "B's large frame did not wait for the large pool"
        );
        // ...and proceeds when A releases.
        drop(held);
        let permit = granted(
            tokio::time::timeout(Duration::from_secs(5), waiting)
                .await
                .expect("never granted"),
        );
        drop(permit);
        assert_eq!(global.available(), big);
        assert_eq!(global.slot_entries(), 0);
    }

    #[tokio::test]
    async fn small_frames_bypass_the_global_budget() {
        // The large pool fully held: small and reserved frames never wait for it.
        let global = InboundBudget::new(RESERVED_FRAME_BYTES + 1, RESERVE_INBOUND_BYTES);
        let a = admitted(&global, 1);
        let b = admitted(&global, 2);
        let _held = granted(a.acquire(RESERVED_FRAME_BYTES + 1, STALL).await);
        assert_eq!(global.available(), 0);
        for len in [
            SMALL_FRAME_BYTES,
            SMALL_FRAME_BYTES + 1,
            RESERVED_FRAME_BYTES,
        ] {
            let frame = tokio::time::timeout(Duration::from_millis(100), b.acquire(len, STALL))
                .await
                .expect("a small or reserved frame waited for the large pool");
            granted(frame);
        }
        // A small frame does not wait for a full reserve pool either.
        let tiny = InboundBudget::new(LARGE_INBOUND_BYTES, SMALL_FRAME_BYTES + 1);
        let c = admitted(&tiny, 3);
        let d = admitted(&tiny, 4);
        let _r = granted(c.acquire(SMALL_FRAME_BYTES + 1, STALL).await);
        assert_eq!(tiny.reserve_available(), 0);
        let small = tokio::time::timeout(
            Duration::from_millis(100),
            d.acquire(SMALL_FRAME_BYTES, STALL),
        )
        .await
        .expect("a small frame waited for the reserve pool");
        granted(small);
    }

    /// Review I1 (b): one large frame in flight per identity, across all its
    /// connections; the wait for the slot holds nothing of the pools; connections
    /// not admitted yet share one slot.
    #[tokio::test]
    async fn one_large_frame_per_identity() {
        let big = RESERVED_FRAME_BYTES + 1;
        let global = pools();
        let (m1, m2) = (admitted(&global, 1), admitted(&global, 1));
        let other = admitted(&global, 2);
        let first = granted(m1.acquire(big, STALL).await);
        assert_eq!(global.available(), LARGE_INBOUND_BYTES - big);
        // The same identity's second connection waits for the slot, holding no pool.
        let mut second = Box::pin(m2.acquire(big, STALL));
        assert!(
            waits(&mut second, STALL * 3).await,
            "a second large frame in flight"
        );
        assert_eq!(global.available(), LARGE_INBOUND_BYTES - big);
        // Another identity is not held up.
        let third = tokio::time::timeout(Duration::from_millis(100), other.acquire(big, STALL))
            .await
            .expect("another identity waited");
        drop(granted(third));
        // Small frames of the same identity are not either.
        drop(granted(m2.acquire(SMALL_FRAME_BYTES, STALL).await));
        drop(first);
        drop(granted(
            tokio::time::timeout(Duration::from_secs(5), second)
                .await
                .expect("never granted"),
        ));
        assert_eq!(global.available(), LARGE_INBOUND_BYTES);
        assert_eq!(global.slot_entries(), 0, "a slot entry outlived its users");
        // Not admitted: every such connection shares one slot.
        let flag = Arc::new(AtomicBool::new(false));
        let u1 = global.conn_of(CONN_INBOUND_BYTES, 64, DeviceId([5; 32]), Arc::clone(&flag));
        let u2 = global.conn(CONN_INBOUND_BYTES, 64);
        let held = granted(u1.acquire(big, STALL).await);
        let mut shared = Box::pin(u2.acquire(big, STALL));
        assert!(
            waits(&mut shared, STALL * 3).await,
            "unadmitted connections each had a slot"
        );
        drop(held);
        drop(granted(
            tokio::time::timeout(Duration::from_secs(5), shared)
                .await
                .expect("never granted"),
        ));
        // A cancelled wait leaves no slot entry behind.
        let held = granted(m1.acquire(big, STALL).await);
        let mut cancelled = Box::pin(m2.acquire(big, STALL));
        assert!(waits(&mut cancelled, STALL).await);
        drop(cancelled);
        drop(held);
        assert_eq!(global.slot_entries(), 0);
    }

    /// Review I1 (c). The base is the sender's write timeout (`WRITE_TIMEOUT`,
    /// 5 s): a frame its sender still writes is never cut short here.
    #[test]
    fn body_deadline_grows_with_length_up_to_30_s() {
        assert_eq!(frame_body_deadline(0), Duration::from_secs(5));
        assert_eq!(frame_body_deadline(1024 * 1024), Duration::from_secs(6));
        assert_eq!(
            frame_body_deadline(16 * 1024 * 1024),
            Duration::from_secs(21)
        );
        assert_eq!(frame_body_deadline(usize::MAX / 2), Duration::from_secs(30));
    }

    #[test]
    fn handshake_quota_bounds_per_ip_and_total() {
        let q = HandshakeQuota::new(3, 2);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let a1 = q.try_acquire(a).unwrap();
        let _a2 = q.try_acquire(a).unwrap();
        assert!(q.try_acquire(a).is_none(), "per-address bound");
        assert!(
            q.try_acquire(mapped).is_none(),
            "a mapped address is the same one"
        );
        let _b1 = q.try_acquire(b).unwrap();
        assert!(q.try_acquire(b).is_none(), "total bound");
        drop(a1);
        assert_eq!(q.held(a), 1);
        let _b2 = q.try_acquire(b).unwrap();
        assert!(q.try_acquire(a).is_none());
        // IPv6 sources count per /64.
        let q = HandshakeQuota::new(10, 2);
        let x1: IpAddr = "fd00:1:2:3::1".parse().unwrap();
        let x2: IpAddr = "fd00:1:2:3:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let other: IpAddr = "fd00:1:2:4::1".parse().unwrap();
        let _x1 = q.try_acquire(x1).unwrap();
        let _x2 = q.try_acquire(x2).unwrap();
        assert!(q.try_acquire(x1).is_none(), "same /64");
        assert!(q.try_acquire(other).is_some(), "another /64");
    }

    impl Weighed for Vec<u8> {
        fn weight(&self) -> usize {
            self.len()
        }
    }

    fn peer(n: u8) -> DeviceId {
        DeviceId([n; 32])
    }

    fn log_of(job: Option<MergeJob<Vec<u8>, PresentationItem>>) -> (DeviceId, u64) {
        match job {
            Some(MergeJob::Log { peer, seq, .. }) => (peer, seq),
            _ => panic!("not a log job"),
        }
    }

    #[test]
    fn merge_queue_runs_one_job_and_keeps_the_newest_log_per_peer() {
        let mut q: MergeQueue<Vec<u8>> = MergeQueue::new();
        let (p1, p2) = (peer(1), peer(2));
        // p1 seq 1 starts at once; p2 seq 2 and p1 seq 3 wait.
        assert_eq!(log_of(q.push_log(p1, 1, vec![1]).unwrap()), (p1, 1));
        assert!(q.push_log(p2, 2, vec![2]).unwrap().is_none());
        assert!(q.push_log(p1, 3, vec![3, 3]).unwrap().is_none());
        // p1 seq 1 pushed back (stale): the pending p1 stays seq 3.
        assert!(q.push_log(p1, 1, vec![1]).unwrap().is_none());
        assert_eq!(q.pending_log(&p1), Some(&vec![3, 3]));
        assert_eq!(q.queued_logs().0, vec![(p2, 2), (p1, 3)]);
        // A presentation pushed meanwhile.
        assert!(q
            .push_presentation(7, PresentationItem::new(Vec::new(), None))
            .unwrap()
            .is_none());
        assert_eq!(q.queued_presentations().0, 1);
        // `done()` alternates: the last one started was a log -> the presentation.
        assert!(matches!(
            q.done(),
            Some(MergeJob::Presentation { gen: 7, .. })
        ));
        assert_eq!(log_of(q.done()), (p2, 2));
        assert_eq!(log_of(q.done()), (p1, 3));
        // p1 seq 3 runs: an older p1 log pushed back is not queued after it.
        assert!(q.push_log(p1, 1, vec![1]).unwrap().is_none());
        assert_eq!(q.queued_logs().0, Vec::new());
        assert!(q.done().is_none());
        // Idle: the next push starts at once.
        assert_eq!(log_of(q.push_log(p2, 4, vec![4]).unwrap()), (p2, 4));
        // `clear()` empties everything pending; the running job stays running.
        assert!(q.push_log(p1, 5, vec![5]).unwrap().is_none());
        assert!(q
            .push_presentation(8, PresentationItem::new(Vec::new(), None))
            .unwrap()
            .is_none());
        q.clear();
        assert_eq!(q.queued_logs(), (Vec::new(), 1));
        assert_eq!(q.queued_presentations(), (0, 0));
        assert_eq!(q.live_presentations(), (0, 0));
        assert!(q.done().is_none());
        assert_eq!(q.queued_logs(), (Vec::new(), 0));
    }

    #[test]
    fn merge_queue_bounds_logs_and_presentations_counting_the_running_job() {
        let mut q: MergeQueue<Vec<u8>> = MergeQueue::new();
        // Logs: the running log's bytes count.
        let half = MAX_QUEUED_LOG_BYTES / 2;
        assert!(q.push_log(peer(1), 1, vec![0; half]).unwrap().is_some());
        assert!(q.push_log(peer(2), 2, vec![0; half]).unwrap().is_none());
        assert!(matches!(q.push_log(peer(3), 3, vec![0; 1]), Err(Busy)));
        // A replacement counts only its difference.
        assert!(q.push_log(peer(2), 4, vec![0; half - 1]).unwrap().is_none());
        assert!(q.push_log(peer(3), 5, vec![0; 1]).unwrap().is_none());
        assert_eq!(q.busy_count(), 1);
        // Presentations: count bound, the running one included.
        let mut p: MergeQueue<Vec<u8>> = MergeQueue::new();
        let mut alive = Vec::new();
        for gen in 0..MAX_QUEUED_PRESENTATIONS as u64 {
            alive.push(p.push_presentation(gen, PresentationItem::new(Vec::new(), None)));
        }
        assert_eq!(p.live_presentations().0, MAX_QUEUED_PRESENTATIONS);
        assert!(p
            .push_presentation(99, PresentationItem::new(Vec::new(), None))
            .is_err());
        // A forgotten presentation frees its place and its slot.
        let slots = HandshakeQuota::new(usize::MAX, 1);
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        p.forget(3);
        let slot = slots.try_acquire(ip).unwrap();
        assert!(p
            .push_presentation(10, PresentationItem::new(Vec::new(), Some(slot)))
            .unwrap()
            .is_none());
        assert_eq!(slots.held(ip), 1);
        p.forget(10);
        assert_eq!(slots.held(ip), 0, "the slot outlived its item");
        // The running item, once its result is dropped, frees its place too.
        let Some(Ok(Some(MergeJob::Presentation { item, .. }))) = alive.into_iter().next() else {
            panic!("the first presentation did not start");
        };
        let before = p.live_presentations().0;
        drop(item);
        assert_eq!(p.live_presentations().0, before - 1);
    }
}
