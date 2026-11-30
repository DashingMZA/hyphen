//! Inbound budgets of the node: bytes and frames received but not yet handled,
//! incoming handshakes, presenting connections per address, and the queue of
//! membership merges run off the central task.
//!
//! Frames. Each connection's reader reads a frame's length prefix, applies its
//! frame limit, then takes a [`FramePermit`] for that frame from its connection's
//! [`ConnBudget`] (`CONN_INBOUND_BYTES` bytes and `CONN_INBOUND_FRAMES` frames
//! not yet handled by the central task) and, only for frames larger than
//! `SMALL_FRAME_BYTES`, from the node's [`InboundBudget`] (`GLOBAL_INBOUND_BYTES`,
//! shared by every connection). The permit travels with the frame to the central
//! task and is released (dropped) once the frame was handled (or parked frames
//! dropped). Waiting on the connection's own budget is bounded (`INBOUND_STALL`:
//! the peer sends faster than its earlier frames are handled, it is closed with
//! `CLOSE_SLOW`); waiting on the global budget is backpressure (no close), bounded
//! in practice because every holder reads its body under `FRAME_BODY_DEADLINE`
//! and the central task never blocks. Small frames (`Hello`, texts, small offers
//! and logs) never wait on the global budget, so large frames, honest or not,
//! cannot starve them (Codex #7).
//!
//! Every permit, slot and queued byte is held by a guard released on drop, so it
//! is released on every path: handled, refused, timed out, cancelled (the reader
//! future is dropped when its connection closes), connection dropped, leave,
//! shutdown (the tasks holding them are aborted).
//!
//! Merges. At most `MAX_MERGE_JOBS` (one) membership merge (a member's log or a
//! presentation) runs at a time, on the blocking pool ([`MergeQueue`]). Member
//! logs wait at most one per peer (the newest by reception number), served in
//! reception order of the peers; presentations wait in order; `done()` alternates
//! between the two kinds when both wait. Both are bounded in count and bytes,
//! counting the running job.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyphen_proto::v1::SignedEntry;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::identity::DeviceId;

/// Bytes of large frames received and not yet handled, all connections together.
pub(crate) const GLOBAL_INBOUND_BYTES: usize = 32 * 1024 * 1024;
/// Bytes of frames received and not yet handled, per connection.
pub(crate) const CONN_INBOUND_BYTES: usize = hyphen_proto::MAX_FRAME_LEN;
/// Frames received and not yet handled, per connection. Larger than what an
/// honest peer can have waiting before its `Hello` is handled (amendment 4): its
/// log and its `Hello` (2 frames), or, presenting, its log plus at most
/// `MAX_EARLY_FRAMES` (8) frames parked while the log is verified (9 frames).
pub(crate) const CONN_INBOUND_FRAMES: usize = 64;
/// Frames up to this size take only the per-connection budget, never the global one:
/// Hello, texts, small offers and logs cannot be starved by large frames (Codex #7).
pub(crate) const SMALL_FRAME_BYTES: usize = 64 * 1024;
/// How long a connection may wait on its own budget (its earlier frames not
/// handled) before it is closed with `CLOSE_SLOW`; 2 s under `test-util`.
#[cfg(not(feature = "test-util"))]
pub(crate) const INBOUND_STALL: Duration = Duration::from_secs(10);
#[cfg(feature = "test-util")]
pub(crate) const INBOUND_STALL: Duration = Duration::from_secs(2);
/// Longest time from the length prefix to the last body byte of one frame once its
/// permits are granted; past it the connection is closed with `CLOSE_SLOW` and the
/// permits are released (dropped). 30 s; 2 s under `test-util`.
#[cfg(not(feature = "test-util"))]
pub(crate) const FRAME_BODY_DEADLINE: Duration = Duration::from_secs(30);
#[cfg(feature = "test-util")]
pub(crate) const FRAME_BODY_DEADLINE: Duration = Duration::from_secs(2);

/// `bound` as used at run time: under `test-util` it is multiplied by
/// `HYPHEN_TEST_TIME_SCALE` (every wall-clock bound of the tests is), else as is.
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
/// Most incoming handshakes in progress at once from one address.
pub(crate) const MAX_HANDSHAKES_PER_IP: usize = 8;
/// Bound on one incoming handshake.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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
/// Connections being sent the saturated log at once (each bounded by
/// `FRAME_BODY_DEADLINE`); beyond, a new connection is closed with
/// `CLOSE_SATURATED` at once, without the log (the peer retries later).
pub(crate) const MAX_SATURATED_SENDS: usize = 4;

// --- Frames ---

/// The node's budget of large inbound frames (shared by every connection).
pub(crate) struct InboundBudget {
    global: Arc<Semaphore>,
}

/// One connection's inbound budget.
pub(crate) struct ConnBudget {
    bytes: Arc<Semaphore>,
    bytes_cap: usize,
    frames: Arc<Semaphore>,
    global: Arc<InboundBudget>,
}

/// The budget held by one received frame; released when dropped.
pub(crate) struct FramePermit {
    _bytes: OwnedSemaphorePermit,
    _frame: OwnedSemaphorePermit,
    _global: Option<OwnedSemaphorePermit>,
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
    pub(crate) fn new(global: usize) -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Semaphore::new(global)),
        })
    }

    pub(crate) fn conn(self: &Arc<Self>, bytes: usize, frames: usize) -> ConnBudget {
        ConnBudget {
            bytes: Arc::new(Semaphore::new(bytes)),
            bytes_cap: bytes,
            frames: Arc::new(Semaphore::new(frames)),
            global: Arc::clone(self),
        }
    }

    /// Bytes of the global budget free now (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn available(&self) -> usize {
        self.global.available_permits()
    }
}

impl ConnBudget {
    /// Takes the budget of a frame of `len` bytes: the connection's own budget first
    /// (waiting at most `stall`), then, only when `len > SMALL_FRAME_BYTES`, the
    /// global one (waiting as long as it takes: backpressure, never a close).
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
        let global = if len > SMALL_FRAME_BYTES {
            match Arc::clone(&self.global.global)
                .acquire_many_owned(permits(len))
                .await
            {
                Ok(p) => Some(p),
                Err(_) => return Wait::Stalled, // never closed
            }
        } else {
            None
        };
        Wait::Granted(FramePermit {
            _bytes: bytes,
            _frame: frame,
            _global: global,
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

/// IPv4-mapped IPv6 addresses count as their IPv4 address.
fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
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

    #[tokio::test]
    async fn connection_bytes_block_until_released() {
        let global = InboundBudget::new(GLOBAL_INBOUND_BYTES);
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
        let global = InboundBudget::new(GLOBAL_INBOUND_BYTES);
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
        let big = SMALL_FRAME_BYTES + 1;
        let global = InboundBudget::new(big);
        let a = global.conn(CONN_INBOUND_BYTES, 64);
        let b = global.conn(CONN_INBOUND_BYTES, 64);
        let held = granted(a.acquire(big, STALL).await);
        assert_eq!(global.available(), 0);
        // B's large frame waits (no stall: the global budget is backpressure)...
        let mut waiting = Box::pin(b.acquire(big, STALL));
        assert!(
            tokio::time::timeout(STALL * 3, waiting.as_mut())
                .await
                .is_err(),
            "B's large frame did not wait for the global budget"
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
    }

    #[tokio::test]
    async fn small_frames_bypass_the_global_budget() {
        let global = InboundBudget::new(SMALL_FRAME_BYTES + 1);
        let a = global.conn(CONN_INBOUND_BYTES, 64);
        let b = global.conn(CONN_INBOUND_BYTES, 64);
        let _held = granted(a.acquire(SMALL_FRAME_BYTES + 1, STALL).await);
        assert_eq!(global.available(), 0);
        let small = tokio::time::timeout(
            Duration::from_millis(100),
            b.acquire(SMALL_FRAME_BYTES, STALL),
        )
        .await
        .expect("a small frame waited for the global budget");
        granted(small);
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
