//! Node runtime: assembles identity, membership, QUIC transport, pairing,
//! discovery, the clipboard and the sync engine.
//!
//! One central task owns all the state (membership log, sync engine, connection
//! table, pairing window, manual peers, dial schedule) and never blocks: every
//! I/O runs in its own task and reports back through a single channel.
//! [`NodeHandle`] sends commands to that task and waits for the replies.
//!
//! Connections: each side writes on one stream it opens itself and reads the
//! one stream the peer opens. Its first frame is its full `MembershipSync`, then
//! its `Hello` (carrying its logical clock). A side that does not know the peer
//! as an active member sends nothing at all until the peer's first frame, a log
//! of at most 1 MiB received within 5 s, is accepted: merged into a copy of our
//! log, it must keep our group, make the peer active and keep every member
//! active today, and the result must be neither saturated nor overfull;
//! otherwise the connection is closed with `CLOSE_NOT_MEMBER` (`CLOSE_BUSY`
//! while a membership state waits to be saved).
//! This lets a member introduced while we were offline reach us. A connection
//! counts as established once the peer's compatible `Hello` arrives. When two
//! connections to the same peer are established, the one dialed by the smaller
//! device id is kept on both sides.
//!
//! Cost on the central task. No log received from a member or a presenter is
//! merged here: member logs and presentations are merged on the blocking pool,
//! one job at a time
//! (`budget::MergeQueue`: one pending log per peer, the newest by reception
//! number, peers served in order; presentations in order; the two kinds
//! alternate; both bounded in count and bytes, the running job included; past a
//! bound the connection is closed with `CLOSE_BUSY` and the peer resends its whole
//! log when it reconnects). A job works on a copy of the merge base (the unsaved
//! state of this group if there is one, else the adopted state) taken with
//! `group_gen` and `membership_version`; its result is adopted only if both still
//! match (and the group is the same): another group's result is dropped (a
//! presentation's presenter closed); a result made stale by a change of the base
//! (a local operation, a trust change, an adopted merge or presentation, a failed
//! save, a failed leave: same group, new `group_gen`) is redone off this task — a member's log queued again with its own
//! reception number (kept only if no newer log of that peer waits or runs: Codex
//! N7), a presentation at most `MAX_PRESENTATION_RERUNS` times (then `CLOSE_SLOW`).
//! Progress: with one job at a time a result is stale only because of a change
//! adopted on this task during its run; the stored set only grows (to saturation,
//! then freezes) and the other changes are user actions, so a log is redone at
//! most once per such change and no livelock is possible. Nothing here awaits a
//! job (it reports through the central channel). One exception, deliberate:
//! `finish_join` builds the log a host sent this machine (`Membership::from_entries`,
//! then the join pin) here, once per join the user started, on a log the pairing
//! frame cap bounds; there is no group yet whose base could change meanwhile, and
//! the log must be saved and adopted before any other frame is handled. Saving `group.pb` (log and
//! trust, at most about 620 KB, flushed, renamed with a bounded retry) stays here,
//! deliberately: it happens only when the membership state changed, and doing it
//! in order on this task means a stale save can never land after a newer one, and
//! user commands (pairing, revoke, approvals) can report a failed save.
//!
//! Inbound budgets (`budget.rs`): every frame a connection reads takes a permit
//! (bytes and a frame of its connection's budget; frames over 64 KiB also bytes of
//! a node pool: the reserve pool up to 1 MiB, every log and presentation included,
//! the large-frame pool beyond, at most one large frame per peer identity) once its
//! length is known, and its body must then arrive within its deadline (5 s plus
//! 1 s per MiB, at most 30 s), else the connection is closed with `CLOSE_SLOW`
//! and the permit dropped. The permit travels with the frame and is released once
//! the frame is handled (frames parked while a presentation is verified keep it).
//! A connection whose own budget stays full for `INBOUND_STALL` (its earlier
//! frames not handled) is closed with `CLOSE_SLOW`. The wait for the next length
//! prefix stays unbounded once `Hello` was seen: idle members are normal.
//! Incoming connections of unknown peers are bounded per address
//! (`MAX_PRESENTING_PER_ADDR`, the slot held by the connection, then by its
//! presentation's work item until it is destroyed) and in all (`MAX_PRESENTING`):
//! unknown machines from two addresses can keep the four presentation slots full,
//! so a member introduced while we were offline may have to retry its presentation
//! (members we know never take these slots). Handshakes are bounded by the
//! transport, and sends of a saturated log by `MAX_SATURATED_SENDS` (each within
//! the body deadline of that log).
//!
//! ## Group membership: saved before observable (Codex review 4, B)
//!
//! `State::membership` is always a state saved in `group.pb`. Every change of
//! the membership state is computed on a candidate (a clone), saved, and only
//! then adopted (`State::adopt`): a member's log (`on_membership` → `commit`), a
//! presentation (`on_presented`), a local `add` (host pairing, which approves the
//! joiner's TLS identity), `revoke`, `approve` (`approve_signer`, or switching
//! sharing on), `set_strict` (settings, a repaired `config.toml`, the start), a
//! join (`finish_join`: received log admitting this machine and its TLS host,
//! join pin, host approved, strict flag, then saved), and the group's creation.
//! Nothing derived from a candidate happens before its save: no event, no
//! connection closed or accepted, no offer gated or allowed by it, no log sent
//! (every `MembershipSync` carries the adopted, saved state), no `PairResult`,
//! no join reported. A crash at any point leaves on disk a state at least as large
//! as anything a peer or the user observed. A member's log merged off this task
//! is handed to `commit` (see "Cost on the central task").
//!
//! When a save fails (disk full, ACL) before `group.pb` is replaced: an approval,
//! a host pairing, a join or the group's creation returns
//! `NodeError::is_group_not_saved` and nothing changes (sharing goes on). A save
//! that replaced `group.pb` but failed its final flush (`store::replaced_unflushed`:
//! the new state may be what a restart reads) is never "nothing changed" (C4): for
//! those changes too the candidate becomes the unsaved state described next, and
//! the error is `GroupStopped::StorageFailed` (`save_failed`). A group created or
//! joined that way is adopted by the first save that succeeds (`commit`: the new
//! group's bookkeeping, no event per member got with the log); until then creating
//! or joining a group retries it first (`flush_unsaved_new_group`), never making
//! a second one over it. `joining` ends with the join's `JoinDone` as usual: the
//! join is over, its group kept unsaved; `leave` (or an identity reset) still
//! drops it, as it would drop the adopted group. The joiner of a
//! host pairing gets no answer either way (as after a crash after the save).
//! `config.toml` replaced but not flushed is applied (`commit_config`: the file
//! holds the new settings); the identity files are covered by `reset_identity`
//! (once the old identity is set aside, the running one is no longer the stored
//! one, whatever happens next). A merged or presented state, a local revocation and
//! «Exiger un appairage direct» turned on or off (`commit_local`: changes that
//! must not be lost) are kept as `unsaved` (never adopted; a revocation or
//! option change returns `GroupStopped::StorageFailed`), later changes go into
//! it, and the node enters `StorageFailed`: nothing is shared with anybody (see
//! below), the
//! connections and log exchanges continue, the save is retried every `SAVE_RETRY`
//! and before each local operation, `NodeEvent::StorageFailed` once per episode.
//! The first save that succeeds adopts the state (events then fire). The
//! episode is exactly `unsaved.is_some()`. `leave` (and `reset_identity`) drops
//! an unsaved state only once `group.pb` is deleted (a failed delete keeps the
//! group, the state and the episode), a join replaces it; a retry adopts it only
//! in the group (`group_gen`) it was built in.
//!
//! While a join of this machine waits for its host (`joining`, from `start_join`
//! to its `JoinDone`, or `JoinLost` if its task ends without one), opening
//! pairing (which creates a group if there is none), a second join, `leave`, and
//! resetting or rotating the identity are refused (`JoinInProgress`): the host
//! has already saved this machine as a member, so a join whose result could not
//! be adopted would leave it there as a member that never comes, holding a slot.
//! A join is bounded as a whole (`JOIN_TIMEOUT`, then `TransportError::TimedOut`),
//! so a host that never answers, or never lets it open a stream, cannot keep
//! `joining` set.
//!
//! Identity rotation (`node/rotation.rs`, the design there): the retirement is
//! signed on a copy and saved before it is adopted and sent; a failed save sends
//! nothing and keeps nothing pending (unlike `commit_local`), except one that
//! replaced `group.pb` before its flush failed: then the retirement may be
//! recorded, so it is kept unsaved (`StorageFailed`) and the rotation ends with
//! `RetirementMaybeSaved` (nothing sent, no identity created). While a rotation
//! waits for a member's acknowledgement, nothing is shared and every change of the
//! group, its trust or a pairing is refused (`RotationInProgress`); the first
//! member log holding the retirement ends it (read in `on_membership` before any
//! merge); only the group it started in is then set aside
//! (`group.pb.retired-<ms>`) and left.
//!
//! «Exiger un appairage direct» from `config.toml` (settings, a repaired file,
//! the start) that cannot apply for another reason (`LogFull`) leaves the option
//! as stored: the setting in use goes back to it (and the file too, for a
//! settings change, which saves `config.toml` first), the error is returned, and
//! at start `NodeEvent::StrictNotApplied` is emitted. While it holds,
//! `GroupStatus::strict_not_applied` says so (see there for when it ends). A
//! change from a repaired file kept unsaved (`StorageFailed`) still does not write
//! `config.toml` when a retry, or a later change built on it, adopts it.
//!
//! Events: the channel holds the largest burst one state change can cause (a
//! pending change each), so a burst never pushes out the events before it, and
//! `events_since_start` gives its first caller every event of the start.
//!
//! ## Who gets what (blocked peers, local trust, saturation)
//!
//! `blocked` = `disabled_peers` ∪ `Membership::paused()` (machines a pending
//! revocation pauses: derived from the stored log and trust, so it survives
//! restarts, and switching sharing back on does not lift it) ∪ the members not
//! approved while the trust stored in `group.pb` is strict (whatever
//! `config.toml` says: its `disabled_peers` may lag behind) ∪ the current
//! sources and connected peers that are no longer members, plus every peer while
//! sharing is stopped (`sharing_stopped`: the user's pause, also at a start with
//! an unreadable `config.toml`; `StorageFailed`, an overfull group, a saturated
//! log, a rotation waiting for its acknowledgement). It is the sync engine's
//! `disabled_peers`. One predicate, `shares_with(peer)` (an active member, not
//! blocked, the group sharing), decides every path: `broadcast_offer`, the
//! writer (an `Offer` queued for a peer that became blocked is dropped; one being
//! written, in 64 KiB chunks, is cut off and the connection closed, since a
//! partial frame ends the stream), received offers and clocks (while the user's
//! pause alone stops sharing, a member's offers are dropped but their clock still
//! orders our next copy: `observes_clock_of`), fetch requests (`Gone`), downloads
//! (`start_download`), opens of virtual files (`open_virtual`), and the late
//! results: `on_download_done`, `finish_immediate`, the deferred render
//! (`on_render`) and `place_on_demand`.
//! The user's pause stops sharing only: logs, group changes and pairing go on.
//! After every change of membership, trust, settings, pause or storage state
//! (`refresh_blocked`), `cut_off_unshareable` applies it
//! to what is running, whatever the reason a peer stopped being shareable: the
//! engine is reconfigured (its `WithdrawRemote` aborts the live download of that
//! peer's offer), every serve to it is aborted, its offer on the clipboard and the
//! drained ones are dropped (downloads aborted, pastes answered `SourceGone`), the
//! virtual files read from it are cut (`SourceGone`), its protected pastes end
//! (every one while sharing is stopped), its connections cut off offers.
//! Fire-and-forget: nothing waits for those tasks on this task. Turning strict mode off keeps the members it kept off switched off
//! (written to `disabled_peers`).
//!
//! «Exiger un appairage direct» lives in `group.pb` (membership.rs, local
//! trust): approvals are recorded for each direct pairing (the TLS identity of
//! the pairing connection, host or joiner side, only for pairings of the current
//! `group_gen`), for `approve_signer` and when sharing is switched on; none is
//! ever removed within a group (leaving deletes `group.pb`). `config.toml`'s
//! `require_direct_pairing` is applied through `set_strict` (turning it on always
//! pins), at start only when `config.toml` was readable. Changes that wait are
//! reported once per run (`NodeEvent::PendingChange`); members not approved get
//! sharing switched off when they join or when the option is turned on.
//!
//! A saturated log (membership rule 6) is checked before any revocation (its
//! `MergeOutcome` lists every member): `GroupSaturated` once per run, the log is
//! flushed to every established connection, which is then closed with
//! `CLOSE_SATURATED`; afterwards an incoming connection of a machine the log
//! names gets the log, then `CLOSE_SATURATED` (anyone else is refused as before),
//! pairing is refused (`LogFull`), nothing is merged or shared, until the user
//! leaves the group. An overfull group (more than 16 active members) shares
//! nothing and refuses pairing, but keeps exchanging logs and allows `revoke`, so
//! removals bring it back (`GroupOverfull` once per episode). A damaged
//! `group.pb` is set aside at start: no group, `GroupFileCorrupt`,
//! `NodeHandle::group_file_corrupt` until a group is created or joined. This
//! machine no longer active: `SelfRevoked` if revoked, `AdmissionLost` if only
//! un-admitted (its introducer removed, by itself or by another member, without
//! covering its admission); both
//! close every connection. `GroupStatus::excluded` says which for as long as the
//! group is held, also after a restart (which raises no event).
//!
//! Hyphen 0.1.x (see `membership.rs` and `transport.rs`): at start, a 0.1.x log
//! (`membership.pb`) is set aside unread before the log is loaded, and
//! `disabled_peers` (ids of that old group) is cleared when `config.toml` is
//! readable and no 0.2.0 group exists (with one, it is kept: device ids survive
//! the format change); [`NodeHandle::old_group_closed`] reports the old group until a new
//! group exists (creating or joining one deletes the set-aside file). A
//! connection negotiated with `hyphen-pair/1` is closed at once with
//! `CLOSE_INCOMPATIBLE`, nothing read or sent, the pairing window untouched, and
//! raises [`NodeEvent::OutdatedPairingAttempt`] once per open window; a join whose
//! host negotiates `hyphen-pair/1` sends nothing and fails with
//! `PairError::OutdatedPeer`.
//!
//! Logs carry metadata only (peer ids, sizes, error kinds), never clipboard text,
//! pairing material, file names or paths, or `Debug` of `Pair*` messages.
//!
//! Files and large images (on demand): after its control stream, a peer may open
//! fetch streams on the same connection. Each is served only for our own current
//! offer (or a protected one, below), to the live connection of an active
//! member, for an item we captured
//! (else `Gone`; the whole of a manifest without hashes is a `BadRequest`: it is
//! pulled file by file). The central task also picks the serve's limit
//! (`fetch::ServeLimit`): a file of an offer served as large (`Served::large`)
//! runs under `LARGE_IDLE_TIMEOUT` between steps and no total deadline, and
//! counts within `MAX_LARGE_SERVES` / `MAX_LARGE_SERVES_PER_PEER`; every other
//! serve (the whole of a hashed large offer included, for a receiver whose cap
//! allows it) runs under `IMMEDIATE_DEADLINE` and counts within `MAX_SERVES` /
//! `MAX_SERVES_PER_PEER` (past its caps: `Busy`). The two quotas are apart, so
//! long pastes never make a v1 serve `Busy`. A serve is aborted when its
//! connection closes or its peer is revoked or blocked; a large file's serve
//! also when large files go off or text-only mode on (`large_cut`, a `watch`
//! whose receiver each such grant carries: the peer stays shareable, so
//! `abort_serves` is not the tool). Its slot (`ServeGuard`)
//! is held by the serve and by each blocking job it starts (`fetch::ServeSlot`),
//! so it is freed only once the serve is over and its file checks or reads have
//! really returned: a source file on a share that stopped answering keeps the
//! slot of a cancelled serve, and a member reconnecting and asking again is
//! answered `Busy` instead of piling up detached jobs on the blocking pool (C3).
//! The slot's `ServeDone` is sent only then, after the source file's close
//! returned.
//!
//! Protected paste (design §5.5). In version 1 a replaced offer is no longer
//! served (`Gone`), and that stays so for a whole offer (`AllFiles`, what a
//! version 1 paste asks). Explorer pastes virtual files file by file, possibly
//! from an object the receiver's clipboard no longer offers; a receiver places
//! as virtual files any offer over its own cap or without hashes, so an offer
//! within our cap may be pulled that way too. So any file offer (large or not)
//! replaced on the clipboard (a local copy or a received offer:
//! `StopServing { retire: true }`) while a member pulls it file by file is
//! kept in `retired` (at most `MAX_RETIRED_OFFERS`, the oldest dropped) and
//! served to that member only, file by file, under the limit and quota its
//! kind has (`Idle` and the large quota for a large offer, `Total` and the
//! version 1 quota otherwise). A member pulls an offer (`pulls`, by offer and
//! member) from the grant of one of its files (`Wanted::File`, only virtual-file
//! receivers ask that), while large files are on (off: the version 1 rule, no
//! pull is made): while a serve of it runs
//! (`active`) and until `PULL_GRACE` after its last one ended (`last_end`); each
//! new file prolongs it. Protection drops when the closed connection is
//! processed by this task (`drop_pulls_of`), not before; a serve stuck in disk
//! work keeps its pull live (its `ServeDone`, which starts the grace, comes
//! only once that work returned), unless one of the stops below ends the
//! protection first. `decide_fetch` checks the member first (`is_live` and
//! `shares_with`: no retired offer bypasses it), then the current offer, then a
//! retired one, for a file only and only with a live pull of that member (else
//! `Gone`), the quotas last; the source file is checked as for the original
//! offer. Each pull has an epoch, carried by the grant's `ServeGuard`: a
//! `ServeDone` updates a pull only if it still has that epoch, so the late end
//! of a serve whose disk work hung (its pull cleared meanwhile) neither revives
//! a protection nor shortens a newer pull of the same member. Pulls that ended
//! and retired offers nobody pulls are dropped at each request and each
//! `ServeDone`. Every protection ends at once, and never comes back when sharing
//! resumes: those of a member no longer `shares_with` (switched off, revoked,
//! paused by a pending revocation, not approved under strict mode), and all of
//! them while sharing is stopped (pause, rotation, `StorageFailed`, a saturated
//! or overfull group), in `cut_off_unshareable` after every such change; all of
//! them when large files go off or text-only mode on (`use_config`); a retired
//! offer within the cap when the cap is lowered below its size (`use_config`,
//! as `Serving::Capped` stops the current one); a member's
//! when its last connection closes (not when a duplicate is replaced); all of
//! them at shutdown. Received files copied again (F13) may back such an offer:
//! every purge keeps the received folders of the current offer while it is
//! pulled and of every retired offer (`pulled_folders`, pulls pruned first), so
//! a protected paste never loses its files to our own purge; once the
//! protection is over, the next purge may take them.
//!
//! Received on-demand parts are downloaded into one receive folder
//! (`<data_dir>\recus`, computed once): on paste through the clipboard's render
//! callback (`differe`), or at once (`immediat`).
//!
//! Blocking-pool work a peer can cause, and its bound: serves (above, at most
//! `MAX_SERVES` + `MAX_LARGE_SERVES` jobs, `MAX_SERVES_PER_PEER` +
//! `MAX_LARGE_SERVES_PER_PEER` per peer, even when cancelled); merges
//! of logs and presentations (one job at a time, `MergeQueue`); downloads (the
//! current remote offer and at most `MAX_DRAINING` drained ones, each with at most
//! one blocking job at a time: folder creation, a file creation, the final check,
//! the image hash, a removal). A cancelled download's job goes on detached, but it
//! works on our own receive folder (local disk, at most one file creation, a check
//! walking at most `MAX_ENTRIES` entries, or a hash of at most 50 MiB) and ends by
//! itself; new downloads follow offers, which `sync.rs` rate-limits per peer
//! (`RATE_LIMIT_OFFERS` per `RATE_LIMIT_WINDOW`), as are the purges a placement
//! starts. A peer cannot make those jobs wait on a disk it controls. Local copies'
//! preparations are bounded by `MAX_PREPARATIONS`; clipboard calls run one at a time.
//! A local file copy is scanned under the `ScanLimits` in force when its
//! preparation starts (a `watch` channel `use_config` updates): files are hashed
//! up to the user's cap; a copy over it is listed without being read when large
//! files are on, and refused without being read when they are off.
//!
//! Large files are on when `config.large_files` is, unless the organization's
//! policy (`NodeOptions::large_files_blocked`, fixed for the run) switches them
//! off: `State::large_files`, which the scan limits and the engine's settings
//! follow. What is then a large offer, on each side, is the engine's rule
//! (`sync.rs`).
//!
//! A received large offer is placed as virtual files (`place_virtual`), in both
//! transfer modes: only its manifest goes to the clipboard, nothing is
//! downloaded, and `virtual_placed` remembers it (its author counts among the
//! offer sources, so that it is withdrawn like any offer of an author that stops
//! being a member, connected or not). An application reads each file through
//! [`NodeOpenFile`], which may outlive the clipboard content: Explorer can hold
//! a replaced object and go on opening its files (design §5.3), so an open never
//! depends on the offer now placed. It runs on the application's thread, never
//! touches the runtime or a connection, and waits at most `REQUEST_TIMEOUT`
//! (`SourceGone` at once while the node stops). The central task decides each
//! open (`open_virtual`): only in the group it was placed in, while it
//! `shares_with` the author, large files are on and text-only mode off, and a
//! connection of the author is in use (else `SourceGone`); at most
//! `MAX_LARGE_SERVES_PER_PEER` unfinished streams per source (else `Busy`, rather
//! than a reset by the source). The stream (`transfer::stream`) runs among the
//! node's tasks and is kept in `virtual_streams`; it is cut with `SourceGone` by
//! `cut_off_unshareable` when its source stops being shareable (any reason
//! above, the user's pause included), by `use_config` when large files go off or
//! text-only mode on, and at shutdown. The first failed read of a stream raises
//! `TransferFailed` (`ReportingStream`); dropping one is not a failure. Known
//! limit: replacing a duplicate connection (a reconnection after a network
//! blip) closes the old one, and a long paste reading over it fails (Explorer
//! then deletes the partial file).
//!
//! Offer ids are chosen by peers, and a member may reuse the id of an offer it
//! received (with a higher clock). So nothing a task reports about a received
//! offer is matched by its id alone: each placement and each download gets a
//! unique local token (`take_token`); a render names its placement, and a
//! download's result (`DownloadDone`: token, source, `group_gen`) is used only by
//! the download waiting under that token, whose source and group generation must
//! still match; a late result of an aborted download is dropped. The other
//! reports keyed by an offer id only time our own handling of the offer now on
//! the clipboard (`WriteDone` / `WriteFailed` with the worker's sequence number,
//! a text expiry, which removes text only if the clipboard's origin tag is that
//! id): an offer reusing an id can at worst shift those for its own content,
//! never bring another member's content to the clipboard. Serve reports are keyed
//! by the authenticated peer, and fetch requests are matched against our own
//! offer only. Received files land in a folder of their own per download
//! (`receive::OfferDir`: the offer id plus a local part), so a reused id never
//! reaches another download's folder either. Purges keep received folders by
//! name (`Placed`: a placement's downloads, the writes in flight, what the
//! clipboard holds, the drained offers; at start, the folders of the offer id a
//! previous run left on the clipboard, as found then), never by offer id: the
//! superseded folders of a reused id are purged like any other. A write whose
//! outcome is unknown (timed out: the clipboard may still perform it) keeps its
//! folders until a later write is reported done (`unknown_writes`), at most
//! `MAX_UNKNOWN_WRITES` of them: past that, while the clipboard keeps timing out,
//! the oldest one's folder may be purged and, should that write still land, its
//! files can no longer be pasted (accepted risk: it keeps a clipboard that never
//! answers from piling folders up).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hyphen_proto::v1::envelope::Body;
use hyphen_proto::v1::{Envelope, FetchRequest, Hello, MembershipSync, Offer, SignedEntry};
use hyphen_proto::{versions_compatible, write_frame, FrameError, PROTO_MAJOR, PROTO_MINOR};
use quinn::{Connection, SendStream};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Notify};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

use crate::budget::{
    frame_body_deadline, scaled, Busy, ConnBudget, FramePermit, HandshakeGuard, HandshakeQuota,
    InboundBudget, MergeJob, MergeQueue, PresentationItem, CONN_INBOUND_BYTES, CONN_INBOUND_FRAMES,
    LARGE_INBOUND_BYTES, MAX_SATURATED_SENDS, RESERVE_INBOUND_BYTES,
};
use crate::clipboard::{
    Clipboard, ClipboardContent, ClipboardSnapshot, FileStream, ImageGate, OfferId, OnDemand,
    OpenFile, Render, RenderKind, Rendered,
};
use crate::config::{Config, FileTransfer};
use crate::discovery::{DiscoveredPeer, Discovery};
use crate::identity::{DeviceId, Identity};
use crate::membership::{
    LoadOutcome, MemberInfo, Membership, MembershipError, PendingChange, PendingKind, MAX_ENTRIES,
};
use crate::pairing::{self, PairError, PairingCode, PairingWindow, PAIR_STEP_TIMEOUT};
use crate::store::Protector;
use crate::sync::{
    offer_for_minor, LocalCopy, RemoteParts, Served, SkipReason, SyncConfig, SyncEffect,
    SyncEngine, SyncInput,
};
#[cfg(feature = "test-util")]
use crate::transfer::fetch::IoStall;
use crate::transfer::fetch::{
    fetch_files, fetch_image, parse_request, read_request, refuse, serve_stream, FetchStatus,
    ServeJob, ServeLimit, ServeSlot, ServeTasks, Wanted, FETCH_PRIORITY, REQUEST_TIMEOUT,
    RESET_CODE,
};
use crate::transfer::manifest::FileManifest;
use crate::transfer::receive::{
    folder_names, folder_names_of, offer_dir_names, purge_except_at, purge_older_than, FolderNames,
    PurgeEpoch, PURGE_AGE, RECEIVED_DIR,
};
use crate::transfer::source::ScanLimits;
use crate::transfer::stream::{file_stream, open_file_stream, FileStreamReader, StreamAbort};
use crate::transfer::{
    FetchFailure, DOWNLOAD_DEADLINE, HASH_LEN, IMMEDIATE_DEADLINE, LARGE_IDLE_TIMEOUT,
    MAX_LARGE_SERVES, MAX_LARGE_SERVES_PER_PEER, MAX_SERVES, MAX_SERVES_PER_PEER, PULL_GRACE,
    PURGE_INTERVAL, RENDER_TIMEOUT,
};
use crate::transport::{
    negotiated_alpn, Alpn, Incoming, Transport, TransportError, CLOSE_BUSY, CLOSE_DUPLICATE,
    CLOSE_INCOMPATIBLE, CLOSE_NOT_MEMBER, CLOSE_PAIRING_CLOSED, CLOSE_REVOKED, CLOSE_SATURATED,
    CLOSE_SLOW,
};
use crate::wire::{read_budgeted_frame, ReadError};

mod rotation;
pub use rotation::{
    RetiredNotReset, RetirementMaybeSaved, RetirementNotSaved, Rotation, RotationAborted,
    RotationBlock, RotationChanged, RotationExpect, RotationInProgress, RotationInfo,
    RETIRED_LOG_PREFIX, RETIRE_WAIT,
};

/// First wait between two dial attempts to the same target.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Longest wait between two dial attempts to the same target.
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Events a subscriber may be behind before it loses the oldest. One change of
/// the membership state (or the start) emits at most one event per stored entry
/// (a flood of pending changes) plus a few: all of them fit, so a burst never
/// pushes out the events emitted before it.
const EVENT_CAPACITY: usize = 2 * MAX_ENTRIES;
/// Bound on one QUIC connection attempt (an unreachable address would otherwise
/// wait for the idle timeout).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on a whole join (`join_remote`): the connection, then the four steps of
/// the pairing exchange, each bounded by `PAIR_STEP_TIMEOUT`. Whatever the host
/// does (never granting a stream, say), the join ends and `joining` is cleared.
const JOIN_TIMEOUT: Duration = CONNECT_TIMEOUT.saturating_add(PAIR_STEP_TIMEOUT.saturating_mul(4));
/// The peer's stream and `Hello` must arrive within this delay.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// A peer we do not know must present its log (first frame) within this delay.
const PRESENTATION_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest presented log accepted from a peer we do not know, checked before reading.
const MAX_PRESENTATION_BYTES: usize = 1024 * 1024;
// Any log we accept can be presented in full to a peer that does not know us.
const _: () = assert!(crate::membership::MAX_LOG_BYTES <= MAX_PRESENTATION_BYTES);
/// Most incoming connections of peers we do not know (yet) at once, one per
/// identity: awaiting their presentation or having it verified. Past it, new ones
/// are closed at once with `CLOSE_NOT_MEMBER` (they retry later).
const MAX_PRESENTING: usize = 4;
/// Presenting connections of unknown peers from one IP address at once: awaiting
/// their presentation, or whose presented log waits for (or is in) its merge (the
/// work item holds the slot until it is destroyed, also after its connection
/// closed). Past it, a new one is closed at once with `CLOSE_NOT_MEMBER`.
const MAX_PRESENTING_PER_ADDR: usize = 2;
/// Times a presentation's merge is redone because our log changed during it;
/// past it the presenter is closed with `CLOSE_SLOW` (it retries later).
const MAX_PRESENTATION_RERUNS: u8 = 2;
/// Incoming connections of one member awaiting its `Hello` at once; past it a new
/// one is closed at once with `CLOSE_DUPLICATE` (each waits at most `HELLO_TIMEOUT`).
const MAX_PENDING_PER_PEER: usize = 2;
/// Standby connections kept per peer (see [`dup_decision`]); past it the oldest is
/// closed with `CLOSE_DUPLICATE`.
const MAX_STANDBY_PER_PEER: usize = 1;
/// A standby connection still unused after this delay is closed with
/// `CLOSE_DUPLICATE`: the peer that dialed it closes it itself well before.
const STANDBY_TIMEOUT: Duration = Duration::from_secs(30);
/// Frames buffered per connection while its presentation is verified.
const MAX_EARLY_FRAMES: usize = 8;
/// Total bytes of those buffered frames, per connection.
const MAX_EARLY_BYTES: usize = 256 * 1024;
/// Largest frame accepted from a presenting peer until its log is accepted
/// (whatever it sent meanwhile, `Hello` included); the presentation itself is
/// bounded by `MAX_PRESENTATION_BYTES`.
const MAX_PRE_ADMISSION_FRAME_BYTES: usize = 64 * 1024;
/// How long the final frame may take to reach a peer before a deliberate close;
/// past it the connection is force-closed whatever the writer is doing.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(1);
/// Bound on writing one ordinary frame (an offer is up to 2 MiB, hence longer
/// than `FLUSH_TIMEOUT`); a stalled write closes the connection with `CLOSE_SLOW`.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
// A receiver never gives up on a frame body before its sender's write does.
const _: () = assert!(WRITE_TIMEOUT.as_nanos() <= crate::budget::FRAME_BODY_BASE.as_nanos());
/// Frames queued per connection; a peer whose queue fills is closed with `CLOSE_SLOW`.
const OUT_CAPACITY: usize = 64;
/// Lower bound of the overall host-side pairing deadline.
const MIN_PAIRING_DEADLINE: Duration = Duration::from_secs(5);
/// How long the host waits for the joiner to close a finished pairing connection.
const PAIRING_LINGER: Duration = Duration::from_secs(2);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
/// Bound on expiring received text on the clipboard at shutdown.
const FINAL_CLEAR_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_NAME_BYTES: usize = 64;
/// Fetch streams of one connection handled at once (awaiting their request or
/// being served, of either kind); past it a new stream is reset at once.
const MAX_FETCH_STREAMS_PER_CONN: usize = MAX_SERVES_PER_PEER + MAX_LARGE_SERVES_PER_PEER + 2;
/// Replaced file offers kept served at once for the members pulling them (one
/// per paste under way); past it the oldest is no longer served.
const MAX_RETIRED_OFFERS: usize = 8;
/// Age past which the periodic sweep removes a received folder: one interval short
/// of `PURGE_AGE`, so none outlives it (F14).
const SWEEP_AGE: Duration = PURGE_AGE.saturating_sub(PURGE_INTERVAL);

pub struct NodeOptions {
    pub data_dir: PathBuf,
    pub config: Config,
    pub bind: SocketAddr,
    /// `bind`'s port was chosen for this run only (the CLI's `--port`), not taken
    /// from `config.port`: a restart keeps it, so a port change in the settings
    /// never makes `restart_required`.
    pub port_overridden: bool,
    /// The organization's policy switches large files off (`DisableLargeFiles`,
    /// read by the front end at start): `config.large_files` then has no effect
    /// for this run, whatever the settings become.
    pub large_files_blocked: bool,
    pub mdns: bool,
    pub protector: Arc<dyn Protector>,
    pub clipboard: Arc<dyn Clipboard>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum NodeEvent {
    PeerConnected(DeviceId),
    PeerDisconnected(DeviceId),
    MemberJoined {
        member: DeviceId,
        name: String,
        via: DeviceId,
        /// `false` when sharing with it is off (in `disabled_peers`, or switched off
        /// just now by `require_direct_pairing`).
        sharing_enabled: bool,
    },
    /// A remote offer from `from` was written to the clipboard (once per offer, when the
    /// write is confirmed): a plain write, the placement of a `differe` offer's delayed
    /// formats, or the final `immediat` write. Never for our own content.
    ///
    /// Exception: an offer withdrawn by new settings (its author disabled, or text-only
    /// switched on) while its write was in flight raises none, although that write
    /// still lands (its delayed formats not yet rendered are then cleared).
    Received {
        from: DeviceId,
    },
    MemberRevoked(DeviceId),
    SelfRevoked,
    Skipped(SkipReason),
    IncompatiblePeer(DeviceId),
    /// A Hyphen 0.1.x machine tried to pair while the pairing window was open (once
    /// per window). Advisory: any certificate holder can cause it, and it changes
    /// nothing (the window, its code and its attempts are untouched).
    OutdatedPairingAttempt,
    /// A change that waits for the user's approval («Exiger un appairage direct»):
    /// not applied here (once per change and per run).
    PendingChange(PendingChange),
    /// The membership log is saturated (membership rule 6): nothing is shared any
    /// more; the group must be recreated (once per run).
    GroupSaturated,
    /// More than `OVERFULL_MEMBERS` active members (membership rule 7): nothing is
    /// shared and pairing is refused until machines are removed (once per episode).
    GroupOverfull,
    /// `group.pb` could not be saved: nothing is shared until a save succeeds
    /// (retried; once per episode).
    StorageFailed,
    /// `group.pb` was damaged and set aside (local trust rule 10): no group until
    /// this machine is paired again or creates one.
    GroupFileCorrupt,
    /// This machine is no longer admitted (not revoked): `introducer`, the machine
    /// that added it, was removed (it retired, or another member revoked it) without
    /// covering that addition (local trust rule 13).
    /// `None` when no other machine can be named as having added it (never this
    /// one). Handled like `SelfRevoked`.
    AdmissionLost {
        introducer: Option<DeviceId>,
    },
    /// «Exiger un appairage direct» is on in `config.toml` but could not be applied
    /// to the group at start (`cause`: `LogFull` for a full log): the option stays
    /// off on this machine (the stored trust is unchanged).
    StrictNotApplied {
        cause: MembershipError,
    },
    /// A paste of received files or of a large image failed (`differe`, once per
    /// attempt).
    TransferFailed(FetchFailure),
    /// Received files (or a large image, `image`) could not be transferred at
    /// reception (`immediat`): nothing was written.
    ReceptionFailed {
        image: bool,
        failure: FetchFailure,
    },
}

/// Outcome of [`NodeHandle::apply_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// The port or the device name differs from the one in use since start: saved,
    /// used after a restart.
    pub restart_required: bool,
}

#[derive(Clone, Debug)]
pub struct MemberStatus {
    pub info: MemberInfo,
    /// Always `false` for ourselves.
    pub connected: bool,
    pub is_self: bool,
    /// In `Membership::paused()`: active here but not in the global view, because
    /// of pending revocations, which may name it or un-admit it without naming it.
    /// Nothing is shared with it, whatever `sharing_enabled` says. Never ourselves.
    pub paused: bool,
    /// «Exiger un appairage direct» is on in the trust stored with the group and
    /// this member is not approved: nothing is shared with it (whatever
    /// `config.toml` says) until it is approved; switching sharing on approves it.
    /// Never ourselves.
    pub unapproved: bool,
}

/// A device and the raw name the log gives it (empty when none): user-facing texts name
/// machines that may no longer be members. Cleaned by whoever shows it.
pub type NamedDevice = (DeviceId, String);

/// Why sharing with a paused member is suspended (see [`MemberStatus::paused`]).
/// Both lists come from the pending Revokes that name `peer` or, when none does,
/// from every pending Revoke (the membership API does not say which Revokes
/// un-admit a given machine, so the union is shown), as for
/// [`RemovedElsewhereBy`].
#[derive(Clone, Debug, PartialEq)]
pub struct PeerPaused {
    pub peer: DeviceId,
    /// `true`: a pending Revoke names `peer`. `false`: pending Revokes un-admit
    /// it without naming it.
    pub named: bool,
    /// The signers of those Revokes: who asked for the removal.
    pub authors: Vec<NamedDevice>,
    /// What those Revokes wait for: approving these applies them.
    pub waits_for: Vec<NamedDevice>,
}

impl fmt::Display for PeerPaused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sharing with this member is paused by a pending revocation")
    }
}

impl std::error::Error for PeerPaused {}

/// This machine is active here but removed in the global view by Revokes that
/// wait for approval (local trust rule 12): the error of a refused `add` or
/// `revoke`, and [`GroupStatus::removed_elsewhere`]. Both lists come from the
/// pending Revokes ([`Membership::pending`]) that name this machine, or, when
/// none does (they un-admit it without naming it), from every pending Revoke.
/// Neither is empty: only a pending Revoke can cause this state (rule 7).
#[derive(Clone, Debug, PartialEq)]
pub struct RemovedElsewhereBy {
    /// The signers of those Revokes: who removed this machine.
    pub authors: Vec<NamedDevice>,
    /// What those Revokes wait for: approving these applies them. Each is in the
    /// `waits_for` of a pending change, so the window offers to approve it.
    pub waits_for: Vec<NamedDevice>,
}

impl fmt::Display for RemovedElsewhereBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("this machine was removed by another member; the removal waits for approval")
    }
}

impl std::error::Error for RemovedElsewhereBy {}

/// A membership change refused because `group.pb` could not be saved: nothing
/// changed (see [`NodeEvent::StorageFailed`]).
#[derive(Debug)]
pub struct GroupNotSaved;

impl fmt::Display for GroupNotSaved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("group.pb could not be saved; nothing changed")
    }
}

impl std::error::Error for GroupNotSaved {}

/// «Exiger un appairage direct» could not be turned on (`cause`, e.g. `LogFull`):
/// the option stays off (the stored trust and `config.toml` keep the previous
/// value).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StrictNotApplied {
    pub cause: MembershipError,
}

impl fmt::Display for StrictNotApplied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "direct pairing requirement not applied: {:?}",
            self.cause
        )
    }
}

impl std::error::Error for StrictNotApplied {}

/// Pairing refused while the group shares nothing: more than `OVERFULL_MEMBERS`
/// active members, or `group.pb` cannot be saved. (A saturated log refuses with
/// `MembershipError::LogFull`.)
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GroupStopped {
    Overfull,
    StorageFailed,
}

impl fmt::Display for GroupStopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupStopped::Overfull => f.write_str("the group has too many members"),
            GroupStopped::StorageFailed => f.write_str("group.pb cannot be saved"),
        }
    }
}

impl std::error::Error for GroupStopped {}

/// Why this machine, which still holds its group, is no longer a member of it:
/// nothing is shared until it leaves the group. Derived from the stored log, so it
/// holds after a restart, unlike the events (`SelfRevoked`, `AdmissionLost`).
#[derive(Clone, Debug, PartialEq)]
pub enum Exclusion {
    Revoked,
    /// Not revoked: no longer admitted (local trust rule 13). `introducer`: who
    /// added this machine; `None` when the log names no other machine for that.
    AdmissionLost {
        introducer: Option<NamedDevice>,
    },
}

/// What the window shows about the group besides its members.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GroupStatus {
    /// The log is saturated: nothing is shared; the group must be recreated.
    pub saturated: bool,
    /// More than `OVERFULL_MEMBERS` active members: nothing is shared.
    pub overfull: bool,
    /// `group.pb` cannot be saved: nothing is shared until a save succeeds.
    pub storage_failed: bool,
    /// See [`NodeHandle::group_file_corrupt`].
    pub file_corrupt: bool,
    /// Present while this machine is out of the group it holds.
    pub excluded: Option<Exclusion>,
    /// Present while this machine is removed elsewhere (local trust rule 12).
    pub removed_elsewhere: Option<RemovedElsewhereBy>,
    /// «Exiger un appairage direct» could not be turned on for this group, and
    /// that still holds: set by a failed attempt (start, settings, a repaired
    /// `config.toml`); cleared once the option is applied, saved off, or the
    /// group left. Not stored: after a restart it holds again only if the start
    /// tries again (`config.toml` still asks for the option; after a refused
    /// settings change the file was written back).
    pub strict_not_applied: Option<MembershipError>,
    /// Changes waiting for approval, with the names of the machines involved.
    pub pending: Vec<PendingNotice>,
    /// A change waits for approval in the state not saved yet (`storage_failed`),
    /// whether or not it is in `pending` (which lists the adopted state's): it
    /// applies at the first successful save if the option is turned off.
    pub pending_unsaved: bool,
    /// Why each paused member is paused.
    pub paused: Vec<PeerPaused>,
}

/// A pending change with the names its user-facing text needs.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingNotice {
    pub change: PendingChange,
    pub signer_name: String,
    pub subject_name: String,
    pub waits_for: Vec<NamedDevice>,
    /// The change concerns this machine (a Revoke of it).
    pub about_me: bool,
}

/// Test hook: where a membership merge stops the node as a crash would.
#[cfg(feature = "test-util")]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CrashPoint {
    /// The merged candidate exists, nothing is saved or adopted yet.
    BeforeSave,
    /// The candidate is saved, not adopted yet.
    AfterSave,
}

#[derive(Debug)]
pub enum NodeError {
    Membership(MembershipError),
    Pair(PairError),
    Transport(TransportError),
    Io(io::Error),
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::Membership(e) => write!(f, "membership error: {e:?}"),
            NodeError::Pair(e) => write!(f, "{e}"),
            NodeError::Transport(e) => write!(f, "{e}"),
            NodeError::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for NodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NodeError::Pair(e) => Some(e),
            NodeError::Transport(e) => Some(e),
            NodeError::Io(e) => Some(e),
            NodeError::Membership(_) => None,
        }
    }
}

impl From<MembershipError> for NodeError {
    fn from(e: MembershipError) -> Self {
        NodeError::Membership(e)
    }
}

impl From<PairError> for NodeError {
    fn from(e: PairError) -> Self {
        NodeError::Pair(e)
    }
}

impl From<TransportError> for NodeError {
    fn from(e: TransportError) -> Self {
        NodeError::Transport(e)
    }
}

impl From<io::Error> for NodeError {
    fn from(e: io::Error) -> Self {
        NodeError::Io(e)
    }
}

/// `open_pairing` / `join` refused: a new device name is saved and takes effect only
/// after a restart (pairing would otherwise announce the old one). Carried as
/// `NodeError::Io`; see [`NodeError::is_rename_pending`].
#[derive(Debug)]
pub struct RenamePending;

impl fmt::Display for RenamePending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a new device name applies after a restart: restart before pairing")
    }
}

impl std::error::Error for RenamePending {}

/// A command reached a node that has stopped. Carried as `NodeError::Io`; see
/// [`NodeError::is_stopped`].
#[derive(Debug)]
pub struct NodeStopped;

impl fmt::Display for NodeStopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("node stopped")
    }
}

impl std::error::Error for NodeStopped {}

/// `open_pairing` / `join` refused after `reset_identity`: the identity in use is
/// no longer the stored one until a restart. Carried as `NodeError::Io`; see
/// [`NodeError::is_identity_reset`].
#[derive(Debug)]
pub struct IdentityReset;

impl fmt::Display for IdentityReset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("identity reset: restart before pairing this machine")
    }
}

impl std::error::Error for IdentityReset {}

/// `join` cancelled: this machine left the group or reset its identity while the
/// join waited for its host; nothing received was saved. Carried as
/// `NodeError::Io`; see [`NodeError::is_join_cancelled`].
#[derive(Debug)]
pub struct JoinCancelled;

impl fmt::Display for JoinCancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("join cancelled: this machine left the group or changed identity while joining")
    }
}

impl std::error::Error for JoinCancelled {}

/// Refused while a join of this machine waits for its host: opening pairing (or
/// creating a group), another join, leaving, resetting or rotating the identity.
/// Carried as `NodeError::Io`; see [`NodeError::is_join_in_progress`].
#[derive(Debug)]
pub struct JoinInProgress;

impl fmt::Display for JoinInProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a join is in progress: wait for it to end")
    }
}

impl std::error::Error for JoinInProgress {}

/// Settings not saved: `config.toml` was invalid at start and is still there (it is
/// never overwritten). Carried as `NodeError::Io` (`InvalidData`); see
/// [`NodeError::is_config_unreadable`].
#[derive(Debug)]
pub struct ConfigUnreadable;

impl fmt::Display for ConfigUnreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("config.toml was invalid when loaded; not overwritten")
    }
}

impl std::error::Error for ConfigUnreadable {}

/// Resume refused: `config.toml` was invalid at start and, read again, still is
/// (sharing stays paused). Carried as `NodeError::Io` (`InvalidData`); see
/// [`NodeError::is_config_still_unreadable`].
#[derive(Debug)]
pub struct ConfigStillUnreadable;

impl fmt::Display for ConfigStillUnreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("config.toml is still invalid; sharing stays paused")
    }
}

impl std::error::Error for ConfigStillUnreadable {}

impl NodeError {
    fn io_is<T: std::error::Error + 'static>(&self) -> bool {
        matches!(self, NodeError::Io(e) if e.get_ref().is_some_and(|r| r.is::<T>()))
    }

    /// Pairing refused until a restart applies the new device name.
    pub fn is_rename_pending(&self) -> bool {
        self.io_is::<RenamePending>()
    }

    /// The node has stopped (shutdown, or its task ended).
    pub fn is_stopped(&self) -> bool {
        self.io_is::<NodeStopped>()
    }

    /// Pairing refused until a restart puts the new identity in use.
    pub fn is_identity_reset(&self) -> bool {
        self.io_is::<IdentityReset>()
    }

    /// A join cancelled by a leave or an identity reset made while it ran.
    pub fn is_join_cancelled(&self) -> bool {
        self.io_is::<JoinCancelled>()
    }

    /// Refused while a join of this machine is in progress.
    pub fn is_join_in_progress(&self) -> bool {
        self.io_is::<JoinInProgress>()
    }

    /// Settings refused because `config.toml` was invalid at start.
    pub fn is_config_unreadable(&self) -> bool {
        self.io_is::<ConfigUnreadable>()
    }

    /// Resume refused because `config.toml`, read again, is still invalid.
    pub fn is_config_still_unreadable(&self) -> bool {
        self.io_is::<ConfigStillUnreadable>()
    }

    fn io_ref<T: std::error::Error + 'static>(&self) -> Option<&T> {
        match self {
            NodeError::Io(e) => e.get_ref().and_then(|r| r.downcast_ref::<T>()),
            _ => None,
        }
    }

    /// `set_peer_sharing(id, true)` switched sharing on, but `id` stays paused.
    pub fn peer_paused(&self) -> Option<&PeerPaused> {
        self.io_ref::<PeerPaused>()
    }

    /// `add`/`revoke` refused: this machine is removed elsewhere (rule 12).
    pub fn removed_elsewhere_by(&self) -> Option<&RemovedElsewhereBy> {
        self.io_ref::<RemovedElsewhereBy>()
    }

    /// A membership change refused because `group.pb` could not be saved.
    pub fn is_group_not_saved(&self) -> bool {
        self.io_is::<GroupNotSaved>()
    }

    /// Pairing refused while the group shares nothing; also a local change kept
    /// unsaved (`StorageFailed`: applied at the first successful save).
    pub fn group_stopped(&self) -> Option<GroupStopped> {
        self.io_ref::<GroupStopped>().copied()
    }

    /// «Exiger un appairage direct» could not be turned on: its cause.
    pub fn strict_not_applied(&self) -> Option<MembershipError> {
        self.io_ref::<StrictNotApplied>().map(|s| s.cause)
    }

    /// A rotation confirmed as a retirement whose retirement could not be saved:
    /// nothing changed.
    pub fn is_retirement_not_saved(&self) -> bool {
        self.io_is::<RetirementNotSaved>()
    }

    /// A rotation whose retirement may already be recorded (its save's final flush
    /// failed): nothing sent, no identity created, the retired state kept unsaved
    /// (`StorageFailed`).
    pub fn is_retirement_maybe_saved(&self) -> bool {
        self.io_is::<RetirementMaybeSaved>()
    }

    /// Refused while a rotation waits for its acknowledgement.
    pub fn is_rotation_in_progress(&self) -> bool {
        self.io_is::<RotationInProgress>()
    }

    /// A rotation confirmed as a retirement that can no longer be made: nothing
    /// was done.
    pub fn is_rotation_changed(&self) -> bool {
        self.io_is::<RotationChanged>()
    }

    /// The group changed while a rotation waited: nothing was reset.
    pub fn is_rotation_aborted(&self) -> bool {
        self.io_is::<RotationAborted>()
    }

    /// A rotation whose retirement was acknowledged but whose new identity could
    /// not be created.
    pub fn retired_not_reset(&self) -> Option<&RetiredNotReset> {
        self.io_ref::<RetiredNotReset>()
    }
}

fn not_saved(e: &io::Error) -> NodeError {
    NodeError::Io(io::Error::new(e.kind(), GroupNotSaved))
}

fn group_stopped(why: GroupStopped) -> NodeError {
    NodeError::Io(io::Error::other(why))
}

fn stopped() -> NodeError {
    NodeError::Io(io::Error::other(NodeStopped))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().try_into().unwrap_or(u64::MAX))
}

/// Makes a peer-supplied device name safe to store: no control or bidi format
/// characters (see [`crate::discovery::is_unsafe_name_char`]),
/// trimmed, at most 64 bytes (cut on a character boundary), never empty.
fn sanitize_name(raw: &str) -> String {
    let cleaned = crate::discovery::clean_name_chars(raw);
    let trimmed = cleaned.trim();
    let mut end = trimmed.len().min(MAX_NAME_BYTES);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let name = trimmed[..end].trim_end();
    if name.is_empty() {
        "machine".to_string()
    } else {
        name.to_string()
    }
}

/// The frame carrying a local `offer` to the connected `peer` (protocol minor
/// `minor`), or `None`: nothing for a blocked peer (sharing switched off for it, or
/// paused by a pending revocation), nor for a peer that is not an active member,
/// even if its connection is still registered.
fn offer_envelope_for(
    offer: &Offer,
    peer: DeviceId,
    minor: u32,
    blocked: &HashSet<DeviceId>,
    membership: &Membership,
) -> Option<Envelope> {
    if blocked.contains(&peer) || !membership.is_active(&peer) {
        return None;
    }
    offer_for_minor(offer, minor).map(|o| Envelope {
        body: Some(Body::Offer(o)),
    })
}

/// What to do when a second connection to the same peer becomes established.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Dup {
    /// Keep the established one, close the new one with `CLOSE_DUPLICATE`.
    KeepExisting,
    /// Use the new one, close the old one with `CLOSE_DUPLICATE`.
    Replace,
    /// Use the new one but keep the old one open (as standby): the peer dialed
    /// both and is the one that decides which to close.
    Standby,
}

/// Duplicate rule between an established connection dialed by `old` and a newly
/// established one dialed by `new`, as seen by `me`.
///
/// - Dialed by different sides: the one dialed by the smaller device id survives
///   (both sides compute the same answer whatever the arrival order).
/// - Dialed by the same side: only that side decides (it keeps its newest and
///   closes the older); the other side never closes either and just follows.
fn dup_decision(me: DeviceId, peer: DeviceId, old: DeviceId, new: DeviceId) -> Dup {
    if old != new {
        if new == me.min(peer) {
            Dup::Replace
        } else {
            Dup::KeepExisting
        }
    } else if new == me {
        Dup::Replace
    } else {
        Dup::Standby
    }
}

pub struct Node;

impl Node {
    /// Loads (or creates) the identity and membership in `data_dir`, binds the
    /// transport and starts the runtime. Must be called within a Tokio runtime.
    pub async fn start(opts: NodeOptions) -> Result<NodeHandle, NodeError> {
        let NodeOptions {
            data_dir,
            config,
            bind,
            port_overridden,
            large_files_blocked,
            mdns,
            protector,
            clipboard,
        } = opts;
        let mut config = config;
        std::fs::create_dir_all(&data_dir)?;
        // A Hyphen 0.1.x log is set aside unread (membership.rs): 0.2.0 starts
        // without a group. A failed rename changes nothing else: the old file is
        // never read anyway, and the old group is still reported.
        let set_aside = Membership::set_aside_old_file(&data_dir).unwrap_or_else(|e| {
            tracing::warn!(kind = ?e.kind(), error = %e, "cannot set the 0.1.x group file aside");
            false
        });
        if set_aside {
            tracing::info!("0.1.x group file set aside; this machine has no group");
        }
        // An unusable `config.toml` lost its privacy settings (`disabled_peers`, text
        // only, direct pairing): the node starts paused until the user resumes (A10).
        let paused = config.invalid_on_disk;
        if paused {
            tracing::warn!(
                "config.toml is invalid: defaults in use, the file will not be modified; \
                 sharing paused"
            );
        }
        let identity =
            // A group member's identity is never silently replaced: its peers know it
            // by this key (see `Identity::load_or_create_strict`).
            Identity::load_or_create_strict(
                &data_dir,
                protector.as_ref(),
                &config.device_name,
                !Membership::is_stored(&data_dir),
            )?;
        let me = identity.device_id();
        // A damaged group.pb has been set aside whole by `load` (logged there): no
        // group, reported to the user until a group is created or joined.
        let (membership, group_file_corrupt) = match Membership::load(&data_dir, me)? {
            LoadOutcome::Loaded(m) => (m, false),
            LoadOutcome::NoGroup => (Membership::empty(), false),
            LoadOutcome::Corrupt => (Membership::empty(), true),
        };
        // `disabled_peers` holds ids of the old group: cleared (and saved) with a
        // readable config, only while no group exists (also at each start while a
        // set-aside failed: harmless, without a group it refers to nobody). With a
        // 0.2.0 group present it is kept even if an old file was set aside now
        // (a downgrade then upgrade round trip): device ids survive the format
        // change, and clearing would silently share again with machines the user
        // switched off. An unreadable config is never touched.
        let no_group = membership.group_id().is_none();
        let old_group = Membership::old_file_present(&data_dir) && no_group;
        if (set_aside || old_group)
            && no_group
            && !config.invalid_on_disk
            && !config.disabled_peers.is_empty()
        {
            config.disabled_peers.clear();
            if let Err(e) = config.save(&data_dir) {
                tracing::warn!(kind = ?e.kind(), error = %e, "cannot save config.toml after setting the 0.1.x group aside");
            }
        }
        let transport = Arc::new(Transport::bind(&identity, bind)?);
        let local_addr = transport.local_addr();

        let discovery = if mdns {
            match Discovery::start(me, &config.device_name, local_addr.port()) {
                Ok(d) => Some(d),
                Err(e) => {
                    tracing::warn!(error = %e, "mDNS discovery unavailable; manual peers only");
                    None
                }
            }
        } else {
            None
        };

        if config.text_expiry().is_some() {
            // Received text left by a previous run (crash, kill) never expired: expire
            // it now (its HTML and RTF go with it; a received image stays).
            let cb = Arc::clone(&clipboard);
            match tokio::task::spawn_blocking(move || cb.expire_text_if_any_origin()).await {
                Ok(Ok(expired)) => tracing::debug!(expired, "leftover received text handled"),
                Ok(Err(e)) => {
                    tracing::warn!(kind = ?e.kind(), error = %e, "cannot expire leftover received text")
                }
                Err(e) => tracing::warn!(error = %e, "clipboard expiry task failed"),
            }
        }
        // Received content a previous run left on the clipboard (its files may still
        // be pasted from their received folder): placements keep that folder until a
        // write of this run replaces it, like `on_clipboard` within a run.
        let cb = Arc::clone(&clipboard);
        let on_clipboard = match tokio::task::spawn_blocking(move || cb.current_origin()).await {
            Ok(Ok(origin)) => origin,
            Ok(Err(e)) => {
                tracing::warn!(kind = ?e.kind(), error = %e, "cannot read the clipboard's origin");
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "clipboard origin task failed");
                None
            }
        };
        let watcher = Arc::clone(&clipboard);
        let snapshots = tokio::task::spawn_blocking(move || watcher.watch())
            .await
            .map_err(|e| NodeError::Io(io::Error::other(e)))?;

        let (msg_tx, msg_rx) = mpsc::unbounded_channel();
        let (clip_tx, clip_rx) = mpsc::unbounded_channel();
        // Kept for `events_since_start`: the events of the start (a damaged group
        // file, a saturated or overfull group) are emitted before anyone subscribes.
        let (events, first_events) = broadcast::channel(EVENT_CAPACITY);
        let mut engine = SyncEngine::new(SyncConfig::from_config(me, &config, large_files_blocked));
        if paused {
            // Nothing is served or offered yet: no effect to carry out.
            let _ = engine.handle(SyncInput::SetPaused(true), Instant::now(), now_ms());
        }

        let mut tasks = JoinSet::new();
        tasks.spawn(accept_loop(Arc::clone(&transport), msg_tx.clone()));
        let delivering = Arc::new(AtomicUsize::new(0));
        let large_files = config.large_files_on(large_files_blocked);
        let scan_limits = watch::channel(scan_limits_of(&config, large_files)).0;
        tasks.spawn(forward_clipboard(
            snapshots,
            msg_tx.clone(),
            clipboard.image_gate(),
            Arc::clone(&delivering),
            PREPARATIONS_NOTICE_DELAY,
            scan_limits.subscribe(),
        ));
        let write_gate: WriteGate = Arc::new(Mutex::new(0));
        tasks.spawn(clipboard_worker(
            Arc::clone(&clipboard),
            clip_rx,
            msg_tx.clone(),
            Arc::clone(&write_gate),
        ));
        // The one spelling of the receive folder, for downloads and purges alike (the
        // receive registry compares paths as spelled).
        let recus = data_dir.join(RECEIVED_DIR);
        let recus = std::path::absolute(&recus).unwrap_or(recus);
        // Only the offer id of what a previous run left is known: its folders are
        // those of that id now (none can be added to that set: this run's folders
        // are kept by their own names).
        let on_clipboard = match on_clipboard {
            Some(offer) => {
                let root = recus.clone();
                let names = tokio::task::spawn_blocking(move || offer_dir_names(&root, offer))
                    .await
                    .unwrap_or_default();
                Some(Placed {
                    offer: Some(offer),
                    write: 0,
                    folders: folder_names_of(names),
                })
            }
            None => None,
        };
        tasks.spawn(sweep_received(recus.clone()));
        #[cfg(feature = "test-util")]
        let serve_io_stall = Arc::new(IoStall::default());
        #[cfg(feature = "test-util")]
        let serve_close_stall = Arc::new(IoStall::default());

        let state = State {
            me,
            identity,
            data_dir,
            device_name: config.device_name.clone(),
            start_port: config.port,
            port_overridden,
            #[cfg(feature = "test-util")]
            serve_hold: tokio::sync::watch::channel(false).0,
            #[cfg(feature = "test-util")]
            serve_io_stall: Arc::clone(&serve_io_stall),
            #[cfg(feature = "test-util")]
            serve_close_stall: Arc::clone(&serve_close_stall),
            #[cfg(feature = "test-util")]
            download_hold: tokio::sync::watch::channel(false).0,
            #[cfg(feature = "test-util")]
            download_report_hold: tokio::sync::watch::channel(false).0,
            #[cfg(feature = "test-util")]
            download_reports_waiting: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "test-util")]
            test_hooks: TestHooks::default(),
            disabled: config.disabled_peer_ids(),
            blocked: config.disabled_peer_ids(),
            blocked_besides_stop: config.disabled_peer_ids(),
            scan_limits,
            large_files_blocked,
            config,
            paused,
            joining: false,
            unsaved: None,
            storage_notified: false,
            config_frozen: false,
            retry_scheduled: false,
            saturation_reported: false,
            overfull_reported: false,
            reported_pending: HashSet::new(),
            strict_not_applied: None,
            group_file_corrupt,
            retiring: None,
            crashed: false,
            received: VecDeque::new(),
            write_gate,
            last_placed: None,
            local_addr,
            membership,
            engine,
            transport,
            discovery,
            events: events.clone(),
            msg_tx: msg_tx.clone(),
            clip_tx,
            clipboard,
            tasks,
            next_gen: 0,
            pending: HashMap::new(),
            verifying: HashMap::new(),
            early_frames: HashMap::new(),
            peers: HashMap::new(),
            standby: HashMap::new(),
            standby_timeout: STANDBY_TIMEOUT,
            join_timeout: JOIN_TIMEOUT,
            window: None,
            window_gen: 0,
            outdated_notice_gen: None,
            pairing_busy: false,
            pairing_added: false,
            dials: HashMap::new(),
            manual_ids: HashMap::new(),
            protector,
            identity_reset: false,
            group_gen: 0,
            recus,
            purge_epoch: PurgeEpoch::default(),
            placement_epoch: None,
            on_clipboard,
            purge_on_write: None,
            placed: VecDeque::new(),
            unknown_writes: VecDeque::new(),
            next_folders: folder_names(),
            served: None,
            retired: Vec::new(),
            pulls: HashMap::new(),
            next_pull_epoch: 0,
            pull_grace: PULL_GRACE,
            large_cut: watch::channel(0).0,
            serving_total: 0,
            serving_by_peer: HashMap::new(),
            large_serving_total: 0,
            large_serving_by_peer: HashMap::new(),
            serves_started: 0,
            remote: None,
            draining: Vec::new(),
            virtual_placed: None,
            virtual_streams: Vec::new(),
            stopping: Arc::new(AtomicBool::new(false)),
            delivering,
            downloads_done: 0,
            next_token: 0,
            loop_turns: 0,
            inbound: InboundBudget::new(LARGE_INBOUND_BYTES, RESERVE_INBOUND_BYTES),
            presenting_slots: HandshakeQuota::new(usize::MAX, MAX_PRESENTING_PER_ADDR),
            max_presenting: MAX_PRESENTING,
            merges: MergeQueue::new(),
            membership_version: 0,
            rx_seq: 0,
            saturated_sends: Arc::new(tokio::sync::Semaphore::new(MAX_SATURATED_SENDS)),
            merge_jobs: Arc::new(AtomicUsize::new(0)),
            central_merges: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "test-util")]
            merge_hold: tokio::sync::watch::channel(false).0,
            #[cfg(feature = "test-util")]
            frames_stalled: false,
            #[cfg(feature = "test-util")]
            parked: VecDeque::new(),
        };
        let central = tokio::spawn(state.run(msg_rx));
        tracing::info!(id = %me.short(), %local_addr, "node started");
        Ok(NodeHandle {
            inner: Arc::new(Inner {
                me,
                local_addr,
                tx: msg_tx,
                events,
                first_events: Mutex::new(Some(first_events)),
                central: Mutex::new(Some(central)),
                #[cfg(feature = "test-util")]
                serve_io_stall,
                #[cfg(feature = "test-util")]
                serve_close_stall,
            }),
        })
    }
}

struct Inner {
    me: DeviceId,
    local_addr: SocketAddr,
    tx: mpsc::UnboundedSender<Msg>,
    /// Test hook shared with the central task (`stall_serve_io`).
    #[cfg(feature = "test-util")]
    serve_io_stall: Arc<IoStall>,
    #[cfg(feature = "test-util")]
    serve_close_stall: Arc<IoStall>,
    events: broadcast::Sender<NodeEvent>,
    /// The receiver created with the channel, holding the events since start (the
    /// last `EVENT_CAPACITY`); handed out once by `events_since_start`.
    first_events: Mutex<Option<broadcast::Receiver<NodeEvent>>>,
    central: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Inner {
    /// The last handle is gone: ask the central task to stop (without waiting).
    /// After [`NodeHandle::shutdown`] the channel is closed and this does nothing.
    fn drop(&mut self) {
        let (reply, _) = oneshot::channel();
        let _ = self.tx.send(Msg::Cmd(Cmd::Shutdown(reply)));
    }
}

/// Handle on a running node. Cheap to clone.
///
/// Call [`NodeHandle::shutdown`] to stop the node and wait for it. Dropping the
/// last handle also stops it, in the background (the same shutdown, not awaited).
#[derive(Clone)]
pub struct NodeHandle {
    inner: Arc<Inner>,
}

impl NodeHandle {
    pub fn device_id(&self) -> DeviceId {
        self.inner.me
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    pub fn events(&self) -> broadcast::Receiver<NodeEvent> {
        self.inner.events.subscribe()
    }

    /// The first call returns a receiver holding the events emitted since start
    /// (the last `EVENT_CAPACITY` of them: a damaged group file, a saturated or
    /// overfull group, pending changes, are reported before anyone can subscribe);
    /// later calls are [`NodeHandle::events`].
    pub fn events_since_start(&self) -> broadcast::Receiver<NodeEvent> {
        lock(&self.inner.first_events)
            .take()
            .unwrap_or_else(|| self.inner.events.subscribe())
    }

    /// `group.pb` was damaged at start and set aside (local trust rule 10): true
    /// until a group is created or joined.
    pub async fn group_file_corrupt(&self) -> bool {
        self.request(Cmd::GroupFileCorrupt)
            .await
            .unwrap_or_default()
    }

    /// The state of the group besides its members (banners of the window).
    pub async fn group_status(&self) -> GroupStatus {
        self.request(Cmd::GroupStatus).await.unwrap_or_default()
    }

    /// Approves a device listed in a pending change's `waits_for` (local trust rule
    /// 11), active or not: its changes, and those built on them, then count. Saved
    /// before it takes effect (an error: nothing changed). Refused
    /// (`Membership(NotMember)`) for a device that signed no stored entry.
    pub async fn approve_signer(&self, id: DeviceId) -> Result<(), NodeError> {
        self.request(|reply| Cmd::ApproveSigner(id, reply))
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Test helper: the next `n` saves of `group.pb` fail (0: none).
    #[cfg(feature = "test-util")]
    pub async fn fail_next_saves(&self, n: usize) {
        self.request(|reply| Cmd::FailNextSaves(n, reply)).await;
    }

    /// Test helper: the next `n` saves of `group.pb` replace the file, then fail
    /// their final flush (durability unknown: `store::DurabilityUnknown`).
    #[cfg(feature = "test-util")]
    pub async fn fail_next_flushes(&self, n: usize) {
        self.request(|reply| Cmd::FailNextFlushes(n, reply)).await;
    }

    /// Test helper: the next membership merge stops the node at `point`, as a crash
    /// would (nothing more is done, sent or saved; the transport is closed).
    #[cfg(feature = "test-util")]
    pub async fn crash_at(&self, point: Option<CrashPoint>) {
        self.request(|reply| Cmd::CrashAt(point, reply)).await;
    }

    /// Test helper: retries an unsaved membership state now (as the periodic retry).
    #[cfg(feature = "test-util")]
    pub async fn retry_save_now(&self) {
        self.request(Cmd::RetrySaveNow).await;
    }

    /// Test helper: while `stalled`, the writer of `peer`'s connection in use waits
    /// before writing each frame (frames stay queued).
    #[cfg(feature = "test-util")]
    pub async fn stall_writer(&self, peer: DeviceId, stalled: bool) {
        self.request(|reply| {
            Cmd::StallWriter(
                peer,
                if stalled {
                    StallAt::Frames
                } else {
                    StallAt::Nowhere
                },
                reply,
            )
        })
        .await;
    }

    /// Test helper: while `stalled`, the writer of `peer`'s connection in use waits
    /// after the first chunk of each offer frame (a slow reader, mid-frame).
    #[cfg(feature = "test-util")]
    pub async fn stall_mid_offer(&self, peer: DeviceId, stalled: bool) {
        let at = if stalled {
            StallAt::MidOffer
        } else {
            StallAt::Nowhere
        };
        self.request(|reply| Cmd::StallWriter(peer, at, reply))
            .await;
    }

    /// Test helper: frames queued for the writer of `peer`'s connection in use.
    #[cfg(feature = "test-util")]
    pub async fn queued_frames(&self, peer: DeviceId) -> usize {
        self.request(|reply| Cmd::QueuedFrames(peer, reply))
            .await
            .unwrap_or_default()
    }

    /// Test helper: while `stalled`, every blocking job of a serve (file checks,
    /// opens, reads) waits on its blocking-pool thread, as on a disk or network
    /// share that stopped answering; `false` lets them go on.
    #[cfg(feature = "test-util")]
    pub fn stall_serve_io(&self, stalled: bool) {
        self.inner.serve_io_stall.set(stalled);
    }

    /// Test helper: blocking jobs of serves waiting at `stall_serve_io` now.
    #[cfg(feature = "test-util")]
    pub fn serve_io_stalled(&self) -> usize {
        self.inner.serve_io_stall.waiting()
    }

    /// Test helper: while stalled, every close of a served source file waits on
    /// its blocking-pool thread (a share where closes hang); alse lets them go.
    #[cfg(feature = "test-util")]
    pub fn stall_serve_closes(&self, stalled: bool) {
        self.inner.serve_close_stall.set(stalled);
    }

    /// Test helper: closes of served files waiting at stall_serve_closes now.
    #[cfg(feature = "test-util")]
    pub fn serve_closes_stalled(&self) -> usize {
        self.inner.serve_close_stall.waiting()
    }

    /// Test helper: serves of `peer` running now, of both quotas
    /// (`serving_by_peer` and `large_serving_by_peer`).
    #[cfg(feature = "test-util")]
    pub async fn serving(&self, peer: DeviceId) -> usize {
        self.request(|reply| Cmd::Serving(peer, reply))
            .await
            .unwrap_or_default()
    }

    /// Test helper: while `stalled`, the central task parks every received frame
    /// (keeping its inbound budget) instead of handling it; `false` handles the
    /// parked frames in order.
    #[cfg(feature = "test-util")]
    pub async fn stall_frames(&self, stalled: bool) {
        self.request(|reply| Cmd::StallFrames(stalled, reply)).await;
    }

    /// Test helper: while `held`, finished membership merge jobs (member logs and
    /// presentations) wait before reporting their result.
    #[cfg(feature = "test-util")]
    pub async fn hold_merges(&self, held: bool) {
        self.request(|reply| Cmd::HoldMerges(held, reply)).await;
    }

    /// Test helper: the queue of membership merges now.
    #[cfg(feature = "test-util")]
    pub async fn merge_queue(&self) -> MergeQueueState {
        self.request(Cmd::MergeQueue).await.unwrap_or_default()
    }

    /// Test helper: replaces `MAX_PRESENTING_PER_ADDR` and `MAX_PRESENTING`.
    #[cfg(feature = "test-util")]
    pub async fn set_presenting_limits(&self, per_addr: usize, total: usize) {
        self.request(|reply| Cmd::SetPresentingLimits(per_addr, total, reply))
            .await;
    }

    /// Test helper: replaces the bound on queued member-log bytes.
    #[cfg(feature = "test-util")]
    pub async fn set_log_queue_bytes(&self, bytes: usize) {
        self.request(|reply| Cmd::SetLogQueueBytes(bytes, reply))
            .await;
    }

    /// Test helper: bytes of the node's inbound pools (large-frame and reserve) free now.
    #[cfg(feature = "test-util")]
    pub async fn inbound_budget_free(&self) -> usize {
        self.request(Cmd::InboundFree).await.unwrap_or_default()
    }

    /// Test helper: every frame body deadline becomes `deadline` (scaled; `None`:
    /// 5 s plus 1 s per MiB, at most 30 s).
    #[cfg(feature = "test-util")]
    pub async fn set_frame_body_deadline(&self, deadline: Option<Duration>) {
        self.request(|reply| Cmd::SetBodyDeadline(deadline, reply))
            .await;
    }

    /// Test helper: signs a checkpoint on this machine's heads (a local change of
    /// the stored set, saved then adopted like a revocation).
    #[cfg(feature = "test-util")]
    pub async fn checkpoint(&self) -> Result<(), NodeError> {
        self.request(Cmd::Checkpoint)
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    async fn request<T>(&self, make: impl FnOnce(oneshot::Sender<T>) -> Cmd) -> Option<T> {
        let (tx, rx) = oneshot::channel();
        self.inner.tx.send(Msg::Cmd(make(tx))).ok()?;
        rx.await.ok()
    }

    /// Opens a pairing window (creating the group if there is none) and returns its code.
    pub async fn open_pairing(&self) -> Result<PairingCode, NodeError> {
        self.request(Cmd::OpenPairing)
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Joins the group of the member at `addr` with the code it shows.
    /// Fails with `AlreadyInGroup` if this machine already belongs to a group.
    /// While it waits for the host, `open_pairing`, another `join`, `leave_group`,
    /// `reset_identity` and the rotations fail with
    /// [`NodeError::is_join_in_progress`].
    pub async fn join(&self, addr: SocketAddr, code: &str) -> Result<(), NodeError> {
        let code = PairingCode::parse(code).ok_or(NodeError::Pair(PairError::WrongCode))?;
        self.request(|reply| Cmd::Join { addr, code, reply })
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Active members, ourselves included.
    pub async fn members(&self) -> Vec<MemberStatus> {
        self.request(Cmd::Members).await.unwrap_or_default()
    }

    pub async fn discovered(&self) -> Vec<DiscoveredPeer> {
        self.request(Cmd::Discovered).await.unwrap_or_default()
    }

    /// Adds an address to dial (saved in `config.toml`) and dials it right away.
    pub async fn add_manual_peer(&self, addr: SocketAddr) {
        self.request(|reply| Cmd::AddManualPeer(addr, reply)).await;
    }

    pub async fn revoke(&self, id: DeviceId) -> Result<(), NodeError> {
        self.request(|reply| Cmd::Revoke(id, reply))
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Closes every connection and erases the local membership log; the identity is kept.
    pub async fn leave_group(&self) -> Result<(), NodeError> {
        self.request(Cmd::Leave)
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Leaves the group, moves the identity aside (quarantine) and creates a new
    /// one on disk; returns the new device id. This machine then has to be paired
    /// again (a revoked identity can never come back). The running node keeps the
    /// old identity on the network and refuses `open_pairing` / `join`: restart it.
    pub async fn reset_identity(&self) -> Result<DeviceId, NodeError> {
        self.request(Cmd::ResetIdentity)
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// What [`NodeHandle::rotate_identity`] would do now.
    pub async fn rotation_info(&self) -> RotationInfo {
        self.request(Cmd::RotationInfo).await.unwrap_or_default()
    }

    /// A new identity whose old key is retired first (plan decision 10; see
    /// `node/rotation.rs`). In a group with reachable members and a log that is
    /// not saturated: `retire`, save, send the log to every connected member, wait
    /// up to [`RETIRE_WAIT`] for a `MembershipSync` from a member whose entries
    /// contain the retirement, then reset the identity as `reset_identity` does
    /// (the old group log set aside; restart required): `Retired`. A member stores
    /// only valid entries, revokes the subject of every stored self-revocation and
    /// sends only saved states, so that member has applied and saved it (also in
    /// strict mode, also without approving the old key), and it spreads from
    /// there. The retirement is saved before it is sent: a failed save sends
    /// nothing (`NotRetired`). Without a reachable member, when removed elsewhere,
    /// or with `LogFull`: nothing is signed (it would be lost with the log), reset
    /// at once (`NotRetired`). An unsaved membership state that still cannot be
    /// saved refuses the rotation (nothing changes). While it waits, changes of the
    /// group are refused (`NodeError::is_rotation_in_progress`). No expectation
    /// is checked: the window uses [`NodeHandle::rotate_identity_expecting`].
    pub async fn rotate_identity(&self) -> Result<Rotation, NodeError> {
        self.request(|reply| Cmd::RotateIdentity(None, reply))
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// [`NodeHandle::rotate_identity`] for what the user confirmed, in `group`
    /// ([`RotationInfo::group`]): another group now, or a retirement confirmed that
    /// can no longer be made: nothing is done (`NodeError::is_rotation_changed`:
    /// ask again); a retirement confirmed whose save fails: nothing changes
    /// (`NodeError::is_retirement_not_saved`); confirmed without one, it retires
    /// anyway when it now can.
    pub async fn rotate_identity_expecting(
        &self,
        expect: RotationExpect,
        group: Option<crate::membership::GroupId>,
    ) -> Result<Rotation, NodeError> {
        self.request(|reply| Cmd::RotateIdentity(Some((expect, group)), reply))
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Test helper: while `fail`, a rotation fails after its wait (setting the old
    /// log aside), before the identity is reset.
    #[cfg(feature = "test-util")]
    pub async fn fail_rotation_finish(&self, fail: bool) {
        self.request(|reply| Cmd::FailRotationFinish(fail, reply))
            .await;
    }

    /// Test helper: while `blocked`, every connection with `peer` is closed at
    /// once (the link between the two machines is cut).
    #[cfg(feature = "test-util")]
    pub async fn block_peer(&self, peer: DeviceId, blocked: bool) {
        self.request(|reply| Cmd::BlockPeer(peer, blocked, reply))
            .await;
    }

    /// Pauses or resumes sharing. Resuming a node whose `config.toml` was invalid
    /// at start (`Config::invalid_on_disk`) first reads the file again: repaired (or
    /// deleted), it is put in use like a settings change, then sharing resumes, and
    /// `Ok(Some(Applied))` tells whether a restart is required as for
    /// [`NodeHandle::apply_config`] (a renamed device in a group included: see
    /// `State::reload_config`); still invalid -> `Err`
    /// ([`NodeError::is_config_still_unreadable`]), still paused. Otherwise `Ok(None)`.
    pub async fn set_paused(&self, paused: bool) -> Result<Option<Applied>, NodeError> {
        self.request(|reply| Cmd::SetPaused(paused, reply))
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Whether sharing is paused (`set_paused`). A node started with a
    /// `config.toml` that could not be read (`Config::invalid_on_disk`) starts
    /// paused: its privacy settings were lost.
    pub async fn is_paused(&self) -> bool {
        self.request(Cmd::IsPaused).await.unwrap_or_default()
    }

    /// The configuration in use (including `manual_peers` and `disabled_peers` the
    /// node changed). Once the node has stopped, `Config::default()` (not what is
    /// saved: read `config.toml` with `Config::load` for that).
    pub async fn config(&self) -> Config {
        self.request(Cmd::Config).await.unwrap_or_default()
    }

    /// Normalizes `new`, keeps the node's own `manual_peers`, `disabled_peers`,
    /// `deskflow_reminder_shown` and `invalid_on_disk`, saves `config.toml` (an error
    /// -> `Err(Io)`, nothing applied), then applies it live (sync engine, file
    /// transfer mode). `restart_required`: the port or the device name differs from
    /// the ones in use since start (both are used after a restart; the port never
    /// counts when it was given on the command line, see
    /// [`NodeOptions::port_overridden`]). A name change
    /// while in a group -> `Err(Membership(AlreadyInGroup))`, nothing saved. While a
    /// new name waits for the restart, `open_pairing` and `join` are refused
    /// ([`NodeError::is_rename_pending`]).
    pub async fn apply_config(&self, new: Config) -> Result<Applied, NodeError> {
        self.request(|reply| Cmd::ApplyConfig(Box::new(new), reply))
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Switches sharing with `id` on or off (`disabled_peers`, saved first: an error
    /// -> `Err(Io)`, nothing applied). `id` must be another active member, else
    /// `Err(Membership(NotMember))`.
    pub async fn set_peer_sharing(&self, id: DeviceId, enabled: bool) -> Result<(), NodeError> {
        self.request(|reply| Cmd::SetPeerSharing(id, enabled, reply))
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// Records that the one-time Deskflow reminder was shown (saved).
    pub async fn mark_deskflow_reminder_shown(&self) -> Result<(), NodeError> {
        self.request(Cmd::MarkDeskflowReminderShown)
            .await
            .unwrap_or_else(|| Err(stopped()))
    }

    /// A 0.1.x group was set aside on this machine and no group exists yet (the
    /// old file is present under either name; nothing of it is read).
    pub async fn old_group_closed(&self) -> bool {
        self.request(Cmd::OldGroupClosed).await.unwrap_or_default()
    }

    /// Test helper: the ALPN of every connection this node's transport negotiated
    /// so far (accepted or dialed, pairings included), in order.
    #[cfg(feature = "test-util")]
    pub async fn negotiated_alpns(&self) -> Vec<&'static [u8]> {
        self.request(Cmd::NegotiatedAlpns).await.unwrap_or_default()
    }

    /// Test helper: attempts left in the open pairing window (`None`: no window,
    /// or one in use by a pairing).
    #[cfg(feature = "test-util")]
    pub async fn pairing_attempts_left(&self) -> Option<u32> {
        self.request(Cmd::PairingAttemptsLeft).await.flatten()
    }

    /// Test helper: while `held`, serves this node grants wait before streaming
    /// (counted in `serves_started` already).
    #[cfg(feature = "test-util")]
    pub async fn hold_serves(&self, held: bool) {
        self.request(|reply| Cmd::HoldServes(held, reply)).await;
    }

    /// Test helper: while `held`, a download that ended (done or failed) waits
    /// before reporting its result to this node.
    #[cfg(feature = "test-util")]
    pub async fn hold_downloads(&self, held: bool) {
        self.request(|reply| Cmd::HoldDownloads(held, reply)).await;
    }

    /// Test helper: while `held`, the result of a download that ended is handed
    /// to a relay that waits before reporting it, out of reach of the download's
    /// abort: a late result, as if already queued when its offer was replaced.
    #[cfg(feature = "test-util")]
    pub async fn hold_download_reports(&self, held: bool) {
        self.request(|reply| Cmd::HoldDownloadReports(held, reply))
            .await;
    }

    /// Test helper: download results waiting in a relay (`hold_download_reports`).
    #[cfg(feature = "test-util")]
    pub async fn download_reports_waiting(&self) -> usize {
        self.request(Cmd::DownloadReportsWaiting)
            .await
            .unwrap_or_default()
    }

    /// Test helper: replaces `STANDBY_TIMEOUT` for the standby connections (an
    /// existing one too: its deadline counts from when it became a standby).
    #[cfg(feature = "test-util")]
    pub async fn set_standby_timeout(&self, timeout: Duration) {
        self.request(|reply| Cmd::SetStandbyTimeout(timeout, reply))
            .await;
    }

    /// Test helper: replaces `PULL_GRACE`, how long a member that stopped pulling
    /// a replaced large offer keeps it served (pulls under way too).
    #[cfg(feature = "test-util")]
    pub async fn set_pull_grace(&self, grace: Duration) {
        self.request(|reply| Cmd::SetPullGrace(grace, reply)).await;
    }

    /// Test helper: replaces `JOIN_TIMEOUT` for the joins started afterwards.
    #[cfg(feature = "test-util")]
    pub async fn set_join_timeout(&self, timeout: Duration) {
        self.request(|reply| Cmd::SetJoinTimeout(timeout, reply))
            .await;
    }

    /// Test helper: open connections to `peer` (established, standby and
    /// awaiting `Hello`).
    #[cfg(feature = "test-util")]
    pub async fn connection_count(&self, peer: DeviceId) -> usize {
        self.request(|reply| Cmd::ConnectionCount(peer, reply))
            .await
            .unwrap_or_default()
    }

    /// Test helper: fetch streams this node agreed to serve so far.
    #[cfg(feature = "test-util")]
    pub async fn serves_started(&self) -> usize {
        self.request(Cmd::ServesStarted).await.unwrap_or_default()
    }

    /// Test helper: downloads that ended (done or failed; an aborted one never ends).
    #[cfg(feature = "test-util")]
    pub async fn downloads_done(&self) -> usize {
        self.request(Cmd::DownloadsDone).await.unwrap_or_default()
    }

    /// Test helper: wakes of the central task so far (one per handled event,
    /// due dial or finished task), this request included.
    #[cfg(feature = "test-util")]
    pub async fn loop_turns(&self) -> u64 {
        self.request(Cmd::LoopTurns).await.unwrap_or_default()
    }

    /// Stops every task, closes the transport, expires received text still on the
    /// clipboard (when expiry is enabled; a received image stays), empties it if it
    /// holds received on-demand parts never pasted, and waits (bounded) for the
    /// runtime to end.
    pub async fn shutdown(self) {
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, self.request(Cmd::Shutdown)).await;
        let central = self
            .inner
            .central
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(central) = central {
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, central).await;
        }
    }
}

/// Test helper: the queue of membership merges ([`NodeHandle::merge_queue`]).
#[cfg(feature = "test-util")]
#[derive(Clone, Debug, Default)]
pub struct MergeQueueState {
    /// Presentations waiting (the running one excluded), and their bytes.
    pub presentations: usize,
    pub presentation_bytes: usize,
    /// Presentations alive (waiting or running), and their bytes.
    pub live_presentations: usize,
    pub live_presentation_bytes: usize,
    /// Member logs waiting, in queue order: the peer and the entry count.
    pub logs: Vec<(DeviceId, usize)>,
    /// Bytes counted against the member-log bound (the running log included).
    pub log_bytes: usize,
    /// Jobs refused as busy so far.
    pub busy: usize,
    /// A merge job is running (or holds its result: `hold_merges`).
    pub running: bool,
    /// Merge jobs run on the blocking pool so far.
    pub jobs_run: usize,
    /// Membership merges of received logs run on the central task (always 0).
    pub central_merges: usize,
}

enum Cmd {
    OpenPairing(oneshot::Sender<Result<PairingCode, NodeError>>),
    #[cfg(feature = "test-util")]
    StallFrames(bool, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    HoldMerges(bool, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    MergeQueue(oneshot::Sender<MergeQueueState>),
    #[cfg(feature = "test-util")]
    SetPresentingLimits(usize, usize, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    SetLogQueueBytes(usize, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    Checkpoint(oneshot::Sender<Result<(), NodeError>>),
    #[cfg(feature = "test-util")]
    InboundFree(oneshot::Sender<usize>),
    #[cfg(feature = "test-util")]
    SetBodyDeadline(Option<Duration>, oneshot::Sender<()>),
    Join {
        addr: SocketAddr,
        code: PairingCode,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    Members(oneshot::Sender<Vec<MemberStatus>>),
    Discovered(oneshot::Sender<Vec<DiscoveredPeer>>),
    AddManualPeer(SocketAddr, oneshot::Sender<()>),
    Revoke(DeviceId, oneshot::Sender<Result<(), NodeError>>),
    Leave(oneshot::Sender<Result<(), NodeError>>),
    ResetIdentity(oneshot::Sender<Result<DeviceId, NodeError>>),
    RotationInfo(oneshot::Sender<RotationInfo>),
    RotateIdentity(
        Option<(RotationExpect, Option<crate::membership::GroupId>)>,
        oneshot::Sender<Result<Rotation, NodeError>>,
    ),
    #[cfg(feature = "test-util")]
    FailRotationFinish(bool, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    BlockPeer(DeviceId, bool, oneshot::Sender<()>),
    SetPaused(bool, oneshot::Sender<Result<Option<Applied>, NodeError>>),
    IsPaused(oneshot::Sender<bool>),
    Config(oneshot::Sender<Config>),
    ApplyConfig(Box<Config>, oneshot::Sender<Result<Applied, NodeError>>),
    SetPeerSharing(DeviceId, bool, oneshot::Sender<Result<(), NodeError>>),
    MarkDeskflowReminderShown(oneshot::Sender<Result<(), NodeError>>),
    OldGroupClosed(oneshot::Sender<bool>),
    GroupFileCorrupt(oneshot::Sender<bool>),
    GroupStatus(oneshot::Sender<GroupStatus>),
    ApproveSigner(DeviceId, oneshot::Sender<Result<(), NodeError>>),
    #[cfg(feature = "test-util")]
    FailNextSaves(usize, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    FailNextFlushes(usize, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    CrashAt(Option<CrashPoint>, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    RetrySaveNow(oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    StallWriter(DeviceId, StallAt, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    Serving(DeviceId, oneshot::Sender<usize>),
    #[cfg(feature = "test-util")]
    QueuedFrames(DeviceId, oneshot::Sender<usize>),
    #[cfg(feature = "test-util")]
    NegotiatedAlpns(oneshot::Sender<Vec<&'static [u8]>>),
    #[cfg(feature = "test-util")]
    PairingAttemptsLeft(oneshot::Sender<Option<u32>>),
    #[cfg(feature = "test-util")]
    ConnectionCount(DeviceId, oneshot::Sender<usize>),
    #[cfg(feature = "test-util")]
    ServesStarted(oneshot::Sender<usize>),
    #[cfg(feature = "test-util")]
    HoldServes(bool, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    HoldDownloads(bool, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    HoldDownloadReports(bool, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    DownloadReportsWaiting(oneshot::Sender<usize>),
    #[cfg(feature = "test-util")]
    SetStandbyTimeout(Duration, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    SetPullGrace(Duration, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    SetJoinTimeout(Duration, oneshot::Sender<()>),
    #[cfg(feature = "test-util")]
    DownloadsDone(oneshot::Sender<usize>),
    #[cfg(feature = "test-util")]
    LoopTurns(oneshot::Sender<u64>),
    Shutdown(oneshot::Sender<()>),
}

/// Everything the central task reacts to. Deliberately not `Debug`: it carries
/// clipboard content and offers.
enum Msg {
    Cmd(Cmd),
    Incoming(Incoming),
    /// A local snapshot, with its delivery token (dropped once handled).
    Clip(ClipboardSnapshot, Delivery),
    /// A local copy has waited `PREPARATIONS_NOTICE_DELAY` at the cap on
    /// preparations. `told` (once per episode) was set by the forwarder: the central
    /// task clears it when it says nothing, so that a later copy is still reported.
    PreparationsStuck {
        copy: LocalCopy,
        told: Arc<AtomicBool>,
    },
    /// Look again whether the held immediate write can go (see `State::finish_immediate`).
    RetryImmediate,
    WriteDone {
        offer: OfferId,
        seq: u32,
        /// The write's local token (`State::placing`).
        write: u64,
    },
    /// The worker skipped the write `write` (a later one was queued): it never
    /// lands and is never reported otherwise.
    WriteSkipped {
        write: u64,
    },
    /// The write failed; `outcome_unknown`: timed out or task failed (it may land).
    WriteFailed {
        offer: OfferId,
        outcome_unknown: bool,
        /// The write's local token (`State::placing`).
        write: u64,
    },
    Expired(OfferId),
    Dialed {
        target: DialTarget,
        result: Result<(Connection, DeviceId), TransportError>,
    },
    /// A frame read on connection `gen`, with its inbound budget (released once
    /// the frame was handled, or when it is dropped unhandled).
    Frame {
        peer: DeviceId,
        gen: u64,
        env: Envelope,
        permit: Option<FramePermit>,
    },
    ConnClosed {
        peer: DeviceId,
        gen: u64,
    },
    PairAdd {
        peer: DeviceId,
        name: String,
        /// `State::group_gen` when the pairing connection was accepted.
        group_gen: u64,
        reply: oneshot::Sender<Result<Vec<SignedEntry>, NodeError>>,
    },
    /// Always sent when a host pairing task ends (even by panic or abort).
    PairDone {
        window: Option<PairingWindow>,
        window_gen: u64,
        paired: bool,
    },
    /// A presented log merged off the central task into a copy of the log as it
    /// was at `group_gen` and `version` (`checked` is `None` if the merge failed).
    Presented {
        gen: u64,
        group_gen: u64,
        version: u64,
        item: PresentationItem,
        checked: Option<Membership>,
    },
    /// A member's log merged off the central task (see [`Merged`]).
    Merged(Box<Merged>),
    /// A merge job ended without reporting (it panicked or was aborted): the next
    /// one may start; `gen`, a presentation's connection, is closed.
    MergeLost {
        gen: Option<u64>,
    },
    JoinDone {
        addr: SocketAddr,
        /// `State::group_gen` when the join started: stale once a leave or an
        /// identity reset ran meanwhile.
        group_gen: u64,
        /// The host's TLS identity (of the pairing connection) and the group log.
        result: Result<(DeviceId, Vec<SignedEntry>), NodeError>,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    /// A join task ended without `JoinDone` (it panicked or was aborted).
    JoinLost,
    /// Time to retry saving the unsaved membership state (`StorageFailed`).
    RetrySave,
    /// A rotation's `RETIRE_WAIT` is over (see `node/rotation.rs`).
    RetireTimeout,
    /// A fetch stream of connection `gen` sent its request: answered with what to
    /// stream, under which limit (and the guard holding its serve slot), or a
    /// refusal status.
    FetchRequest {
        peer: DeviceId,
        gen: u64,
        request: FetchRequest,
        reply: oneshot::Sender<Result<Grant, FetchStatus>>,
    },
    /// A serve of `peer` ended (sent by its `ServeGuard`); `large`: it counted
    /// against the large-serve quota; `pull`: the pull (offer, epoch) it was
    /// granted under, if it served a file of a file offer pulled file by file.
    ServeDone {
        peer: DeviceId,
        large: bool,
        pull: Option<(OfferId, u64)>,
    },
    /// The clipboard asks for a delayed format (from `NodeRender`, clipboard thread)
    /// of the placement `placement` (its local token: an offer id is chosen by a
    /// peer, and another member may reuse it).
    Render {
        placement: u64,
        offer: OfferId,
        kind: RenderKind,
        reply: std::sync::mpsc::Sender<Result<Rendered, FetchFailure>>,
    },
    /// A download ended: `token`, its unique local token, with the source and the
    /// `group_gen` it was started for (see `State::on_download_done`).
    DownloadDone {
        token: u64,
        from: DeviceId,
        group_gen: u64,
        kind: RenderKind,
        result: Result<Rendered, FetchFailure>,
    },
    /// An offer frame of `gen` was dropped unread: its file list was over the caps.
    OversizedOffer {
        peer: DeviceId,
        gen: u64,
    },
    /// A pasting application opens file `index` (`size` bytes, checked against
    /// `hash` if any) of the virtual files of `offer` by `from`, placed in the
    /// group `group_gen` (from `NodeOpenFile`, on the application's thread).
    OpenVirtual {
        offer: OfferId,
        from: DeviceId,
        group_gen: u64,
        index: usize,
        size: u64,
        hash: Option<[u8; HASH_LEN]>,
        reply: std::sync::mpsc::Sender<Result<FileStreamReader, FetchFailure>>,
    },
    /// A read of a virtual file failed (sent once per stream by its
    /// `ReportingStream`).
    StreamFailed(FetchFailure),
}

/// A member's log `log`, received from `from` with reception number `seq`, merged
/// off the central task into a copy of the merge base (the unsaved state of this
/// group if there was one: `had_unsaved`, else the adopted state) as it was at
/// `group_gen` and `version`. `result`: the candidate and whether its stored set
/// changed (`MergeOutcome::changed`); `None` if the merge failed.
struct Merged {
    from: DeviceId,
    seq: u64,
    group_gen: u64,
    version: u64,
    had_unsaved: bool,
    log: Vec<SignedEntry>,
    result: Option<(Membership, bool)>,
}

/// Reports a merge job's end to the central task: its result, or `MergeLost` if
/// it is dropped without one (panic, abort), so the queue never waits forever.
struct MergeReport {
    tx: mpsc::UnboundedSender<Msg>,
    gen: Option<u64>,
    sent: bool,
}

impl MergeReport {
    fn send(mut self, msg: Msg) {
        self.sent = true;
        let _ = self.tx.send(msg);
    }
}

impl Drop for MergeReport {
    fn drop(&mut self) {
        if !self.sent {
            let _ = self.tx.send(Msg::MergeLost { gen: self.gen });
        }
    }
}

thread_local! {
    /// Set while the central task handles a message (test counter of merges of
    /// received logs run there, which must stay 0).
    static ON_CENTRAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Merges `entries` into `base`: the one place a received log (a member's or a
/// presented one) is merged. Runs on the blocking pool; counts a run on the
/// central task in `central` (never expected).
fn merge_received(base: &mut Membership, entries: Vec<SignedEntry>, central: &AtomicUsize) -> bool {
    if ON_CENTRAL.with(std::cell::Cell::get) {
        central.fetch_add(1, Ordering::SeqCst);
    }
    base.merge(entries).changed
}

/// Reports a join task's end to the central task: its `JoinDone`, or `JoinLost`
/// if it is dropped without one (panic, abort), so `State::joining` never stays
/// set.
struct JoinGuard {
    tx: mpsc::UnboundedSender<Msg>,
    sent: bool,
}

impl JoinGuard {
    fn done(mut self, msg: Msg) {
        self.sent = true;
        let _ = self.tx.send(msg);
    }
}

impl Drop for JoinGuard {
    fn drop(&mut self) {
        if !self.sent {
            let _ = self.tx.send(Msg::JoinLost);
        }
    }
}

/// Holds one serve slot of `peer`; frees it (`ServeDone`) when dropped, however the
/// serve ends (done, failed, aborted), so the counters cannot leak. Wrapped in the
/// serve's `ServeSlot`, it is dropped only once every blocking job of the serve
/// has returned as well.
struct ServeGuard {
    tx: mpsc::UnboundedSender<Msg>,
    peer: DeviceId,
    /// The slot is one of the large-serve quota (`ServeLimit::Idle`).
    large: bool,
    /// The pull (offer, epoch) this serve counts in (`State::pulls`).
    pull: Option<(OfferId, u64)>,
    /// Test hook (`hold_serves`): the serve waits while it reads `true`.
    #[cfg(feature = "test-util")]
    hold: tokio::sync::watch::Receiver<bool>,
    /// Test hook (`stall_serve_io`): the serve's blocking jobs wait while it is on.
    #[cfg(feature = "test-util")]
    io_stall: Arc<IoStall>,
    /// Test hook (stall_serve_closes): the serve's file closes wait while it is on.
    #[cfg(feature = "test-util")]
    close_stall: Arc<IoStall>,
}

impl Drop for ServeGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::ServeDone {
            peer: self.peer,
            large: self.large,
            pull: self.pull,
        });
    }
}

/// What the central task grants a fetch request: the job, its limit, the guard
/// of its slot and, for a file of a large offer, the receiver of
/// `State::large_cut` (taken at the grant: a later bump stops the serve).
/// `serve_fetch` takes the job, the limit and the receiver out before it wraps
/// the guard in the serve's `ServeSlot`.
struct Grant {
    job: ServeJob,
    limit: ServeLimit,
    guard: ServeGuard,
    cut: Option<watch::Receiver<u64>>,
}

/// A member pulling the files of a large offer (`State::pulls`). Live while one
/// of its serves runs (`active`) or its last one ended (`last_end`) less than
/// the grace ago. `epoch` tells it from an earlier pull of the same member and
/// offer, which a serve stuck in its disk work may report the end of late.
#[derive(Debug)]
struct Pull {
    active: usize,
    last_end: Option<Instant>,
    epoch: u64,
}

impl Pull {
    fn live(&self, now: Instant, grace: Duration) -> bool {
        self.active > 0
            || self
                .last_end
                .is_some_and(|end| now.saturating_duration_since(end) < grace)
    }
}

/// Serves running when a request comes: v1 ones (`Total`), in all and of the
/// asking peer, and large ones (`Idle`), counted apart.
#[derive(Clone, Copy, Debug, Default)]
struct ServeLoad {
    total: usize,
    of_peer: usize,
    large: usize,
    large_of_peer: usize,
}

/// The node's [`Render`]: asks the central task for a delayed format and waits for
/// it on the clipboard thread, at most `RENDER_TIMEOUT`. Once the node is shutting
/// down (`stopping`), a render is answered `SourceGone` at once, even one already
/// waiting: the central task no longer answers, and the final clear must not wait
/// behind a blocked clipboard thread.
struct NodeRender {
    tx: mpsc::UnboundedSender<Msg>,
    stopping: Arc<AtomicBool>,
    /// The local token of the placement it renders (`RemoteOffer::placement`).
    placement: u64,
}

/// How often a waiting render looks at the shutdown flag.
const RENDER_POLL: Duration = Duration::from_millis(50);

impl Render for NodeRender {
    fn render(&self, offer: OfferId, kind: RenderKind) -> Result<Rendered, FetchFailure> {
        use std::sync::mpsc::RecvTimeoutError;
        if self.stopping.load(Ordering::SeqCst) {
            return Err(FetchFailure::SourceGone);
        }
        let (reply, rx) = std::sync::mpsc::channel();
        let render = Msg::Render {
            placement: self.placement,
            offer,
            kind,
            reply,
        };
        if self.tx.send(render).is_err() {
            return Err(FetchFailure::SourceGone); // the node is gone
        }
        let deadline = Instant::now() + RENDER_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(FetchFailure::Timeout);
            }
            match rx.recv_timeout(left.min(RENDER_POLL)) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout) if self.stopping.load(Ordering::SeqCst) => {
                    return Err(FetchFailure::SourceGone);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(FetchFailure::SourceGone),
            }
        }
    }
}

/// The node's [`OpenFile`] for the virtual files of one placement (`from`'s
/// offer, `manifest`, placed in the group `group_gen`). Runs on the pasting
/// application's threads, possibly long after the offer left the clipboard: it
/// never calls into the runtime and never holds a connection. It asks the
/// central task (`Msg::OpenVirtual`), which decides under its own rules and
/// starts the stream among its tasks, and waits at most `REQUEST_TIMEOUT`,
/// looking at `stopping` every `RENDER_POLL` as [`NodeRender`] does: once the
/// node stops, an open is answered `SourceGone` at once.
struct NodeOpenFile {
    tx: mpsc::UnboundedSender<Msg>,
    stopping: Arc<AtomicBool>,
    from: DeviceId,
    group_gen: u64,
    manifest: FileManifest,
}

impl OpenFile for NodeOpenFile {
    fn open(&self, offer: OfferId, index: usize) -> Result<Box<dyn FileStream>, FetchFailure> {
        use std::sync::mpsc::RecvTimeoutError;
        if self.stopping.load(Ordering::SeqCst) {
            return Err(FetchFailure::SourceGone);
        }
        let Some((_, size, hash)) = self.manifest.files().nth(index) else {
            return Err(FetchFailure::SourceGone);
        };
        let (reply, rx) = std::sync::mpsc::channel();
        let open = Msg::OpenVirtual {
            offer,
            from: self.from,
            group_gen: self.group_gen,
            index,
            size,
            hash: hash.copied(),
            reply,
        };
        if self.tx.send(open).is_err() {
            return Err(FetchFailure::SourceGone); // the node is gone
        }
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let reader = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // A reader sent later is dropped with `rx`: its stream stops.
                return Err(FetchFailure::Timeout);
            }
            match rx.recv_timeout(left.min(RENDER_POLL)) {
                Ok(result) => break result?,
                Err(RecvTimeoutError::Timeout) if self.stopping.load(Ordering::SeqCst) => {
                    return Err(FetchFailure::SourceGone);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(FetchFailure::SourceGone),
            }
        };
        Ok(Box::new(ReportingStream {
            inner: reader,
            tx: self.tx.clone(),
            reported: false,
        }))
    }
}

/// A virtual file's stream that tells the central task of its first failed read
/// (`Msg::StreamFailed`, raising `NodeEvent::TransferFailed`). Dropping it before
/// the end is not a failure.
struct ReportingStream {
    inner: FileStreamReader,
    tx: mpsc::UnboundedSender<Msg>,
    reported: bool,
}

impl FileStream for ReportingStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure> {
        let result = self.inner.read(buf);
        if let Err(failure) = result {
            if !self.reported {
                self.reported = true;
                // The node may be gone: nobody to tell.
                let _ = self.tx.send(Msg::StreamFailed(failure));
            }
        }
        result
    }
}

/// Download state of one on-demand part of the remote offer.
enum Slot {
    Idle,
    Running {
        /// Renders waiting for this download (pastes made meanwhile).
        waiters: Vec<std::sync::mpsc::Sender<Result<Rendered, FetchFailure>>>,
        abort: AbortHandle,
        /// This download's unique local token, carried by its `DownloadDone`.
        token: u64,
    },
    /// Downloaded: a second paste gets it again, with no new transfer.
    Done(Rendered),
}

/// Content written (or being written) to the clipboard, and the received folders
/// its files may be pasted from, by name (`offer`: `None` for a local re-copy of
/// received files, F13). Purges keep folders by name, never by offer id: a peer
/// chooses the id and may reuse it, and every download of it has its own folder.
#[derive(Clone)]
struct Placed {
    offer: Option<OfferId>,
    /// The write's local token (`State::placing`); 0 for content not written by
    /// this run (left by a previous run, or a local re-copy).
    write: u64,
    folders: FolderNames,
}

/// The received offer with on-demand parts last placed on the clipboard.
struct RemoteOffer {
    offer: OfferId,
    from: DeviceId,
    parts: RemoteParts,
    immediate: bool,
    /// `immediat`: the inline parts, written together with the downloaded ones.
    content: Option<ClipboardContent>,
    files: Slot,
    image: Slot,
    /// `immediat`: when the ready write started waiting for local copies (M9).
    held_since: Option<Instant>,
    /// Unique local token of this placement: a render asks for it (`offer` is
    /// chosen by a peer, and another member may reuse it).
    placement: u64,
    /// The received folders of this placement's downloads (named before made).
    folders: FolderNames,
}

impl RemoteOffer {
    /// The running download of `kind` is the one `token` names.
    fn runs(&self, kind: RenderKind, token: u64) -> bool {
        let slot = match kind {
            RenderKind::Files => &self.files,
            RenderKind::Image => &self.image,
        };
        matches!(slot, Slot::Running { token: t, .. } if *t == token)
    }

    /// Renders waiting on a running download (pastes in progress).
    fn waiting(&self) -> usize {
        [&self.files, &self.image]
            .into_iter()
            .map(|s| match s {
                Slot::Running { waiters, .. } => waiters.len(),
                _ => 0,
            })
            .sum()
    }

    fn offers(&self, kind: RenderKind) -> bool {
        match kind {
            RenderKind::Files => self.parts.files.is_some(),
            RenderKind::Image => self.parts.image.is_some(),
        }
    }

    fn slot(&mut self, kind: RenderKind) -> &mut Slot {
        match kind {
            RenderKind::Files => &mut self.files,
            RenderKind::Image => &mut self.image,
        }
    }

    /// A download of `kind` ended: its waiters get `result`, the slot becomes `Done`
    /// (or `Idle` again on a failure). `false` if no download of `kind` was running.
    fn settle(&mut self, kind: RenderKind, result: &Result<Rendered, FetchFailure>) -> bool {
        let slot = self.slot(kind);
        let Slot::Running { waiters, .. } = std::mem::replace(slot, Slot::Idle) else {
            return false;
        };
        if let Ok(rendered) = result {
            *slot = Slot::Done(rendered.clone());
        }
        for w in waiters {
            let _ = w.send(result.clone());
        }
        true
    }

    /// Every part it carries is downloaded.
    fn complete(&self) -> bool {
        (self.parts.files.is_none() || matches!(self.files, Slot::Done(_)))
            && (self.parts.image.is_none() || matches!(self.image, Slot::Done(_)))
    }
}

impl Drop for RemoteOffer {
    /// Replaced or dropped: its running downloads stop and their waiters get `SourceGone`.
    fn drop(&mut self) {
        for slot in [&mut self.files, &mut self.image] {
            if let Slot::Running { waiters, abort, .. } = std::mem::replace(slot, Slot::Idle) {
                abort.abort();
                for w in waiters {
                    let _ = w.send(Err(FetchFailure::SourceGone));
                }
            }
        }
    }
}

/// Deliberate close of a connection: queued frames are discarded, `last` (if
/// any) is written, the stream finished, then the connection closed with `code`.
struct CloseReq {
    last: Option<Envelope>,
    code: u32,
}

/// The write the clipboard worker last decided to perform (its local token),
/// shared with the central task. The worker decides to perform or skip a write,
/// and records it here, while holding it; the central task sends a write while
/// holding it (`State::placing`). So a write sent finds every earlier write either
/// started (its token is at most this one) or certainly skipped.
type WriteGate = Arc<Mutex<u64>>;

enum ClipOp {
    /// The content, with the write's local token (echoed by its report).
    Write(OfferId, u64, ClipboardContent),
    /// `write_remote_on_demand`.
    WriteOnDemand(OfferId, u64, ClipboardContent, OnDemand),
    /// Removes the text-like parts of a received offer (an image stays).
    ExpireText(OfferId),
    /// `Clipboard::clear_unrendered_if_origin` (a withdrawn offer's delayed formats).
    ClearUnrendered(OfferId),
}

impl ClipOp {
    /// The write's offer and local token, for a write.
    fn write(&self) -> Option<(OfferId, u64)> {
        match self {
            ClipOp::Write(offer, write, _) | ClipOp::WriteOnDemand(offer, write, ..) => {
                Some((*offer, *write))
            }
            ClipOp::ExpireText(_) | ClipOp::ClearUnrendered(_) => None,
        }
    }
}

/// Remote writes awaiting their report remembered for `Received` (the worker skips a
/// write superseded by a queued one, which is then never reported).
const MAX_UNREPORTED_WRITES: usize = 8;
/// Writes with an unknown outcome whose folders purges keep (`unknown_writes`).
const MAX_UNKNOWN_WRITES: usize = 4;

/// A target `schedule_dials` may dial, its addresses and expected identity.
type DialCandidate = (DialTarget, Vec<SocketAddr>, Option<DeviceId>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum DialTarget {
    /// A member, at its discovered addresses.
    Member(DeviceId),
    /// A manual address, whatever identity answers there.
    Manual(SocketAddr),
}

struct DialState {
    next: Instant,
    backoff: Duration,
    in_flight: bool,
}

/// Frames received while a presentation is verified, bounded in count and bytes.
/// Each keeps its inbound budget (amendment 4) until it is replayed or dropped.
#[derive(Default)]
struct EarlyFrames {
    frames: Vec<(Envelope, Option<FramePermit>)>,
    bytes: usize,
}

impl EarlyFrames {
    /// Buffers `env`; `false` (nothing kept) once a bound would be exceeded.
    fn push(&mut self, env: Envelope, permit: Option<FramePermit>) -> bool {
        let len = prost::Message::encoded_len(&env);
        if self.frames.len() >= MAX_EARLY_FRAMES || self.bytes + len > MAX_EARLY_BYTES {
            return false;
        }
        self.bytes += len;
        self.frames.push((env, permit));
        true
    }
}

/// Largest frame read next on a connection: a presenting peer is held to a small
/// limit until its log is accepted (`admitted`), whatever it sent meanwhile.
fn next_frame_limit(presentation: bool, admitted: bool) -> usize {
    if presentation && !admitted {
        MAX_PRE_ADMISSION_FRAME_BYTES
    } else {
        hyphen_proto::MAX_FRAME_LEN
    }
}

struct ConnInfo {
    conn: Connection,
    /// Frames for the writer; bounded so a peer that stops reading is detected.
    tx: mpsc::Sender<Envelope>,
    /// Asks the writer for a deliberate close (taken once).
    close: Option<oneshot::Sender<CloseReq>>,
    peer: DeviceId,
    /// Device that dialed this connection.
    initiator: DeviceId,
    gen: u64,
    dial: Option<DialTarget>,
    /// The peer is (or was accepted as) a member: frames may be sent to it.
    /// `false` while an unknown peer's presentation is awaited.
    authorized: bool,
    /// Shared with the reader: set once the peer is accepted, which lifts the
    /// small pre-admission frame limit.
    admitted: Arc<AtomicBool>,
    /// Minor protocol version from the peer's `Hello` (0 until it arrives). Below
    /// `RICH_FORMATS_MINOR` the peer only gets text offers.
    proto_minor: u32,
    /// Fetch streams of this connection being handled (shared with its reader).
    serves: Arc<Mutex<ServeTasks>>,
    /// When it last became a standby (`add_standby`); `None` otherwise.
    standby_since: Option<Instant>,
    /// Shared with the writer: set while nothing may be shared with the peer
    /// (blocked, or the group shares nothing); the writer then drops any `Offer`
    /// still queued instead of writing it, and cuts off one being written.
    blocked: Arc<BlockFlag>,
    /// An unknown peer's incoming connection: its address's presentation slot
    /// (`MAX_PRESENTING_PER_ADDR`), moved into the presentation's work item when
    /// the presented log arrives.
    slot: Option<HandshakeGuard>,
    /// Test hooks (`stall_writer`, `stall_mid_offer`): where the writer waits.
    #[cfg(feature = "test-util")]
    stall: tokio::sync::watch::Sender<StallAt>,
}

impl ConnInfo {
    /// Stops every fetch stream of this connection (each serve resets its stream).
    fn abort_serves(&self) {
        lock(&self.serves).abort_all();
    }

    /// Queues a frame. `false` means the queue is full: the peer is too slow.
    /// A closed queue (the writer already ended) is not reported: the
    /// connection's `ConnClosed` follows.
    fn queue(&self, env: Envelope) -> bool {
        !matches!(
            self.tx.try_send(env),
            Err(mpsc::error::TrySendError::Full(_))
        )
    }

    /// Asks the writer to flush `last` and close with `code`; a guard task
    /// force-closes the connection after `FLUSH_TIMEOUT` whatever the writer does.
    fn close_flushed(mut self, last: Option<Envelope>, code: u32, tasks: &mut JoinSet<()>) {
        if let Some(close) = self.close.take() {
            let _ = close.send(CloseReq { last, code });
        }
        let conn = self.conn;
        tasks.spawn(async move {
            tokio::time::sleep(FLUSH_TIMEOUT).await;
            conn.close(code.into(), b"");
        });
    }
}

/// Reports the end of a host pairing task to the central task when dropped,
/// so `pairing_busy` is reset even if the task panics or is aborted.
struct PairGuard {
    tx: mpsc::UnboundedSender<Msg>,
    window: Option<PairingWindow>,
    window_gen: u64,
    paired: bool,
}

impl Drop for PairGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::PairDone {
            window: self.window.take(),
            window_gen: self.window_gen,
            paired: self.paired,
        });
    }
}

struct State {
    me: DeviceId,
    identity: Identity,
    data_dir: PathBuf,
    /// Settings in use (saved in `config.toml`); `manual_peers`, `disabled_peers`,
    /// `deskflow_reminder_shown` and `invalid_on_disk` are owned here (F3).
    config: Config,
    /// See [`NodeOptions::large_files_blocked`].
    large_files_blocked: bool,
    /// `scan_limits_of` the settings in use, read by `forward_clipboard` as each
    /// preparation starts.
    scan_limits: watch::Sender<ScanLimits>,
    /// Device name at start (Hello, pairing): a renamed one is used after a restart.
    device_name: String,
    /// `config.port` at start (what `restart_required` compares with).
    start_port: u16,
    /// See [`NodeOptions::port_overridden`]: the port never needs a restart.
    port_overridden: bool,
    /// Test hook: while `true`, granted serves wait before streaming.
    #[cfg(feature = "test-util")]
    serve_hold: tokio::sync::watch::Sender<bool>,
    #[cfg(feature = "test-util")]
    serve_io_stall: Arc<IoStall>,
    #[cfg(feature = "test-util")]
    serve_close_stall: Arc<IoStall>,
    /// Test hook: while `true`, a finished download waits before reporting.
    #[cfg(feature = "test-util")]
    download_hold: tokio::sync::watch::Sender<bool>,
    /// Test hook: while `true`, a download's result is reported by a detached
    /// relay (`hold_download_reports`).
    #[cfg(feature = "test-util")]
    download_report_hold: tokio::sync::watch::Sender<bool>,
    /// Test hook: download results waiting in such a relay.
    #[cfg(feature = "test-util")]
    download_reports_waiting: Arc<AtomicUsize>,
    /// Test hooks of the membership saves (`fail_next_saves`, `crash_at`).
    #[cfg(feature = "test-util")]
    test_hooks: TestHooks,
    /// `config.disabled_peers` as ids (the user's switches).
    disabled: HashSet<DeviceId>,
    /// `disabled ∪ membership.paused()`, plus every peer while the group shares
    /// nothing (`sharing_stopped`): nothing is offered to, accepted from, fetched
    /// from or served to them; it is the sync engine's `disabled_peers`. Recomputed
    /// (`refresh_blocked`) after every membership change, trust, settings or pause
    /// change, and at start.
    blocked: HashSet<DeviceId>,
    /// The peers blocked for themselves (`blocked_peers_besides_stop`), as of the
    /// last `refresh_blocked` (see `observes_clock_of`).
    blocked_besides_stop: HashSet<DeviceId>,
    /// Set through `set_paused` (or at start with an unreadable `config.toml`):
    /// part of `sharing_stopped`.
    paused: bool,
    /// A join of this machine waits for its host (`start_join` until its
    /// `JoinDone` or `JoinLost`): see `check_not_joining`.
    joining: bool,
    /// A membership state computed but not saved (`StorageFailed`): never adopted
    /// until a save succeeds; later merges go into it, never into `membership`.
    unsaved: Option<Unsaved>,
    /// `NodeEvent::StorageFailed` was emitted for the current episode. The episode
    /// itself is `unsaved.is_some()` (the only source of "storage failed", so the
    /// status and the sharing stop can never disagree).
    storage_notified: bool,
    /// While set, members switched off by «Exiger un appairage direct» turning on
    /// are not written to `config.toml` (a reload never rewrites the user's file).
    /// An unsaved state keeps it (`Unsaved::config_frozen`) for the retry that
    /// adopts it, or a later change built on it.
    config_frozen: bool,
    /// A `RetrySave` is scheduled.
    retry_scheduled: bool,
    /// `GroupSaturated` was emitted in this run.
    saturation_reported: bool,
    /// `GroupOverfull` was emitted for the current overfull episode.
    overfull_reported: bool,
    /// Pending changes already reported in this run (`NodeEvent::PendingChange`).
    reported_pending: HashSet<crate::membership::EntryId>,
    /// See [`GroupStatus::strict_not_applied`].
    strict_not_applied: Option<MembershipError>,
    /// `group.pb` was damaged at start (until a group is created or joined).
    group_file_corrupt: bool,
    /// A rotation waits for its retirement to be acknowledged (`node/rotation.rs`):
    /// nothing is shared meanwhile.
    retiring: Option<rotation::Retiring>,
    /// Test hook `crash_at` fired: the run loop ends at once.
    crashed: bool,
    /// Remote writes sent to the clipboard worker and not yet reported, with their
    /// author (for `Received`); bounded (a write the worker skips is never reported).
    received: VecDeque<(u64, OfferId, DeviceId)>,
    /// Shared with the clipboard worker (see [`WriteGate`]).
    write_gate: WriteGate,
    /// The last remote offer whose write was sent to the clipboard worker (cleared
    /// once that write is reported surely failed: the clipboard never held it).
    last_placed: Option<Placed>,
    /// Writes sent to the clipboard worker and not yet reported, oldest first, with
    /// the folders their content may come from (bounded: `MAX_UNREPORTED_WRITES`).
    /// A report takes the oldest write of its offer id (the worker reports in order).
    placed: VecDeque<Placed>,
    /// Writes reported with an unknown outcome (timed out): the clipboard may still
    /// perform them later, so their folders stay until a later write is reported
    /// done (the clipboard performs writes in order: an earlier one can no longer
    /// land after it). At most `MAX_UNKNOWN_WRITES`, the oldest dropped first.
    unknown_writes: VecDeque<Placed>,
    /// The folders of the placement the batch being fed may make (its purge keeps
    /// them before the placement exists; `place_on_demand` takes them).
    next_folders: FolderNames,
    local_addr: SocketAddr,
    membership: Membership,
    engine: SyncEngine,
    transport: Arc<Transport>,
    discovery: Option<Discovery>,
    events: broadcast::Sender<NodeEvent>,
    msg_tx: mpsc::UnboundedSender<Msg>,
    clip_tx: mpsc::UnboundedSender<ClipOp>,
    /// For the final clear at shutdown; every other call goes through `clip_tx`.
    clipboard: Arc<dyn Clipboard>,
    tasks: JoinSet<()>,
    next_gen: u64,
    /// Authenticated member connections waiting for the peer's `Hello`, by generation.
    pending: HashMap<u64, ConnInfo>,
    /// Unknown peers whose presented log is being verified off this task, by
    /// generation (see [`State::on_presentation`]).
    verifying: HashMap<u64, ConnInfo>,
    /// Frames that arrived on a connection while its presentation was verified,
    /// replayed once it is accepted (bounded by `MAX_EARLY_FRAMES` and
    /// `MAX_EARLY_BYTES`).
    early_frames: HashMap<u64, EarlyFrames>,
    /// Established connections in use, one per peer.
    peers: HashMap<DeviceId, ConnInfo>,
    /// Older established connections the peer dialed as well, kept open until
    /// the peer closes one (see [`dup_decision`]), by generation. Frames on them
    /// are accepted; nothing is sent on them. At most `MAX_STANDBY_PER_PEER` per
    /// peer, each for at most `STANDBY_TIMEOUT` (see [`State::add_standby`]).
    standby: HashMap<u64, ConnInfo>,
    /// `STANDBY_TIMEOUT` (shorter in tests, `set_standby_timeout`).
    standby_timeout: Duration,
    /// `JOIN_TIMEOUT` (shorter in tests, `set_join_timeout`).
    join_timeout: Duration,
    window: Option<PairingWindow>,
    window_gen: u64,
    /// `window_gen` of the last `OutdatedPairingAttempt` (one per window).
    outdated_notice_gen: Option<u64>,
    pairing_busy: bool,
    /// The running host pairing added its machine to the log.
    pairing_added: bool,
    dials: HashMap<DialTarget, DialState>,
    /// Identity last seen answering at each manual address.
    manual_ids: HashMap<SocketAddr, DeviceId>,
    protector: Arc<dyn Protector>,
    /// `reset_identity` ran: the stored identity is no longer the one in use.
    identity_reset: bool,
    /// Bumped by `leave` (and so `reset_identity`): a join started before, or a
    /// host pairing started for the group left, is stale.
    group_gen: u64,
    /// Receive folder (`<data_dir>\recus`, absolute), the one value passed to
    /// `OfferDir::create` (through the fetches) and to the purges.
    recus: PathBuf,
    /// Advanced whenever an offer replaces the clipboard content: a purge scheduled
    /// before then removes nothing more (C5).
    purge_epoch: PurgeEpoch,
    /// While `feed` applies effects that replace the clipboard content: the epoch
    /// before it advanced it (`place_on_demand` checks it moved past).
    placement_epoch: Option<u64>,
    /// The received offer whose write was last reported done (at start: the one a
    /// previous run left on the clipboard, by its origin tag), until a local copy is
    /// shared (then the one received folder that copy re-shares, if any, F13): what
    /// the clipboard actually holds. A placement's purge keeps its
    /// folder (the new offer's write may fail without touching the clipboard).
    on_clipboard: Option<Placed>,
    /// The placement whose purge kept `on_clipboard`'s and `last_placed`'s folders,
    /// with its own folders and that purge's ticket: once its write is reported
    /// done, they are purged (with the same ticket: nothing placed since is touched).
    purge_on_write: Option<(OfferId, FolderNames, u64)>,
    /// What our current offer may serve (last `Serve`, until `StopServing`).
    served: Option<Arc<Served>>,
    /// File offers replaced on the clipboard while a member pulled them file by
    /// file ("protected paste", design §5.5), oldest first, at most
    /// `MAX_RETIRED_OFFERS`: each is served only to a member with a live pull of
    /// it, and goes once none is left.
    retired: Vec<Arc<Served>>,
    /// Members pulling a file offer file by file (current or retired), by offer
    /// and member: created by a grant of one of its files, ended by the grace
    /// after the last serve, or at once whenever sharing with the member stops.
    pulls: HashMap<(OfferId, DeviceId), Pull>,
    /// The last epoch given to a pull: each new pull gets a fresh one, so that
    /// the late end of a serve of an earlier pull is never counted against it.
    next_pull_epoch: u64,
    /// `PULL_GRACE` (shorter in tests, `set_pull_grace`).
    pull_grace: Duration,
    /// Bumped when large files go off or text-only mode on: every large serve
    /// under way stops (its receiver is in its `Grant`), while v1 serves and the
    /// peers' other rights are untouched.
    large_cut: watch::Sender<u64>,
    /// Serves running under a total deadline, in all and per peer.
    serving_total: usize,
    serving_by_peer: HashMap<DeviceId, usize>,
    /// Large file serves running (idle-bounded), in all and per peer.
    large_serving_total: usize,
    large_serving_by_peer: HashMap<DeviceId, usize>,
    /// Serves granted since start (test helper).
    serves_started: usize,
    /// The received offer with on-demand parts last placed (see [`RemoteOffer`]).
    remote: Option<RemoteOffer>,
    /// Remote offers no longer on the clipboard, kept only for the pastes still
    /// waiting on their running download (M3); each goes once they are answered.
    draining: Vec<RemoteOffer>,
    /// The received large offer last placed as virtual files, with its author,
    /// until another placement, a local broadcast, its withdrawal or a change of
    /// group. Its author counts among `connected_sources` (it may be neither
    /// connected nor `remote`'s), so that the offer leaves the clipboard when the
    /// author stops being a member.
    virtual_placed: Option<(OfferId, DeviceId)>,
    /// The virtual-file streams this node opened, with their source, so that they
    /// can be cut (`cut_off_unshareable`, `use_config`, `shutdown`). Finished ones
    /// are dropped as new ones are opened (a validated stream may still hand out
    /// blocks it already received).
    virtual_streams: Vec<(DeviceId, StreamAbort)>,
    /// Set when shutdown starts; shared with every [`NodeRender`] and
    /// [`NodeOpenFile`].
    stopping: Arc<AtomicBool>,
    /// Local snapshots taken from the adapter and not yet handled here (see
    /// [`Delivery`]): an immediate write waits for them (M9).
    delivering: Arc<AtomicUsize>,
    /// Download results received (test helper).
    downloads_done: usize,
    /// The next local token of a placement or a download (`RemoteOffer::placement`,
    /// `Slot::Running::token`): unique for the node's run.
    next_token: u64,
    /// Wakes of the central loop (test helper: an idle node must not spin).
    loop_turns: u64,
    /// Inbound frame budget shared by every connection (`budget.rs`).
    inbound: Arc<InboundBudget>,
    /// Presentation slots per address (`MAX_PRESENTING_PER_ADDR`).
    presenting_slots: Arc<HandshakeQuota>,
    /// `MAX_PRESENTING` (raised by a test hook).
    max_presenting: usize,
    /// Membership merges waiting for (or in) the blocking pool, one at a time.
    merges: MergeQueue<Vec<SignedEntry>>,
    /// Incremented whenever the merge base changes: the adopted state (adopt, leave,
    /// a new group) or the unsaved one (`StorageFailed`). A merge result built from
    /// another version is stale.
    membership_version: u64,
    /// Reception number of the last `MembershipSync` received.
    rx_seq: u64,
    /// Connections being sent the saturated log (`MAX_SATURATED_SENDS`).
    saturated_sends: Arc<tokio::sync::Semaphore>,
    /// Merge jobs run so far, and merges of received logs run on this task (tests).
    merge_jobs: Arc<AtomicUsize>,
    central_merges: Arc<AtomicUsize>,
    /// Test hook `hold_merges`.
    #[cfg(feature = "test-util")]
    merge_hold: tokio::sync::watch::Sender<bool>,
    /// Test hook `stall_frames`: while set, received frames are parked here.
    #[cfg(feature = "test-util")]
    frames_stalled: bool,
    #[cfg(feature = "test-util")]
    parked: VecDeque<(DeviceId, u64, Envelope, Option<FramePermit>)>,
}

/// Why `state` removes, or pauses, `subject`: the pending Revokes that name it
/// or, when none does, every pending Revoke, with who signed them and what they
/// wait for (`PeerPaused` and `RemovedElsewhereBy`).
fn removals_behind(state: &Membership, subject: DeviceId) -> PeerPaused {
    let removals: Vec<PendingChange> = state
        .pending()
        .into_iter()
        .filter(|c| matches!(c.kind, PendingKind::Revoke { .. }))
        .collect();
    let of_subject = PendingKind::Revoke { subject };
    let named = removals.iter().any(|c| c.kind == of_subject);
    let chosen = || removals.iter().filter(|c| !named || c.kind == of_subject);
    let with_names = |ids: BTreeSet<DeviceId>| -> Vec<NamedDevice> {
        let name = |d| (d, state.device_name(&d).unwrap_or_default());
        ids.into_iter().map(name).collect()
    };
    PeerPaused {
        peer: subject,
        named,
        authors: with_names(chosen().map(|c| c.signer).collect()),
        waits_for: with_names(chosen().flat_map(|c| c.waits_for.iter().copied()).collect()),
    }
}

/// A membership state that could not be saved yet, with the `group_gen` it was
/// built in: a retry adopts it only in that same group.
struct Unsaved {
    candidate: Membership,
    group_gen: u64,
    /// `State::config_frozen` of the changes it holds (a strict change read from a
    /// repaired `config.toml`): whoever adopts it later does not write the file.
    config_frozen: bool,
}

/// How long an unsaved membership state waits before the next save attempt.
const SAVE_RETRY: Duration = Duration::from_secs(10);

#[cfg(feature = "test-util")]
#[derive(Default)]
struct TestHooks {
    fail_saves: usize,
    /// `fail_next_flushes`: saves whose flush after the rename fails.
    fail_flushes: usize,
    crash_at: Option<CrashPoint>,
    /// `block_peer`: no connection with these peers is kept.
    cut: HashSet<DeviceId>,
    /// `fail_rotation_finish`: setting the old log aside fails (after the wait).
    fail_rotation_finish: bool,
}

/// Where an adopted membership change is relayed (the log, to established peers).
#[derive(Clone, Copy, PartialEq)]
enum Relay {
    All,
    Except(DeviceId),
    /// Not now: the entries did not change (a trust change), or a host pairing
    /// broadcasts once it ends (`on_pair_done`).
    Nobody,
}

/// What a ready immediate write does about local copies still to be judged.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Hold {
    /// Nothing pending: write now.
    Go,
    /// Wait for them (look again after `IMMEDIATE_HOLD_RETRY`).
    Wait,
    /// Held for `max` already: write anyway.
    GiveUp,
}

fn hold_immediate(local_pending: bool, held_for: Duration, max: Duration) -> Hold {
    match (local_pending, held_for < max) {
        (false, _) => Hold::Go,
        (true, true) => Hold::Wait,
        (true, false) => Hold::GiveUp,
    }
}

/// Most replaced offers kept for the pastes waiting on them (each holds a running
/// download).
const MAX_DRAINING: usize = MAX_SERVES_PER_PEER;

/// The received folders a purge keeps: `primary`'s, and those of the replaced
/// offers still answering pastes (`draining`): their download may finish while the
/// purge runs, and the paste then gets their paths.
fn purge_keep(primary: &[FolderNames], draining: &[RemoteOffer]) -> Vec<FolderNames> {
    let mut keep: Vec<FolderNames> = Vec::new();
    for names in primary.iter().chain(draining.iter().map(|r| &r.folders)) {
        if !keep.iter().any(|k| Arc::ptr_eq(k, names)) {
            keep.push(Arc::clone(names));
        }
    }
    keep
}

/// Adds `remote` to `draining`; past `MAX_DRAINING` the oldest one is taken out
/// and returned (dropping it answers its pastes `SourceGone`).
fn push_draining(draining: &mut Vec<RemoteOffer>, remote: RemoteOffer) -> Option<RemoteOffer> {
    draining.push(remote);
    (draining.len() > MAX_DRAINING).then(|| draining.remove(0))
}

/// One local snapshot taken from the adapter by the forwarder and not yet handled
/// by the central task (being prepared, or queued): counted while it lives.
struct Delivery(Arc<AtomicUsize>);

impl Delivery {
    fn start(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// How long an immediate write waits before looking again for local snapshots
/// still on their way (see `State::finish_immediate`).
const IMMEDIATE_HOLD_RETRY: Duration = Duration::from_millis(20);

/// Sleeps until `due`; never returns when there is nothing to dial.
async fn sleep_until_due(due: Option<Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(due.into()).await,
        None => std::future::pending().await,
    }
}

/// Waits for the next mDNS change (a lagged receiver counts as one); `false` once
/// discovery has stopped. Never returns without discovery.
async fn discovery_changed(found: &mut Option<broadcast::Receiver<DiscoveredPeer>>) -> bool {
    match found {
        Some(rx) => !matches!(rx.recv().await, Err(broadcast::error::RecvError::Closed)),
        None => std::future::pending().await,
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl State {
    /// The central loop. Nothing wakes it periodically: dials sleep until the next
    /// one is due, recomputed every turn (every change that can make a dial due —
    /// a connection closing, a dial ending, a manual peer, a membership change — is
    /// handled here; mDNS changes arrive through `found`). Standby connections
    /// expire the same way, at the oldest one's deadline.
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Msg>) {
        let mut found = self.discovery.as_ref().map(Discovery::subscribe);
        self.on_start();
        loop {
            if self.crashed {
                // Test hook `crash_at`: everything stops here, as in a crash (the
                // tasks and connections go with `self`).
                return;
            }
            self.loop_turns += 1;
            // One candidate list per turn: nothing changes it before the deadline
            // fires (any other wake ends this turn and recomputes it).
            let candidates = self.dial_candidates();
            let due = self.next_dial_due(&candidates);
            let standby_due = self.next_standby_due();
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(Msg::Cmd(Cmd::Shutdown(reply))) => {
                        self.shutdown().await;
                        let _ = reply.send(());
                        return;
                    }
                    Some(msg) => self.handle(msg),
                    None => {
                        self.shutdown().await;
                        return;
                    }
                },
                () = sleep_until_due(due) => self.start_due_dials(candidates),
                () = sleep_until_due(standby_due) => self.expire_standbys(),
                changed = discovery_changed(&mut found) => {
                    if !changed {
                        found = None; // the daemon stopped
                    }
                    self.schedule_dials();
                }
                Some(res) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    if let Err(e) = res {
                        if e.is_panic() {
                            tracing::error!("node task panicked");
                        }
                    }
                }
            }
        }
    }

    async fn shutdown(&mut self) {
        // Downloads stop and pastes waiting for them fail at once, as does any render
        // from now on (a render blocked on the clipboard thread would otherwise hold
        // up the final clear).
        self.stopping.store(true, Ordering::SeqCst);
        self.remote = None;
        self.draining.clear();
        // Every virtual file being read fails (new opens see `stopping`).
        self.cut_virtual_streams(|_, _| true);
        self.served = None;
        self.drop_protection();
        self.close_all(0);
        self.window = None;
        self.transport.close();
        // Let the close frames reach the peers so they notice at once.
        let _ = tokio::time::timeout(FLUSH_TIMEOUT, self.transport.wait_idle()).await;
        self.discovery = None;
        self.tasks.shutdown().await;
        self.expire_received_text().await;
        self.clear_unrendered().await;
        tracing::info!(id = %self.me.short(), "node stopped");
    }

    /// Received on-demand parts never pasted cannot be rendered once we are gone:
    /// the clipboard is emptied if it still holds them (bounded).
    async fn clear_unrendered(&mut self) {
        let cb = Arc::clone(&self.clipboard);
        let clear = tokio::task::spawn_blocking(move || cb.clear_unrendered());
        match tokio::time::timeout(FINAL_CLEAR_TIMEOUT, clear).await {
            Ok(Ok(Ok(cleared))) => tracing::debug!(cleared, "unrendered formats handled"),
            Ok(Ok(Err(e))) => {
                tracing::warn!(kind = ?e.kind(), error = %e, "cannot clear unrendered formats")
            }
            Ok(Err(e)) => tracing::warn!(error = %e, "clipboard clear task failed"),
            Err(_) => tracing::warn!("clearing unrendered formats at shutdown timed out"),
        }
    }

    /// Received text still on the clipboard would never expire once we are gone:
    /// expire it now, with its HTML and RTF; a received image stays (bounded; a
    /// clipboard write still running finishes first, the clipboard calls being
    /// serialized). A timeout leaves the outcome unknown.
    async fn expire_received_text(&mut self) {
        if self.config.text_expiry().is_none() {
            return;
        }
        // The live offer, one whose write timed out (it may have landed), the one last
        // written (a newer write may have failed) and a withdrawn one: each is removed
        // only if it is what the clipboard holds.
        let offers = self.engine.expirable_remote_offers();
        if offers.is_empty() {
            return;
        }
        let cb = Arc::clone(&self.clipboard);
        let clear = tokio::task::spawn_blocking(move || {
            let mut expired = false;
            for offer in offers {
                expired |= cb.expire_text_if_origin(offer)?;
            }
            Ok::<_, io::Error>(expired)
        });
        match tokio::time::timeout(FINAL_CLEAR_TIMEOUT, clear).await {
            Ok(Ok(Ok(expired))) => tracing::debug!(expired, "received text expired at shutdown"),
            Ok(Ok(Err(e))) => {
                tracing::warn!(kind = ?e.kind(), error = %e, "cannot expire received text at shutdown")
            }
            Ok(Err(e)) => tracing::warn!(error = %e, "clipboard expiry task failed"),
            Err(_) => tracing::warn!("expiring received text at shutdown timed out"),
        }
    }

    fn emit(&self, event: NodeEvent) {
        // No subscriber is not an error.
        let _ = self.events.send(event);
    }

    fn handle(&mut self, msg: Msg) {
        ON_CENTRAL.with(|c| c.set(true));
        self.handle_msg(msg);
        ON_CENTRAL.with(|c| c.set(false));
    }

    fn handle_msg(&mut self, msg: Msg) {
        match msg {
            Msg::Cmd(cmd) => self.on_command(cmd),
            Msg::Incoming(inc) => self.on_incoming(inc),
            Msg::Clip(snapshot, delivery) => {
                self.feed(SyncInput::Local(snapshot));
                drop(delivery);
            }
            Msg::PreparationsStuck { copy, told } => {
                // The notice promises a share: only for a copy the engine would
                // share now.
                if self.engine.would_share(&copy) {
                    self.emit(NodeEvent::Skipped(SkipReason::SourceUnresponsive));
                } else {
                    told.store(false, Ordering::SeqCst);
                }
            }
            Msg::RetryImmediate => self.finish_immediate(),
            Msg::WriteDone { offer, seq, write } => {
                self.write_reported(write, true);
                // `offer` now replaces what its placement's purge still kept (C5):
                // that very write's folders (by its token: another write may reuse
                // the id), by name.
                let landed = self.take_placed(write, offer);
                // The clipboard performs writes in order: an earlier write with an
                // unknown outcome has been performed (or never will be) and was
                // replaced by this one. A failed or skipped write proves nothing of
                // the kind (it does not touch the clipboard).
                self.unknown_writes.retain(|p| p.write > write);
                if let Some((_, folders, ticket)) = self
                    .purge_on_write
                    .take_if(|(_, f, _)| Arc::ptr_eq(f, &landed.folders))
                {
                    self.spawn_purge(&[folders], ticket);
                }
                self.on_clipboard = Some(landed);
                self.feed(SyncInput::WriteDone { offer, seq });
            }
            Msg::WriteSkipped { write } => {
                // Replaced by a later write before it was performed: it never lands
                // (its content is wiped); not reported to the engine, as before.
                self.placed.retain(|p| p.write != write);
                self.received.retain(|(w, _, _)| *w != write);
            }
            Msg::WriteFailed {
                offer,
                outcome_unknown,
                write,
            } => {
                self.write_reported(write, false);
                let failed = self.take_placed(write, offer);
                if outcome_unknown {
                    // It may still land (the clipboard runs it later): its folders
                    // stay until a later write is done.
                    if self.unknown_writes.len() >= MAX_UNKNOWN_WRITES {
                        self.unknown_writes.pop_front();
                    }
                    self.unknown_writes.push_back(failed.clone());
                }
                // The clipboard keeps what it held: so does the receive folder.
                self.purge_on_write
                    .take_if(|(_, f, _)| Arc::ptr_eq(f, &failed.folders));
                // Surely not written: the next placement need not keep its folder for
                // a landing that will never come (an unknown outcome still may land);
                // that placement's purge removes it. Not purged right here: a local
                // copy held for this report is judged in `feed` below (it may re-share
                // received files, F13), and the clipboard may hold a local copy whose
                // folders only a placement or broadcast decides about.
                let on_clipboard = self
                    .on_clipboard
                    .as_ref()
                    .is_some_and(|c| Arc::ptr_eq(&c.folders, &failed.folders));
                if !outcome_unknown && !on_clipboard {
                    self.last_placed.take_if(|p| p.write == write);
                }
                self.feed(SyncInput::WriteFailed {
                    offer,
                    outcome_unknown,
                });
            }
            Msg::Expired(offer) => self.feed(SyncInput::ExpiryDue(offer)),
            Msg::Dialed { target, result } => self.on_dialed(target, result),
            Msg::Frame {
                peer,
                gen,
                env,
                permit,
            } => {
                #[cfg(feature = "test-util")]
                if self.frames_stalled {
                    self.parked.push_back((peer, gen, env, permit));
                    return;
                }
                // The permit is released once the frame was handled (or parked).
                self.on_frame(peer, gen, env, permit);
            }
            Msg::ConnClosed { peer, gen } => self.on_conn_closed(peer, gen),
            Msg::PairAdd {
                peer,
                name,
                group_gen,
                reply,
            } => {
                // A pairing started before a leave belongs to the group left: its
                // joiner never enters the group created since (refused: Internal).
                let result = if group_gen != self.group_gen {
                    tracing::info!(peer = %peer.short(), "pairing of a group left refused");
                    Err(MembershipError::NotMember.into())
                } else {
                    self.add_member(peer, &name)
                };
                self.pairing_added |= result.is_ok();
                let _ = reply.send(result);
            }
            Msg::PairDone {
                window,
                window_gen,
                paired,
            } => self.on_pair_done(window, window_gen, paired),
            Msg::Presented {
                gen,
                group_gen,
                version,
                item,
                checked,
            } => self.on_presented(gen, (group_gen, version), item, checked),
            Msg::Merged(merged) => self.on_merged(*merged),
            Msg::MergeLost { gen } => {
                tracing::warn!("a membership merge job ended without a result");
                if let Some(info) = gen.and_then(|g| self.verifying.remove(&g)) {
                    self.early_frames.remove(&info.gen);
                    info.conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
                }
                if let Some(job) = self.merges.done() {
                    self.start_merge(job);
                }
            }
            Msg::JoinDone {
                addr,
                group_gen,
                result,
                reply,
            } => {
                self.joining = false;
                // A change of group since the join started cancels it: nothing it
                // received is saved or adopted (C7; a leave or an identity reset
                // is now refused while a join runs).
                let result = if group_gen != self.group_gen {
                    tracing::info!(
                        "join cancelled: left the group or reset the identity meanwhile"
                    );
                    Err(NodeError::Io(io::Error::other(JoinCancelled)))
                } else {
                    result.and_then(|(host, entries)| self.finish_join(addr, host, entries))
                };
                let _ = reply.send(result);
            }
            Msg::JoinLost => self.joining = false,
            Msg::RetrySave => {
                self.retry_scheduled = false;
                self.retry_unsaved();
            }
            Msg::RetireTimeout => self.on_retire_timeout(),
            Msg::FetchRequest {
                peer,
                gen,
                request,
                reply,
            } => self.on_fetch_request(peer, gen, &request, reply),
            Msg::ServeDone { peer, large, pull } => {
                self.end_pulled_serve(peer, pull);
                let (total, by_peer) = if large {
                    (
                        &mut self.large_serving_total,
                        &mut self.large_serving_by_peer,
                    )
                } else {
                    (&mut self.serving_total, &mut self.serving_by_peer)
                };
                *total = total.saturating_sub(1);
                if let Some(n) = by_peer.get_mut(&peer) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        by_peer.remove(&peer);
                    }
                }
            }
            Msg::Render {
                placement,
                offer,
                kind,
                reply,
            } => self.on_render(placement, offer, kind, reply),
            Msg::DownloadDone {
                token,
                from,
                group_gen,
                kind,
                result,
            } => self.on_download_done((token, from, group_gen), kind, result),
            Msg::OversizedOffer { peer, gen } => {
                if self.is_live(peer, gen) && self.shares_with(peer) {
                    self.emit(NodeEvent::Skipped(SkipReason::Malformed(peer)));
                }
            }
            Msg::OpenVirtual {
                offer,
                from,
                group_gen,
                index,
                size,
                hash,
                reply,
            } => {
                let opened = self.open_virtual((offer, from, group_gen), index, size, hash);
                // An open that gave up meanwhile drops the reader: its stream stops.
                let _ = reply.send(opened);
            }
            Msg::StreamFailed(failure) => self.transfer_failed(failure),
        }
    }

    /// `gen` is the connection in use for `peer`, or one of its standby connections.
    fn is_live(&self, peer: DeviceId, gen: u64) -> bool {
        self.peers.get(&peer).is_some_and(|c| c.gen == gen)
            || self.standby.get(&gen).is_some_and(|c| c.peer == peer)
    }

    fn on_command(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::OpenPairing(reply) => {
                let _ = reply.send(self.open_pairing());
            }
            Cmd::Join { addr, code, reply } => self.start_join(addr, code, reply),
            Cmd::Members(reply) => {
                let _ = reply.send(self.members());
            }
            Cmd::Discovered(reply) => {
                let peers = self
                    .discovery
                    .as_ref()
                    .map(|d| d.peers())
                    .unwrap_or_default();
                let _ = reply.send(peers);
            }
            Cmd::AddManualPeer(addr, reply) => {
                self.add_manual_peer(addr);
                let _ = reply.send(());
            }
            Cmd::Revoke(id, reply) => {
                let _ = reply.send(self.revoke(id));
            }
            Cmd::Leave(reply) => {
                let _ = reply.send(self.leave());
            }
            Cmd::ResetIdentity(reply) => {
                // A rotation under way resets the identity itself.
                let result = match self.retiring {
                    Some(_) => Err(rotation::in_progress()),
                    None => self.reset_identity(),
                };
                let _ = reply.send(result);
            }
            Cmd::RotationInfo(reply) => {
                let _ = reply.send(self.rotation_info());
            }
            Cmd::RotateIdentity(expect, reply) => self.rotate_identity(expect, reply),
            #[cfg(feature = "test-util")]
            Cmd::FailRotationFinish(fail, reply) => {
                self.test_hooks.fail_rotation_finish = fail;
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::BlockPeer(peer, blocked, reply) => {
                self.block_peer(peer, blocked);
                let _ = reply.send(());
            }
            Cmd::IsPaused(reply) => {
                let _ = reply.send(self.paused);
            }
            Cmd::Config(reply) => {
                let _ = reply.send(self.config.clone());
            }
            Cmd::ApplyConfig(new, reply) => {
                let _ = reply.send(self.apply_config(*new));
            }
            Cmd::SetPeerSharing(id, enabled, reply) => {
                let _ = reply.send(self.set_peer_sharing(id, enabled));
            }
            Cmd::MarkDeskflowReminderShown(reply) => {
                let mut new = self.config.clone();
                new.deskflow_reminder_shown = true;
                let _ = reply.send(self.commit_config(new));
            }
            Cmd::OldGroupClosed(reply) => {
                let closed = self.membership.group_id().is_none()
                    && Membership::old_file_present(&self.data_dir);
                let _ = reply.send(closed);
            }
            Cmd::GroupFileCorrupt(reply) => {
                let _ = reply.send(self.group_file_corrupt);
            }
            Cmd::GroupStatus(reply) => {
                let _ = reply.send(self.group_status());
            }
            Cmd::ApproveSigner(id, reply) => {
                let _ = reply.send(self.approve_signer(id));
            }
            #[cfg(feature = "test-util")]
            Cmd::StallFrames(stalled, reply) => {
                self.frames_stalled = stalled;
                if !stalled {
                    while let Some((peer, gen, env, permit)) = self.parked.pop_front() {
                        self.on_frame(peer, gen, env, permit);
                    }
                }
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::HoldMerges(held, reply) => {
                self.merge_hold.send_replace(held);
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::MergeQueue(reply) => {
                let (presentations, presentation_bytes) = self.merges.queued_presentations();
                let (live_presentations, live_presentation_bytes) =
                    self.merges.live_presentations();
                let (queued, log_bytes) = self.merges.queued_logs();
                let logs = queued
                    .into_iter()
                    .map(|(peer, _)| {
                        let n = self.merges.pending_log(&peer).map_or(0, Vec::len);
                        (peer, n)
                    })
                    .collect();
                let _ = reply.send(MergeQueueState {
                    presentations,
                    presentation_bytes,
                    live_presentations,
                    live_presentation_bytes,
                    logs,
                    log_bytes,
                    busy: self.merges.busy_count(),
                    running: self.merges.is_running(),
                    jobs_run: self.merge_jobs.load(Ordering::SeqCst),
                    central_merges: self.central_merges.load(Ordering::SeqCst),
                });
            }
            #[cfg(feature = "test-util")]
            Cmd::SetPresentingLimits(per_addr, total, reply) => {
                self.presenting_slots.set_per_ip(per_addr);
                self.max_presenting = total;
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::SetLogQueueBytes(bytes, reply) => {
                self.merges.set_log_cap(bytes);
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::InboundFree(reply) => {
                let _ = reply.send(self.inbound.available() + self.inbound.reserve_available());
            }
            #[cfg(feature = "test-util")]
            Cmd::SetBodyDeadline(deadline, reply) => {
                self.inbound.set_body_deadline(deadline);
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::Checkpoint(reply) => {
                let result = self.commit_local(
                    |m, identity| m.checkpoint(identity, now_ms()).map(|_| ()),
                    Relay::All,
                );
                let _ = reply.send(result);
            }
            #[cfg(feature = "test-util")]
            Cmd::FailNextSaves(n, reply) => {
                self.test_hooks.fail_saves = n;
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::FailNextFlushes(n, reply) => {
                self.test_hooks.fail_flushes = n;
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::CrashAt(point, reply) => {
                self.test_hooks.crash_at = point;
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::RetrySaveNow(reply) => {
                self.retry_unsaved();
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::StallWriter(peer, at, reply) => {
                if let Some(c) = self.peers.get(&peer) {
                    c.stall.send_replace(at);
                }
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::QueuedFrames(peer, reply) => {
                let queued = self
                    .peers
                    .get(&peer)
                    .map_or(0, |c| OUT_CAPACITY - c.tx.capacity());
                let _ = reply.send(queued);
            }
            #[cfg(feature = "test-util")]
            Cmd::Serving(peer, reply) => {
                let count = |by: &HashMap<DeviceId, usize>| by.get(&peer).copied().unwrap_or(0);
                let _ =
                    reply.send(count(&self.serving_by_peer) + count(&self.large_serving_by_peer));
            }
            #[cfg(feature = "test-util")]
            Cmd::NegotiatedAlpns(reply) => {
                let _ = reply.send(self.transport.negotiated_alpns());
            }
            #[cfg(feature = "test-util")]
            Cmd::PairingAttemptsLeft(reply) => {
                let _ = reply.send(self.window.as_ref().map(PairingWindow::attempts_left));
            }
            Cmd::SetPaused(paused, reply) => {
                let mut reloaded = None;
                if !paused && self.config.invalid_on_disk {
                    if let Err(e) = self.check_not_rotating() {
                        let _ = reply.send(Err(e));
                        return;
                    }
                    match self.reload_config() {
                        Ok(applied) => reloaded = Some(applied),
                        Err(e) => {
                            let _ = reply.send(Err(e));
                            return;
                        }
                    }
                }
                self.paused = paused;
                self.feed(SyncInput::SetPaused(paused));
                // The pause is part of `sharing_stopped`: pausing cuts what runs in
                // both directions, as the other stops do (serves already granted,
                // the received offer and its downloads, a paste waiting on one
                // answered `SourceGone`, offers queued or being written); an
                // immediate download is abandoned silently (nobody waits on it).
                // Logs, group changes and pairing go on.
                self.refresh_blocked(false);
                let _ = reply.send(Ok(reloaded));
            }
            #[cfg(feature = "test-util")]
            Cmd::ConnectionCount(peer, reply) => {
                let count = self.peers.get(&peer).map_or(0, |_| 1)
                    + self.standby.values().filter(|c| c.peer == peer).count()
                    + self.pending.values().filter(|c| c.peer == peer).count()
                    + self.verifying.values().filter(|c| c.peer == peer).count();
                let _ = reply.send(count);
            }
            #[cfg(feature = "test-util")]
            Cmd::DownloadsDone(reply) => {
                let _ = reply.send(self.downloads_done);
            }
            #[cfg(feature = "test-util")]
            Cmd::LoopTurns(reply) => {
                let _ = reply.send(self.loop_turns);
            }
            #[cfg(feature = "test-util")]
            Cmd::ServesStarted(reply) => {
                let _ = reply.send(self.serves_started);
            }
            #[cfg(feature = "test-util")]
            Cmd::SetJoinTimeout(timeout, reply) => {
                self.join_timeout = timeout;
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::SetStandbyTimeout(timeout, reply) => {
                self.standby_timeout = timeout;
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::SetPullGrace(grace, reply) => {
                self.pull_grace = grace;
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::HoldServes(held, reply) => {
                self.serve_hold.send_replace(held);
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::HoldDownloads(held, reply) => {
                self.download_hold.send_replace(held);
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::HoldDownloadReports(held, reply) => {
                self.download_report_hold.send_replace(held);
                let _ = reply.send(());
            }
            #[cfg(feature = "test-util")]
            Cmd::DownloadReportsWaiting(reply) => {
                let _ = reply.send(self.download_reports_waiting.load(Ordering::SeqCst));
            }
            // Handled by `run`.
            Cmd::Shutdown(reply) => {
                let _ = reply.send(());
            }
        }
    }

    // --- Settings ---

    /// See [`NodeHandle::apply_config`].
    fn apply_config(&mut self, new: Config) -> Result<Applied, NodeError> {
        let mut new = new.normalized();
        // Node-owned (F3): never taken from a configuration read earlier.
        new.manual_peers = self.config.manual_peers.clone();
        new.disabled_peers = self.config.disabled_peers.clone();
        new.deskflow_reminder_shown = self.config.deskflow_reminder_shown;
        new.invalid_on_disk = self.config.invalid_on_disk;
        // Compared with the saved values, never with the bound address (F1).
        let renamed = new.device_name != self.config.device_name;
        if renamed && self.membership.group_id().is_some() {
            return Err(MembershipError::AlreadyInGroup.into());
        }
        // «Exiger un appairage direct» changes the trust: not while a rotation waits.
        if new.require_direct_pairing != self.config.require_direct_pairing {
            self.check_not_rotating()?;
        }
        let restart_required = self.restart_required(&new);
        let strict = new.require_direct_pairing;
        let previous = self.config.require_direct_pairing;
        // config.toml first: a crash before the trust is saved leaves the user's
        // latest intent in the file, which the next start applies.
        self.commit_config(new)?;
        if !strict {
            // Saved off: no longer asked for.
            self.strict_not_applied = None;
        }
        // Then «Exiger un appairage direct» goes to the stored trust (saved before it
        // takes effect; turning it on pins).
        match self.apply_strict(strict, true) {
            Ok(()) => {}
            // Kept unsaved, applied at the first successful save: the file keeps
            // the intent.
            Err(e) if e.group_stopped().is_some() => return Err(e),
            // Not applicable (`LogFull`): the option stays as it was, in memory and
            // in the file.
            Err(e) => {
                self.restore_strict_setting(previous, true);
                return Err(e);
            }
        }
        tracing::info!(restart_required, "settings applied");
        Ok(Applied { restart_required })
    }

    /// `require_direct_pairing` back to `value` (the stored trust could not
    /// follow); written to `config.toml` when `save`.
    fn restore_strict_setting(&mut self, value: bool, save: bool) {
        let mut back = self.config.clone();
        back.require_direct_pairing = value;
        if save {
            if let Err(e) = back.save(&self.data_dir) {
                tracing::warn!(kind = ?e.kind(), "cannot write the direct pairing setting back");
            }
        }
        self.use_config(back);
    }

    /// Whether `new` takes a restart: its device name or port differs from the ones
    /// in use since start (never compared with the bound address, F1: a change undone
    /// before a restart needs none). A port given on the command line
    /// (`port_overridden`) is kept by the restart, so the port then never does.
    fn restart_required(&self, new: &Config) -> bool {
        new.device_name != self.device_name
            || (!self.port_overridden && new.port != self.start_port)
    }

    /// See [`NodeHandle::set_peer_sharing`]. Switching sharing on also approves `id`
    /// (local trust; saved first, an error changes nothing). A peer that stays
    /// paused by a pending revocation is reported (`NodeError::peer_paused`): the
    /// switch is on, but nothing is shared with it until that change is resolved.
    fn set_peer_sharing(&mut self, id: DeviceId, enabled: bool) -> Result<(), NodeError> {
        if id == self.me || !self.membership.is_active(&id) {
            return Err(MembershipError::NotMember.into());
        }
        if enabled {
            self.approve(id)?;
        }
        let mut new = self.config.clone();
        let hex = id.to_hex();
        new.disabled_peers.retain(|p| !p.eq_ignore_ascii_case(&hex));
        if !enabled {
            // First: kept even when the list is at its cap (`normalized`).
            new.disabled_peers.insert(0, hex);
        }
        self.commit_config(new.normalized())?;
        tracing::info!(peer = %id.short(), enabled, "peer sharing changed");
        if enabled {
            if let Some(paused) = self.peer_paused(id) {
                tracing::info!(peer = %id.short(), "peer still paused by a pending revocation");
                return Err(NodeError::Io(io::Error::other(paused)));
            }
        }
        Ok(())
    }

    /// See [`NodeHandle::approve_signer`].
    fn approve_signer(&mut self, id: DeviceId) -> Result<(), NodeError> {
        self.check_not_rotating()?;
        if self.membership.group_id().is_none() {
            return Err(MembershipError::NoGroup.into());
        }
        if !self.membership.signed_any(&id) {
            return Err(MembershipError::NotMember.into());
        }
        self.approve(id)
    }

    /// Adds `id` to the stored approvals: computed on a copy, saved, then adopted
    /// (events, revocations it applies, pauses it lifts). Never removes anything.
    fn approve(&mut self, id: DeviceId) -> Result<(), NodeError> {
        self.check_not_rotating()?;
        if self.membership.group_id().is_none() || self.membership.trust().approved.contains(&id) {
            return Ok(());
        }
        self.flush_unsaved()?;
        let mut m = self.membership.clone();
        let _ = m.approve(id);
        if m.trust() == self.membership.trust() {
            return Ok(()); // at its cap (never in honest use)
        }
        if let Err(e) = self.save_group(&m) {
            return Err(self.save_failed(m, &e));
        }
        tracing::info!(peer = %id.short(), "device approved");
        self.adopt(m, Relay::Nobody, true);
        Ok(())
    }

    /// Applies «Exiger un appairage direct» to the stored trust of the group (none:
    /// it applies at the next join or creation). Turning it on always pins first
    /// (`set_strict`); computed on a copy, saved, then adopted; an error changes
    /// nothing. Then sharing is switched off for the active members not approved
    /// (saved in `config.toml` when `save_config`).
    fn apply_strict(&mut self, on: bool, save_config: bool) -> Result<(), NodeError> {
        // The value in force: the unsaved state's when one is pending.
        let current = match self.unsaved.as_ref() {
            Some(u) if u.group_gen == self.group_gen => u.candidate.trust().strict,
            _ => self.membership.trust().strict,
        };
        if self.membership.group_id().is_none() || current == on {
            return Ok(());
        }
        let frozen = std::mem::replace(&mut self.config_frozen, !save_config);
        let result = self.commit_local(
            |m, identity| m.set_strict(on, identity, now_ms()).map(|_| ()),
            Relay::All,
        );
        self.config_frozen = frozen;
        match result {
            Ok(()) => {
                tracing::info!(on, "direct pairing requirement applied to the group");
                Ok(())
            }
            // Pending (StorageFailed): applied at the first successful save.
            Err(e) if e.group_stopped().is_some() => Err(e),
            // Not applicable (`LogFull`...): the stored value stays.
            Err(NodeError::Membership(cause)) => {
                tracing::warn!(?cause, on, "direct pairing requirement not applied");
                if on {
                    self.strict_not_applied = Some(cause);
                }
                Err(NodeError::Io(io::Error::other(StrictNotApplied { cause })))
            }
            Err(e) => Err(e),
        }
    }

    /// Active members other than this machine that are not approved, while the
    /// stored trust is strict (none otherwise): nothing is shared with them.
    fn unapproved_members(&self) -> Vec<DeviceId> {
        let trust = self.membership.trust();
        if !trust.strict {
            return Vec::new();
        }
        self.membership
            .active_members()
            .into_iter()
            .map(|m| m.id)
            .filter(|id| *id != self.me && !trust.approved.contains(id))
            .collect()
    }

    /// Saves `new` (nothing changes if that fails), then applies it: the sync engine
    /// is reconfigured and every effect it returns is carried out. A save that
    /// replaced `config.toml` but failed its final flush (`store::replaced_unflushed`,
    /// C4) is applied too: the file holds `new`, which a restart reads, so keeping the
    /// old settings in memory would be the untruthful outcome (only a power cut
    /// before the disk commits it could bring the old file back: logged).
    fn commit_config(&mut self, new: Config) -> Result<(), NodeError> {
        if let Err(e) = new
            .save(&self.data_dir)
            .or_else(|e| match crate::store::replaced_unflushed(&e) {
                true => {
                    tracing::warn!(kind = ?e.kind(), "config.toml replaced but not flushed: applied");
                    Ok(())
                }
                false => Err(e),
            })
        {
            tracing::warn!(kind = ?e.kind(), "cannot save config.toml: settings not applied");
            // `save` refuses (InvalidData) only to keep a file that was invalid at load.
            if new.invalid_on_disk && e.kind() == io::ErrorKind::InvalidData {
                return Err(NodeError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    ConfigUnreadable,
                )));
            }
            return Err(e.into());
        }
        self.use_config(new);
        Ok(())
    }

    /// Resuming after a start on an invalid `config.toml` (A10): reads the file
    /// again. Still invalid -> `Err(ConfigStillUnreadable)`, nothing changes. Repaired
    /// (or deleted) -> put in use like a settings change, keeping what this run added
    /// to the node-owned lists (`manual_peers`, `disabled_peers`) in memory. The file
    /// is never written here: the user just edited it by hand and a save would drop
    /// its comments and layout. Those additions are saved with the next save of the
    /// settings (any settings change, a new manual address, a peer switched off);
    /// a run that stops before then loses them (a manual address is added again by
    /// the next join or `connect`; `deskflow_reminder_shown` too, so the one-time
    /// Deskflow reminder may be shown once more).
    ///
    /// `restart_required` as for `apply_config`: the file's port or device name
    /// differs from the ones in use since start. Unlike `apply_config`, a name
    /// change is accepted while in a group: the running name is only the default
    /// that replaced the unreadable file, and the file holds the name saved before
    /// (renames are refused while in a group), exactly what a restart would load
    /// without any check. It is used after the restart; until then pairing is
    /// refused ([`NodeError::is_rename_pending`]), as after a rename.
    fn reload_config(&mut self) -> Result<Applied, NodeError> {
        let loaded = Config::load(&self.data_dir);
        if loaded.invalid_on_disk {
            tracing::warn!("config.toml is still invalid: sharing stays paused");
            return Err(NodeError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                ConfigStillUnreadable,
            )));
        }
        let mut new = loaded.clone();
        for addr in &self.config.manual_peers {
            if !new.manual_peers.contains(addr) {
                new.manual_peers.push(*addr);
            }
        }
        // This run's first: kept even when the list is at its cap (`normalized`).
        new.disabled_peers = self
            .config
            .disabled_peers
            .iter()
            .chain(&loaded.disabled_peers)
            .cloned()
            .collect();
        new.deskflow_reminder_shown |= self.config.deskflow_reminder_shown;
        let new = new.normalized();
        if new != loaded {
            tracing::debug!("this run's additions to config.toml kept until the next save");
        }
        #[cfg(feature = "test-util")]
        let new = Config {
            text_expiry_override: self.config.text_expiry_override,
            ..new
        };
        let restart_required = self.restart_required(&new);
        tracing::info!(restart_required, "config.toml read again: settings applied");
        let strict = new.require_direct_pairing;
        self.use_config(new);
        if !strict {
            self.strict_not_applied = None;
        }
        // The stored trust changes only through `set_strict` (amendment 3): turning
        // it on pins first, saved before adopted; the approvals are not in
        // config.toml at all. The file itself is not written here. A save failure
        // keeps the change unsaved (StorageFailed, applied when saved); a change
        // that cannot apply (`LogFull`) leaves the option as stored. Either way the
        // resume is refused with that error (sharing stays paused; the settings
        // read are in use, so resuming again then succeeds).
        match self.apply_strict(strict, false) {
            Ok(()) => {}
            Err(e) if e.group_stopped().is_some() => return Err(e),
            Err(e) => {
                let stored = self.membership.trust().strict;
                self.restore_strict_setting(stored, false);
                return Err(e);
            }
        }
        Ok(Applied { restart_required })
    }

    /// Puts `new` in use: the sync engine is reconfigured and every effect it returns
    /// is carried out (serving stopped, a refused received offer withdrawn).
    fn use_config(&mut self, new: Config) {
        self.config = new;
        self.disabled = self.config.disabled_peer_ids();
        // Before the engine is reconfigured: scans started from here on follow.
        self.scan_limits
            .send_replace(scan_limits_of(&self.config, self.large_files()));
        // Virtual files are read only while large files are on and text-only mode
        // is off: the streams under way stop now (no new one opens meanwhile).
        if !self.large_files() || self.config.text_only {
            self.cut_virtual_streams(|_, _| true);
            // Nor is any large file served: the protected pastes end, and the
            // large serves under way stop (v1 serves go on, as in version 1).
            self.drop_protection();
            self.large_cut.send_modify(|n| *n = n.wrapping_add(1));
        }
        // A retired offer up to the cap stays protected only while the (lowered)
        // cap still allows it, as the current one stops being served then
        // (`Serving::Capped` in `sync.rs`).
        let cap = self.config.file_cap_bytes();
        let before = self.retired.len();
        self.retired.retain(|r| {
            r.large
                || r.files
                    .as_ref()
                    .is_some_and(|f| f.manifest.total_bytes() <= cap)
        });
        if self.retired.len() != before {
            self.prune_pulls(Instant::now());
        }
        self.refresh_blocked(true);
    }

    /// Large files are on: the user's setting, unless the organization's policy
    /// switches them off.
    fn large_files(&self) -> bool {
        self.config.large_files_on(self.large_files_blocked)
    }

    /// The sync engine's settings: `config`'s, with the blocked peers disabled.
    fn sync_config(&self) -> SyncConfig {
        let mut c = SyncConfig::from_config(self.me, &self.config, self.large_files_blocked);
        c.disabled_peers = self.blocked.clone();
        c
    }

    /// Switches sharing off for `ids` (not yet in `disabled_peers`), saved; on a save
    /// failure they are still disabled for this run.
    fn disable_peers(&mut self, ids: &[DeviceId]) {
        self.disable_peers_with(ids, true);
    }

    /// `disable_peers`, saving `config.toml` only when `save` (a reload never
    /// rewrites the file the user just repaired: kept in memory until the next save).
    fn disable_peers_with(&mut self, ids: &[DeviceId], save: bool) {
        let fresh: Vec<DeviceId> = ids
            .iter()
            .copied()
            .filter(|id| !self.config.sharing_disabled(id))
            .collect();
        if fresh.is_empty() {
            return;
        }
        let mut new = self.config.clone();
        for id in &fresh {
            // First: kept even when the list is at its cap (`normalized`).
            new.disabled_peers.insert(0, id.to_hex());
        }
        let new = new.normalized();
        tracing::info!(
            count = fresh.len(),
            "sharing off for members not paired directly"
        );
        // Enforced even if it cannot be saved (privacy first), just not remembered.
        if save {
            if let Err(e) = new.save(&self.data_dir) {
                tracing::warn!(kind = ?e.kind(), "cannot save config.toml");
            }
        }
        self.use_config(new);
    }

    // --- Sync engine ---

    fn feed(&mut self, input: SyncInput) {
        let from = match &input {
            SyncInput::Remote { from, .. } => Some(*from),
            _ => None,
        };
        let effects = self.engine.handle(input, Instant::now(), now_ms());
        let epoch_before = self.purge_epoch.current();
        // A new local copy or remote placement replaces the remote offer on the
        // clipboard (even when no purge runs, e.g. a re-copy spanning folders).
        let replaced = effects.iter().any(|e| {
            matches!(
                e,
                SyncEffect::Broadcast(_)
                    | SyncEffect::Write { .. }
                    | SyncEffect::WriteOnDemand { .. }
            )
        });
        if replaced {
            // Before any download of the new offer can start (in `apply` below): a
            // purge scheduled earlier, not run yet, can no longer remove its folder
            // or the folders a re-copy now serves (C5).
            self.purge_epoch.advance();
        }
        // First: a replaced offer with pastes waiting moves to `draining`, whose
        // folders the purge below keeps.
        if replaced {
            self.remote_replaced();
        }
        let broadcast = effects
            .iter()
            .any(|e| matches!(e, SyncEffect::Broadcast(_)));
        let keep = self.purge_for(&effects);
        if broadcast {
            // A local copy shared: the clipboard no longer holds a received offer,
            // but it may list received files copied again (F13, one folder: `keep`).
            // That folder is then what the clipboard holds: a later placement keeps
            // it until a write succeeds (its write may fail, C5).
            //
            // Not covered: a re-copy spanning several received folders (`keep` is
            // `None`, nothing is remembered: a later placement purges them all),
            // and after a restart a local re-copy left on the clipboard (a CF_HDROP
            // under `recus\` with no origin tag: only the tag is read at start).
            self.on_clipboard = match &keep {
                Some(Some(folder)) => Some(folder.clone()),
                _ => None,
            };
            self.purge_on_write = None;
        }
        if let Some(keep) = keep {
            self.spawn_placement_purge(keep, !broadcast);
        }
        // `place_on_demand` checks the epoch was advanced for its placement (C5).
        let outer = std::mem::replace(&mut self.placement_epoch, replaced.then_some(epoch_before));
        self.apply(effects, from);
        self.placement_epoch = outer;
        // `immediat`: an offer that is no longer live (replaced, or its text expired
        // before its image arrived) is never written, so its download is abandoned
        // now rather than finishing for nothing. Nobody waits on it: no notice.
        let stale = self
            .remote
            .as_ref()
            .is_some_and(|r| r.immediate && self.engine.live_remote_offer() != Some(r.offer));
        if stale {
            tracing::debug!("immediate download abandoned: its offer is no longer live");
            self.remote = None;
        }
    }

    /// The clipboard no longer holds the remote offer (plan decision 6): an
    /// immediate download stops; in `differe` the offer moves to `draining` only
    /// while pastes wait on a running download (released once they are answered,
    /// see `on_download_done`), so nothing is downloaded for replaced content and
    /// a paste in progress still completes (M3).
    fn remote_replaced(&mut self) {
        let Some(remote) = self.remote.take() else {
            return;
        };
        if !remote.immediate && remote.waiting() > 0 {
            if let Some(evicted) = push_draining(&mut self.draining, remote) {
                // Its pastes get `SourceGone` (`RemoteOffer::drop`): say so.
                drop(evicted);
                tracing::debug!("oldest drained offer dropped: too many pastes waiting");
                self.transfer_failed(FetchFailure::SourceGone);
            }
        }
        // Else dropped here: its downloads stop (nobody waits on them).
    }

    /// Replaces the remote offer; an old one with pastes waiting is drained, never
    /// dropped under them.
    fn set_remote(&mut self, remote: Option<RemoteOffer>) {
        self.remote_replaced();
        self.remote = remote;
    }

    /// Carries out the engine's effects; `from`: the author of the remote offer the
    /// effects answer (for `Received`).
    fn apply(&mut self, effects: Vec<SyncEffect>, from: Option<DeviceId>) {
        for effect in effects {
            match effect {
                SyncEffect::Broadcast(offer) => {
                    // Our own copy replaces the virtual files on the clipboard.
                    self.virtual_placed = None;
                    self.broadcast_offer(offer);
                }
                SyncEffect::Write { offer, content } => {
                    self.virtual_placed = None;
                    // Inline content: no received folder, but the list this batch's
                    // purge holds (its report finds that purge).
                    let folders = std::mem::replace(&mut self.next_folders, folder_names());
                    // No worker (it stopped): the write surely never happens; the
                    // engine must not keep holding local copies for it.
                    let sent = self.placing(offer, from, folders, |write| {
                        ClipOp::Write(offer, write, content)
                    });
                    if !sent {
                        self.feed(SyncInput::WriteFailed {
                            offer,
                            outcome_unknown: false,
                        });
                    }
                }
                SyncEffect::ArmExpiry { offer, after } => {
                    let tx = self.msg_tx.clone();
                    self.tasks.spawn(async move {
                        tokio::time::sleep(after).await;
                        let _ = tx.send(Msg::Expired(offer));
                    });
                }
                SyncEffect::ExpireText { offer } => {
                    let _ = self.clip_tx.send(ClipOp::ExpireText(offer));
                }
                SyncEffect::Notify(reason) => self.emit(NodeEvent::Skipped(reason)),
                SyncEffect::Serve(served) => {
                    tracing::debug!(?served, "serving our offer on demand");
                    // Never two offers under one id: the current one wins.
                    self.retired.retain(|r| r.offer != served.offer);
                    self.served = Some(Arc::new(served));
                }
                // Replaced or stopped alike: no new request is served, while
                // the serves running go on (what cuts them is `refresh_blocked`);
                // a large offer replaced while a member pulls it stays served
                // to that member (`retire_served`).
                SyncEffect::StopServing { retire } => self.stop_serving(retire),
                SyncEffect::WriteOnDemand {
                    offer,
                    from,
                    content,
                    parts,
                } => self.place_on_demand(offer, from, content, parts),
                SyncEffect::WithdrawRemote { offer } => self.withdraw_remote(offer),
            }
        }
    }

    /// The unreported write `write` (its local token, echoed by the worker's
    /// report), taken out of `placed`. Not there (never expected: a write is
    /// dropped from `placed` only once certainly skipped): no folder, logged.
    fn take_placed(&mut self, write: u64, offer: OfferId) -> Placed {
        if let Some(i) = self.placed.iter().position(|p| p.write == write) {
            if let Some(found) = self.placed.remove(i) {
                return found;
            }
        }
        tracing::warn!("a write report matched no write in flight");
        Placed {
            offer: Some(offer),
            write,
            folders: folder_names(),
        }
    }

    /// Sends the write `op` makes (given its new local token) for the remote offer
    /// `offer` (by `from`) to the clipboard worker; `folders`: the received folders
    /// its files come from. `false`: the worker is gone (the write never happens).
    ///
    /// Every write that may still land keeps its folders (`placed`, kept by every
    /// purge) until its report. Under the worker's gate (`WriteGate`), the send and
    /// the worker's decision to perform or skip a write are ordered: a write with
    /// a later one queued is always skipped, so once this one is sent, every write
    /// before it that the worker has not started yet (a token above `started`) is
    /// certainly skipped and dropped from `placed` at once. So `placed` holds the
    /// write being performed, writes performed whose reports are still queued (a
    /// few at most: the central task handles them in order) and this one, whatever
    /// the clipboard does, also when a call never returns.
    fn placing(
        &mut self,
        offer: OfferId,
        from: Option<DeviceId>,
        folders: FolderNames,
        op: impl FnOnce(u64) -> ClipOp,
    ) -> bool {
        let write = self.take_token();
        let gate = Arc::clone(&self.write_gate);
        let started = lock(&gate);
        if self.clip_tx.send(op(write)).is_err() {
            return false;
        }
        let started_write = *started;
        self.placed.retain(|p| p.write <= started_write);
        drop(started);
        let placed = Placed {
            offer: Some(offer),
            write,
            folders,
        };
        self.placed.push_back(placed.clone());
        self.last_placed = Some(placed);
        if let Some(from) = from {
            if self.received.len() >= MAX_UNREPORTED_WRITES {
                self.received.pop_front();
            }
            self.received.push_back((write, offer, from));
        }
        true
    }

    /// The clipboard worker reported the write `write`: `Received` if it was a
    /// remote offer still accepted.
    fn write_reported(&mut self, write: u64, done: bool) {
        if let Some(i) = self.received.iter().position(|(w, _, _)| *w == write) {
            if let Some((_, _, from)) = self.received.remove(i) {
                if done {
                    self.emit(NodeEvent::Received { from });
                }
            }
        }
    }

    /// `reconfigure` no longer accepts the live received offer `offer` (its author
    /// was disabled, or text-only mode is on): its download stops (a paste waiting on
    /// it gets `SourceGone`), an `immediat` write not sent yet never is, and its parts
    /// not rendered yet leave the clipboard (queued behind its write, if in flight;
    /// nothing pasted is touched). A write in flight is still reported to the engine.
    fn withdraw_remote(&mut self, offer: OfferId) {
        tracing::debug!("received offer withdrawn by the new settings");
        if let Some(remote) = self.remote.take_if(|r| r.offer == offer) {
            let waiting = remote.waiting() > 0;
            drop(remote); // aborts its downloads, answers its pastes
            if waiting {
                self.transfer_failed(FetchFailure::SourceGone);
            }
        }
        self.virtual_placed.take_if(|(o, _)| *o == offer);
        // No longer announced as received.
        self.received.retain(|(_, o, _)| *o != offer);
        if self
            .last_placed
            .as_ref()
            .is_some_and(|p| p.offer == Some(offer))
        {
            let _ = self.clip_tx.send(ClipOp::ClearUnrendered(offer));
        }
    }

    // --- Files and large images ---

    /// Which purge the first effect of a batch calls for: a new local broadcast
    /// keeps nothing but the received folder its files come from (F13: the user
    /// re-copied received files; several such folders: no purge this time); a new
    /// remote placement keeps its own folder. `None`: no purge.
    /// The remote placement's folders are `next_folders` (named as its downloads
    /// make them); the re-copied folder is named from the copied paths.
    fn purge_for(&self, effects: &[SyncEffect]) -> Option<Option<Placed>> {
        let first = effects.iter().find(|e| {
            matches!(
                e,
                SyncEffect::Broadcast(_)
                    | SyncEffect::Write { .. }
                    | SyncEffect::WriteOnDemand { .. }
            )
        })?;
        match first {
            // The placement's list (empty for inline content), the one its write
            // carries (`placing`): its report finds this purge's.
            SyncEffect::Write { offer, .. } | SyncEffect::WriteOnDemand { offer, .. } => {
                Some(Some(Placed {
                    offer: Some(*offer),
                    write: 0,
                    folders: Arc::clone(&self.next_folders),
                }))
            }
            _ => {
                let mut held: Vec<String> = effects
                    .iter()
                    .filter_map(|e| match e {
                        SyncEffect::Serve(Served {
                            files: Some(files), ..
                        }) => Some(files),
                        _ => None,
                    })
                    .flat_map(|files| files.sources.iter())
                    .filter_map(|s| received_folder_of(&self.recus, &s.path))
                    .collect();
                held.sort();
                held.dedup();
                match &mut held[..] {
                    [] => Some(None),
                    [one] => Some(Some(Placed {
                        offer: None,
                        write: 0,
                        folders: folder_names_of(vec![std::mem::take(one)]),
                    })),
                    _ => None,
                }
            }
        }
    }

    /// The purge `purge_for` asked for (`keep`); `placement`: for a remote placement
    /// (else a local broadcast: `keep` is then F13's re-copied folder). A placement
    /// also keeps, until its own write is reported done, the folders of the offer
    /// the clipboard actually holds (`on_clipboard`) and of the write sent last
    /// (`last_placed`, possibly still in flight: it lands first). The new write may
    /// fail without touching the clipboard (C5), whose pasted paths then still point
    /// there. Those folders go on that report (`purge_on_write`).
    fn spawn_placement_purge(&mut self, keep: Option<Placed>, placement: bool) {
        let ticket = self.purge_epoch.current();
        self.purge_on_write = None;
        let Some(placed) = keep.clone().filter(|_| placement) else {
            let keep: Vec<FolderNames> = keep.into_iter().map(|k| k.folders).collect();
            self.spawn_purge(&keep, ticket);
            return;
        };
        let mut kept = vec![Arc::clone(&placed.folders)];
        let others = [self.on_clipboard.as_ref(), self.last_placed.as_ref()];
        for other in others.into_iter().flatten() {
            if !kept.iter().any(|k| Arc::ptr_eq(k, &other.folders)) {
                kept.push(Arc::clone(&other.folders));
            }
        }
        if kept.len() > 1 {
            if let Some(offer) = placed.offer {
                self.purge_on_write = Some((offer, placed.folders, ticket));
            }
        }
        self.spawn_purge(&kept, ticket);
    }

    /// Removes every received folder but those named in `keep`, the drained
    /// offers' (see [`purge_keep`]), those a protected paste reads from
    /// ([`State::pulled_folders`]) and those of every write that may still land
    /// (`placed`, and `unknown_writes`: timed out, possibly performed later), on the
    /// blocking pool, unless a newer offer was placed after `ticket` was taken
    /// (`purge_epoch`).
    fn spawn_purge(&mut self, keep: &[FolderNames], ticket: u64) {
        let root = self.recus.clone();
        let epoch = self.purge_epoch.clone();
        let mut keep = keep.to_vec();
        keep.extend(
            self.placed
                .iter()
                .chain(&self.unknown_writes)
                .map(|p| Arc::clone(&p.folders)),
        );
        let pulled = self.pulled_folders();
        if !pulled.is_empty() {
            keep.push(folder_names_of(pulled));
        }
        let keep = purge_keep(&keep, &self.draining);
        self.tasks.spawn(async move {
            let purge = move || purge_except_at(&root, &keep, &epoch, ticket);
            match tokio::task::spawn_blocking(purge).await {
                Ok(removed) => tracing::debug!(removed, "received folders purged"),
                Err(e) => tracing::warn!(error = %e, "purge task failed"),
            }
        });
    }

    /// The received folders (F13: received files copied again) that the files
    /// of an offer pulled file by file come from: the current offer while a
    /// member pulls it (a purge `feed` schedules runs before the `StopServing`
    /// that may retire it), and every retired offer, each of which a member
    /// pulls. A serve under way keeps its pull live. Pulls that ended are pruned
    /// first, so once a protection is over, its folders are purgeable again.
    fn pulled_folders(&mut self) -> Vec<String> {
        self.prune_pulls(Instant::now());
        let pulls = &self.pulls;
        let pulled = |s: &&Arc<Served>| pulls.keys().any(|(offer, _)| *offer == s.offer);
        let mut names: Vec<String> = self
            .served
            .iter()
            .filter(pulled)
            .chain(&self.retired)
            .filter_map(|s| s.files.as_ref())
            .flat_map(|files| files.sources.iter())
            .filter_map(|s| received_folder_of(&self.recus, &s.path))
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// A fetch stream's request: what to serve, decided from our own state only.
    fn on_fetch_request(
        &mut self,
        peer: DeviceId,
        gen: u64,
        request: &FetchRequest,
        reply: oneshot::Sender<Result<Grant, FetchStatus>>,
    ) {
        // A blocked peer (sharing switched off, or paused), or any peer while the
        // group shares nothing, is refused like a stale offer (`Gone`); its serves
        // already running were aborted when it became blocked (`refresh_blocked`).
        let member = self.is_live(peer, gen) && self.shares_with(peer);
        let of = |by: &HashMap<DeviceId, usize>| by.get(&peer).copied().unwrap_or(0);
        let load = ServeLoad {
            total: self.serving_total,
            of_peer: of(&self.serving_by_peer),
            large: self.large_serving_total,
            large_of_peer: of(&self.large_serving_by_peer),
        };
        let now = Instant::now();
        self.prune_pulls(now);
        let (pulls, grace) = (&self.pulls, self.pull_grace);
        let pull_live = |offer: OfferId| {
            pulls
                .get(&(offer, peer))
                .is_some_and(|p| p.live(now, grace))
        };
        let served = self.served.as_deref();
        let decision = decide_fetch(member, served, &self.retired, pull_live, request, load);
        // Large files off: the version 1 rule, no file offer is protected.
        let protecting = self.large_files();
        let answer = decision.map(|(job, limit, offer)| {
            let large = matches!(limit, ServeLimit::Idle(_));
            // A file of a file offer (current or retired, large or not): the
            // member pulls it file by file, as only a virtual-file receiver
            // asks (item D). An existing pull is live (pruned above): it goes
            // on, same epoch.
            let per_file = matches!(job, ServeJob::File(..));
            let pull = (per_file && (large || protecting)).then(|| {
                let epoch = &mut self.next_pull_epoch;
                let pull = self.pulls.entry((offer, peer)).or_insert_with(|| {
                    *epoch += 1;
                    Pull {
                        active: 0,
                        last_end: None,
                        epoch: *epoch,
                    }
                });
                pull.active += 1;
                (offer, pull.epoch)
            });
            let cut = large.then(|| self.large_cut.subscribe());
            let (total, by_peer) = if large {
                (
                    &mut self.large_serving_total,
                    &mut self.large_serving_by_peer,
                )
            } else {
                (&mut self.serving_total, &mut self.serving_by_peer)
            };
            *total += 1;
            *by_peer.entry(peer).or_default() += 1;
            self.serves_started += 1;
            let guard = ServeGuard {
                tx: self.msg_tx.clone(),
                peer,
                large,
                pull,
                #[cfg(feature = "test-util")]
                hold: self.serve_hold.subscribe(),
                #[cfg(feature = "test-util")]
                io_stall: Arc::clone(&self.serve_io_stall),
                #[cfg(feature = "test-util")]
                close_stall: Arc::clone(&self.serve_close_stall),
            };
            Grant {
                job,
                limit,
                guard,
                cut,
            }
        });
        if let Err(status) = &answer {
            tracing::debug!(peer = %peer.short(), ?status, "fetch refused");
        }
        // A stream gone meanwhile drops the guard with the answer: the slot is freed
        // (and its pull's serve ended).
        let _ = reply.send(answer);
    }

    /// `StopServing`: the current offer is no longer served to new requests. A
    /// file offer (large or not) replaced on the clipboard (`retire`) while a
    /// member pulls it file by file (a live pull) is kept in `retired`, served
    /// to that member only; past `MAX_RETIRED_OFFERS` the oldest goes.
    fn stop_serving(&mut self, retire: bool) {
        let now = Instant::now();
        self.prune_pulls(now);
        let Some(old) = self.served.take() else {
            return;
        };
        let pulled = |pulls: &HashMap<(OfferId, DeviceId), Pull>| {
            pulls.keys().any(|(offer, _)| *offer == old.offer)
        };
        if retire && old.files.is_some() && pulled(&self.pulls) {
            tracing::debug!(
                retired = self.retired.len() + 1,
                large = old.large,
                "replaced file offer kept for its paste"
            );
            self.retired.retain(|r| r.offer != old.offer);
            self.retired.push(old);
            if self.retired.len() > MAX_RETIRED_OFFERS {
                self.retired.remove(0);
            }
        }
        // The pulls of an offer neither current nor retired go.
        self.prune_pulls(now);
    }

    /// A serve granted under `pull` (offer, epoch) to `peer` ended: the pull, if
    /// it is still the one with that epoch, has one serve less and its grace
    /// starts now. Never creates a pull: a pull cleared meanwhile, or replaced by
    /// a newer one, is left as it is.
    fn end_pulled_serve(&mut self, peer: DeviceId, pull: Option<(OfferId, u64)>) {
        let now = Instant::now();
        if let Some((offer, epoch)) = pull {
            if let Some(p) = self.pulls.get_mut(&(offer, peer)) {
                if p.epoch == epoch {
                    p.active = p.active.saturating_sub(1);
                    p.last_end = Some(now);
                }
            }
        }
        self.prune_pulls(now);
    }

    /// Drops the pulls that ended (no serve, grace over) or whose offer is
    /// neither current nor retired, then the retired offers no member pulls.
    fn prune_pulls(&mut self, now: Instant) {
        let grace = self.pull_grace;
        let current = self.served.as_ref().map(|s| s.offer);
        let retired = &self.retired;
        self.pulls.retain(|(offer, _), p| {
            p.live(now, grace)
                && (current == Some(*offer) || retired.iter().any(|r| r.offer == *offer))
        });
        let pulls = &self.pulls;
        self.retired
            .retain(|r| pulls.keys().any(|(offer, _)| *offer == r.offer));
    }

    /// Ends every protection: no retired offer is served any more, no pull goes
    /// on (a serve of one still running reports its end to nobody).
    fn drop_protection(&mut self) {
        self.retired.clear();
        self.pulls.clear();
    }

    /// Ends the pulls of `peer` (then the retired offers nobody pulls).
    fn drop_pulls_of(&mut self, peer: DeviceId) {
        self.pulls.retain(|(_, of), _| *of != peer);
        self.prune_pulls(Instant::now());
    }

    /// Places a received offer with on-demand parts: `differe` writes it with
    /// delayed formats rendered through [`NodeRender`]; `immediat` downloads every
    /// part at once and writes only when all are there (nothing on a failure).
    fn place_on_demand(
        &mut self,
        offer: OfferId,
        from: DeviceId,
        content: ClipboardContent,
        parts: RemoteParts,
    ) {
        // C5: the purge epoch was advanced for this placement (in `feed`, before
        // `apply`), so no purge scheduled earlier can remove the folder its
        // downloads are about to create.
        debug_assert!(
            self.placement_epoch
                .is_some_and(|before| self.purge_epoch.current() > before),
            "an on-demand offer placed without advancing the purge epoch first"
        );
        // Never placed for a source not shareable now (the reception gate already
        // refuses its offers; this keeps every clipboard path under the same rule).
        if !self.shares_with(from) {
            // `next_folders` is left as it is (nothing was named in it): the next
            // placement shares that list with this batch's purge, which then
            // only keeps more, never less.
            self.feed(SyncInput::WriteFailed {
                offer,
                outcome_unknown: false,
            });
            return;
        }
        // A large offer is placed as virtual files, in both modes: nothing is
        // downloaded here, each file is streamed when an application reads it
        // (`NodeOpenFile`, `open_virtual`). Never kept as `remote`.
        if parts.large {
            self.place_virtual(offer, from, content, parts);
            return;
        }
        // Any other placement replaces the virtual files on the clipboard.
        self.virtual_placed = None;
        let immediate = self.config.file_transfer == FileTransfer::Immediat;
        let (files, image) = (parts.files.is_some(), parts.image.is_some());
        let placement = self.take_token();
        // The folders this batch's purge keeps (`feed`): this placement's.
        let folders = std::mem::replace(&mut self.next_folders, folder_names());
        // The previous remote offer's downloads stop here (see `RemoteOffer::drop`).
        self.set_remote(Some(RemoteOffer {
            offer,
            from,
            parts,
            immediate,
            content: None,
            files: Slot::Idle,
            image: Slot::Idle,
            held_since: None,
            placement,
            folders: Arc::clone(&folders),
        }));
        if !immediate {
            let render = Arc::new(NodeRender {
                tx: self.msg_tx.clone(),
                stopping: Arc::clone(&self.stopping),
                placement,
            });
            let on_demand = OnDemand::Deferred {
                files,
                image,
                render,
            };
            let sent = self.placing(offer, Some(from), folders, |write| {
                ClipOp::WriteOnDemand(offer, write, content, on_demand)
            });
            if !sent {
                self.feed(SyncInput::WriteFailed {
                    offer,
                    outcome_unknown: false,
                });
            }
            return;
        }
        if let Some(remote) = self.remote.as_mut() {
            remote.content = Some(content);
        }
        for kind in [RenderKind::Files, RenderKind::Image] {
            let offered = self.remote.as_ref().is_some_and(|r| r.offers(kind));
            if offered {
                if let Err(failure) = self.start_download(kind, IMMEDIATE_DEADLINE) {
                    self.reception_failed(kind, failure);
                    self.remote = None;
                    break;
                }
            }
        }
        // Nothing is written until the downloads end: the engine must not hold local
        // copies meanwhile (a copy made now replaces this offer, which then is not
        // written at all). A write emitted before this one and still in flight stays
        // awaited. `finish_immediate` makes the write awaited again (`WriteStarting`).
        self.feed(SyncInput::WriteDeferred(offer));
    }

    /// Starts downloading `kind` of the remote offer from its source (which must be
    /// connected, else `SourceGone`).
    fn start_download(&mut self, kind: RenderKind, deadline: Duration) -> Result<(), FetchFailure> {
        let remote = self.remote.as_ref().ok_or(FetchFailure::SourceGone)?;
        // Nothing is fetched from a blocked peer, nor while the group shares nothing.
        if !self.shares_with(remote.from) {
            return Err(FetchFailure::SourceGone);
        }
        let conn = self
            .peers
            .get(&remote.from)
            .map(|c| c.conn.clone())
            .ok_or(FetchFailure::SourceGone)?;
        let (offer, from, manifest, image) = (
            remote.offer,
            remote.from,
            remote.parts.files.clone(),
            remote.parts.image,
        );
        let root = self.recus.clone();
        let names = Arc::clone(&remote.folders);
        let tx = self.msg_tx.clone();
        let (token, group_gen) = (self.take_token(), self.group_gen);
        #[cfg(feature = "test-util")]
        let mut hold = self.download_hold.subscribe();
        #[cfg(feature = "test-util")]
        let mut report_hold = self.download_report_hold.subscribe();
        #[cfg(feature = "test-util")]
        let waiting = Arc::clone(&self.download_reports_waiting);
        let abort = self.tasks.spawn(async move {
            let download = async {
                match kind {
                    RenderKind::Files => {
                        let manifest = manifest.ok_or(FetchFailure::SourceGone)?;
                        // Any failure removes the offer folder (`fetch_files_on`); on
                        // the deadline its `OfferDir` is dropped, which moves the
                        // folder aside at once and removes it on the blocking pool.
                        fetch_files(&conn, offer, &manifest, &root, names)
                            .await
                            .map(Rendered::Files)
                    }
                    RenderKind::Image => {
                        let image = image.ok_or(FetchFailure::SourceGone)?;
                        fetch_image(&conn, offer, &image).await.map(Rendered::Png)
                    }
                }
            };
            let result = tokio::time::timeout(deadline, download)
                .await
                .unwrap_or(Err(FetchFailure::Timeout));
            #[cfg(feature = "test-util")]
            let _ = hold.wait_for(|held| !*held).await;
            let done = Msg::DownloadDone {
                token,
                from,
                group_gen,
                kind,
                result,
            };
            #[cfg(feature = "test-util")]
            if *report_hold.borrow() {
                waiting.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = report_hold.wait_for(|held| !*held).await;
                    let _ = tx.send(done);
                    waiting.fetch_sub(1, Ordering::SeqCst);
                });
                return;
            }
            let _ = tx.send(done);
        });
        if let Some(remote) = self.remote.as_mut() {
            *remote.slot(kind) = Slot::Running {
                waiters: Vec::new(),
                abort,
                token,
            };
        }
        Ok(())
    }

    /// A new local token (placements and downloads; never reused in a run).
    fn take_token(&mut self) -> u64 {
        self.next_token += 1;
        self.next_token
    }

    fn transfer_failed(&self, failure: FetchFailure) {
        tracing::info!(?failure, "transfer failed");
        self.emit(NodeEvent::TransferFailed(failure));
    }

    /// `immediat`: the download of `kind` at reception failed (nothing written).
    fn reception_failed(&self, kind: RenderKind, failure: FetchFailure) {
        tracing::info!(?failure, ?kind, "transfer at reception failed");
        self.emit(NodeEvent::ReceptionFailed {
            image: kind == RenderKind::Image,
            failure,
        });
    }

    /// A paste asks for `kind` of `offer` (differe), placed as `placement`: only
    /// that placement answers it, not a later offer reusing the same id.
    fn on_render(
        &mut self,
        placement: u64,
        offer: OfferId,
        kind: RenderKind,
        reply: std::sync::mpsc::Sender<Result<Rendered, FetchFailure>>,
    ) {
        let Some(remote) = self.remote.as_mut().filter(|r| {
            r.placement == placement && r.offer == offer && !r.immediate && r.offers(kind)
        }) else {
            let _ = reply.send(Err(FetchFailure::SourceGone));
            return;
        };
        // A paste of a source no longer shared with gets nothing, even downloaded.
        let from = remote.from;
        if !self.shares_with(from) {
            let _ = reply.send(Err(FetchFailure::SourceGone));
            return;
        }
        let Some(remote) = self.remote.as_mut() else {
            let _ = reply.send(Err(FetchFailure::SourceGone));
            return;
        };
        match remote.slot(kind) {
            Slot::Done(rendered) => {
                let _ = reply.send(Ok(rendered.clone()));
            }
            Slot::Running { waiters, .. } => waiters.push(reply),
            Slot::Idle => match self.start_download(kind, DOWNLOAD_DEADLINE) {
                Ok(()) => {
                    if let Some(Slot::Running { waiters, .. }) =
                        self.remote.as_mut().map(|r| r.slot(kind))
                    {
                        waiters.push(reply);
                    }
                }
                Err(failure) => {
                    self.transfer_failed(failure);
                    let _ = reply.send(Err(failure));
                }
            },
        }
    }

    /// Places the large offer `offer` of `from` as virtual files (the caller
    /// checked that it shares with `from`). The previous remote offer goes (its
    /// pastes waiting are drained as usual); nothing is fetched until a file is
    /// read. `content` is empty: a file offer carries nothing else.
    fn place_virtual(
        &mut self,
        offer: OfferId,
        from: DeviceId,
        content: ClipboardContent,
        parts: RemoteParts,
    ) {
        let Some(manifest) = parts.files else {
            // Never emitted by the engine (`large` is about files).
            tracing::warn!("large offer without files not placed");
            self.feed(SyncInput::WriteFailed {
                offer,
                outcome_unknown: false,
            });
            return;
        };
        tracing::debug!(
            files = manifest.files().count(),
            bytes = manifest.total_bytes(),
            "large file offer placed as virtual files"
        );
        // The folders this batch's purge keeps (`feed`): none is made for it, but
        // its write carries the list that purge holds (as `apply`'s `Write`).
        let folders = std::mem::replace(&mut self.next_folders, folder_names());
        self.set_remote(None);
        self.virtual_placed = Some((offer, from));
        let open = Arc::new(NodeOpenFile {
            tx: self.msg_tx.clone(),
            stopping: Arc::clone(&self.stopping),
            from,
            group_gen: self.group_gen,
            manifest: manifest.clone(),
        });
        let on_demand = OnDemand::Virtual { manifest, open };
        let sent = self.placing(offer, Some(from), folders, |write| {
            ClipOp::WriteOnDemand(offer, write, content, on_demand)
        });
        if !sent {
            self.feed(SyncInput::WriteFailed {
                offer,
                outcome_unknown: false,
            });
        }
    }

    /// An application opens file `index` (`size` bytes, `hash`) of the virtual
    /// files of `offer` by `from`, placed in the group `group_gen`. Whatever the
    /// clipboard holds now (a replaced object an application still holds keeps
    /// opening its files, design §5.3), the stream is started only while the node
    /// runs in that same group, shares with `from` (`shares_with`, the one rule of
    /// every path), has large files on and text-only mode off, and has a
    /// connection of `from` in use; else `SourceGone`. At most
    /// `MAX_LARGE_SERVES_PER_PEER` unfinished streams per source (the source's own
    /// cap: it would reset the stream), else `Busy`. The stream runs among the
    /// node's tasks and is kept in `virtual_streams`, so that every later stop of
    /// sharing cuts it (`SourceGone`).
    fn open_virtual(
        &mut self,
        (offer, from, group_gen): (OfferId, DeviceId, u64),
        index: usize,
        size: u64,
        hash: Option<[u8; HASH_LEN]>,
    ) -> Result<FileStreamReader, FetchFailure> {
        let allowed = !self.stopping.load(Ordering::SeqCst)
            && group_gen == self.group_gen
            && self.shares_with(from)
            && self.large_files()
            && !self.config.text_only;
        if !allowed {
            tracing::debug!("virtual file open refused");
            return Err(FetchFailure::SourceGone);
        }
        let Some(conn) = self.peers.get(&from).map(|c| c.conn.clone()) else {
            tracing::debug!(peer = %from.short(), "virtual file open: source not connected");
            self.transfer_failed(FetchFailure::SourceGone);
            return Err(FetchFailure::SourceGone);
        };
        self.virtual_streams
            .retain(|(_, abort)| !abort.is_finished());
        let running = self
            .virtual_streams
            .iter()
            .filter(|(peer, _)| *peer == from)
            .count();
        if running >= MAX_LARGE_SERVES_PER_PEER {
            tracing::debug!(peer = %from.short(), running, "virtual file open: busy");
            self.transfer_failed(FetchFailure::Busy);
            return Err(FetchFailure::Busy);
        }
        let connect = async move { open_file_stream(&conn).await };
        let (reader, abort, pump) = file_stream(connect, offer, index, size, hash);
        self.tasks.spawn(pump);
        self.virtual_streams.push((from, abort));
        tracing::debug!(peer = %from.short(), size, "virtual file stream started");
        Ok(reader)
    }

    /// Cuts (`SourceGone`) the virtual-file streams `cut` selects by source.
    fn cut_virtual_streams(&mut self, cut: impl Fn(&Self, DeviceId) -> bool) {
        let streams = std::mem::take(&mut self.virtual_streams);
        let mut cuts = 0usize;
        for (from, abort) in streams {
            if cut(self, from) {
                if !abort.is_finished() {
                    cuts += 1;
                }
                abort.abort(FetchFailure::SourceGone);
            } else {
                self.virtual_streams.push((from, abort));
            }
        }
        if cuts > 0 {
            tracing::debug!(cuts, "virtual file streams cut");
        }
    }

    /// A download ended. `(token, from, group_gen)`: its unique local token, the
    /// source and the group generation it was started for. The result is used
    /// only by the download waiting under that token (the offer it belongs to:
    /// the remote offer or a drained one), and only if that offer's source and
    /// the group generation still match; anything else is a late result of a
    /// download aborted meanwhile (its offer replaced, possibly by an offer of
    /// another member reusing the same id) and is dropped.
    fn on_download_done(
        &mut self,
        (token, from, group_gen): (u64, DeviceId, u64),
        kind: RenderKind,
        result: Result<Rendered, FetchFailure>,
    ) {
        self.downloads_done += 1;
        let drained = self.draining.iter().position(|r| r.runs(kind, token));
        let source = match drained {
            Some(i) => Some(self.draining[i].from),
            None => self
                .remote
                .as_ref()
                .filter(|r| r.runs(kind, token))
                .map(|r| r.from),
        };
        let Some(source) = source else {
            tracing::debug!("late result of an aborted download dropped");
            return;
        };
        // A late result of a source no longer shareable never reaches the
        // clipboard (its offer is normally dropped already: `cut_off_unshareable`).
        let result = if source != from || group_gen != self.group_gen {
            tracing::debug!("download result of another source or group dropped");
            Err(FetchFailure::SourceGone)
        } else if !self.shares_with(from) {
            tracing::debug!("download of a source no longer shared with dropped");
            Err(FetchFailure::SourceGone)
        } else {
            result
        };
        // A replaced offer kept for the pastes waiting on it: answered, then let go.
        if let Some(i) = drained {
            let drained = &mut self.draining[i];
            let answered = drained.settle(kind, &result);
            if drained.waiting() == 0 {
                self.draining.swap_remove(i);
            }
            if let (true, Err(failure)) = (answered, result) {
                self.transfer_failed(failure);
            }
            return;
        }
        let Some(remote) = self.remote.as_mut() else {
            return; // checked above: it runs this download
        };
        if !remote.settle(kind, &result) {
            return;
        }
        let immediate = remote.immediate;
        match result {
            Err(failure) => {
                // Back to `Idle` (differe: the next paste tries again); immediat
                // writes nothing.
                if immediate {
                    self.reception_failed(kind, failure);
                    self.remote = None;
                } else {
                    self.transfer_failed(failure);
                }
            }
            Ok(_) if immediate => self.finish_immediate(),
            Ok(_) => {}
        }
    }

    /// `immediat`: once every part is there, writes the offer, unless something
    /// else replaced it meanwhile. Files go through `write_remote_on_demand`; an
    /// image is written as the offer's PNG (F8; files never come with anything else).
    /// The remote offer is then let go (M4): nothing is rendered from it.
    ///
    /// A local snapshot still on its way to the engine (being prepared, or queued:
    /// see [`Delivery`]), or held by the engine behind an earlier write still in
    /// flight, goes first (M9): the write waits for it, looking again every
    /// `IMMEDIATE_HOLD_RETRY`, so a copy made before the write landed is judged as
    /// the newer copy it is (it replaces this offer, which is then not written).
    /// The wait is bounded by `IMMEDIATE_DEADLINE` (then the write goes anyway).
    /// Residual race: a change the adapter has not yet reported at all.
    fn finish_immediate(&mut self) {
        let ready = self
            .remote
            .as_ref()
            .filter(|r| r.immediate && r.complete() && r.content.is_some())
            .map(|r| r.offer);
        let Some(offer) = ready else {
            return;
        };
        // Checked again at the moment of writing (also after a hold for local copies).
        if self
            .remote
            .as_ref()
            .is_some_and(|r| !self.shares_with(r.from))
        {
            tracing::debug!("downloaded offer of a source no longer shared with: not written");
            self.remote = None;
            return;
        }
        if self.engine.live_remote_offer() != Some(offer) {
            tracing::debug!("downloaded offer replaced meanwhile: not written");
            self.remote = None;
            return;
        }
        // A local copy on its way, or one the engine holds behind an earlier write
        // (judged when that write is reported), goes first; for at most
        // `IMMEDIATE_DEADLINE`, then the write goes anyway.
        let local_pending =
            self.delivering.load(Ordering::SeqCst) > 0 || self.engine.has_held_local();
        let held_since = *self
            .remote
            .as_mut()
            .map(|r| r.held_since.get_or_insert_with(Instant::now))
            .expect("checked above");
        match hold_immediate(local_pending, held_since.elapsed(), IMMEDIATE_DEADLINE) {
            Hold::Wait => {
                let tx = self.msg_tx.clone();
                self.tasks.spawn(async move {
                    tokio::time::sleep(IMMEDIATE_HOLD_RETRY).await;
                    let _ = tx.send(Msg::RetryImmediate);
                });
                return;
            }
            Hold::GiveUp => {
                tracing::debug!("immediate write no longer held for a local copy (bound reached)");
            }
            Hold::Go => {}
        }
        let Some(mut remote) = self.remote.take() else {
            return;
        };
        let Some(mut content) = remote.content.take() else {
            return;
        };
        let files = std::mem::replace(&mut remote.files, Slot::Idle);
        let image = std::mem::replace(&mut remote.image, Slot::Idle);
        let from = remote.from;
        let folders = Arc::clone(&remote.folders);
        drop(remote);
        let op: Box<dyn FnOnce(u64) -> ClipOp> = match (files, image) {
            (Slot::Done(Rendered::Files(paths)), _) => Box::new(move |write| {
                ClipOp::WriteOnDemand(offer, write, content, OnDemand::Files(paths))
            }),
            (_, Slot::Done(Rendered::Png(png))) => {
                // No copy when the downloaded buffer is not shared (it is not).
                content.png = Some(Vec::from(png));
                Box::new(move |write| ClipOp::Write(offer, write, content))
            }
            _ => return,
        };
        // From here on local copies wait for this write's report again, so one
        // read before it lands cannot pass for a new copy.
        self.feed(SyncInput::WriteStarting(offer));
        if !self.placing(offer, Some(from), folders, op) {
            self.feed(SyncInput::WriteFailed {
                offer,
                outcome_unknown: false,
            });
        }
    }

    // --- Membership ---

    fn members(&self) -> Vec<MemberStatus> {
        let paused = self.membership.paused();
        let unapproved: HashSet<DeviceId> = self.unapproved_members().into_iter().collect();
        self.membership
            .active_members()
            .into_iter()
            .map(|mut info| {
                // Names come from peer-signed log entries: never trusted as-is.
                info.name = sanitize_name(&info.name);
                MemberStatus {
                    connected: info.id != self.me && self.peers.contains_key(&info.id),
                    is_self: info.id == self.me,
                    paused: paused.contains(&info.id),
                    unapproved: unapproved.contains(&info.id),
                    info,
                }
            })
            .collect()
    }

    /// `id` with the raw name the log gives it (empty when none).
    fn named(&self, id: DeviceId) -> NamedDevice {
        (id, self.membership.device_name(&id).unwrap_or_default())
    }

    /// Why `peer` is paused, if it is (see [`PeerPaused`]).
    fn peer_paused(&self, peer: DeviceId) -> Option<PeerPaused> {
        if !self.membership.paused().contains(&peer) {
            return None;
        }
        Some(removals_behind(&self.membership, peer))
    }

    /// Who removed this machine elsewhere and what the removal waits for (see
    /// [`RemovedElsewhereBy`]).
    fn removed_elsewhere_by(&self, state: &Membership) -> RemovedElsewhereBy {
        let behind = removals_behind(state, self.me);
        RemovedElsewhereBy {
            authors: behind.authors,
            waits_for: behind.waits_for,
        }
    }

    /// See [`GroupStatus::excluded`].
    fn exclusion(&self) -> Option<Exclusion> {
        let m = &self.membership;
        if m.group_id().is_none() || m.is_saturated() || m.is_active(&self.me) {
            return None;
        }
        if m.revoked().contains(&self.me) {
            return Some(Exclusion::Revoked);
        }
        Some(Exclusion::AdmissionLost {
            introducer: m.introducer_of(&self.me).map(|by| self.named(by)),
        })
    }

    /// See [`NodeHandle::group_status`].
    fn group_status(&self) -> GroupStatus {
        let m = &self.membership;
        let removed_elsewhere = m.removed_elsewhere().then(|| self.removed_elsewhere_by(m));
        let pending = m
            .pending()
            .into_iter()
            .map(|change| {
                let subject = match change.kind {
                    PendingKind::Add { subject } | PendingKind::Revoke { subject } => subject,
                };
                PendingNotice {
                    signer_name: self.named(change.signer).1,
                    subject_name: self.named(subject).1,
                    waits_for: change.waits_for.iter().map(|d| self.named(*d)).collect(),
                    about_me: subject == self.me,
                    change,
                }
            })
            .collect();
        let paused = m
            .paused()
            .into_iter()
            .filter_map(|p| self.peer_paused(p))
            .collect();
        GroupStatus {
            saturated: m.is_saturated(),
            overfull: m.is_overfull(),
            storage_failed: self.unsaved.is_some(),
            file_corrupt: self.group_file_corrupt,
            excluded: self.exclusion(),
            removed_elsewhere,
            strict_not_applied: self.strict_not_applied,
            pending,
            pending_unsaved: self.unsaved.as_ref().is_some_and(|u| {
                u.group_gen == self.group_gen && !u.candidate.pending().is_empty()
            }),
            paused,
        }
    }

    fn hello(&self) -> Envelope {
        Envelope {
            body: Some(Body::Hello(Hello {
                proto_major: PROTO_MAJOR,
                proto_minor: PROTO_MINOR,
                device_name: self.device_name.clone(),
                clock: self.engine.clock(),
            })),
        }
    }

    fn sync_envelope(&self) -> Envelope {
        Envelope {
            body: Some(Body::Membership(MembershipSync {
                entries: self.membership.entries(),
            })),
        }
    }

    fn broadcast(&mut self, env: &Envelope, except: Option<DeviceId>) {
        self.send_to_peers(except, |_| Some(env.clone()));
    }

    /// Sends a local offer to each peer as its protocol version may receive it
    /// ([`offer_for_minor`]; nothing when no part is left for it). Blocked peers
    /// (sharing switched off, or paused) get nothing, nor do peers that are no
    /// longer active members (checked at every send, whatever closed or not their
    /// connection), nor anybody while the group shares nothing.
    fn broadcast_offer(&mut self, offer: Offer) {
        if self.sharing_stopped() {
            tracing::debug!("local offer withheld: the group shares nothing now");
            return;
        }
        let slow = self.queue_to_peers(None, |conn| {
            offer_envelope_for(
                &offer,
                conn.peer,
                conn.proto_minor,
                &self.blocked,
                &self.membership,
            )
        });
        self.drop_all_slow(slow);
    }

    /// Queues `make(conn)` (when `Some`) on every established peer but `except`; a
    /// peer whose queue is full is closed as too slow.
    fn send_to_peers(
        &mut self,
        except: Option<DeviceId>,
        make: impl Fn(&ConnInfo) -> Option<Envelope>,
    ) {
        let slow = self.queue_to_peers(except, make);
        self.drop_all_slow(slow);
    }

    /// Queues `make(conn)` (when `Some`) on every established peer but `except`;
    /// returns the peers whose queue was full.
    fn queue_to_peers(
        &self,
        except: Option<DeviceId>,
        make: impl Fn(&ConnInfo) -> Option<Envelope>,
    ) -> Vec<DeviceId> {
        self.peers
            .iter()
            .filter(|(id, conn)| {
                Some(**id) != except && make(conn).is_some_and(|env| !conn.queue(env))
            })
            .map(|(id, _)| *id)
            .collect()
    }

    fn drop_all_slow(&mut self, slow: Vec<DeviceId>) {
        for id in slow {
            self.drop_slow(id);
        }
    }

    /// Closes the connection of a peer whose outgoing queue is full.
    fn drop_slow(&mut self, peer: DeviceId) {
        if let Some(c) = self.peers.remove(&peer) {
            tracing::warn!(peer = %peer.short(), queued = OUT_CAPACITY, "peer too slow, connection closed");
            c.abort_serves();
            c.conn.close(CLOSE_SLOW.into(), b"too slow");
            self.promote_or_disconnect(peer);
        }
    }

    /// After the connection in use for `peer` went away: switch to a standby
    /// connection if there is one, else report the peer disconnected.
    fn promote_or_disconnect(&mut self, peer: DeviceId) {
        let standby = self
            .standby
            .iter()
            .filter(|(_, c)| c.peer == peer && c.conn.close_reason().is_none())
            .map(|(gen, _)| *gen)
            .max();
        if let Some(mut c) = standby.and_then(|gen| self.standby.remove(&gen)) {
            tracing::debug!(peer = %peer.short(), "standby connection now in use");
            c.standby_since = None;
            self.peers.insert(peer, c);
            return;
        }
        tracing::info!(peer = %peer.short(), "peer disconnected");
        self.emit(NodeEvent::PeerDisconnected(peer));
    }

    fn open_pairing(&mut self) -> Result<PairingCode, NodeError> {
        self.check_can_pair()?;
        self.flush_unsaved_new_group()?;
        if self.membership.group_id().is_none() {
            let name = sanitize_name(&self.device_name);
            let mut m = Membership::create_group(&self.identity, &name, now_ms());
            if !m.set_me(self.me) {
                return Err(MembershipError::NotMember.into());
            }
            // The setting applies from the creation (a pin of the Genesis).
            if self.config.require_direct_pairing {
                m.set_strict(true, &self.identity, now_ms())?;
            }
            if let Err(e) = self.save_group(&m) {
                // Adopted by a retry (`commit`), like a late join.
                return Err(self.save_failed(m, &e));
            }
            self.membership = m;
            // Nothing queued or running belongs to this group.
            self.membership_version += 1;
            self.merges.clear();
            tracing::info!("group created");
            self.group_created();
        }
        self.check_group_usable()?;
        if !self.membership.is_active(&self.me) {
            return Err(MembershipError::NotMember.into());
        }
        let window = PairingWindow::open(Instant::now());
        let code = window.code().clone();
        self.window = Some(window);
        self.window_gen += 1;
        Ok(code)
    }

    /// A group created or joined whose save may be on disk but was not confirmed
    /// (C4: unsaved while no group is adopted) is saved and adopted first, before a
    /// group is created or joined: never a second group over it (its host keeps
    /// this machine as a member). Still unsaved: `GroupStopped::StorageFailed`.
    fn flush_unsaved_new_group(&mut self) -> Result<(), NodeError> {
        if self.membership.group_id().is_none() && self.unsaved.is_some() {
            self.retry_unsaved();
            if self.unsaved.is_some() {
                return Err(group_stopped(GroupStopped::StorageFailed));
            }
        }
        Ok(())
    }

    /// A group exists again (created or joined): the damaged-file notice ends and
    /// the 0.1.x file is no longer needed.
    fn group_created(&mut self) {
        self.group_file_corrupt = false;
        self.forget_old_group();
    }

    /// Pairing (and the host side of it) is refused while the group shares
    /// nothing: saturated log (`LogFull`), overfull, or `group.pb` not saved.
    fn check_group_usable(&self) -> Result<(), NodeError> {
        if self.membership.is_saturated() {
            return Err(MembershipError::LogFull.into());
        }
        if self.unsaved.is_some() {
            return Err(group_stopped(GroupStopped::StorageFailed));
        }
        if self.membership.is_overfull() {
            return Err(group_stopped(GroupStopped::Overfull));
        }
        Ok(())
    }

    /// Host side of a pairing: adds the new machine and approves it (its TLS
    /// identity), computed on a copy, saved, and only then adopted: the joiner's
    /// answer (`PairResult`, built from the returned entries) is sent only after.
    fn add_member(&mut self, peer: DeviceId, name: &str) -> Result<Vec<SignedEntry>, NodeError> {
        self.check_not_rotating()?;
        self.check_group_usable()?;
        let mut m = self.membership.clone();
        m.add(&self.identity, peer, name, now_ms())
            .map_err(|e| self.membership_error(e, &m))?;
        // Paired with us directly.
        let _ = m.approve(peer);
        if let Err(e) = self.save_group(&m) {
            // The joiner gets no answer either way.
            return Err(self.save_failed(m, &e));
        }
        tracing::info!(peer = %peer.short(), "member added by pairing");
        self.adopt(m, Relay::Nobody, true);
        Ok(self.membership.entries())
    }

    /// A membership error as the node reports it, raised on `state` (the adopted
    /// state, or a copy of it or of the unsaved one): `RemovedElsewhere` carries
    /// who removed this machine there and what that removal waits for.
    fn membership_error(&self, e: MembershipError, state: &Membership) -> NodeError {
        match e {
            MembershipError::RemovedElsewhere => {
                NodeError::Io(io::Error::other(self.removed_elsewhere_by(state)))
            }
            e => e.into(),
        }
    }

    fn on_pair_done(&mut self, window: Option<PairingWindow>, window_gen: u64, paired: bool) {
        self.pairing_busy = false;
        let added = std::mem::take(&mut self.pairing_added);
        if added {
            let sync = self.sync_envelope();
            self.broadcast(&sync, None);
        }
        // An attempt that added nobody gives the window back, unless a newer one
        // was opened meanwhile.
        if let Some(window) = window.filter(|_| !paired && !added) {
            if window_gen == self.window_gen
                && self.window.is_none()
                && window.check(Instant::now()).is_ok()
            {
                self.window = Some(window);
            }
        }
    }

    fn start_join(
        &mut self,
        addr: SocketAddr,
        code: PairingCode,
        reply: oneshot::Sender<Result<(), NodeError>>,
    ) {
        if let Err(e) = self
            .check_can_pair()
            .and_then(|()| self.flush_unsaved_new_group())
        {
            let _ = reply.send(Err(e));
            return;
        }
        if self.membership.group_id().is_some() {
            let _ = reply.send(Err(MembershipError::AlreadyInGroup.into()));
            return;
        }
        let transport = Arc::clone(&self.transport);
        let tx = self.msg_tx.clone();
        let me = self.me;
        let name = self.device_name.clone();
        let group_gen = self.group_gen;
        let deadline = self.join_timeout;
        // Cleared by `JoinDone`, or by `JoinLost` if the task ends without one.
        self.joining = true;
        self.tasks.spawn(async move {
            let guard = JoinGuard {
                tx: tx.clone(),
                sent: false,
            };
            // Bounded as a whole (`JOIN_TIMEOUT`): opening the stream, for one, is
            // not bounded by the steps.
            let result =
                tokio::time::timeout(deadline, join_remote(&transport, addr, &code, me, &name))
                    .await
                    .unwrap_or(Err(TransportError::TimedOut.into()));
            guard.done(Msg::JoinDone {
                addr,
                group_gen,
                result,
                reply,
            });
        });
    }

    /// Refused while a join of this machine waits for its host (`JoinInProgress`):
    /// its result would be lost, or adopted over a group made meanwhile, and the
    /// host has already saved this machine as a member.
    fn check_not_joining(&self) -> Result<(), NodeError> {
        if self.joining {
            return Err(NodeError::Io(io::Error::other(JoinInProgress)));
        }
        Ok(())
    }

    /// Joiner side, once the host answered: `host` is the TLS identity of the
    /// pairing connection (Codex N9: never deduced from an Add signer). The
    /// received log must admit this machine and the host; then, in this handler
    /// (before any other frame is handled), this machine pins the received history
    /// (`join_pin`: pin, approve the host, the stored strict flag), saves log and
    /// trust, and only then adopts it. Any failure: nothing saved, nothing adopted.
    fn finish_join(
        &mut self,
        addr: SocketAddr,
        host: DeviceId,
        entries: Vec<SignedEntry>,
    ) -> Result<(), NodeError> {
        if self.membership.group_id().is_some() {
            return Err(MembershipError::AlreadyInGroup.into());
        }
        let mut m = Membership::from_entries(entries);
        if !m.set_me(self.me) {
            return Err(PairError::Protocol.into()); // a fresh log has no `me`
        }
        if !m.is_active(&self.me) || !m.is_active(&host) {
            tracing::warn!("pairing: received log does not admit this machine and its host");
            return Err(PairError::Protocol.into());
        }
        m.join_pin(
            &self.identity,
            host,
            self.config.require_direct_pairing,
            now_ms(),
        )?;
        if let Err(e) = self.save_group(&m) {
            let kept = crate::store::replaced_unflushed(&e);
            let error = self.save_failed(m, &e);
            if kept {
                // Kept unsaved (C4): a retry adopts it (`commit`); the host's
                // address is a dial target from now on, as after a join.
                self.merges.clear();
                self.add_manual_peer(addr);
            }
            return Err(error);
        }
        // A join replaces nothing: no unsaved state of an earlier group survives,
        // nor any merge queued for it (`adopt` below bumps the version).
        self.unsaved = None;
        self.merges.clear();
        self.group_created();
        tracing::info!(members = m.active_members().len(), "joined group");
        // Members we got with the log were not paired with us (F2): no event here.
        self.adopt(m, Relay::All, false);
        if self.membership.trust().strict {
            let unapproved = self.unapproved_members();
            self.disable_peers(&unapproved);
        }
        self.add_manual_peer(addr);
        Ok(())
    }

    /// A new group exists: the 0.1.x file is no longer needed to tell the user
    /// anything. Errors are logged only (a file left behind just keeps the old-group
    /// banner hidden, since a group now exists).
    fn forget_old_group(&self) {
        if let Err(e) = Membership::delete_set_aside_old_file(&self.data_dir) {
            tracing::warn!(kind = ?e.kind(), error = %e, "cannot delete the set-aside 0.1.x group file");
        }
        let old = self.data_dir.join(crate::membership::OLD_FILE_NAME);
        if old.symlink_metadata().is_ok() {
            if let Err(e) = std::fs::remove_file(&old) {
                tracing::warn!(kind = ?e.kind(), error = %e, "cannot delete the 0.1.x group file");
            }
        }
    }

    /// Signs a revocation of `id` (allowed while overfull: that is how the group
    /// recovers). A change that must not be lost: see [`State::commit_local`].
    fn revoke(&mut self, id: DeviceId) -> Result<(), NodeError> {
        self.commit_local(|m, identity| m.revoke(identity, id, now_ms()), Relay::All)?;
        tracing::info!(peer = %id.short(), "member revoked");
        Ok(())
    }

    /// A local change that must not be lost (a revocation, «Exiger un appairage
    /// direct» on or off), applied to the unsaved state of this group if there is
    /// one (it already holds everything adopted), else to a copy of the adopted
    /// state; saved, then adopted. If the save fails, the changed state becomes the
    /// unsaved state (`StorageFailed`: nothing is shared with anybody, retried,
    /// adopted at the first successful save) and the error says so
    /// (`GroupStopped::StorageFailed`). A refused change (membership error) leaves
    /// everything as it was.
    fn commit_local(
        &mut self,
        change: impl FnOnce(&mut Membership, &Identity) -> Result<(), MembershipError>,
        relay: Relay,
    ) -> Result<(), NodeError> {
        self.check_not_rotating()?;
        let (mut m, frozen) = match self.unsaved.as_ref() {
            Some(u) if u.group_gen == self.group_gen => (u.candidate.clone(), u.config_frozen),
            _ => (self.membership.clone(), false),
        };
        change(&mut m, &self.identity).map_err(|e| self.membership_error(e, &m))?;
        self.with_frozen(frozen, |s| match s.save_group(&m) {
            Ok(()) => {
                s.unsaved = None;
                s.end_storage_failure();
                s.adopt(m, relay, true);
                Ok(())
            }
            Err(e) => {
                s.storage_failure(m, &e);
                Err(group_stopped(GroupStopped::StorageFailed))
            }
        })
    }

    /// Runs `f` with `config_frozen` also set when `frozen` (the unsaved state the
    /// change builds on was frozen: see `Unsaved::config_frozen`).
    fn with_frozen<R>(&mut self, frozen: bool, f: impl FnOnce(&mut Self) -> R) -> R {
        let before = self.config_frozen;
        self.config_frozen |= frozen;
        let result = f(self);
        self.config_frozen = before;
        result
    }

    fn leave(&mut self) -> Result<(), NodeError> {
        self.check_not_rotating()?;
        // Refused while a join waits for its host (`check_not_joining`; also
        // `reset_identity`, which leaves first). A host pairing still running can
        // no longer add its joiner, even if deleting the log fails below; a join
        // started before this `group_gen` would be cancelled (`JoinCancelled`).
        self.check_not_joining()?;
        self.group_gen += 1;
        if let Err(e) = Membership::delete(&self.data_dir) {
            // Still in this group: its unsaved state (and the episode) stays valid
            // for it, and is saved and adopted by the next retry.
            let gen = self.group_gen;
            if let Some(u) = self.unsaved.as_mut() {
                u.group_gen = gen;
            }
            self.membership_version += 1;
            tracing::warn!(kind = ?e.kind(), "cannot delete group.pb: still in the group");
            return Err(e.into());
        }
        // An unsaved state belongs to the group left: never saved or adopted; nor
        // is any merge queued or running for it (a running one is judged stale by
        // `group_gen` when it reports).
        self.unsaved = None;
        self.merges.clear();
        self.close_all(0);
        // `group.pb` held the trust: the approvals go with the group.
        self.membership = Membership::empty();
        self.membership_version += 1;
        self.window = None;
        self.storage_notified = false;
        self.saturation_reported = false;
        self.overfull_reported = false;
        self.reported_pending.clear();
        self.strict_not_applied = None;
        // Its author still counts as a source here, so that virtual files of the
        // group left are withdrawn (and their streams cut) like any of its offers;
        // then they are forgotten.
        self.refresh_blocked(false);
        self.virtual_placed = None;
        tracing::info!("left the group");
        Ok(())
    }

    fn reset_identity(&mut self) -> Result<DeviceId, NodeError> {
        self.leave()?;
        // From the first rename of the quarantine on, the stored identity may no
        // longer be the one in use: the key can be set aside and the certificate
        // not, or creating the new one can fail (possibly after its key file was
        // written: `store::replaced_unflushed`). So pairing waits for a restart,
        // which loads or creates the stored one, whatever happens next (C4).
        self.identity_reset = true;
        Identity::quarantine_stored(&self.data_dir)?;
        let fresh = Identity::load_or_create(
            &self.data_dir,
            self.protector.as_ref(),
            &self.config.device_name,
        )?;
        tracing::info!(new = %fresh.device_id().short(), "identity reset; restart required");
        Ok(fresh.device_id())
    }

    /// After `reset_identity`, the identity in use is no longer the stored one.
    fn check_identity_current(&self) -> Result<(), NodeError> {
        if self.identity_reset {
            return Err(NodeError::Io(io::Error::other(IdentityReset)));
        }
        Ok(())
    }

    /// `open_pairing` and `join` need the identity in use and no rename waiting for a
    /// restart (the running name would be announced instead of the new one).
    fn check_can_pair(&self) -> Result<(), NodeError> {
        self.check_not_rotating()?;
        self.check_not_joining()?;
        self.check_identity_current()?;
        if self.config.device_name != self.device_name {
            return Err(NodeError::Io(io::Error::other(RenamePending)));
        }
        Ok(())
    }

    /// A member's log, received on connection `gen`: queued for an off-task merge
    /// (`MergeQueue::push_log`, with its reception number); never merged here.
    /// A full queue closes the connection with `CLOSE_BUSY` (the peer resends its
    /// whole log when it reconnects).
    fn on_membership(&mut self, from: DeviceId, gen: u64, entries: Vec<SignedEntry>) {
        // A rotation's acknowledgement ends it (the group is left, the merge queue
        // cleared): this log is not queued. Checked here, on the central task, before
        // any merge.
        if self.note_retire_ack(from, &entries) {
            return;
        }
        self.rx_seq += 1;
        let seq = self.rx_seq;
        self.push_member_log(from, Some(gen), seq, entries);
    }

    /// The state merges build on: the unsaved state of this group if there is one
    /// (never the adopted state then), else the adopted state.
    fn merge_base(&self) -> (&Membership, bool) {
        match self.unsaved.as_ref() {
            Some(u) if u.group_gen == self.group_gen => (&u.candidate, true),
            _ => (&self.membership, false),
        }
    }

    fn push_member_log(
        &mut self,
        from: DeviceId,
        gen: Option<u64>,
        seq: u64,
        log: Vec<SignedEntry>,
    ) {
        // A saturated log merges nothing (membership rule 6).
        if self.merge_base().0.is_saturated() {
            return;
        }
        match self.merges.push_log(from, seq, log) {
            Ok(Some(job)) => self.start_merge(job),
            Ok(None) => {}
            Err(Busy) => {
                tracing::warn!(peer = %from.short(), "membership merge queue full: connection closed");
                self.close_busy(from, gen);
            }
        }
    }

    /// Closes connection `gen` of `peer` (its connection in use if `None`) with
    /// `CLOSE_BUSY`.
    fn close_busy(&mut self, peer: DeviceId, gen: Option<u64>) {
        let Some(gen) = gen.or_else(|| self.peers.get(&peer).map(|c| c.gen)) else {
            return;
        };
        let other = self
            .pending
            .remove(&gen)
            .or_else(|| self.standby.remove(&gen));
        if let Some(c) = other {
            c.abort_serves();
            c.conn.close(CLOSE_BUSY.into(), b"busy");
            return;
        }
        if self.peers.get(&peer).is_some_and(|c| c.gen == gen) {
            if let Some(c) = self.peers.remove(&peer) {
                c.abort_serves();
                c.conn.close(CLOSE_BUSY.into(), b"busy");
            }
            self.promote_or_disconnect(peer);
        }
    }

    /// Starts `job` on the blocking pool, on a copy of the merge base taken now
    /// with the current `group_gen` and `membership_version`. The result comes back
    /// as `Msg::Merged` / `Msg::Presented` (or `MergeLost`); nothing here waits for
    /// it (the job reports through the central channel: awaiting it here could
    /// deadlock).
    fn start_merge(&mut self, job: MergeJob<Vec<SignedEntry>, PresentationItem>) {
        let (group_gen, version) = (self.group_gen, self.membership_version);
        let jobs = Arc::clone(&self.merge_jobs);
        let central = Arc::clone(&self.central_merges);
        #[cfg(feature = "test-util")]
        let mut hold = self.merge_hold.subscribe();
        let (base, had_unsaved) = match &job {
            MergeJob::Log { .. } => {
                let (base, had_unsaved) = self.merge_base();
                (base.clone(), had_unsaved)
            }
            // Presentations are refused while a state is unsaved (`on_presented`).
            MergeJob::Presentation { .. } => (self.membership.clone(), false),
        };
        let report = MergeReport {
            tx: self.msg_tx.clone(),
            gen: match &job {
                MergeJob::Presentation { gen, .. } => Some(*gen),
                MergeJob::Log { .. } => None,
            },
            sent: false,
        };
        self.tasks.spawn(async move {
            let entries = match &job {
                MergeJob::Log { log, .. } => log.clone(),
                MergeJob::Presentation { item, .. } => item.entries.clone(),
            };
            let merged = tokio::task::spawn_blocking(move || {
                jobs.fetch_add(1, Ordering::SeqCst);
                let mut candidate = base;
                let changed = merge_received(&mut candidate, entries, &central);
                (candidate, changed)
            })
            .await
            .ok();
            #[cfg(feature = "test-util")]
            let _ = hold.wait_for(|held| !*held).await;
            let msg = match job {
                MergeJob::Log { peer, seq, log } => Msg::Merged(Box::new(Merged {
                    from: peer,
                    seq,
                    group_gen,
                    version,
                    had_unsaved,
                    log,
                    result: merged,
                })),
                MergeJob::Presentation { gen, item } => Msg::Presented {
                    gen,
                    group_gen,
                    version,
                    item,
                    checked: merged.map(|(candidate, _)| candidate),
                },
            };
            report.send(msg);
        });
    }

    /// A member's log merged off this task. Adopted only if nothing changed the
    /// merge base meanwhile: same `group_gen`, same group, same
    /// `membership_version`; then, when its stored set changed (v0.1.1's
    /// `MergeOutcome::changed`), saved and only then adopted (`commit`). A stale
    /// version: the log is queued again with its own reception number (kept only
    /// if no newer log of that peer waits: Codex N7). A stale group: dropped
    /// (Codex #8). Then the next job starts.
    fn on_merged(&mut self, m: Merged) {
        let mut next = self.merges.done();
        let Merged {
            from,
            seq,
            group_gen,
            version,
            had_unsaved,
            log,
            result,
        } = m;
        match result {
            None => tracing::warn!(peer = %from.short(), "membership merge failed"),
            Some((candidate, _)) if candidate.group_id() != self.membership.group_id() => {
                tracing::debug!(peer = %from.short(), "merge of a group left dropped");
            }
            // Same group: a failed leave bumped `group_gen` but kept this machine in
            // it (review M1); like any other change of the base, merged again.
            Some((candidate, _))
                if version != self.membership_version || group_gen != self.group_gen =>
            {
                tracing::debug!(peer = %from.short(), "log changed during a merge: redone");
                drop(candidate);
                if !self.merge_base().0.is_saturated() {
                    match self.merges.push_log(from, seq, log) {
                        Ok(Some(job)) => next = Some(job),
                        Ok(None) => {}
                        Err(Busy) => self.close_busy(from, None),
                    }
                }
            }
            Some((candidate, changed)) => {
                if changed {
                    let mut frozen = false;
                    if had_unsaved {
                        // Replaced by its own extension (saved, or unsaved again).
                        frozen = self.unsaved.take().is_some_and(|u| u.config_frozen);
                    }
                    self.with_frozen(frozen, |s| s.commit(candidate, Relay::Except(from)));
                }
            }
        }
        if let Some(job) = next {
            self.start_merge(job);
        }
    }

    /// Saves `candidate` (log and trust, flushed), then adopts it. Nothing derived
    /// from it is observable before the save succeeded (no event, no connection
    /// closed or accepted, no offer gated or allowed by it, no log sent). If the
    /// save fails, the candidate stays unsaved and the node shares nothing
    /// (`StorageFailed`) until a retry succeeds.
    fn commit(&mut self, candidate: Membership, relay: Relay) {
        #[cfg(feature = "test-util")]
        if self.test_hooks.crash_at == Some(CrashPoint::BeforeSave) {
            return self.crash();
        }
        match self.save_group(&candidate) {
            Ok(()) => {
                #[cfg(feature = "test-util")]
                if self.test_hooks.crash_at == Some(CrashPoint::AfterSave) {
                    return self.crash();
                }
                self.end_storage_failure();
                // A group created or joined whose first save was not confirmed
                // (C4) is adopted here: a new group's bookkeeping, and no event for
                // the members that came with the log (as `finish_join`).
                let new_group = candidate.group_id() != self.membership.group_id();
                if new_group {
                    self.merges.clear();
                    self.group_created();
                }
                self.adopt(candidate, relay, !new_group);
            }
            Err(e) => self.storage_failure(candidate, &e),
        }
    }

    /// Writes `m` to `group.pb` (the one place membership state is saved).
    fn save_group(&mut self, m: &Membership) -> io::Result<()> {
        #[cfg(feature = "test-util")]
        if self.test_hooks.fail_saves > 0 {
            self.test_hooks.fail_saves -= 1;
            return Err(io::Error::other("test hook: save failed"));
        }
        #[cfg(feature = "test-util")]
        if self.test_hooks.fail_flushes > 0 {
            self.test_hooks.fail_flushes -= 1;
            return crate::store::with_failed_flush(|| m.save(&self.data_dir));
        }
        m.save(&self.data_dir)
    }

    /// A failed save of a local change made on a copy (`approve`, a host pairing,
    /// a join, the group's creation; see "saved before observable"). Before
    /// `group.pb` was replaced: nothing changed (`GroupNotSaved`). After it (its
    /// flush failed: `store::replaced_unflushed`), `candidate` may be what a restart
    /// reads, so it is not "nothing changed": it becomes the unsaved state
    /// (`StorageFailed`: nothing shared, retried, adopted at the first save that
    /// succeeds) and the error is `GroupStopped::StorageFailed` (C4).
    fn save_failed(&mut self, candidate: Membership, e: &io::Error) -> NodeError {
        if crate::store::replaced_unflushed(e) {
            self.storage_failure(candidate, e);
            group_stopped(GroupStopped::StorageFailed)
        } else {
            not_saved(e)
        }
    }

    /// Test hook `crash_at`: stops everything now, as a crash would.
    #[cfg(feature = "test-util")]
    fn crash(&mut self) {
        tracing::warn!("test hook: simulated crash");
        self.crashed = true;
        self.transport.close();
    }

    /// `group.pb` could not be saved: `candidate` is kept unsaved (not adopted),
    /// sharing stops with everybody, a retry is scheduled.
    fn storage_failure(&mut self, candidate: Membership, e: &io::Error) {
        tracing::warn!(kind = ?e.kind(), "cannot save the group: nothing is shared until a save succeeds");
        self.unsaved = Some(Unsaved {
            candidate,
            group_gen: self.group_gen,
            config_frozen: self.config_frozen,
        });
        // The merge base changed.
        self.membership_version += 1;
        if !self.storage_notified {
            self.storage_notified = true;
            self.emit(NodeEvent::StorageFailed);
        }
        self.refresh_blocked(false);
        if !self.retry_scheduled {
            self.retry_scheduled = true;
            let tx = self.msg_tx.clone();
            self.tasks.spawn(async move {
                tokio::time::sleep(SAVE_RETRY).await;
                let _ = tx.send(Msg::RetrySave);
            });
        }
    }

    /// The `StorageFailed` episode is over (a save succeeded, or the unsaved state
    /// was dropped by a leave).
    fn end_storage_failure(&mut self) {
        if self.storage_notified {
            tracing::info!("group saved again");
        }
        self.storage_notified = false;
    }

    /// Retries saving the unsaved state; adopted only in the group it was built in.
    fn retry_unsaved(&mut self) {
        match self.unsaved.take() {
            Some(u) if u.group_gen == self.group_gen => {
                self.with_frozen(u.config_frozen, |s| s.commit(u.candidate, Relay::All));
            }
            other => {
                if other.is_some() {
                    self.membership_version += 1; // a stale unsaved state dropped
                }
                self.end_storage_failure();
                self.refresh_blocked(false);
            }
        }
    }

    /// Before a local membership change: an unsaved state is saved and adopted
    /// first (the change then builds on it); if it still cannot be saved, the
    /// change is refused and nothing changes.
    fn flush_unsaved(&mut self) -> Result<(), NodeError> {
        if self.unsaved.is_none() {
            return Ok(());
        }
        self.retry_unsaved();
        if self.unsaved.is_some() {
            return Err(not_saved(&io::Error::other("group.pb still not saved")));
        }
        Ok(())
    }

    /// Membership presentation of a peer we do not know (yet): its first frame
    /// is merged into a copy of our log, adopted only if that copy keeps our
    /// group, makes the peer active and keeps every member active today. Nothing
    /// has been sent to the peer before this check; on success our log and
    /// `Hello` are queued.
    ///
    /// The merge (one signature check per unknown entry, up to 1 MiB of them) runs
    /// on the blocking pool, not on this task, through the merge queue
    /// (`push_presentation`: bounded in count and bytes; beyond, the presenter is
    /// closed with `CLOSE_BUSY` at once); [`State::on_presented`] decides. The
    /// work item owns the connection's presentation slot until it is destroyed.
    fn on_presentation(&mut self, mut info: ConnInfo, entries: Vec<SignedEntry>) {
        let gen = info.gen;
        let item = PresentationItem::new(entries, info.slot.take());
        match self.merges.push_presentation(gen, item) {
            Ok(job) => {
                self.verifying.insert(gen, info);
                if let Some(job) = job {
                    self.start_merge(job);
                }
            }
            Err(Busy) => {
                tracing::debug!(peer = %info.peer.short(), "presentation queue full");
                info.conn.close(CLOSE_BUSY.into(), b"busy");
            }
        }
    }

    /// Verdict on a presented log merged off this task into a copy of the log as
    /// it was at `group_gen` and `version`. A stale group closes the presenter
    /// (`CLOSE_NOT_MEMBER`); a log changed meanwhile (a local operation, a trust
    /// change, an adopted merge: `membership_version`) re-runs the merge on the
    /// blocking pool against the current log, at most `MAX_PRESENTATION_RERUNS`
    /// times (then `CLOSE_SLOW`); nothing is merged here. Then the next job starts.
    fn on_presented(
        &mut self,
        gen: u64,
        (group_gen, version): (u64, u64),
        mut item: PresentationItem,
        checked: Option<Membership>,
    ) {
        let mut next = self.merges.done();
        // Same group (a failed leave bumps `group_gen` but keeps it: review M1)
        // but a changed base: redone. Another group: refused.
        let same_group = checked
            .as_ref()
            .is_some_and(|c| c.group_id().is_some() && c.group_id() == self.membership.group_id());
        let stale = checked.as_ref().is_some_and(|c| {
            version != self.membership_version
                || group_gen != self.group_gen
                || c.trust() != self.membership.trust()
        });
        if same_group && stale && self.unsaved.is_none() && self.verifying.contains_key(&gen) {
            if item.reruns < MAX_PRESENTATION_RERUNS {
                item.reruns += 1;
                tracing::debug!("log changed during a presentation check: redone");
                // Already counted in the queue's bounds: never refused.
                if let Ok(Some(job)) = self.merges.push_presentation(gen, item) {
                    next = Some(job);
                }
            } else if let Some(info) = self.verifying.remove(&gen) {
                tracing::debug!(peer = %info.peer.short(), "presentation redone too often");
                self.early_frames.remove(&gen);
                info.conn.close(CLOSE_SLOW.into(), b"too slow");
            }
        } else {
            // The item (its slot, its place in the queue) goes once judged.
            drop(item);
            self.judge_presentation(gen, same_group, checked);
        }
        if let Some(job) = next {
            self.start_merge(job);
        }
    }

    /// Accepts or refuses a presentation whose merge is current (see
    /// [`State::on_presented`]).
    fn judge_presentation(&mut self, gen: u64, same_group: bool, checked: Option<Membership>) {
        let Some(mut info) = self.verifying.remove(&gen) else {
            return; // Closed meanwhile.
        };
        let early = self.early_frames.remove(&gen).unwrap_or_default();
        let peer = info.peer;
        let Some(candidate) = checked else {
            tracing::warn!(peer = %peer.short(), "presentation check failed");
            info.conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
            return;
        };
        if !same_group || candidate.group_id() != self.membership.group_id() {
            tracing::debug!(peer = %peer.short(), "presentation of a group left refused");
            info.conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
            return;
        }
        // While the group cannot be saved nothing new is accepted. The presenter
        // retries later.
        if self.unsaved.is_some() {
            tracing::debug!(peer = %peer.short(), "presentation deferred");
            info.conn.close(CLOSE_BUSY.into(), b"busy");
            return;
        }
        let current = self.membership.entries();
        // Accepted only if the candidate keeps the group, makes the peer active,
        // keeps every member active today, and is neither saturated nor overfull.
        let accepted = candidate.group_id().is_some()
            && !candidate.is_saturated()
            && !candidate.is_overfull()
            && candidate.is_active(&peer)
            && self
                .membership
                .active_members()
                .iter()
                .all(|m| candidate.is_active(&m.id));
        if !accepted {
            tracing::debug!(peer = %peer.short(), "presented log refused");
            info.conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
            return;
        }
        tracing::info!(peer = %peer.short(), "peer presented a log admitting it");
        if candidate.entries() != current {
            // Saved before the peer is accepted (or anything else is observable).
            if let Err(e) = self.save_group(&candidate) {
                self.storage_failure(candidate, &e);
                info.conn.close(CLOSE_BUSY.into(), b"busy");
                return;
            }
            // Every current member stays active: only joins can result.
            self.adopt(candidate, Relay::Except(peer), true);
        }
        info.authorized = true;
        info.admitted.store(true, Ordering::SeqCst);
        let queued = info.queue(self.sync_envelope()) && info.queue(self.hello());
        if !queued {
            info.conn.close(CLOSE_SLOW.into(), b"too slow");
            return;
        }
        self.pending.insert(info.gen, info);
        // Frames the peer sent meanwhile (typically its `Hello`), in order, each
        // with its inbound budget.
        for (env, permit) in early.frames {
            self.on_frame(peer, gen, env, permit);
        }
    }

    /// Puts a SAVED membership state in use and reacts to what changed against the
    /// adopted one: saturation first (it is not a revocation storm: every member,
    /// this machine included, stops being active), then joins (announced when
    /// `announce`), revocations (their connections closed, the log flushed first),
    /// this machine removed (`SelfRevoked`, or `AdmissionLost` when it is no longer
    /// admitted without being revoked), pending changes, the overfull state, the
    /// blocked peers, and the log relayed. The only way `membership` changes once a
    /// group exists; every caller saved `new` first.
    fn adopt(&mut self, new: Membership, relay: Relay, announce: bool) {
        let before: BTreeMap<DeviceId, MemberInfo> = self
            .membership
            .active_members()
            .into_iter()
            .map(|m| (m.id, m))
            .collect();
        let was_saturated = self.membership.is_saturated();
        let was_strict = self.membership.trust().strict;
        let unapproved_before = self.unapproved_members();
        self.membership = new;
        // Every merge started on the previous state is now stale.
        self.membership_version += 1;
        // The option turned off: the members it kept off stay switched off (the
        // user's switch, `config.toml`, which may have lagged behind group.pb).
        if was_strict && !self.membership.trust().strict {
            let save = !self.config_frozen;
            self.disable_peers_with(&unapproved_before, save);
        }
        if self.membership.trust().strict {
            self.strict_not_applied = None;
        }
        if self.membership.is_saturated() {
            if !was_saturated {
                self.on_saturated();
            }
            return;
        }
        let me = self.me;
        let joined: Vec<MemberInfo> = self
            .membership
            .active_members()
            .into_iter()
            .filter(|m| m.id != me && !before.contains_key(&m.id))
            .collect();
        let revoked: Vec<DeviceId> = before
            .keys()
            .filter(|id| **id != me && !self.membership.is_active(id))
            .copied()
            .collect();
        // «Exiger un appairage direct»: members not approved get nothing (those who
        // joined now; every active one when the option was just turned on, also by
        // a retry adopting a pending change).
        if self.membership.trust().strict {
            let approved = &self.membership.trust().approved;
            let unapproved: Vec<DeviceId> = if was_strict {
                joined
                    .iter()
                    .map(|m| m.id)
                    .filter(|id| !approved.contains(id))
                    .collect()
            } else {
                self.unapproved_members()
            };
            let save = !self.config_frozen;
            self.disable_peers_with(&unapproved, save);
        }
        if announce {
            for info in &joined {
                self.emit(NodeEvent::MemberJoined {
                    member: info.id,
                    name: sanitize_name(&info.name),
                    via: info.introduced_by.unwrap_or(me),
                    sharing_enabled: !self.disabled.contains(&info.id)
                        && !self.unapproved_members().contains(&info.id),
                });
            }
        }
        let sync = self.sync_envelope();
        for id in revoked {
            tracing::info!(peer = %id.short(), "member revoked");
            self.emit(NodeEvent::MemberRevoked(id));
            self.drop_peer_flushed(id, &sync, CLOSE_REVOKED);
        }
        if let Some(mine) = before.get(&me).filter(|_| !self.membership.is_active(&me)) {
            if self.membership.revoked().contains(&me) {
                tracing::warn!("this machine was revoked from the group");
                self.emit(NodeEvent::SelfRevoked);
            } else {
                tracing::warn!("this machine is no longer admitted in the group");
                let introducer = mine.introduced_by.filter(|by| *by != me);
                self.emit(NodeEvent::AdmissionLost { introducer });
            }
            self.close_all(CLOSE_REVOKED);
            self.window = None;
            self.refresh_blocked(false);
            return;
        }
        self.report_pending();
        self.check_overfull();
        self.refresh_blocked(false);
        match relay {
            Relay::All => self.broadcast(&sync, None),
            Relay::Except(from) => self.broadcast(&sync, Some(from)),
            Relay::Nobody => {}
        }
        self.schedule_dials();
    }

    /// The adopted log just saturated (membership rule 6), or was saturated at
    /// start: told once per run; the log is flushed to every established
    /// connection, then all are closed with `CLOSE_SATURATED`; no pairing.
    fn on_saturated(&mut self) {
        tracing::warn!("the group log is saturated: nothing is shared any more");
        if !self.saturation_reported {
            self.saturation_reported = true;
            self.emit(NodeEvent::GroupSaturated);
        }
        self.window = None;
        let sync = self.sync_envelope();
        let established: Vec<DeviceId> = self.peers.keys().copied().collect();
        let members: Vec<ConnInfo> = self
            .peers
            .drain()
            .map(|(_, c)| c)
            .chain(self.standby.drain().map(|(_, c)| c))
            .chain(self.pending.drain().map(|(_, c)| c))
            .collect();
        for c in members {
            c.abort_serves();
            if c.authorized {
                c.close_flushed(Some(sync.clone()), CLOSE_SATURATED, &mut self.tasks);
            } else {
                // A presenting peer not accepted: nothing reaches it.
                c.conn.close(CLOSE_SATURATED.into(), b"saturated");
            }
        }
        for id in established {
            self.emit(NodeEvent::PeerDisconnected(id));
        }
        for (_, c) in self.verifying.drain() {
            c.conn.close(CLOSE_SATURATED.into(), b"saturated");
        }
        self.early_frames.clear();
        self.refresh_blocked(false);
    }

    /// A connection to a saturated node: a machine the log names gets the log as
    /// its first frame (flushed, bounded), then `CLOSE_SATURATED`; anyone else is
    /// refused as before (nothing reaches a peer that is not in the log).
    fn send_saturated_log(&mut self, conn: Connection, peer: DeviceId) {
        if self.membership.device_name(&peer).is_none() && !self.membership.signed_any(&peer) {
            conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
            return;
        }
        // At most MAX_SATURATED_SENDS at once (after the handshake quotas), each
        // bounded by the body deadline of the log; beyond, closed at once without the log
        // (the peer retries later).
        let Ok(permit) = Arc::clone(&self.saturated_sends).try_acquire_owned() else {
            tracing::debug!(peer = %peer.short(), "saturated log not sent: too many sends");
            conn.close(CLOSE_SATURATED.into(), b"saturated");
            return;
        };
        let sync = self.sync_envelope();
        let deadline = scaled(frame_body_deadline(prost::Message::encoded_len(&sync)));
        self.tasks.spawn(async move {
            let _permit = permit; // released however this task ends
            let mut send = None;
            let _ = tokio::time::timeout(deadline, async {
                write_on(&conn, &mut send, &sync).await?;
                if let Some(stream) = send.as_mut() {
                    let _ = stream.finish();
                    let _ = stream.stopped().await;
                }
                Ok::<(), String>(())
            })
            .await;
            conn.close(CLOSE_SATURATED.into(), b"saturated");
        });
    }

    /// Emits `PendingChange` for each pending change not reported in this run.
    fn report_pending(&mut self) {
        for change in self.membership.pending() {
            if self.reported_pending.insert(change.id) {
                tracing::info!(signer = %change.signer.short(), "a change waits for approval");
                self.emit(NodeEvent::PendingChange(change));
            }
        }
    }

    /// `GroupOverfull` once per episode; the pairing window closes meanwhile.
    fn check_overfull(&mut self) {
        if !self.membership.is_overfull() {
            self.overfull_reported = false;
            return;
        }
        self.window = None;
        if !self.overfull_reported {
            self.overfull_reported = true;
            tracing::warn!("more than 16 active members: nothing is shared");
            self.emit(NodeEvent::GroupOverfull);
        }
    }

    /// Nothing is shared with anybody: the user paused sharing (`set_paused`, also
    /// a start with an unreadable `config.toml`), or the group shares nothing
    /// ([`State::group_stopped`]).
    fn sharing_stopped(&self) -> bool {
        self.paused || self.group_stopped()
    }

    /// The group shares nothing, the user's pause aside: the log is saturated, the
    /// group overfull, a membership state is not saved (`StorageFailed`), or this
    /// machine retires (a rotation waits for its acknowledgement).
    fn group_stopped(&self) -> bool {
        self.unsaved.is_some()
            || self.membership.is_overfull()
            || self.membership.is_saturated()
            || self.retiring.is_some()
    }

    /// Sharing with `peer` is allowed now: an active member, not blocked, and the
    /// group shares at all.
    fn shares_with(&self, peer: DeviceId) -> bool {
        self.membership.is_active(&peer) && !self.blocked.contains(&peer) && !self.sharing_stopped()
    }

    /// The logical clock of `peer`'s `Hello` and offers is taken: it is shared
    /// with, or only the user's pause stops that (such an offer is dropped, but its
    /// clock, bounded like a `Hello`'s, still orders our next copy, so the first
    /// copy made after resuming is not older than what the group saw meanwhile).
    fn observes_clock_of(&self, peer: DeviceId) -> bool {
        self.shares_with(peer)
            || (self.paused
                && !self.group_stopped()
                && self.membership.is_active(&peer)
                && !self.blocked_besides_stop.contains(&peer))
    }

    /// Recomputes `blocked` (`disabled ∪ paused`, every peer while sharing is
    /// stopped). For each peer that became blocked, in this order (Codex review 4,
    /// D): the sync engine is reconfigured (its `WithdrawRemote` for a live offer of
    /// that peer is applied: the download stops, nothing of it is written), every
    /// serve to it is aborted, every download from it still running is aborted, and
    /// its connections drop any offer still queued. Fire-and-forget: nothing here
    /// waits for a serve or a download to end. `force`: reconfigure the engine even
    /// if nothing changed (new settings).
    fn refresh_blocked(&mut self, force: bool) {
        let mut blocked = self.blocked_peers_besides_stop();
        self.blocked_besides_stop.clone_from(&blocked);
        let stopped = self.sharing_stopped();
        if stopped {
            blocked.extend(self.membership.active_members().into_iter().map(|m| m.id));
            blocked.extend(self.connected_sources());
        }
        blocked.remove(&self.me);
        let changed = blocked != self.blocked;
        self.blocked = blocked;
        if changed || force {
            let effects = self.engine.reconfigure(self.sync_config());
            self.apply(effects, None);
        }
        self.cut_off_unshareable();
    }

    /// Peers and offer sources (connected, or whose offers are on the clipboard).
    fn connected_sources(&self) -> Vec<DeviceId> {
        self.peers
            .values()
            .chain(self.standby.values())
            .chain(self.pending.values())
            .map(|c| c.peer)
            .chain(self.remote.as_ref().map(|r| r.from))
            .chain(self.draining.iter().map(|r| r.from))
            .chain(self.virtual_placed.map(|(_, from)| from))
            .collect()
    }

    /// The peers blocked for themselves (switched off, paused, not approved under
    /// strict mode, no longer members), whether or not the group shares at all.
    fn blocked_peers_besides_stop(&self) -> HashSet<DeviceId> {
        let mut blocked: HashSet<DeviceId> = self.disabled.clone();
        blocked.extend(self.membership.paused());
        // «Exiger un appairage direct», from the trust stored in group.pb (not from
        // config.toml, whose `disabled_peers` may lag behind it): no member that is
        // not approved is shared with while it is strict.
        blocked.extend(self.unapproved_members());
        // Sources and connected peers that are no longer members (revoked,
        // un-admitted, the group left): their offers stop now.
        blocked.extend(
            self.connected_sources()
                .into_iter()
                .filter(|p| !self.membership.is_active(p)),
        );
        blocked.remove(&self.me);
        blocked
    }

    /// Everything of a peer that is not shareable now (`shares_with`: not an active
    /// member, blocked, or the group shares nothing), whatever the reason: its
    /// serves are aborted, its offer on the clipboard (`remote`) and the drained
    /// ones are dropped (their downloads aborted, their pastes answered
    /// `SourceGone`), the virtual files read from it are cut (`SourceGone`), its
    /// pulls end (every pull and retired offer while sharing is stopped), and
    /// its connections cut off any offer queued or being written. Idempotent;
    /// fire-and-forget (nothing waits for those tasks).
    ///
    /// One exception, for the connection only: when a pending rotation is the only
    /// reason a peer is not shareable (`node/rotation.rs`), its writer is not told
    /// to cut, so that offers queued or being written (decided before the
    /// rotation) are finished rather than closing the connection the
    /// acknowledgement must come back on. Nothing new is offered meanwhile (the
    /// engine blocks every peer). The user's pause is another reason: with it, the
    /// writer is told to cut.
    fn cut_off_unshareable(&mut self) {
        let rotation_only = self.retiring.is_some()
            && !(self.paused
                || self.unsaved.is_some()
                || self.membership.is_overfull()
                || self.membership.is_saturated());
        let besides = rotation_only.then(|| self.blocked_peers_besides_stop());
        for c in self
            .peers
            .values()
            .chain(self.standby.values())
            .chain(self.pending.values())
        {
            let block = !self.shares_with(c.peer);
            if block {
                c.abort_serves();
            }
            let only_the_rotation = besides
                .as_ref()
                .is_some_and(|b| self.membership.is_active(&c.peer) && !b.contains(&c.peer));
            c.blocked.store(block && !only_the_rotation);
        }
        if let Some(from) = self.remote.as_ref().map(|r| r.from) {
            if !self.shares_with(from) {
                if let Some(remote) = self.remote.take() {
                    let waiting = remote.waiting() > 0;
                    drop(remote); // aborts its downloads, answers its pastes
                    if waiting {
                        self.transfer_failed(FetchFailure::SourceGone);
                    }
                }
            }
        }
        let before = self.draining.len();
        let draining = std::mem::take(&mut self.draining);
        self.draining = draining
            .into_iter()
            .filter(|r| self.shares_with(r.from))
            .collect();
        if self.draining.len() != before {
            self.transfer_failed(FetchFailure::SourceGone);
        }
        // Virtual files read from it, also of an object replaced on the clipboard
        // that an application still holds: each read reports its own failure.
        self.cut_virtual_streams(|state, from| !state.shares_with(from));
        // Its protected pastes end now (all of them while sharing is stopped):
        // sharing that comes back, even within the grace, never makes a
        // replaced offer servable again.
        if self.sharing_stopped() {
            self.drop_protection();
        } else {
            let gone: HashSet<DeviceId> = self
                .pulls
                .keys()
                .map(|(_, peer)| *peer)
                .filter(|peer| !self.shares_with(*peer))
                .collect();
            for peer in gone {
                self.drop_pulls_of(peer);
            }
        }
    }

    /// At the start of the run loop: the damaged-file notice, a saturated or
    /// overfull group, «Exiger un appairage direct» from a readable `config.toml`
    /// applied to the stored trust (an unreadable one leaves it as it is), the
    /// pending changes and the blocked peers.
    fn on_start(&mut self) {
        if self.group_file_corrupt {
            self.emit(NodeEvent::GroupFileCorrupt);
        }
        if self.membership.is_saturated() {
            self.on_saturated();
            return;
        }
        if self.membership.group_id().is_some() && !self.config.invalid_on_disk {
            let strict = self.config.require_direct_pairing;
            match self.apply_strict(strict, true) {
                // A save failure already put the node in StorageFailed (reported).
                Ok(()) => {}
                Err(e) if e.group_stopped().is_some() => {}
                Err(e) => {
                    // The option stays as stored (config.toml keeps the user's
                    // setting: the next start tries again); the user is told.
                    let stored = self.membership.trust().strict;
                    self.restore_strict_setting(stored, false);
                    if let Some(cause) = e.strict_not_applied() {
                        self.emit(NodeEvent::StrictNotApplied { cause });
                    } else {
                        tracing::warn!(error = %e, "direct pairing setting not applied");
                    }
                }
            }
        }
        self.report_pending();
        self.check_overfull();
        self.refresh_blocked(true);
    }

    // --- Connections ---

    fn on_incoming(&mut self, inc: Incoming) {
        let Incoming { conn, peer, alpn } = inc;
        match alpn {
            Alpn::Sync => {
                if peer != self.me && self.membership.is_saturated() {
                    // A member that still counts us merges it and saturates in turn;
                    // one that revoked us refuses it as a presentation.
                    self.send_saturated_log(conn, peer);
                    return;
                }
                if peer == self.me || !self.membership.is_active(&self.me) {
                    tracing::debug!(peer = %peer.short(), "refusing a connection: not in a group");
                    conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
                    return;
                }
                // A peer we do not know gets to present its log first.
                self.start_conn(conn, peer, peer, None);
            }
            Alpn::Pair => self.on_pair_incoming(conn, peer),
            Alpn::PairV1 => {
                // A Hyphen 0.1.x joiner: closed at once, no stream opened or read.
                // No SPAKE exchange starts, so the window, its code and its
                // attempts are untouched. While a pairing is in progress the window
                // is taken out (`self.window` is None), so such an attempt is
                // closed without a notice, on purpose.
                conn.close(CLOSE_INCOMPATIBLE.into(), b"outdated version");
                let open = self
                    .window
                    .as_ref()
                    .is_some_and(|w| w.check(Instant::now()).is_ok());
                if open && self.outdated_notice_gen != Some(self.window_gen) {
                    self.outdated_notice_gen = Some(self.window_gen);
                    tracing::info!(peer = %peer.short(), "a Hyphen 0.1.x machine tried to pair");
                    self.emit(NodeEvent::OutdatedPairingAttempt);
                }
            }
        }
    }

    fn on_pair_incoming(&mut self, conn: Connection, peer: DeviceId) {
        let now = Instant::now();
        let usable = !self.pairing_busy
            && self.membership.is_active(&self.me)
            && self.check_group_usable().is_ok()
            && self.window.as_ref().is_some_and(|w| w.check(now).is_ok());
        let window = match self.window.take() {
            Some(window) if usable => window,
            other => {
                self.window = other;
                tracing::debug!(peer = %peer.short(), "pairing connection refused: no open window");
                conn.close(CLOSE_PAIRING_CLOSED.into(), b"pairing closed");
                return;
            }
        };
        self.pairing_busy = true;
        self.pairing_added = false;
        let deadline = window.remaining(now).max(MIN_PAIRING_DEADLINE);
        let (me, tx, window_gen) = (self.me, self.msg_tx.clone(), self.window_gen);
        let group_gen = self.group_gen;
        self.tasks.spawn(async move {
            let mut guard = PairGuard {
                tx: tx.clone(),
                window: Some(window),
                window_gen,
                paired: false,
            };
            let Some(window) = guard.window.as_mut() else {
                return;
            };
            let outcome = tokio::time::timeout(
                deadline,
                host_pairing(&conn, window, (me, peer, group_gen), &tx),
            )
            .await;
            guard.paired = match outcome {
                Ok(Ok(())) => true,
                Ok(Err(e)) => {
                    tracing::debug!(peer = %peer.short(), error = %e, "pairing failed");
                    false
                }
                Err(_) => {
                    tracing::debug!(peer = %peer.short(), "pairing timed out");
                    conn.close(0u32.into(), b"timeout");
                    false
                }
            };
            // Let the joiner read our last message and close first.
            let _ = tokio::time::timeout(PAIRING_LINGER, conn.closed()).await;
            conn.close(0u32.into(), b"");
            // `guard` reports `PairDone` when dropped here.
        });
    }

    /// Incoming connections of unknown peers awaiting their presentation or its
    /// verdict (our own dials are not counted).
    fn presenting(&self) -> impl Iterator<Item = &ConnInfo> {
        self.pending
            .values()
            .filter(|c| !c.authorized)
            .chain(self.verifying.values())
            .filter(|c| c.dial.is_none())
    }

    /// Registers an authenticated connection and starts its I/O task. A member
    /// gets our log then our `Hello` at once; a peer we do not know gets nothing
    /// until its presented log is accepted (see [`State::on_presentation`]).
    fn start_conn(
        &mut self,
        conn: Connection,
        peer: DeviceId,
        initiator: DeviceId,
        dial: Option<DialTarget>,
    ) {
        #[cfg(feature = "test-util")]
        if self.test_hooks.cut.contains(&peer) {
            conn.close(0u32.into(), b"cut");
            return;
        }
        let authorized = self.membership.is_active(&peer);
        // Incoming connections of unknown peers cost a verification each: bounded,
        // one per identity so a single stranger cannot take every slot. (Our own
        // dials are bounded by the dial schedule.)
        // Also bounded per address (MAX_PRESENTING_PER_ADDR): the slot is held by the
        // connection, then by its presentation's work item until it is destroyed.
        let mut slot = None;
        if !authorized && dial.is_none() {
            let same_peer = self.presenting().any(|c| c.peer == peer);
            slot = if same_peer || self.presenting().count() >= self.max_presenting {
                None
            } else {
                self.presenting_slots
                    .try_acquire(conn.remote_address().ip())
            };
            if slot.is_none() {
                tracing::debug!(peer = %peer.short(), same_peer, "unknown peer presentation refused");
                conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
                return;
            }
        }
        // A member's incoming connections awaiting their `Hello` are bounded too (C4);
        // established ones are bounded by the standby rule (`add_standby`).
        if authorized && dial.is_none() {
            let waiting = self
                .pending
                .values()
                .filter(|c| c.peer == peer && c.dial.is_none())
                .count();
            if waiting >= MAX_PENDING_PER_PEER {
                tracing::debug!(peer = %peer.short(), waiting, "member connection refused: too many awaiting Hello");
                conn.close(CLOSE_DUPLICATE.into(), b"duplicate");
                return;
            }
        }
        let gen = self.next_gen;
        self.next_gen += 1;
        let (tx, rx) = mpsc::channel(OUT_CAPACITY);
        let (close_tx, close_rx) = oneshot::channel();
        if authorized {
            let _ = tx.try_send(self.sync_envelope());
            let _ = tx.try_send(self.hello());
        }
        let admitted = Arc::new(AtomicBool::new(authorized));
        let serves = Arc::new(Mutex::new(ServeTasks::new()));
        let blocked = Arc::new(BlockFlag::new(
            self.sharing_stopped() || self.blocked.contains(&peer),
        ));
        #[cfg(feature = "test-util")]
        let (stall, stall_rx) = tokio::sync::watch::channel(StallAt::Nowhere);
        let out = WriterIn {
            out: rx,
            close: close_rx,
            blocked: Arc::clone(&blocked),
            stall: Stall {
                #[cfg(feature = "test-util")]
                rx: stall_rx,
            },
        };
        let budget = self.inbound.conn_of(
            CONN_INBOUND_BYTES,
            CONN_INBOUND_FRAMES,
            peer,
            Arc::clone(&admitted),
        );
        self.tasks.spawn(run_conn(
            (conn.clone(), peer, gen),
            (!authorized, Arc::clone(&admitted)),
            out,
            (self.msg_tx.clone(), budget),
            Arc::clone(&serves),
        ));
        self.pending.insert(
            gen,
            ConnInfo {
                conn,
                tx,
                close: Some(close_tx),
                peer,
                initiator,
                gen,
                dial,
                authorized,
                admitted,
                proto_minor: 0,
                serves,
                standby_since: None,
                blocked,
                slot,
                #[cfg(feature = "test-util")]
                stall,
            },
        );
    }

    /// Handles one received frame; `permit` (its inbound budget) is released when
    /// this returns, except for a frame parked while a presentation is verified,
    /// which keeps it until replayed or dropped.
    fn on_frame(&mut self, peer: DeviceId, gen: u64, env: Envelope, permit: Option<FramePermit>) {
        if self.verifying.contains_key(&gen) {
            let early = self.early_frames.entry(gen).or_default();
            if !early.push(env, permit) {
                self.early_frames.remove(&gen);
                self.merges.forget(gen);
                if let Some(info) = self.verifying.remove(&gen) {
                    tracing::debug!(peer = %peer.short(), "too much sent before acceptance");
                    info.conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
                }
            }
            return;
        }
        if let Some(info) = self.pending.get(&gen) {
            if !info.authorized {
                let Some(info) = self.pending.remove(&gen) else {
                    return;
                };
                match env.body {
                    Some(Body::Membership(sync)) => self.on_presentation(info, sync.entries),
                    _ => {
                        tracing::debug!(peer = %peer.short(), "unknown peer did not present a log");
                        info.conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
                    }
                }
                return;
            }
            // A member's log may come before its `Hello`.
            if let Some(Body::Membership(sync)) = env.body {
                self.on_membership(peer, gen, sync.entries);
                return;
            }
            // Fetch messages belong on fetch streams: ignored on the control stream.
            if matches!(
                env.body,
                Some(Body::FetchRequest(_)) | Some(Body::FetchResponse(_))
            ) {
                tracing::debug!(peer = %peer.short(), "fetch message on the control stream ignored");
                return;
            }
            let Some(mut info) = self.pending.remove(&gen) else {
                return;
            };
            match env.body {
                Some(Body::Hello(hello)) if versions_compatible(PROTO_MAJOR, hello.proto_major) => {
                    info.proto_minor = hello.proto_minor;
                    // Nothing is taken from a blocked peer (sharing switched off,
                    // or paused by a pending revocation), its clock included; the
                    // user's pause alone still takes the clock.
                    if self.observes_clock_of(peer) {
                        self.feed(SyncInput::ObserveClock(hello.clock));
                    }
                    self.establish(info);
                }
                Some(Body::Hello(hello)) => {
                    tracing::info!(
                        peer = %peer.short(),
                        major = hello.proto_major,
                        "incompatible protocol version"
                    );
                    info.conn
                        .close(CLOSE_INCOMPATIBLE.into(), b"incompatible version");
                    self.emit(NodeEvent::IncompatiblePeer(peer));
                }
                _ => {
                    tracing::debug!(peer = %peer.short(), "expected Hello");
                    info.conn.close(0u32.into(), b"protocol error");
                }
            }
            return;
        }
        if !self.is_live(peer, gen) {
            return; // Stale connection (replaced or closed).
        }
        match env.body {
            Some(Body::Membership(sync)) => self.on_membership(peer, gen, sync.entries),
            // Also frames parked or queued before the peer became blocked.
            Some(Body::Offer(offer)) if self.shares_with(peer) => {
                self.feed(SyncInput::Remote { from: peer, offer });
            }
            // While the user's pause alone stops sharing, the offer is dropped but
            // its clock taken (`observes_clock_of`).
            Some(Body::Offer(offer)) if self.observes_clock_of(peer) => {
                self.feed(SyncInput::ObserveClock(offer.clock));
            }
            Some(Body::Offer(_)) => {
                tracing::debug!(peer = %peer.short(), "offer from a non-member or blocked peer dropped");
            }
            Some(Body::Hello(_)) => {}
            _ => tracing::debug!(peer = %peer.short(), "unexpected message ignored"),
        }
    }

    fn establish(&mut self, info: ConnInfo) {
        let peer = info.peer;
        if !self.membership.is_active(&self.me) || !self.membership.is_active(&peer) {
            info.conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
            return;
        }
        self.reset_backoff(peer, info.dial);
        // The log may have changed since this connection queued its first sync.
        if !info.queue(self.sync_envelope()) {
            info.conn.close(CLOSE_SLOW.into(), b"too slow");
            return;
        }
        let Some(existing) = self.peers.get(&peer) else {
            tracing::info!(peer = %peer.short(), "peer connected");
            self.peers.insert(peer, info);
            self.emit(NodeEvent::PeerConnected(peer));
            return;
        };
        let decision = if existing.conn.close_reason().is_some() {
            Dup::Replace
        } else {
            dup_decision(self.me, peer, existing.initiator, info.initiator)
        };
        tracing::debug!(peer = %peer.short(), ?decision, "duplicate connection");
        match decision {
            Dup::KeepExisting => info.conn.close(CLOSE_DUPLICATE.into(), b"duplicate"),
            Dup::Replace => {
                if let Some(old) = self.peers.insert(peer, info) {
                    old.conn.close(CLOSE_DUPLICATE.into(), b"duplicate");
                }
            }
            Dup::Standby => {
                if let Some(old) = self.peers.insert(peer, info) {
                    self.add_standby(old);
                }
            }
        }
    }

    /// Keeps `conn` as a standby of its peer, bounded (C4): at most
    /// `MAX_STANDBY_PER_PEER` per peer (the oldest goes first), each closed after
    /// `standby_timeout` (`STANDBY_TIMEOUT`) if still unused (`expire_standbys`).
    fn add_standby(&mut self, mut conn: ConnInfo) {
        let (peer, gen) = (conn.peer, conn.gen);
        // Since now, even for a connection that was a standby before.
        conn.standby_since = Some(Instant::now());
        self.standby.insert(gen, conn);
        let mut gens: Vec<u64> = self
            .standby
            .iter()
            .filter(|(_, c)| c.peer == peer)
            .map(|(g, _)| *g)
            .collect();
        gens.sort_unstable();
        let excess = gens.len().saturating_sub(MAX_STANDBY_PER_PEER);
        for g in &gens[..excess] {
            if let Some(c) = self.standby.remove(g) {
                tracing::debug!(peer = %peer.short(), "oldest standby connection closed");
                c.abort_serves();
                c.conn.close(CLOSE_DUPLICATE.into(), b"duplicate");
            }
        }
    }

    /// When the oldest standby reaches `standby_timeout`; `None` without standby.
    fn next_standby_due(&self) -> Option<Instant> {
        self.standby
            .values()
            .filter_map(|c| c.standby_since)
            .min()
            .map(|since| since + self.standby_timeout)
    }

    /// Closes (`CLOSE_DUPLICATE`) every standby unused for `standby_timeout`.
    fn expire_standbys(&mut self) {
        let now = Instant::now();
        let timeout = self.standby_timeout;
        let expired: Vec<u64> = self
            .standby
            .iter()
            .filter(|(_, c)| {
                c.standby_since
                    .is_some_and(|since| now.saturating_duration_since(since) >= timeout)
            })
            .map(|(g, _)| *g)
            .collect();
        for g in expired {
            if let Some(c) = self.standby.remove(&g) {
                tracing::debug!(peer = %c.peer.short(), "unused standby connection closed");
                c.abort_serves();
                c.conn.close(CLOSE_DUPLICATE.into(), b"duplicate");
            }
        }
    }

    fn on_conn_closed(&mut self, peer: DeviceId, gen: u64) {
        self.early_frames.remove(&gen);
        // A closed presenter's pending presentation goes (its slot and bytes with
        // it); a running one finishes and is dropped (`verifying` no longer has it).
        self.merges.forget(gen);
        let other = self
            .pending
            .remove(&gen)
            .or_else(|| self.standby.remove(&gen))
            .or_else(|| self.verifying.remove(&gen));
        if let Some(c) = other {
            c.abort_serves();
        } else if self.peers.get(&peer).is_some_and(|c| c.gen == gen) {
            if let Some(c) = self.peers.remove(&peer) {
                c.abort_serves();
                c.conn.close(0u32.into(), b"");
            }
            self.promote_or_disconnect(peer);
        }
        // Its protected pastes end with its last connection (not with a
        // duplicate replaced while another one stays).
        if !self.peers.contains_key(&peer) {
            self.drop_pulls_of(peer);
        }
    }

    /// Removes every connection of `peer`: the one in use gets `last` flushed
    /// before closing with `code` (queued offers are dropped, and the close is
    /// forced after `FLUSH_TIMEOUT`); the others are closed at once.
    fn drop_peer_flushed(&mut self, peer: DeviceId, last: &Envelope, code: u32) {
        for map in [&mut self.pending, &mut self.standby, &mut self.verifying] {
            map.retain(|_, c| {
                if c.peer == peer {
                    c.abort_serves();
                    c.conn.close(code.into(), b"");
                }
                c.peer != peer
            });
        }
        if let Some(c) = self.peers.remove(&peer) {
            // A revoked peer's transfers stop now, not when the close is flushed.
            c.abort_serves();
            c.close_flushed(Some(last.clone()), code, &mut self.tasks);
            self.emit(NodeEvent::PeerDisconnected(peer));
        }
    }

    fn close_all(&mut self, code: u32) {
        for (_, c) in self
            .pending
            .drain()
            .chain(self.standby.drain())
            .chain(self.verifying.drain())
        {
            c.abort_serves();
            c.conn.close(code.into(), b"");
        }
        self.early_frames.clear();
        let peers: Vec<_> = self.peers.drain().collect();
        for (id, c) in peers {
            c.abort_serves();
            c.conn.close(code.into(), b"");
            self.emit(NodeEvent::PeerDisconnected(id));
        }
    }

    // --- Dialing ---

    fn add_manual_peer(&mut self, addr: SocketAddr) {
        if !self.config.manual_peers.contains(&addr) {
            self.config.manual_peers.push(addr);
            if let Err(e) = self.config.save(&self.data_dir) {
                tracing::warn!(error = %e, "cannot save config.toml");
            }
        }
        if let Some(st) = self.dials.get_mut(&DialTarget::Manual(addr)) {
            st.next = Instant::now();
        }
        self.schedule_dials();
    }

    /// Starts the dial attempts that are due: members not connected at their
    /// discovered addresses, and manual addresses not known to be connected.
    fn schedule_dials(&mut self) {
        let candidates = self.dial_candidates();
        self.start_due_dials(candidates);
    }

    /// Starts the due dials among `candidates` (from `dial_candidates`, with no
    /// state change since).
    fn start_due_dials(&mut self, candidates: Vec<DialCandidate>) {
        let now = Instant::now();
        for (target, addrs, expected) in candidates {
            // A dial started earlier in this pass may now reach the same identity.
            if !self.target_busy(target) && self.take_due(target, now) {
                self.spawn_dial(target, addrs, expected);
            }
        }
    }

    /// Earliest instant at which `schedule_dials` has something to do (a backoff
    /// expiring, a manual or discovered peer due); None when nothing is pending.
    /// Computed over the same `candidates` that `start_due_dials` then gets, so a
    /// due instant in the past is always taken there (the loop cannot spin on it).
    fn next_dial_due(&self, candidates: &[DialCandidate]) -> Option<Instant> {
        let now = Instant::now();
        candidates
            .iter()
            .filter_map(|(target, _, _)| match self.dials.get(target) {
                None => Some(now),
                Some(st) if st.in_flight => None,
                Some(st) => Some(st.next),
            })
            .min()
    }

    /// The targets `schedule_dials` may dial, with their addresses and expected
    /// identity: members not connected at their discovered addresses, and manual
    /// addresses not known to be connected (whether due or not).
    fn dial_candidates(&self) -> Vec<DialCandidate> {
        let mut out = Vec::new();
        if !self.membership.is_active(&self.me) {
            return out;
        }
        let discovered = self
            .discovery
            .as_ref()
            .map(|d| d.peers())
            .unwrap_or_default();
        for p in discovered {
            let target = DialTarget::Member(p.id);
            if p.id == self.me
                || p.addrs.is_empty()
                || !self.membership.is_active(&p.id)
                || self.target_busy(target)
            {
                continue;
            }
            out.push((target, p.addrs, Some(p.id)));
        }
        for &addr in &self.config.manual_peers {
            let target = DialTarget::Manual(addr);
            if addr == self.local_addr || self.target_busy(target) {
                continue;
            }
            out.push((target, vec![addr], None));
        }
        out
    }

    /// True when the identity `target` reaches (when known) must not be dialed
    /// through it now (see `identity_busy`).
    fn target_busy(&self, target: DialTarget) -> bool {
        let id = match target {
            DialTarget::Member(id) => Some(id),
            DialTarget::Manual(addr) => self.manual_ids.get(&addr).copied(),
        };
        id.is_some_and(|id| self.identity_busy(id, target))
    }

    /// True when `id` must not be dialed through `target`: it is connected, has
    /// a connection awaiting `Hello`, or another dial known to reach it is in
    /// flight. This keeps at most one dial in flight per identity.
    fn identity_busy(&self, id: DeviceId, target: DialTarget) -> bool {
        let in_flight =
            |t: &DialTarget| *t != target && self.dials.get(t).is_some_and(|st| st.in_flight);
        self.peers.contains_key(&id)
            || self.pending.values().any(|c| c.peer == id)
            || self.verifying.values().any(|c| c.peer == id)
            || in_flight(&DialTarget::Member(id))
            || self
                .manual_ids
                .iter()
                .any(|(addr, known)| *known == id && in_flight(&DialTarget::Manual(*addr)))
    }

    /// True (and marks the target in flight) when a dial attempt is due.
    fn take_due(&mut self, target: DialTarget, now: Instant) -> bool {
        let st = self.dials.entry(target).or_insert(DialState {
            next: now,
            backoff: BACKOFF_MIN,
            in_flight: false,
        });
        if st.in_flight || now < st.next {
            return false;
        }
        st.in_flight = true;
        true
    }

    fn spawn_dial(
        &mut self,
        target: DialTarget,
        addrs: Vec<SocketAddr>,
        expected: Option<DeviceId>,
    ) {
        let transport = Arc::clone(&self.transport);
        let tx = self.msg_tx.clone();
        self.tasks.spawn(async move {
            let mut last = TransportError::Connect("no address".into());
            for addr in addrs {
                let attempt = transport.connect(addr, Alpn::Sync, expected);
                match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
                    Ok(Ok(ok)) => {
                        let _ = tx.send(Msg::Dialed {
                            target,
                            result: Ok(ok),
                        });
                        return;
                    }
                    Ok(Err(e)) => last = e,
                    Err(_) => last = TransportError::TimedOut,
                }
            }
            let _ = tx.send(Msg::Dialed {
                target,
                result: Err(last),
            });
        });
    }

    fn on_dialed(
        &mut self,
        target: DialTarget,
        result: Result<(Connection, DeviceId), TransportError>,
    ) {
        // Pessimistic: the backoff only resets once the connection is established.
        if let Some(st) = self.dials.get_mut(&target) {
            st.in_flight = false;
            st.next = Instant::now() + st.backoff;
            st.backoff = (st.backoff * 2).min(BACKOFF_MAX);
        }
        let (conn, peer) = match result {
            Ok(ok) => ok,
            Err(e) => {
                tracing::debug!(?target, error = %e, "dial failed");
                return;
            }
        };
        if let DialTarget::Manual(addr) = target {
            self.manual_ids.insert(addr, peer);
        }
        if peer == self.me || !self.membership.is_active(&self.me) {
            tracing::debug!(peer = %peer.short(), "dialed device cannot be used");
            conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
            return;
        }
        // An unknown device answering at a manual address may present a log.
        self.start_conn(conn, peer, self.me, Some(target));
    }

    fn reset_backoff(&mut self, peer: DeviceId, dial: Option<DialTarget>) {
        let next = Instant::now() + BACKOFF_MIN;
        let manual: Vec<DialTarget> = self
            .manual_ids
            .iter()
            .filter(|(_, id)| **id == peer)
            .map(|(addr, _)| DialTarget::Manual(*addr))
            .collect();
        let targets = manual
            .into_iter()
            .chain([DialTarget::Member(peer)])
            .chain(dial);
        for target in targets {
            if let Some(st) = self.dials.get_mut(&target) {
                st.backoff = BACKOFF_MIN;
                st.next = st.next.max(next);
            }
        }
    }
}

// --- Tasks ---

async fn accept_loop(transport: Arc<Transport>, tx: mpsc::UnboundedSender<Msg>) {
    while let Some(inc) = transport.accept().await {
        if tx.send(Msg::Incoming(inc)).is_err() {
            break;
        }
    }
}

/// Releases the adapter's image gate when dropped: held alongside each snapshot that
/// carries a raw image, so the gate is freed however that image goes (normalized,
/// cancelled, superseded).
struct ImagePermit(Option<Arc<ImageGate>>);

impl ImagePermit {
    fn of(gate: &Option<Arc<ImageGate>>, snapshot: &ClipboardSnapshot) -> Self {
        Self(gate.clone().filter(|_| snapshot.image.is_some()))
    }
}

impl Drop for ImagePermit {
    fn drop(&mut self) {
        if let Some(gate) = self.0.take() {
            gate.release();
        }
    }
}

/// Preparation jobs alive at once, at most: the current one and the cancelled ones
/// still running. A cancelled job is detached, not awaited: it normally stops within
/// a listed entry or a 256 KiB hash chunk, but a read on a hung disk or network share
/// cannot be interrupted and keeps a blocking-pool thread until it returns. At the
/// cap, the newest copy that needs a preparation waits for a job to end.
const MAX_PREPARATIONS: usize = 4;
/// How long a copy waits at the cap before the user is told: the jobs just cancelled
/// usually end within milliseconds.
const PREPARATIONS_NOTICE_DELAY: Duration = Duration::from_secs(2);

/// The preparation jobs alive. Only the forwarder starts them, so a count it finds
/// below the cap cannot rise before it starts one.
#[derive(Default)]
struct Preparations {
    alive: AtomicUsize,
    /// Signalled each time a job ends (one signal is kept if nobody waits yet).
    ended: Notify,
}

/// Counts one running preparation job until dropped.
struct InFlight(Arc<Preparations>);

impl InFlight {
    fn start(jobs: &Arc<Preparations>) -> Self {
        jobs.alive.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(jobs))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.alive.fetch_sub(1, Ordering::SeqCst);
        self.0.ended.notify_one();
    }
}

/// Sets the flag when dropped: a preparation job is cancelled when it is superseded
/// and when the forwarder stops or is aborted.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The forwarder's snapshot receiver. However the forwarder ends (channel closed,
/// central task gone, task aborted at shutdown), it is closed and drained when
/// dropped, releasing the gate once per raw image still queued: the adapter would
/// otherwise never copy an image again.
struct Snapshots {
    rx: mpsc::UnboundedReceiver<ClipboardSnapshot>,
    gate: Option<Arc<ImageGate>>,
}

impl Drop for Snapshots {
    fn drop(&mut self) {
        self.rx.close();
        while let Ok(snapshot) = self.rx.try_recv() {
            let permit = ImagePermit::of(&self.gate, &snapshot);
            drop((snapshot, permit)); // the raw image first, then the gate
        }
    }
}

/// The notice about a copy held at the cap on preparations.
#[derive(Clone, Copy)]
enum Notice {
    /// Due at this time, if this copy, or a newer one in its place, still waits.
    Due(tokio::time::Instant),
    /// Its time came for this very copy.
    Past,
}

impl Notice {
    /// What a newer copy taking another's place keeps: the time a notice is still
    /// due at, so that copying again does not put it off.
    fn inherited(notice: Option<Notice>) -> Option<Notice> {
        notice.filter(|n| matches!(n, Notice::Due(_)))
    }
}

/// What the scan of a local copy takes under `config`: files are hashed up to the
/// user's cap; over it, a copy is listed without being read with `large_files`
/// (in force: setting and policy), else refused without being read.
fn scan_limits_of(config: &Config, large_files: bool) -> ScanLimits {
    ScanLimits {
        hash_up_to: config.file_cap_bytes(),
        large_allowed: large_files,
    }
}

/// Hands local snapshots to the central task, in order. A local image or file list is
/// first prepared on the blocking pool (image normalized to PNG, files scanned, and
/// hashed or not as the `limits` in force when the preparation starts say). Only the
/// newest change matters (last copy wins): before a snapshot is
/// prepared, snapshots already queued behind it replace it, and one arriving during
/// its preparation cancels it and is handled at once (the cancelled job is not
/// awaited: it stops soon and releases its image permit itself). A deferred
/// snapshot (its image was not copied, see `ImageGate`) is dropped: the adapter
/// reports that change again once the gate is released. Content with privacy markers
/// or from our own writes is not normalized (the engine drops it).
///
/// At most [`MAX_PREPARATIONS`] jobs are alive. At the cap, the newest snapshot that
/// needs one is held, whole, until a job ends; any later change replaces it (even a
/// deferred one, which frees the gate a waiting image holds), and one that needs no
/// preparation is forwarded at once. A wait still going on after `notice_delay`
/// (the jobs just cancelled usually end long before) is reported to the central task,
/// once until a preparation starts again; it tells the user only if the engine would
/// share that copy (otherwise a later copy's wait is reported again; the log line
/// stays once per episode). A deferred image that replaces the waiting copy hands
/// the time of the wait on to the change the adapter reports next. The held copy keeps its delivery token, so a received immediate
/// write ready meanwhile may be held for it, up to `IMMEDIATE_DEADLINE` (see
/// `State::finish_immediate`), as for a preparation that is slow to end.
///
/// Every snapshot taken from the adapter's channel carries a [`Delivery`] token
/// (counted in `delivering`) until the central task has handled it, or until it is
/// dropped here (superseded, deferred, failed).
async fn forward_clipboard(
    rx: mpsc::UnboundedReceiver<ClipboardSnapshot>,
    tx: mpsc::UnboundedSender<Msg>,
    gate: Option<Arc<ImageGate>>,
    delivering: Arc<AtomicUsize>,
    notice_delay: Duration,
    limits: watch::Receiver<ScanLimits>,
) {
    let mut snapshots = Snapshots {
        rx,
        gate: gate.clone(),
    };
    let mut next = None;
    // Preparation jobs still running, the current one included.
    let jobs = Arc::new(Preparations::default());
    // The user was told that a copy waits at the cap (see `Msg::PreparationsStuck`).
    let told = Arc::new(AtomicBool::new(false));
    // The cap was logged in this episode. Apart from `told`, which the central task
    // clears when it says nothing.
    let mut logged = false;
    // The notice of a waiting copy that a deferred image replaced: the change the
    // adapter reports again keeps it.
    let mut carried = None;
    loop {
        // Each snapshot gets its permit as soon as it leaves the channel (no await in
        // between), so an abort at any point still releases the gate.
        let (mut snapshot, mut permit, mut delivery, mut notice) = match next.take() {
            Some(held) => held,
            None => match snapshots.rx.recv().await {
                Some(s) => {
                    let permit = ImagePermit::of(&gate, &s);
                    (s, permit, Delivery::start(&delivering), carried.take())
                }
                None => break,
            },
        };
        if snapshot.needs_preparation() || snapshot.image_deferred {
            while let Ok(newer) = snapshots.rx.try_recv() {
                // Superseded: its raw image is freed, then the gate.
                drop((snapshot, permit));
                permit = ImagePermit::of(&gate, &newer);
                snapshot = newer;
                delivery = Delivery::start(&delivering);
                notice = Notice::inherited(notice);
            }
        }
        if snapshot.image_deferred {
            carried = Notice::inherited(notice);
            continue;
        }
        if snapshot.needs_preparation() {
            if jobs.alive.load(Ordering::SeqCst) >= MAX_PREPARATIONS {
                let held = *notice
                    .get_or_insert_with(|| Notice::Due(tokio::time::Instant::now() + notice_delay));
                let due = match held {
                    Notice::Due(at) => Some(at),
                    Notice::Past => None,
                };
                // Held until a job ends or a newer change replaces it; the loop's
                // top then takes whichever it is, and anything queued behind. With
                // the channel closed, only the end of a job and the notice remain.
                next = Some(tokio::select! {
                    () = jobs.ended.notified() => (snapshot, permit, delivery, notice),
                    Some(newer) = snapshots.rx.recv() => {
                        // The new token first: the count never drops to zero here.
                        let newer_delivery = Delivery::start(&delivering);
                        drop((snapshot, permit, delivery));
                        let permit = ImagePermit::of(&gate, &newer);
                        (newer, permit, newer_delivery, Notice::inherited(notice))
                    }
                    () = tokio::time::sleep_until(due.unwrap_or_else(tokio::time::Instant::now)),
                        if due.is_some() =>
                    {
                        if !std::mem::replace(&mut logged, true) {
                            tracing::warn!(
                                alive = MAX_PREPARATIONS,
                                "clipboard preparations at the cap; the latest copy waits \
                                 (slow or unresponsive disk?)"
                            );
                            #[cfg(test)]
                            tests::CAP_LOGS.with(|n| n.set(n.get() + 1));
                        }
                        if !told.swap(true, Ordering::SeqCst) {
                            let stuck = Msg::PreparationsStuck {
                                copy: LocalCopy::of(&snapshot),
                                told: Arc::clone(&told),
                            };
                            if tx.send(stuck).is_err() {
                                break;
                            }
                        }
                        (snapshot, permit, delivery, Some(Notice::Past))
                    }
                });
                continue;
            }
            // A preparation starts, so the cap is no longer holding copies back:
            // the next one to wait is told again. (This also ends the episode when
            // the waiting copy was replaced by one that needed no preparation.)
            told.store(false, Ordering::SeqCst);
            logged = false;
            // Set when this job is superseded, or when the forwarder stops (abort).
            let cancel = CancelOnDrop(Arc::new(AtomicBool::new(false)));
            let flag = Arc::clone(&cancel.0);
            let running = InFlight::start(&jobs);
            // Read as the work starts: a copy held at the cap may have waited
            // through a settings change.
            let in_force = *limits.borrow();
            let mut job = tokio::task::spawn_blocking(move || {
                let _running = running; // ends with the job, however it ends
                let result = snapshot.normalize_image_with(&flag);
                drop(permit); // the raw image is gone: the gate is not held while scanning
                snapshot.scan_files_with(&flag, in_force);
                (snapshot, result)
            });
            let mut open = true;
            let done = loop {
                tokio::select! {
                    done = &mut job => break Some(done),
                    newer = snapshots.rx.recv(), if open => match newer {
                        Some(newer) => {
                            let permit = ImagePermit::of(&gate, &newer);
                            next = Some((newer, permit, Delivery::start(&delivering), None));
                            // Not awaited: the job stops soon and frees its own image,
                            // permit and file list; the newer change goes on at once.
                            drop(job);
                            break None;
                        }
                        // No more changes: this one is still forwarded.
                        None => open = false,
                    },
                }
            };
            let Some(done) = done else {
                continue;
            };
            match done {
                Ok((normalized, result)) => {
                    if let Err(kind) = result {
                        tracing::warn!(?kind, "local image not shared");
                    }
                    snapshot = normalized;
                }
                Err(e) => {
                    // The snapshot went with the task: this copy is not shared.
                    tracing::warn!(error = %e, "clipboard preparation task failed");
                    continue;
                }
            }
        } else {
            // Only drops a raw image or a file list that must not be shared (nothing
            // is decoded nor scanned).
            let _ = snapshot.prepare();
            drop(permit);
        }
        if tx.send(Msg::Clip(snapshot, delivery)).is_err() {
            break;
        }
    }
}

/// Runs clipboard calls one at a time, off the async threads (they block). A write
/// with a later write already queued is skipped (its content is wiped on drop): the
/// later one replaces it anyway, and a burst of received offers costs one write. A
/// skipped write is reported as such (`WriteSkipped`). The decision to perform or
/// skip a write is taken, and a performed write recorded in `gate`, while holding
/// `gate` (see [`WriteGate`]).
async fn clipboard_worker(
    clipboard: Arc<dyn Clipboard>,
    mut ops: mpsc::UnboundedReceiver<ClipOp>,
    tx: mpsc::UnboundedSender<Msg>,
    gate: WriteGate,
) {
    let mut queued: VecDeque<ClipOp> = VecDeque::new();
    loop {
        let op = match queued.pop_front() {
            Some(op) => op,
            None => match ops.recv().await {
                Some(op) => op,
                None => break,
            },
        };
        let skipped = {
            let mut started = lock(&gate);
            while let Ok(more) = ops.try_recv() {
                queued.push_back(more);
            }
            let is_write = |o: &ClipOp| o.write().is_some();
            match op.write() {
                Some((_, write)) if queued.iter().any(is_write) => Some(write),
                Some((_, write)) => {
                    *started = write;
                    None
                }
                None => None,
            }
        };
        if let Some(write) = skipped {
            let _ = tx.send(Msg::WriteSkipped { write });
            continue;
        }
        let cb = Arc::clone(&clipboard);
        match op {
            ClipOp::Write(offer, write, content) => {
                let written =
                    tokio::task::spawn_blocking(move || cb.write_remote(offer, &content)).await;
                report_write(&tx, offer, write, written);
            }
            ClipOp::WriteOnDemand(offer, write, content, on_demand) => {
                let written = tokio::task::spawn_blocking(move || {
                    cb.write_remote_on_demand(offer, &content, on_demand)
                })
                .await;
                report_write(&tx, offer, write, written);
            }
            ClipOp::ExpireText(offer) => {
                match tokio::task::spawn_blocking(move || cb.expire_text_if_origin(offer)).await {
                    Ok(Ok(expired)) => tracing::debug!(expired, "expired text handled"),
                    // TimedOut means "outcome unknown": nothing more to do.
                    Ok(Err(e)) => {
                        tracing::warn!(kind = ?e.kind(), error = %e, "clipboard text expiry failed")
                    }
                    Err(e) => tracing::warn!(error = %e, "clipboard text expiry task failed"),
                }
            }
            ClipOp::ClearUnrendered(offer) => {
                match tokio::task::spawn_blocking(move || cb.clear_unrendered_if_origin(offer))
                    .await
                {
                    Ok(Ok(cleared)) => tracing::debug!(cleared, "withdrawn formats handled"),
                    Ok(Err(e)) => {
                        tracing::warn!(kind = ?e.kind(), error = %e, "cannot clear withdrawn formats")
                    }
                    Err(e) => tracing::warn!(error = %e, "clipboard clear task failed"),
                }
            }
        }
    }
}

/// Reports a clipboard write to the central task.
fn report_write(
    tx: &mpsc::UnboundedSender<Msg>,
    offer: OfferId,
    write: u64,
    written: Result<io::Result<u32>, tokio::task::JoinError>,
) {
    match written {
        Ok(Ok(seq)) => {
            let _ = tx.send(Msg::WriteDone { offer, seq, write });
        }
        // TimedOut means "outcome unknown"; either way the engine stops
        // holding local snapshots for this write.
        Ok(Err(e)) => {
            tracing::warn!(kind = ?e.kind(), error = %e, "clipboard write failed");
            let _ = tx.send(Msg::WriteFailed {
                offer,
                outcome_unknown: e.kind() == io::ErrorKind::TimedOut,
                write,
            });
        }
        Err(e) => {
            tracing::warn!(error = %e, "clipboard write task failed");
            let _ = tx.send(Msg::WriteFailed {
                offer,
                outcome_unknown: true,
                write,
            });
        }
    }
}

/// Every `PURGE_INTERVAL` (the first at start), removes received folders older
/// than `SWEEP_AGE`, on the blocking pool.
async fn sweep_received(root: PathBuf) {
    let mut tick = tokio::time::interval(PURGE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let root = root.clone();
        let swept = tokio::task::spawn_blocking(move || {
            purge_older_than(&root, SystemTime::now(), SWEEP_AGE)
        })
        .await;
        match swept {
            Ok(removed) => tracing::debug!(removed, "old received folders swept"),
            Err(e) => tracing::warn!(error = %e, "sweep task failed"),
        }
    }
}

/// The name of the received folder (`<root>\<offer hex>[-<local part>]\...`) that
/// holds `path`, if any. `root` is absolute; components compare without ASCII
/// case, as Windows does.
fn received_folder_of(root: &Path, path: &Path) -> Option<String> {
    let mut parts = path.components();
    for r in root.components() {
        let p = parts.next()?;
        if !r.as_os_str().eq_ignore_ascii_case(p.as_os_str()) {
            return None;
        }
    }
    let Some(Component::Normal(name)) = parts.next() else {
        return None;
    };
    // Only the spellings `OfferDir::create` makes (lowercase hex, with its local
    // part, or without it for a folder made before) are offer folders.
    let name = name.to_str()?;
    crate::transfer::receive::offer_of_dir_name(name).map(|_| name.to_string())
}

/// What a fetch request gets, decided by the node alone: only from our own current
/// offer (`served`), for an authenticated active member on its live connection
/// (`member`), for an item we captured; else `Gone` (`BadRequest` for a malformed
/// request, a file index out of range, or the whole of a manifest without
/// hashes: no honest client asks it, and it would be a serve without bound).
///
/// With its limit: a file of an offer served as large (`Served::large`) is served
/// under `Idle(LARGE_IDLE_TIMEOUT)` within `MAX_LARGE_SERVES` /
/// `MAX_LARGE_SERVES_PER_PEER`; anything else under `Total(IMMEDIATE_DEADLINE)`
/// within `MAX_SERVES` / `MAX_SERVES_PER_PEER`. Each kind is checked against its
/// own caps only (`load`), else `Busy`.
///
/// A file offer replaced on the clipboard (`retired`, large or not) is served
/// after the member check, never instead of it, and only file by file to a
/// member pulling it (`pull_live`), with the limit of its kind, else `Gone` (so
/// the whole of it, `AllFiles`, is `Gone` as in version 1). Returns the offer the request names with the
/// job.
fn decide_fetch(
    member: bool,
    served: Option<&Served>,
    retired: &[Arc<Served>],
    pull_live: impl Fn(OfferId) -> bool,
    request: &FetchRequest,
    load: ServeLoad,
) -> Result<(ServeJob, ServeLimit, OfferId), FetchStatus> {
    // First, whatever the offer: a peer we do not share with gets nothing.
    if !member {
        return Err(FetchStatus::Gone);
    }
    let (offer, wanted) = parse_request(request)?;
    let served = match served.filter(|s| s.offer == offer) {
        Some(current) => current,
        None => {
            let retired = retired
                .iter()
                .find(|r| r.offer == offer)
                .filter(|_| matches!(wanted, Wanted::File(_)) && pull_live(offer))
                .ok_or(FetchStatus::Gone)?;
            retired.as_ref()
        }
    };
    let total = ServeLimit::Total(IMMEDIATE_DEADLINE);
    let (job, limit) = match wanted {
        Wanted::AllFiles => {
            let files = served.files.clone().ok_or(FetchStatus::Gone)?;
            if files.manifest.is_large() {
                return Err(FetchStatus::BadRequest);
            }
            (ServeJob::AllFiles(files), total)
        }
        Wanted::File(i) => {
            let files = served.files.clone().ok_or(FetchStatus::Gone)?;
            if i >= files.sources.len() {
                return Err(FetchStatus::BadRequest);
            }
            let limit = if served.large {
                ServeLimit::Idle(LARGE_IDLE_TIMEOUT)
            } else {
                total
            };
            (ServeJob::File(files, i), limit)
        }
        Wanted::Image => (
            ServeJob::Image(served.png.clone().ok_or(FetchStatus::Gone)?),
            total,
        ),
    };
    let busy = match limit {
        ServeLimit::Idle(_) => {
            load.large >= MAX_LARGE_SERVES || load.large_of_peer >= MAX_LARGE_SERVES_PER_PEER
        }
        ServeLimit::Total(_) => load.total >= MAX_SERVES || load.of_peer >= MAX_SERVES_PER_PEER,
    };
    if busy {
        return Err(FetchStatus::Busy);
    }
    Ok((job, limit, offer))
}

/// Accepts the peer's fetch streams (after its control stream) for as long as the
/// connection lives; each is handled in `serves`, at most
/// `MAX_FETCH_STREAMS_PER_CONN` at a time (a stream past it is reset at once).
async fn accept_fetches(
    conn: &Connection,
    peer: DeviceId,
    gen: u64,
    tx: &mpsc::UnboundedSender<Msg>,
    serves: &Mutex<ServeTasks>,
) -> Infallible {
    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            // Closed: the control stream ends too and decides.
            loop {
                std::future::pending::<()>().await;
            }
        };
        let mut tasks = lock(serves);
        if tasks.len() >= MAX_FETCH_STREAMS_PER_CONN {
            tracing::debug!(peer = %peer.short(), "too many fetch streams, one reset");
            let _ = send.reset(RESET_CODE.into());
            let _ = recv.stop(RESET_CODE.into());
            continue;
        }
        tasks.spawn(serve_fetch(send, recv, peer, gen, tx.clone()));
    }
}

/// One fetch stream: reads its request (within `REQUEST_TIMEOUT`, else the stream is
/// dropped), asks the central task, then serves (`serve_stream`: under the limit
/// the grant carries, reset on error or abort) or refuses with a status.
async fn serve_fetch(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: DeviceId,
    gen: u64,
    tx: mpsc::UnboundedSender<Msg>,
) {
    let _ = send.set_priority(FETCH_PRIORITY);
    let request = match tokio::time::timeout(REQUEST_TIMEOUT, read_request(&mut recv)).await {
        Ok(Ok(request)) => request,
        Ok(Err(e)) => {
            tracing::debug!(peer = %peer.short(), error = %e, "unusable fetch request");
            return;
        }
        Err(_) => {
            tracing::debug!(peer = %peer.short(), "no fetch request in time");
            return;
        }
    };
    drop(recv);
    let (reply, answer) = oneshot::channel();
    let asked = Msg::FetchRequest {
        peer,
        gen,
        request,
        reply,
    };
    if tx.send(asked).is_err() {
        return;
    }
    match answer.await {
        Ok(Ok(Grant {
            job,
            limit,
            guard,
            cut,
        })) => {
            #[cfg(feature = "test-util")]
            let mut guard = guard;
            #[cfg(feature = "test-util")]
            let _ = guard.hold.wait_for(|held| !*held).await;
            #[cfg(feature = "test-util")]
            let (stall, close_stall) =
                (Arc::clone(&guard.io_stall), Arc::clone(&guard.close_stall));
            // The serve slot is held by this serve and by every blocking job it
            // starts: one stuck on a hung read keeps it after the serve is
            // cancelled (by an idle bound too), so detached jobs never exceed
            // the caps of the slot's quota (C3).
            let slot = ServeSlot::new(guard);
            #[cfg(feature = "test-util")]
            let slot = slot.with_stall(stall).with_close_stall(close_stall);
            let serve = serve_stream(send, job, limit, slot);
            let started = Instant::now();
            let large = cut.is_some();
            let elapsed_ms = || started.elapsed().as_millis();
            let served = match cut {
                // A large file: stopped when large files go off (or text-only
                // mode on), also if that happened since the grant. Dropping the
                // serve resets its stream.
                Some(mut cut) => tokio::select! {
                    served = serve => served,
                    _ = cut.changed() => {
                        tracing::debug!(
                            peer = %peer.short(),
                            elapsed_ms = elapsed_ms(),
                            "large serve cut by the settings"
                        );
                        return;
                    }
                },
                None => serve.await,
            };
            match served {
                Ok(()) if large => tracing::debug!(
                    peer = %peer.short(),
                    elapsed_ms = elapsed_ms(),
                    "large serve finished"
                ),
                Ok(()) => {}
                Err(e) => tracing::debug!(
                    peer = %peer.short(),
                    kind = ?e.kind(),
                    large,
                    elapsed_ms = elapsed_ms(),
                    "serve ended early"
                ),
            }
        }
        Ok(Err(status)) => {
            let _ = tokio::time::timeout(REQUEST_TIMEOUT, refuse(&mut send, status)).await;
        }
        Err(_) => {}
    }
}

/// I/O of one connection. Each side writes on a stream it opens itself, lazily on
/// its first frame (so nothing at all reaches a peer we have not accepted), and
/// reads the one stream the peer opens; streams the peer opens after it are fetch
/// streams (see [`accept_fetches`]). Frames are read in one future and written
/// from `out` in another. `presentation`: the peer is unknown and its first frame
/// (its log) is bounded by `PRESENTATION_TIMEOUT` and `MAX_PRESENTATION_BYTES`.
/// Every frame read takes its inbound budget from `budget` (`budget.rs`).
async fn run_conn(
    (conn, peer, gen): (Connection, DeviceId, u64),
    (presentation, admitted): (bool, Arc<AtomicBool>),
    out: WriterIn,
    (tx, budget): (mpsc::UnboundedSender<Msg>, ConnBudget),
    serves: Arc<Mutex<ServeTasks>>,
) {
    let reader = (&tx, &budget);
    tokio::join!(
        read_loop(&conn, peer, gen, (presentation, &admitted), reader, &serves),
        write_loop(&conn, out)
    );
    // However the connection ended, its serves stop with it.
    lock(&serves).abort_all();
}

async fn read_loop(
    conn: &Connection,
    peer: DeviceId,
    gen: u64,
    presentation: (bool, &AtomicBool),
    reader: (&mpsc::UnboundedSender<Msg>, &ConnBudget),
    serves: &Mutex<ServeTasks>,
) {
    let tx = reader.0;
    // Not raced against `conn.closed()`: frames the peer flushed before closing
    // (a revocation's log) are still read. A read waiting on the global budget
    // notices a close only once granted, which the holders' body deadlines
    // bounds.
    let code = read_frames(conn, peer, gen, presentation, reader, serves).await;
    conn.close(code.into(), b"");
    let _ = tx.send(Msg::ConnClosed { peer, gen });
}

/// The close code of a failed frame read.
fn read_failure(e: &ReadError, peer: DeviceId) -> u32 {
    match e {
        ReadError::Slow => {
            tracing::debug!(peer = %peer.short(), "frame budget stalled or body too slow");
            CLOSE_SLOW
        }
        ReadError::Frame(e) => {
            tracing::debug!(peer = %peer.short(), error = %e, "control stream ended");
            0
        }
    }
}

/// Forwards the peer's frames until its stream ends; returns the close code. Once
/// the control stream is there, the peer's later streams are accepted as fetch
/// streams alongside.
async fn read_frames(
    conn: &Connection,
    peer: DeviceId,
    gen: u64,
    (presentation, admitted): (bool, &AtomicBool),
    (tx, budget): (&mpsc::UnboundedSender<Msg>, &ConnBudget),
    serves: &Mutex<ServeTasks>,
) -> u32 {
    let (first_wait, first_max, refused) = if presentation {
        (
            PRESENTATION_TIMEOUT,
            MAX_PRESENTATION_BYTES,
            CLOSE_NOT_MEMBER,
        )
    } else {
        (HELLO_TIMEOUT, hyphen_proto::MAX_FRAME_LEN, 0)
    };
    let first = tokio::time::timeout(first_wait, async {
        // The send half of the peer's stream is unused: we answer on our own stream.
        let (_unused, mut recv) = conn.accept_bi().await.ok()?;
        let frame = read_budgeted_frame(&mut recv, |_| first_max, Some(budget)).await;
        Some((recv, frame))
    })
    .await;
    let (recv, frame) = match first {
        Ok(Some(first)) => first,
        Ok(None) => return 0,
        Err(_) => {
            tracing::debug!(peer = %peer.short(), presentation, "no first frame in time");
            return refused;
        }
    };
    if let Err(ReadError::Slow) = frame {
        return read_failure(&ReadError::Slow, peer);
    }
    if presentation && !matches!(frame, Ok(Some(_))) {
        tracing::debug!(peer = %peer.short(), "unusable presentation");
        return refused;
    }
    let control = control_frames(
        recv,
        frame,
        peer,
        gen,
        (presentation, admitted),
        (tx, budget),
    );
    tokio::select! {
        code = control => code,
        never = accept_fetches(conn, peer, gen, tx, serves) => match never {},
    }
}

/// A frame read on the control stream, with its inbound budget.
type ReadFrame = Result<Option<(Envelope, Option<FramePermit>)>, ReadError>;

/// The control stream after its first frame (`frame`): forwards each frame (with
/// its permit) until the stream ends; returns the close code. Every body is read
/// under its body deadline once its budget is granted (`CLOSE_SLOW` past it);
/// the wait for the next length prefix stays unbounded once `Hello` was seen
/// (idle members are normal).
async fn control_frames(
    mut recv: quinn::RecvStream,
    mut frame: ReadFrame,
    peer: DeviceId,
    gen: u64,
    (presentation, admitted): (bool, &AtomicBool),
    (tx, budget): (&mpsc::UnboundedSender<Msg>, &ConnBudget),
) -> u32 {
    let refused = if presentation { CLOSE_NOT_MEMBER } else { 0 };
    // Until its `Hello`, the peer is bounded by `HELLO_TIMEOUT`.
    let hello_deadline = tokio::time::Instant::now() + HELLO_TIMEOUT;
    let mut hello_seen = false;
    loop {
        match frame {
            Ok(Some((env, permit))) => {
                hello_seen |= matches!(env.body, Some(Body::Hello(_)));
                let msg = Msg::Frame {
                    peer,
                    gen,
                    env,
                    permit,
                };
                if tx.send(msg).is_err() {
                    return 0;
                }
            }
            Ok(None) => {
                tracing::debug!(peer = %peer.short(), "offer over the file caps dropped unread");
                if tx.send(Msg::OversizedOffer { peer, gen }).is_err() {
                    return 0;
                }
            }
            // A presenting peer not admitted yet is refused whatever it announced;
            // within MAX_FRAME_LEN, TooLarge can only come from the small limit.
            Err(ReadError::Frame(FrameError::TooLarge(len)))
                if presentation
                    && (!admitted.load(Ordering::SeqCst) || len <= hyphen_proto::MAX_FRAME_LEN) =>
            {
                tracing::debug!(peer = %peer.short(), len, "frame too large before admission");
                return refused;
            }
            Err(e) => return read_failure(&e, peer),
        }
        frame = if hello_seen {
            read_frame_admitted(&mut recv, presentation, admitted, Some(budget)).await
        } else {
            let next = read_frame_admitted(&mut recv, presentation, admitted, Some(budget));
            match tokio::time::timeout_at(hello_deadline, next).await {
                Ok(frame) => frame,
                Err(_) => {
                    tracing::debug!(peer = %peer.short(), "no Hello in time");
                    return 0;
                }
            }
        };
    }
}

/// Reads one frame whose size limit is decided when its length prefix has
/// arrived, from `admitted` at that moment: a large frame sent right after
/// the peer was accepted is not refused because the limit was read earlier.
/// `Ok(None)`: an offer refused by the pre-scan (see [`read_budgeted_frame`]).
async fn read_frame_admitted<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    presentation: bool,
    admitted: &AtomicBool,
    budget: Option<&ConnBudget>,
) -> ReadFrame {
    read_budgeted_frame(
        r,
        |_| next_frame_limit(presentation, admitted.load(Ordering::SeqCst)),
        budget,
    )
    .await
}

/// Our sending stream, opened on first use.
async fn send_stream<'a>(
    conn: &Connection,
    send: &'a mut Option<SendStream>,
) -> Option<&'a mut SendStream> {
    if send.is_none() {
        // The receive half stays unused: the peer answers on its own stream.
        *send = Some(conn.open_bi().await.ok()?.0);
    }
    send.as_mut()
}

async fn write_on(
    conn: &Connection,
    send: &mut Option<SendStream>,
    env: &Envelope,
) -> Result<(), String> {
    let stream = send_stream(conn, send)
        .await
        .ok_or_else(|| "cannot open a stream".to_string())?;
    write_frame(stream, env).await.map_err(|e| e.to_string())
}

/// What the writer of one connection reads.
struct WriterIn {
    out: mpsc::Receiver<Envelope>,
    close: oneshot::Receiver<CloseReq>,
    /// See [`ConnInfo::blocked`].
    blocked: Arc<BlockFlag>,
    stall: Stall,
}

/// "Nothing may be shared with this peer now" (see [`ConnInfo::blocked`]), shared
/// between the central task and the connection's writer, which it wakes when it
/// becomes set (an offer being written is then cut off).
#[derive(Default)]
struct BlockFlag {
    set: AtomicBool,
    became_set: Notify,
}

impl BlockFlag {
    fn new(set: bool) -> Self {
        Self {
            set: AtomicBool::new(set),
            became_set: Notify::new(),
        }
    }

    fn store(&self, set: bool) {
        let was = self.set.swap(set, Ordering::SeqCst);
        if set && !was {
            self.became_set.notify_waiters();
        }
    }

    fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }

    /// Returns once the flag is set (at once if it already is).
    async fn wait_set(&self) {
        loop {
            let woken = self.became_set.notified();
            tokio::pin!(woken);
            // Registered before the check: a `store(true)` in between wakes it.
            woken.as_mut().enable();
            if self.is_set() {
                return;
            }
            woken.await;
        }
    }
}

/// Bytes of an offer frame written at a time: the write can be cut off between
/// two of them, or during one, when its peer becomes blocked or the connection is
/// closed.
const OFFER_CHUNK: usize = 64 * 1024;

/// Test hooks `stall_writer` and `stall_mid_offer` (never stalled without
/// `test-util`).
struct Stall {
    #[cfg(feature = "test-util")]
    rx: tokio::sync::watch::Receiver<StallAt>,
}

/// Where the writer waits (test hooks).
#[derive(Clone, Copy, Debug, PartialEq, Default)]
#[cfg_attr(not(feature = "test-util"), allow(dead_code))]
enum StallAt {
    #[default]
    Nowhere,
    /// Before writing each frame.
    Frames,
    /// After the first chunk of each offer frame.
    MidOffer,
}

impl Stall {
    fn at(&self) -> StallAt {
        #[cfg(feature = "test-util")]
        {
            *self.rx.borrow()
        }
        #[cfg(not(feature = "test-util"))]
        {
            StallAt::Nowhere
        }
    }

    fn is_stalled(&self) -> bool {
        self.at() == StallAt::Frames
    }

    /// Returns when the hook may have changed (never without `test-util`).
    async fn changed(&mut self) {
        #[cfg(feature = "test-util")]
        {
            if self.rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        #[cfg(not(feature = "test-util"))]
        std::future::pending::<()>().await
    }
}

/// How the writing of an offer frame ended.
enum OfferWrite {
    Done,
    Failed(String),
    /// Cut off mid-frame: its peer became blocked.
    Blocked,
    /// Cut off mid-frame: the central task asked for this close (its code;
    /// `None`: it dropped the connection and closes it itself).
    Closing(Option<u32>),
}

/// Writes one offer frame in chunks, giving up as soon as its peer becomes blocked
/// or a close is requested: bytes not yet handed to QUIC then never leave.
async fn write_offer(
    conn: &Connection,
    send: &mut Option<SendStream>,
    env: &Envelope,
    (blocked, close, stall): (&BlockFlag, &mut oneshot::Receiver<CloseReq>, &mut Stall),
) -> OfferWrite {
    let len = prost::Message::encoded_len(env);
    if len > hyphen_proto::MAX_FRAME_LEN {
        return OfferWrite::Failed(format!("frame too large ({len})"));
    }
    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&(len as u32).to_be_bytes());
    if prost::Message::encode(env, &mut buf).is_err() {
        return OfferWrite::Failed("cannot encode".into());
    }
    let Some(stream) = send_stream(conn, send).await else {
        return OfferWrite::Failed("cannot open a stream".into());
    };
    for (i, chunk) in buf.chunks(OFFER_CHUNK).enumerate() {
        // Test hook: wait after the first chunk (stands for a slow reader).
        while i > 0 && stall.at() == StallAt::MidOffer {
            tokio::select! {
                biased;
                req = &mut *close => return OfferWrite::Closing(req.ok().map(|r| r.code)),
                () = blocked.wait_set() => return OfferWrite::Blocked,
                () = stall.changed() => {}
            }
        }
        tokio::select! {
            biased;
            req = &mut *close => return OfferWrite::Closing(req.ok().map(|r| r.code)),
            () = blocked.wait_set() => return OfferWrite::Blocked,
            written = stream.write_all(chunk) => {
                if let Err(e) = written {
                    return OfferWrite::Failed(e.to_string());
                }
            }
        }
    }
    OfferWrite::Done
}

async fn write_loop(conn: &Connection, input: WriterIn) {
    let WriterIn {
        mut out,
        mut close,
        blocked,
        mut stall,
    } = input;
    let mut send: Option<SendStream> = None;
    loop {
        let stalled = stall.is_stalled();
        tokio::select! {
            // A close request wins over queued frames, which are then discarded.
            biased;
            // A change of the test hook is looked at before any frame is written.
            () = stall.changed() => {}
            req = &mut close => {
                // `Err`: the central task dropped this connection; it closes it itself.
                if let Ok(CloseReq { last, code }) = req {
                    if let Some(env) = last {
                        let _ = tokio::time::timeout(FLUSH_TIMEOUT, write_on(conn, &mut send, &env)).await;
                    }
                    if let Some(stream) = send.as_mut() {
                        let _ = stream.finish();
                        let _ = tokio::time::timeout(FLUSH_TIMEOUT, stream.stopped()).await;
                    }
                    conn.close(code.into(), b"");
                }
                return;
            }
            item = out.recv(), if !stalled => {
                let Some(env) = item else { return };
                let is_offer = matches!(env.body, Some(Body::Offer(_)));
                // Queued before the peer became blocked: never delivered.
                if is_offer && blocked.is_set() {
                    tracing::debug!("queued offer to a blocked peer dropped");
                    continue;
                }
                let written = if is_offer {
                    let cut = (&*blocked, &mut close, &mut stall);
                    match tokio::time::timeout(WRITE_TIMEOUT, write_offer(conn, &mut send, &env, cut)).await {
                        Ok(OfferWrite::Done) => Ok(Ok(())),
                        Ok(OfferWrite::Failed(error)) => Ok(Err(error)),
                        Err(elapsed) => Err(elapsed),
                        // A partial frame: the stream cannot go on. The peer gets
                        // nothing more; a member reconnects (logs only, while it
                        // stays blocked).
                        Ok(OfferWrite::Blocked) => {
                            tracing::info!("offer cut off: its peer is blocked; connection closed");
                            conn.close(0u32.into(), b"blocked");
                            return;
                        }
                        Ok(OfferWrite::Closing(code)) => {
                            tracing::debug!("offer cut off by a close");
                            // `None`: dropped by the central task, which closes it.
                            if let Some(code) = code {
                                conn.close(code.into(), b"");
                            }
                            return;
                        }
                    }
                } else {
                    tokio::time::timeout(WRITE_TIMEOUT, write_on(conn, &mut send, &env)).await
                };
                match written {
                    Ok(Ok(())) => {}
                    // A connection that cannot write any more must not stay open, mute.
                    Ok(Err(error)) => {
                        tracing::debug!(%error, "write failed, connection closed");
                        conn.close(CLOSE_SLOW.into(), b"write failed");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!("write stalled, connection closed");
                        conn.close(CLOSE_SLOW.into(), b"too slow");
                        return;
                    }
                }
            }
        }
    }
}

/// Host side of one pairing connection. Whether the machine was added to the
/// log is tracked by the central task (`PairAdd`), not here. `group_gen`:
/// `State::group_gen` when the connection was accepted.
async fn host_pairing(
    conn: &Connection,
    window: &mut PairingWindow,
    (me, peer, group_gen): (DeviceId, DeviceId, u64),
    tx: &mpsc::UnboundedSender<Msg>,
) -> Result<(), PairError> {
    let (mut send, mut recv) = tokio::time::timeout(PAIR_STEP_TIMEOUT, conn.accept_bi())
        .await
        .map_err(|_| PairError::Io)?
        .map_err(|_| PairError::Io)?;
    let req =
        pairing::host_handshake(&mut recv, &mut send, window, Instant::now(), me, peer).await?;
    let name = sanitize_name(&req.device_name);
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(Msg::PairAdd {
        peer,
        name,
        group_gen,
        reply: reply_tx,
    })
    .map_err(|_| PairError::Io)?;
    match reply_rx.await {
        Ok(Ok(entries)) => pairing::host_finish(&mut send, &req, entries).await,
        Ok(Err(e)) => {
            tracing::warn!(peer = %peer.short(), error = %e, "pairing: cannot add the machine");
            let reason = match e {
                NodeError::Membership(MembershipError::Revoked) => PairError::Revoked,
                NodeError::Membership(MembershipError::GroupFull) => PairError::GroupFull,
                // The code was right: anything else (disk error...) is ours.
                _ => PairError::Internal,
            };
            let _ = pairing::host_refuse(&mut send, reason).await;
            Err(reason)
        }
        Err(_) => Err(PairError::Io),
    }
}

/// Joiner side: pairs with the member at `addr` and returns the host's identity
/// (from its TLS certificate, authenticated by the pairing) and the group log.
async fn join_remote(
    transport: &Transport,
    addr: SocketAddr,
    code: &PairingCode,
    me: DeviceId,
    name: &str,
) -> Result<(DeviceId, Vec<SignedEntry>), NodeError> {
    let (conn, host) =
        tokio::time::timeout(CONNECT_TIMEOUT, transport.connect(addr, Alpn::Pair, None))
            .await
            .map_err(|_| TransportError::TimedOut)??;
    if negotiated_alpn(&conn) == Some(Alpn::PairV1) {
        // The host runs Hyphen 0.1.x: nothing is sent, the user is told.
        tracing::info!(host = %host.short(), "pairing: the host runs Hyphen 0.1.x");
        conn.close(CLOSE_INCOMPATIBLE.into(), b"outdated version");
        return Err(PairError::OutdatedPeer.into());
    }
    let result = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|_| PairError::Io)?;
        pairing::join_handshake(&mut recv, &mut send, code, me, name, host).await
    }
    .await;
    // A member showing no valid code closes the connection at once.
    let window_closed = matches!(
        conn.close_reason(),
        Some(quinn::ConnectionError::ApplicationClosed(ref c))
            if c.error_code == quinn::VarInt::from_u32(CLOSE_PAIRING_CLOSED)
    );
    conn.close(0u32.into(), b"");
    match result {
        Ok(entries) => Ok((host, entries)),
        Err(PairError::Io) if window_closed => Err(PairError::Expired.into()),
        // The member's refusals that already have a membership meaning.
        Err(PairError::Revoked) => Err(MembershipError::Revoked.into()),
        Err(PairError::GroupFull) => Err(MembershipError::GroupFull.into()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::{MAX_DEPTH, MAX_ENTRIES};
    use crate::wire::frame_within_caps;
    use prost::Message as _;

    /// `broadcast_offer` decides per registered connection: a peer revoked in the
    /// log gets no offer even while its connection is still open.
    #[test]
    fn offers_go_only_to_active_members_sharing_is_on_for() {
        let (a, b, c) = (
            Identity::generate("a"),
            Identity::generate("b"),
            Identity::generate("c"),
        );
        let (b_id, c_id) = (b.device_id(), c.device_id());
        let mut m = Membership::create_group(&a, "a", 1);
        m.add(&a, b_id, "b", 2).unwrap();
        m.add(&a, c_id, "c", 3).unwrap();
        let offer = Offer {
            id: vec![1; 16],
            clock: 5,
            text: Some("t".into()),
            ..Default::default()
        };
        let none = HashSet::new();
        let send = |peer, disabled: &HashSet<DeviceId>, m: &Membership| {
            offer_envelope_for(&offer, peer, PROTO_MINOR, disabled, m)
        };
        assert!(send(b_id, &none, &m).is_some());
        assert!(send(c_id, &none, &m).is_some());
        assert!(send(c_id, &HashSet::from([c_id]), &m).is_none());
        m.revoke(&a, c_id, 4).unwrap();
        assert!(
            send(c_id, &none, &m).is_none(),
            "offer sent to a revoked member"
        );
        assert!(send(b_id, &none, &m).is_some());
        // A machine that never was a member gets nothing either.
        assert!(send(Identity::generate("x").device_id(), &none, &m).is_none());
    }

    fn hello_of(name_len: usize) -> Envelope {
        Envelope {
            body: Some(Body::Hello(Hello {
                proto_major: 1,
                proto_minor: 1,
                device_name: "n".repeat(name_len),
                clock: 0,
            })),
        }
    }

    #[test]
    fn early_frames_are_bounded_in_count_and_bytes() {
        let mut small = EarlyFrames::default();
        for _ in 0..MAX_EARLY_FRAMES {
            assert!(small.push(hello_of(1), None));
        }
        assert!(!small.push(hello_of(1), None), "count bound");
        let mut big = EarlyFrames::default();
        assert!(big.push(hello_of(60 * 1024), None));
        assert!(big.push(hello_of(60 * 1024), None));
        assert!(big.push(hello_of(60 * 1024), None));
        assert!(big.push(hello_of(60 * 1024), None));
        assert!(!big.push(hello_of(60 * 1024), None), "byte bound");
        assert!(big.bytes <= MAX_EARLY_BYTES);
        assert_eq!(big.frames.len(), 4);
    }

    fn image_snapshot(seq: u32, side: u32, text: &str) -> ClipboardSnapshot {
        use crate::clipboard::image::{rgba_to_dibv5, Rgba};
        let img = Rgba {
            width: side,
            height: side,
            pixels: [seq as u8, 2, 3, 255].repeat((side * side) as usize),
        };
        ClipboardSnapshot {
            seq,
            content: ClipboardContent::from_text(text),
            image: Some(crate::clipboard::RawImage::Dib(rgba_to_dibv5(&img))),
            ..Default::default()
        }
    }

    fn forwarded(rx: &mut mpsc::UnboundedReceiver<Msg>) -> Vec<ClipboardSnapshot> {
        let mut out = vec![];
        while let Ok(msg) = rx.try_recv() {
            if let Msg::Clip(s, _) = msg {
                out.push(s);
            }
        }
        out
    }

    #[tokio::test]
    async fn only_the_newest_of_queued_image_snapshots_is_normalized() {
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        for seq in 1..=5 {
            snaps_tx.send(image_snapshot(seq, 8, "t")).unwrap();
        }
        drop(snaps_tx);
        forward_clipboard(snaps_rx, tx, None, Default::default(), SOON, v1_limits()).await;
        let out = forwarded(&mut rx);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, 5);
        assert!(out[0].content.png.is_some() && out[0].image.is_none());
    }

    #[tokio::test]
    async fn snapshots_are_counted_until_handled_or_dropped() {
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let delivering = Arc::new(AtomicUsize::new(0));
        // Five queued images: four superseded (dropped), one prepared and sent.
        for seq in 1..=5 {
            snaps_tx.send(image_snapshot(seq, 8, "t")).unwrap();
        }
        snaps_tx
            .send(ClipboardSnapshot {
                seq: 6,
                content: ClipboardContent::from_text("x"),
                ..Default::default()
            })
            .unwrap();
        drop(snaps_tx);
        forward_clipboard(
            snaps_rx,
            tx,
            None,
            Arc::clone(&delivering),
            SOON,
            v1_limits(),
        )
        .await;
        // Sent but not handled yet: still counted.
        let mut held = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            if let Msg::Clip(s, d) = msg {
                held.push((s.seq, d));
            }
        }
        assert_eq!(held.iter().map(|(s, _)| *s).collect::<Vec<_>>(), vec![6]);
        assert_eq!(delivering.load(Ordering::SeqCst), 1);
        drop(held); // handled
        assert_eq!(delivering.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_newer_snapshot_cancels_the_image_being_normalized() {
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let fake = crate::clipboard::fake::FakeClipboard::new();
        let gate = fake.image_gate().unwrap();
        // The fake holds nothing here; the gate is taken as an adapter would.
        assert!(gate.acquire_or_defer());
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            Some(gate.clone()),
            Default::default(),
            SOON,
            v1_limits(),
        ));
        // Very compressible: about 1.5 s to normalize unoptimized.
        snaps_tx.send(image_snapshot(1, 3072, "img")).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let sent = Instant::now();
        snaps_tx
            .send(ClipboardSnapshot {
                seq: 2,
                content: ClipboardContent::from_text("next"),
                ..Default::default()
            })
            .unwrap();
        let first = loop {
            match rx.recv().await {
                Some(Msg::Clip(s, _)) => break s,
                Some(_) => {}
                None => panic!("forwarder stopped"),
            }
        };
        let lag = sent.elapsed();
        // HYPHEN_TEST_TIME_SCALE (CI) widens the bounds on slower shared runners.
        let scale = std::env::var("HYPHEN_TEST_TIME_SCALE")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1)
            .max(1);
        assert_eq!(first.seq, 2, "the image was not cancelled");
        assert!(lag < Duration::from_secs(1) * scale, "{lag:?}");
        // The cancelled image releases the gate soon (the job is not awaited).
        let deadline = Instant::now() + Duration::from_secs(1) * scale;
        while !gate.acquire_or_defer() {
            assert!(Instant::now() < deadline, "gate not released");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(snaps_tx);
        forward.await.unwrap();
        assert!(forwarded(&mut rx).is_empty());
    }

    #[tokio::test]
    async fn text_copied_during_a_slow_file_scan_is_forwarded_promptly() {
        use crate::clipboard::FileDrop;
        use crate::transfer::source::{scan_blocked_at, BLOCKING_NAME};
        let tmp = tempfile::tempdir().unwrap();
        let blocked = tmp.path().join(BLOCKING_NAME);
        std::fs::create_dir(&blocked).unwrap();
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            None,
            Default::default(),
            SOON,
            v1_limits(),
        ));
        // The scan of this folder blocks until it is cancelled (test hook).
        snaps_tx
            .send(ClipboardSnapshot {
                seq: 1,
                file_drop: Some(FileDrop {
                    paths: vec![blocked.clone()],
                    truncated: false,
                }),
                ..Default::default()
            })
            .unwrap();
        // The text is copied once the scan is actually blocked.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !scan_blocked_at(&blocked) {
            assert!(Instant::now() < deadline, "the scan never started");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let sent = Instant::now();
        snaps_tx
            .send(ClipboardSnapshot {
                seq: 2,
                content: ClipboardContent::from_text("next"),
                ..Default::default()
            })
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match rx.recv().await {
                    Some(Msg::Clip(s, _)) => break s,
                    Some(_) => {}
                    None => panic!("forwarder stopped"),
                }
            }
        })
        .await
        .expect("text held behind the file scan");
        assert_eq!(first.seq, 2);
        assert!(sent.elapsed() < Duration::from_secs(1));
        drop(snaps_tx);
        forward.await.unwrap();
        assert!(
            forwarded(&mut rx).is_empty(),
            "the cancelled scan is not sent"
        );
    }

    #[tokio::test]
    async fn images_still_queued_when_the_forwarder_stops_release_the_gate() {
        use crate::clipboard::fake::FakeClipboard;
        let fake = FakeClipboard::new();
        let gate = fake.image_gate().unwrap();
        let snaps = fake.watch();
        let (tx, rx) = mpsc::unbounded_channel();
        drop(rx); // the central task is gone: the first send fails
        fake.copy_text("t");
        fake.copy(image_snapshot(5, 8, "img")); // takes the gate, stays queued
        forward_clipboard(
            snaps,
            tx,
            Some(gate.clone()),
            Default::default(),
            SOON,
            v1_limits(),
        )
        .await;
        assert!(gate.acquire_or_defer(), "gate left held by a queued image");
        gate.release();
        // A copy after the forwarder is gone frees the gate too.
        fake.copy(image_snapshot(6, 8, "img"));
        assert!(
            gate.acquire_or_defer(),
            "gate held by an undeliverable image"
        );
    }

    /// `bound`, widened by `HYPHEN_TEST_TIME_SCALE` (CI) on slower shared runners.
    fn scaled(bound: Duration) -> Duration {
        let scale = std::env::var("HYPHEN_TEST_TIME_SCALE")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1)
            .max(1);
        bound * scale
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + scaled(Duration::from_secs(10));
        while !done() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// Releases the stuck scans below its folder when dropped, so that a failing
    /// test ends too (the runtime waits for its blocking jobs).
    struct ReleaseStuck(PathBuf);

    impl Drop for ReleaseStuck {
        fn drop(&mut self) {
            crate::transfer::source::release_stuck(&self.0);
        }
    }

    /// A copy of a folder whose scan blocks until released: a hung disk. The
    /// folder is `root/<seq>/<STUCK_NAME>`.
    fn stuck_snapshot(root: &Path, seq: u32) -> ClipboardSnapshot {
        use crate::transfer::source::STUCK_NAME;
        let path = root.join(seq.to_string()).join(STUCK_NAME);
        std::fs::create_dir_all(&path).unwrap();
        ClipboardSnapshot {
            seq,
            file_drop: Some(crate::clipboard::FileDrop {
                paths: vec![path],
                truncated: false,
            }),
            ..Default::default()
        }
    }

    fn text_snapshot(seq: u32) -> ClipboardSnapshot {
        ClipboardSnapshot {
            seq,
            content: ClipboardContent::from_text("next"),
            ..Default::default()
        }
    }

    /// A short notice delay, for the tests that wait for the notice or ignore it.
    const SOON: Duration = Duration::from_millis(50);

    /// Scan limits that stay [`ScanLimits::V1`] (the sender is gone).
    fn v1_limits() -> watch::Receiver<ScanLimits> {
        watch::channel(ScanLimits::V1).1
    }

    /// What the forwarder sends next: `Some(seq)` for a snapshot, `None` for the
    /// notice that a copy waits at the cap.
    async fn next_sent(rx: &mut mpsc::UnboundedReceiver<Msg>) -> Option<u32> {
        let sent = tokio::time::timeout(scaled(Duration::from_secs(5)), rx.recv())
            .await
            .expect("nothing sent");
        match sent {
            Some(Msg::Clip(s, _)) => Some(s.seq),
            Some(Msg::PreparationsStuck { .. }) => None,
            Some(_) => panic!("unexpected message"),
            None => panic!("forwarder stopped"),
        }
    }

    /// Four stuck copies, one after the other (each scan running before the next
    /// copy, so that none is merely superseded while queued).
    async fn stick_four(snaps: &mpsc::UnboundedSender<ClipboardSnapshot>, root: &Path) {
        for seq in 1..=4 {
            snaps.send(stuck_snapshot(root, seq)).unwrap();
            let own = root.join(seq.to_string());
            until("the scan never started", || {
                crate::transfer::source::stuck_scans(&own) == 1
            })
            .await;
        }
    }

    #[tokio::test]
    async fn preparations_are_capped_and_only_the_latest_waits() {
        use crate::transfer::source::{release_stuck, stuck_scans};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let gate = crate::clipboard::fake::FakeClipboard::new()
            .image_gate()
            .unwrap();
        let delivering = Arc::new(AtomicUsize::new(0));
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            Some(gate.clone()),
            Arc::clone(&delivering),
            SOON,
            v1_limits(),
        ));
        stick_four(&snaps_tx, root).await;
        assert!(rx.try_recv().is_err(), "nothing to say below the cap");

        // The fifth also holds the image gate, so that dropping it is seen.
        assert!(gate.acquire_or_defer());
        let mut fifth = stuck_snapshot(root, 5);
        fifth.image = image_snapshot(5, 8, "img").image;
        snaps_tx.send(fifth).unwrap();
        assert_eq!(next_sent(&mut rx).await, None, "the user is told");
        assert!(!gate.acquire_or_defer(), "the waiting copy is held whole");

        snaps_tx.send(stuck_snapshot(root, 6)).unwrap();
        until("the older waiting copy was kept", || {
            gate.acquire_or_defer()
        })
        .await;
        assert_eq!(
            delivering.load(Ordering::SeqCst),
            1,
            "only the latest waits"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(stuck_scans(root), 4, "a fifth preparation started");
        assert!(rx.try_recv().is_err(), "one notice, nothing forwarded");

        // No more changes: the waiting copy is still forwarded.
        drop(snaps_tx);
        tokio::time::sleep(Duration::from_millis(20)).await;
        release_stuck(root);
        let sent = tokio::time::timeout(scaled(Duration::from_secs(5)), rx.recv())
            .await
            .expect("the waiting copy was never forwarded");
        let Some(Msg::Clip(snapshot, delivery)) = sent else {
            panic!("expected the waiting copy");
        };
        assert_eq!(snapshot.seq, 6);
        assert!(matches!(snapshot.files, Some(Ok(_))), "it is prepared");
        drop(delivery);
        forward.await.unwrap();
        assert!(rx.try_recv().is_err(), "nothing else is ever forwarded");
        assert_eq!(stuck_scans(&root.join("5")), 0, "the fifth was scanned");
        assert_eq!(stuck_scans(root), 5);
        assert_eq!(delivering.load(Ordering::SeqCst), 0);
    }

    /// The limits are read as a preparation starts: a copy held at the cap is
    /// scanned under the settings in force when its work begins.
    #[tokio::test]
    async fn a_held_copy_is_scanned_under_the_limits_in_force_when_it_starts() {
        use crate::transfer::source::{release_stuck, FilesRefusal};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (limits_tx, limits_rx) = watch::channel(ScanLimits::V1);
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            None,
            Default::default(),
            SOON,
            limits_rx,
        ));
        stick_four(&snaps_tx, root).await;
        let file = root.join("five.txt");
        std::fs::write(&file, b"hello").unwrap();
        snaps_tx
            .send(ClipboardSnapshot {
                seq: 5,
                file_drop: Some(crate::clipboard::FileDrop {
                    paths: vec![file],
                    truncated: false,
                }),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(next_sent(&mut rx).await, None, "the copy waits");

        limits_tx.send_replace(ScanLimits {
            hash_up_to: 4,
            large_allowed: false,
        });
        release_stuck(&root.join("1"));
        let sent = tokio::time::timeout(scaled(Duration::from_secs(5)), rx.recv())
            .await
            .expect("the waiting copy was never forwarded");
        let Some(Msg::Clip(snapshot, _)) = sent else {
            panic!("expected the waiting copy");
        };
        assert_eq!(snapshot.files, Some(Err(FilesRefusal::TooLarge)));
        forward.abort();
    }

    #[tokio::test]
    async fn copies_without_preparation_are_not_held_back() {
        use crate::transfer::source::{release_stuck, stuck_scans};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            None,
            Default::default(),
            SOON,
            v1_limits(),
        ));
        stick_four(&snaps_tx, root).await;
        snaps_tx.send(stuck_snapshot(root, 5)).unwrap();
        assert_eq!(next_sent(&mut rx).await, None);

        // The four jobs never end here: whatever is sent was not held back.
        snaps_tx.send(text_snapshot(6)).unwrap();
        assert_eq!(next_sent(&mut rx).await, Some(6));

        release_stuck(root);
        drop(snaps_tx);
        forward.await.unwrap();
        assert!(
            forwarded(&mut rx).is_empty(),
            "the copy that waited before the text is never forwarded"
        );
        assert_eq!(stuck_scans(root), 4);
    }

    /// A waiting image holds the gate: a newer image is only reported as deferred.
    /// It replaces the waiting one all the same, which frees the gate so that the
    /// adapter reports the newer image again.
    #[tokio::test]
    async fn a_deferred_newer_image_replaces_the_waiting_one() {
        use crate::transfer::source::release_stuck;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let gate = crate::clipboard::fake::FakeClipboard::new()
            .image_gate()
            .unwrap();
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            Some(gate.clone()),
            Default::default(),
            SOON,
            v1_limits(),
        ));
        stick_four(&snaps_tx, root).await;
        assert!(gate.acquire_or_defer());
        snaps_tx.send(image_snapshot(5, 8, "img")).unwrap();
        assert_eq!(next_sent(&mut rx).await, None);
        assert!(!gate.acquire_or_defer());

        snaps_tx
            .send(ClipboardSnapshot {
                seq: 6,
                image_deferred: true,
                ..Default::default()
            })
            .unwrap();
        until("the waiting image kept the gate", || {
            gate.acquire_or_defer()
        })
        .await;
        gate.release();
        release_stuck(root);
        drop(snaps_tx);
        forward.await.unwrap();
        assert!(forwarded(&mut rx).is_empty());
    }

    #[tokio::test]
    async fn the_user_is_told_once_per_episode() {
        use crate::transfer::source::{release_stuck, stuck_scans};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            None,
            Default::default(),
            SOON,
            v1_limits(),
        ));
        stick_four(&snaps_tx, root).await;
        snaps_tx.send(stuck_snapshot(root, 5)).unwrap();
        assert_eq!(next_sent(&mut rx).await, None);

        // A waiting copy starts: the episode ends, the next wait is told again.
        release_stuck(&root.join("1"));
        until("the waiting copy never started", || {
            stuck_scans(&root.join("5")) == 1
        })
        .await;
        snaps_tx.send(stuck_snapshot(root, 6)).unwrap();
        assert_eq!(next_sent(&mut rx).await, None);

        // Same episode: another copy, a text (which drops it), another copy.
        snaps_tx.send(stuck_snapshot(root, 7)).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        snaps_tx.send(text_snapshot(8)).unwrap();
        assert_eq!(next_sent(&mut rx).await, Some(8), "told once");
        snaps_tx.send(stuck_snapshot(root, 9)).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        snaps_tx.send(text_snapshot(10)).unwrap();
        assert_eq!(next_sent(&mut rx).await, Some(10), "told once");

        // No copy was waiting when the slot freed: the next preparation to start
        // ends the episode too.
        release_stuck(&root.join("2"));
        snaps_tx.send(stuck_snapshot(root, 11)).unwrap();
        until("the copy never started", || {
            stuck_scans(&root.join("11")) == 1
        })
        .await;
        // It may have waited a moment for the slot, silently or with a new notice.
        while let Ok(msg) = rx.try_recv() {
            assert!(matches!(msg, Msg::PreparationsStuck { .. }));
        }
        snaps_tx.send(stuck_snapshot(root, 12)).unwrap();
        assert_eq!(next_sent(&mut rx).await, None, "a new episode is told");

        forward.abort();
    }

    #[tokio::test]
    async fn the_notice_waits_for_the_delay_and_a_replaced_copy_keeps_its_time() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let delay = scaled(Duration::from_secs(2));
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            None,
            Default::default(),
            delay,
            v1_limits(),
        ));
        stick_four(&snaps_tx, root).await;

        let waiting_since = Instant::now();
        snaps_tx.send(stuck_snapshot(root, 5)).unwrap();
        tokio::time::sleep(delay / 2).await;
        assert!(rx.try_recv().is_err(), "told before the delay");
        // A newer copy takes the place of the waiting one: the wait goes on.
        snaps_tx.send(stuck_snapshot(root, 6)).unwrap();
        assert_eq!(next_sent(&mut rx).await, None);
        let after = waiting_since.elapsed();
        assert!(after >= delay, "{after:?}");
        // Counted again from the newer copy, it would be one and a half delays.
        assert!(after < delay + delay / 2, "{after:?}");
        forward.abort();
    }

    /// A deferred image that replaces the waiting copy is dropped (the adapter
    /// reports it again): the copy reported again keeps the time of the wait.
    #[tokio::test]
    async fn a_deferred_image_does_not_put_the_notice_off() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let delay = scaled(Duration::from_secs(2));
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            None,
            Default::default(),
            delay,
            v1_limits(),
        ));
        stick_four(&snaps_tx, root).await;

        let waiting_since = Instant::now();
        snaps_tx.send(stuck_snapshot(root, 5)).unwrap();
        tokio::time::sleep(delay / 2).await;
        snaps_tx
            .send(ClipboardSnapshot {
                seq: 6,
                image_deferred: true,
                ..Default::default()
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        // The change reported again once the gate is free.
        snaps_tx.send(stuck_snapshot(root, 7)).unwrap();
        assert_eq!(next_sent(&mut rx).await, None);
        let after = waiting_since.elapsed();
        assert!(after >= delay, "{after:?}");
        assert!(after < delay + delay / 2, "{after:?}");
        forward.abort();
    }

    thread_local! {
        /// The warnings that a copy waits at the cap, logged on this thread (the
        /// forwarder of a test runs on the test's own thread).
        pub(super) static CAP_LOGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// The central task clears `told` when it says nothing (a copy it would not
    /// share), so that a later copy is still reported; the log line stays once per
    /// episode.
    #[tokio::test]
    async fn the_cap_is_logged_once_per_episode() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            None,
            Default::default(),
            SOON,
            v1_limits(),
        ));
        stick_four(&snaps_tx, root).await;
        for seq in 5..=7 {
            snaps_tx.send(stuck_snapshot(root, seq)).unwrap();
            let sent = tokio::time::timeout(scaled(Duration::from_secs(5)), rx.recv())
                .await
                .expect("nothing sent");
            let Some(Msg::PreparationsStuck { told, .. }) = sent else {
                panic!("expected the notice");
            };
            // Not a copy the engine would share: nothing said.
            told.store(false, Ordering::SeqCst);
        }
        assert_eq!(CAP_LOGS.with(std::cell::Cell::get), 1);
        forward.abort();
    }

    #[tokio::test]
    async fn a_wait_that_ends_before_the_delay_is_not_reported() {
        use crate::transfer::source::{release_stuck, stuck_scans};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _release = ReleaseStuck(root.to_path_buf());
        let (snaps_tx, snaps_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let delay = scaled(Duration::from_secs(1));
        let forward = tokio::spawn(forward_clipboard(
            snaps_rx,
            tx,
            None,
            Default::default(),
            delay,
            v1_limits(),
        ));
        stick_four(&snaps_tx, root).await;

        // A slot frees: the waiting copy starts.
        snaps_tx.send(stuck_snapshot(root, 5)).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(stuck_scans(root), 4, "the fifth waits");
        release_stuck(&root.join("1"));
        until("the waiting copy never started", || {
            stuck_scans(&root.join("5")) == 1
        })
        .await;
        tokio::time::sleep(delay * 2).await;
        assert!(rx.try_recv().is_err(), "told although the copy started");

        // A copy that needs no preparation replaces the waiting one.
        snaps_tx.send(stuck_snapshot(root, 6)).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        snaps_tx.send(text_snapshot(7)).unwrap();
        assert_eq!(next_sent(&mut rx).await, Some(7));
        tokio::time::sleep(delay * 2).await;
        assert!(rx.try_recv().is_err(), "told although nothing waits");
        forward.abort();
    }

    /// A node over a fake clipboard, in no group.
    async fn lone_node(
        data_dir: PathBuf,
        config: Config,
    ) -> (NodeHandle, Arc<crate::clipboard::fake::FakeClipboard>) {
        lone_node_with_policy(data_dir, config, false).await
    }

    /// [`lone_node`], with large files blocked by policy or not.
    async fn lone_node_with_policy(
        data_dir: PathBuf,
        config: Config,
        large_files_blocked: bool,
    ) -> (NodeHandle, Arc<crate::clipboard::fake::FakeClipboard>) {
        let clipboard = crate::clipboard::fake::FakeClipboard::new();
        let node = Node::start(NodeOptions {
            data_dir,
            config: Config {
                device_name: "a".to_string(),
                ..config
            },
            bind: "127.0.0.1:0".parse().unwrap(),
            port_overridden: false,
            large_files_blocked,
            mdns: false,
            protector: Arc::new(crate::store::PlainProtector),
            clipboard: clipboard.clone(),
        })
        .await
        .unwrap();
        (node, clipboard)
    }

    /// [`stick_four`] through a node's clipboard.
    async fn stick_four_copies(clipboard: &crate::clipboard::fake::FakeClipboard, root: &Path) {
        for seq in 1..=4 {
            clipboard.copy(stuck_snapshot(root, seq));
            let own = root.join(seq.to_string());
            until("the scan never started", || {
                crate::transfer::source::stuck_scans(&own) == 1
            })
            .await;
        }
    }

    async fn expect_told(events: &mut broadcast::Receiver<NodeEvent>) {
        let bound = PREPARATIONS_NOTICE_DELAY + scaled(Duration::from_secs(5));
        let event = tokio::time::timeout(bound, events.recv())
            .await
            .expect("the user is not told")
            .unwrap();
        assert_eq!(event, NodeEvent::Skipped(SkipReason::SourceUnresponsive));
    }

    /// Nothing is reported, well after the notice was due.
    async fn expect_not_told(events: &mut broadcast::Receiver<NodeEvent>) {
        tokio::time::sleep(PREPARATIONS_NOTICE_DELAY + scaled(Duration::from_secs(1))).await;
        assert_eq!(
            events.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        );
    }

    #[tokio::test]
    async fn a_stuck_disk_is_reported_to_the_user() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("copied");
        let release = ReleaseStuck(root.clone());
        let (node, clipboard) = lone_node(tmp.path().join("data"), Config::default()).await;
        let mut events = node.events();
        stick_four_copies(&clipboard, &root).await;
        clipboard.copy(stuck_snapshot(&root, 5));
        expect_told(&mut events).await;
        drop(release);
        node.shutdown().await;
    }

    /// A copy over `MAX_TRANSFER_BYTES` (a 60 MiB file, unwritten) followed by
    /// a folder whose scan blocks: only a scan that allows large copies goes on
    /// past the file to the folder.
    fn large_then_stuck(root: &Path, seq: u32) -> ClipboardSnapshot {
        let mut snapshot = stuck_snapshot(root, seq);
        let big = root.join(seq.to_string()).join("big.bin");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(60 * 1024 * 1024).unwrap();
        let files = snapshot.file_drop.as_mut().unwrap();
        files.paths.insert(0, big);
        snapshot
    }

    /// The organization's policy reaches the scan of local copies, at start and
    /// after a settings change: a large copy is refused as soon as it passes
    /// `MAX_TRANSFER_BYTES`, not listed to its end.
    #[tokio::test]
    async fn the_policy_reaches_the_scan_limits() {
        use crate::transfer::source::{release_stuck, stuck_scans};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("copied");
        let release = ReleaseStuck(root.clone());
        let refused = |e: &NodeEvent| *e == NodeEvent::Skipped(SkipReason::FilesTooLarge);

        // Without the policy, the same copy is listed on to the folder.
        let (node, clipboard) =
            lone_node_with_policy(tmp.path().join("free"), Config::default(), false).await;
        clipboard.copy(large_then_stuck(&root, 1));
        until("the scan never reached the folder", || {
            stuck_scans(&root.join("1")) == 1
        })
        .await;
        release_stuck(&root.join("1"));
        node.shutdown().await;

        let (node, clipboard) =
            lone_node_with_policy(tmp.path().join("blocked"), Config::default(), true).await;
        let mut events = node.events();
        clipboard.copy(large_then_stuck(&root, 2));
        expect_skipped(&mut events, refused).await;
        assert_eq!(stuck_scans(&root.join("2")), 0, "listed past the cap");
        // A change of settings, the user's switch on: still refused at the scan.
        let on = Config {
            large_files: true,
            notify_received: true,
            ..node.config().await
        };
        node.apply_config(on).await.unwrap();
        clipboard.copy(large_then_stuck(&root, 3));
        expect_skipped(&mut events, refused).await;
        assert_eq!(stuck_scans(&root.join("3")), 0, "listed past the cap");
        drop(release);
        node.shutdown().await;
    }

    /// Waits for an event `want` accepts, skipping the others.
    async fn expect_skipped(
        events: &mut broadcast::Receiver<NodeEvent>,
        want: impl Fn(&NodeEvent) -> bool,
    ) {
        let deadline = tokio::time::Instant::now() + scaled(Duration::from_secs(5));
        loop {
            let event = tokio::time::timeout_at(deadline, events.recv())
                .await
                .expect("no such event")
                .unwrap();
            if want(&event) {
                return;
            }
        }
    }

    // In the three tests below, the notice held back must not use up the episode:
    // the next copy that would be shared is reported.

    #[tokio::test]
    async fn no_notice_while_paused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("copied");
        let release = ReleaseStuck(root.clone());
        let (node, clipboard) = lone_node(tmp.path().join("data"), Config::default()).await;
        let mut events = node.events();
        node.set_paused(true).await.unwrap();
        stick_four_copies(&clipboard, &root).await;
        clipboard.copy(stuck_snapshot(&root, 5));
        expect_not_told(&mut events).await;
        node.set_paused(false).await.unwrap();
        clipboard.copy(stuck_snapshot(&root, 6));
        expect_told(&mut events).await;
        drop(release);
        node.shutdown().await;
    }

    #[tokio::test]
    async fn no_notice_for_an_excluded_app() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("copied");
        let release = ReleaseStuck(root.clone());
        let config = Config {
            excluded_apps: vec!["Secret.exe".to_string()],
            ..Config::default()
        };
        let (node, clipboard) = lone_node(tmp.path().join("data"), config).await;
        let mut events = node.events();
        stick_four_copies(&clipboard, &root).await;
        let mut excluded = stuck_snapshot(&root, 5);
        excluded.owner_exe = Some("secret.exe".to_string());
        clipboard.copy(excluded);
        expect_not_told(&mut events).await;
        clipboard.copy(stuck_snapshot(&root, 6));
        expect_told(&mut events).await;
        drop(release);
        node.shutdown().await;
    }

    #[tokio::test]
    async fn no_notice_for_files_in_text_only_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("copied");
        let release = ReleaseStuck(root.clone());
        let config = Config {
            text_only: true,
            ..Config::default()
        };
        let (node, clipboard) = lone_node(tmp.path().join("data"), config).await;
        let mut events = node.events();
        stick_four_copies(&clipboard, &root).await;
        clipboard.copy(stuck_snapshot(&root, 5));
        expect_not_told(&mut events).await;
        // An image with text still waits for its preparation, and its text is shared.
        clipboard.copy(image_snapshot(6, 8, "text"));
        expect_told(&mut events).await;
        drop(release);
        node.shutdown().await;
    }

    #[tokio::test]
    async fn a_failed_or_timed_out_write_is_reported() {
        use crate::clipboard::fake::FakeClipboard;
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::Other] {
            let fake = FakeClipboard::new();
            fake.fail_writes(Some(kind));
            let (ops_tx, ops_rx) = mpsc::unbounded_channel();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let offer = OfferId([7; 16]);
            ops_tx
                .send(ClipOp::Write(offer, 5, ClipboardContent::from_text("x")))
                .unwrap();
            drop(ops_tx);
            clipboard_worker(fake.clone(), ops_rx, tx, Arc::default()).await;
            assert!(
                matches!(rx.try_recv(), Ok(Msg::WriteFailed { offer: o, outcome_unknown, write: 5 }) if o == offer
                    && outcome_unknown == (kind == io::ErrorKind::TimedOut)),
                "{kind:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_queued_write_superseded_by_a_later_one_is_skipped() {
        use crate::clipboard::fake::FakeClipboard;
        let fake = FakeClipboard::new();
        let (ops_tx, ops_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (a, b, c) = (OfferId([1; 16]), OfferId([2; 16]), OfferId([3; 16]));
        for (offer, write, text) in [(a, 1, "a"), (b, 2, "b")] {
            ops_tx
                .send(ClipOp::Write(
                    offer,
                    write,
                    ClipboardContent::from_text(text),
                ))
                .unwrap();
        }
        ops_tx.send(ClipOp::ExpireText(b)).unwrap();
        ops_tx
            .send(ClipOp::Write(c, 3, ClipboardContent::from_text("c")))
            .unwrap();
        drop(ops_tx);
        let gate = WriteGate::default();
        clipboard_worker(fake.clone(), ops_rx, tx, Arc::clone(&gate)).await;
        // Only the last write reached the clipboard (the expiry of b found nothing).
        assert_eq!(fake.remote_writes(), 1);
        assert_eq!(fake.current_text().as_deref(), Some("c"));
        let (mut done, mut skipped) = (vec![], vec![]);
        while let Ok(msg) = rx.try_recv() {
            match msg {
                Msg::WriteDone { offer, write, .. } => done.push((offer, write)),
                Msg::WriteSkipped { write } => skipped.push(write),
                _ => {}
            }
        }
        assert_eq!(done, vec![(c, 3)]);
        // The skipped writes are reported as such; the gate names the one performed.
        assert_eq!(skipped, vec![1, 2]);
        assert_eq!(*lock(&gate), 3);
    }

    #[test]
    fn presenting_peers_read_small_frames_until_admitted() {
        assert_eq!(next_frame_limit(true, false), MAX_PRE_ADMISSION_FRAME_BYTES);
        assert_eq!(next_frame_limit(true, true), hyphen_proto::MAX_FRAME_LEN);
        assert_eq!(next_frame_limit(false, false), hyphen_proto::MAX_FRAME_LEN);
    }

    #[tokio::test]
    async fn frame_limit_is_decided_when_the_length_prefix_arrives() {
        let big = hello_of(100 * 1024);
        // Not admitted: refused before its payload is read.
        let admitted = AtomicBool::new(false);
        let (mut a, mut b) = tokio::io::duplex(256 * 1024);
        write_frame(&mut a, &big).await.unwrap();
        assert!(matches!(
            read_frame_admitted(&mut b, true, &admitted, None).await,
            Err(ReadError::Frame(FrameError::TooLarge(_)))
        ));
        // The read starts before admission; the peer is admitted before the
        // frame arrives: the frame is accepted.
        let admitted = std::sync::Arc::new(AtomicBool::new(false));
        let (mut a, mut b) = tokio::io::duplex(256 * 1024);
        let flag = std::sync::Arc::clone(&admitted);
        let reader =
            tokio::spawn(async move { read_frame_admitted(&mut b, true, &flag, None).await });
        tokio::task::yield_now().await;
        admitted.store(true, Ordering::SeqCst);
        write_frame(&mut a, &big).await.unwrap();
        assert_eq!(reader.await.unwrap().unwrap().map(|(e, _)| e), Some(big));
        // Clean EOF at a frame boundary.
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        assert!(matches!(
            read_frame_admitted(&mut b, false, &AtomicBool::new(true), None).await,
            Err(ReadError::Frame(FrameError::Closed))
        ));
    }

    #[test]
    fn names_are_sanitized() {
        assert_eq!(sanitize_name("  pc-b \n"), "pc-b");
        assert_eq!(sanitize_name("a\u{0}b\u{7}c"), "abc");
        assert_eq!(sanitize_name("\t\r\n "), "machine");
        assert_eq!(sanitize_name(""), "machine");
        let long = "é".repeat(100);
        let s = sanitize_name(&long);
        assert!(s.len() <= MAX_NAME_BYTES && s.chars().all(|c| c == 'é'));
        assert_eq!(s.len(), 64);
        // Bidi and other invisible format controls cannot reorder or hide text.
        let bidi = "a\u{202A}b\u{202B}c\u{202C}d\u{202D}e\u{202E}f\u{2066}g\u{2067}h\u{2068}i\u{2069}j\u{200E}k\u{200F}l\u{061C}m";
        assert_eq!(sanitize_name(bidi), "abcdefghijklm");
        assert_eq!(sanitize_name("\u{202E}\u{2066}"), "machine");
    }

    /// A connection in the model: (label, initiator).
    type Conn = (u8, DeviceId);

    /// One side's view after establishing `first` then `second`:
    /// (in use, standby, closed by this side).
    fn side(
        me: DeviceId,
        peer: DeviceId,
        first: Conn,
        second: Conn,
    ) -> (Conn, Option<Conn>, Option<Conn>) {
        match dup_decision(me, peer, first.1, second.1) {
            Dup::KeepExisting => (first, None, Some(second)),
            Dup::Replace => (second, None, Some(first)),
            Dup::Standby => (second, Some(first), None),
        }
    }

    #[test]
    fn duplicate_rule_agrees_on_both_sides() {
        let lo = DeviceId([1; 32]);
        let hi = DeviceId([9; 32]);
        // Every combination of who dialed each of two connections X and Y, and
        // every (independent) establishment order on each side.
        for (ix, iy) in [(lo, lo), (lo, hi), (hi, lo), (hi, hi)] {
            let (x, y) = ((b'X', ix), (b'Y', iy));
            // When one side dialed both, its own order defines "newest".
            for lo_x_first in [true, false] {
                for hi_x_first in [true, false] {
                    let order = |x_first| if x_first { (x, y) } else { (y, x) };
                    let (lf, ls) = order(lo_x_first);
                    let (hf, hs) = order(hi_x_first);
                    let on_lo = side(lo, hi, lf, ls);
                    let on_hi = side(hi, lo, hf, hs);
                    let closed: Vec<_> = [on_lo.2, on_hi.2].into_iter().flatten().collect();
                    let survivors: Vec<_> =
                        [x, y].into_iter().filter(|c| !closed.contains(c)).collect();
                    assert_eq!(
                        survivors.len(),
                        1,
                        "{ix:?} {iy:?} {lo_x_first} {hi_x_first}"
                    );
                    let survivor = survivors[0];
                    // Each side ends up using the survivor (switching to its standby
                    // once the other side's close arrives).
                    for (in_use, standby, _) in [on_lo, on_hi] {
                        let used = if closed.contains(&in_use) {
                            standby
                        } else {
                            Some(in_use)
                        };
                        assert_eq!(used, Some(survivor));
                    }
                    if ix != iy {
                        assert_eq!(
                            survivor.1, lo,
                            "the connection dialed by the smaller id wins"
                        );
                    }
                }
            }
        }
    }

    fn file_offer_frame(entries: usize, depth: usize) -> Vec<u8> {
        use hyphen_proto::v1::{FileEntry, FileList};
        let entry = FileEntry {
            path: vec!["a".to_string(); depth],
            dir: false,
            size: 1,
            blake3: vec![0; 32],
        };
        Envelope {
            body: Some(Body::Offer(Offer {
                id: vec![1; 16],
                files: Some(FileList {
                    entries: vec![entry; entries],
                }),
                ..Default::default()
            })),
        }
        .encode_to_vec()
    }

    #[test]
    fn offers_over_the_file_caps_are_refused_before_decoding() {
        assert!(frame_within_caps(&file_offer_frame(MAX_ENTRIES, 1)));
        assert!(!frame_within_caps(&file_offer_frame(MAX_ENTRIES + 1, 1)));
        assert!(frame_within_caps(&file_offer_frame(1, MAX_DEPTH)));
        assert!(!frame_within_caps(&file_offer_frame(1, MAX_DEPTH + 1)));
        // Two `files` occurrences merge: their entries add up.
        let mut twice = file_offer_frame(MAX_ENTRIES / 2 + 1, 1);
        let half = file_offer_frame(MAX_ENTRIES / 2 + 1, 1);
        // Append the second offer's body as another Envelope.offer field.
        twice.extend_from_slice(&half);
        assert!(!frame_within_caps(&twice));
        // Other frames pass.
        assert!(frame_within_caps(&hello_of(10).encode_to_vec()));
        assert!(frame_within_caps(&[]));
    }

    /// Key then length-delimited `body`.
    fn ld(field: u64, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        prost::encoding::encode_varint(field << 3 | 2, &mut out);
        prost::encoding::encode_varint(body.len() as u64, &mut out);
        out.extend_from_slice(body);
        out
    }

    /// An empty group (field 9): start, end.
    const GROUP: [u8; 2] = [9 << 3 | 3, 9 << 3 | 4];

    /// Envelope { offer { <offer_prefix> files { <entries> } } }, by hand.
    fn hand_offer(offer_prefix: &[u8], entries: usize, entry_prefix: &[u8]) -> Vec<u8> {
        let mut entry = entry_prefix.to_vec();
        entry.extend(ld(1, b"a"));
        let list: Vec<u8> = (0..entries).flat_map(|_| ld(1, &entry)).collect();
        let mut offer = offer_prefix.to_vec();
        offer.extend(ld(1, &[1; 16]));
        offer.extend(ld(7, &list));
        ld(3, &offer)
    }

    #[test]
    fn the_pre_scan_fails_closed() {
        // Sanity: the hand-built frames decode, and pass within the caps.
        assert!(Envelope::decode(hand_offer(&[], 2, &[]).as_slice()).is_ok());
        assert!(frame_within_caps(&hand_offer(&[], 2, &[])));
        assert!(!frame_within_caps(&hand_offer(&[], MAX_ENTRIES + 1, &[])));

        // A leading empty group, which the decoder would skip, at each level.
        let mut env_group = GROUP.to_vec();
        env_group.extend(hand_offer(&[], 2, &[]));
        assert!(!frame_within_caps(&env_group), "envelope group");
        assert!(
            !frame_within_caps(&hand_offer(&GROUP, 2, &[])),
            "offer group"
        );
        assert!(
            !frame_within_caps(&hand_offer(&[], 2, &GROUP)),
            "entry group"
        );

        // Unknown fields before `files` are skipped, and the count still holds.
        let mut unknown = ld(99, b"zz");
        // A varint, a fixed32, a fixed64 and a packed repeated varint field.
        unknown.extend([12 << 3, 0x96, 0x01]);
        unknown.extend([13 << 3 | 5, 1, 2, 3, 4]);
        unknown.extend([14 << 3 | 1, 1, 2, 3, 4, 5, 6, 7, 8]);
        unknown.extend(ld(15, &[0x01, 0x96, 0x01, 0xff, 0x7f]));
        // A two-byte key (field 99).
        unknown.extend([0x98, 0x06, 0x01]);
        assert!(frame_within_caps(&hand_offer(&unknown, 2, &[])));
        assert!(!frame_within_caps(&hand_offer(
            &unknown,
            MAX_ENTRIES + 1,
            &[]
        )));
        assert!(!frame_within_caps(&hand_offer(
            &[],
            1,
            &ld(1, b"a").repeat(MAX_DEPTH)
        )));

        // Varints and lengths.
        let good = hand_offer(&[], 2, &[]);
        for (name, bad) in [
            ("truncated", good[..good.len() - 1].to_vec()),
            ("cut varint", vec![0x1a, 0x80]),
            ("overlong varint", [vec![0x80; 10], vec![0x00]].concat()),
            ("10th byte over 1", [vec![0xff; 9], vec![0x02]].concat()),
            ("field 0", vec![0x00, 0x00]),
            ("wire type 6", vec![1 << 3 | 6]),
            ("wire type 7", vec![1 << 3 | 7]),
            ("length past the end", vec![0x1a, 0x05, 0x00]),
            ("offer as a varint", vec![3 << 3, 0x01]),
            ("files as a varint", ld(3, &[7 << 3, 0x01])),
            ("entry as a varint", ld(3, &ld(7, &[1 << 3, 0x01]))),
            ("path as a varint", ld(3, &ld(7, &ld(1, &[1 << 3, 0x01])))),
        ] {
            assert!(!frame_within_caps(&bad), "{name}");
        }
        // The largest 10-byte varint is fine (as a key it names a field past the
        // limit, so it is used as a value here).
        let max = [vec![1 << 3], vec![0xff; 9], vec![0x01]].concat();
        assert!(frame_within_caps(&max));
    }

    #[tokio::test]
    async fn an_oversized_offer_is_skipped_and_the_stream_stays_in_step() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let big = file_offer_frame(MAX_ENTRIES + 1, 1);
        let mut framed = (big.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&big);
        tokio::io::AsyncWriteExt::write_all(&mut a, &framed)
            .await
            .unwrap();
        write_frame(&mut a, &hello_of(3)).await.unwrap();
        let admitted = AtomicBool::new(true);
        assert!(matches!(
            read_frame_admitted(&mut b, false, &admitted, None).await,
            Ok(None)
        ));
        assert_eq!(
            read_frame_admitted(&mut b, false, &admitted, None)
                .await
                .unwrap()
                .map(|(e, _)| e),
            Some(hello_of(3))
        );
    }

    #[test]
    fn received_files_are_traced_to_their_offer_folder() {
        let root = Path::new(r"C:\Users\u\AppData\Local\HyphenData\recus");
        let hex = "0123456789abcdef0123456789abcdef";
        let old = received_folder_of(root, &root.join(hex).join("Photos").join("a.txt"));
        assert_eq!(old.as_deref(), Some(hex));
        // With the local part `OfferDir::create` adds: the folder itself, by name.
        let name = format!("{hex}-0badf00d");
        let local = root.join(&name).join("a.txt");
        assert_eq!(received_folder_of(root, &local), Some(name));
        // Case-insensitive above the offer folder, as Windows compares.
        let upper = Path::new(r"c:\USERS\u\appdata\local\hyphendata\RECUS")
            .join(hex)
            .join("x");
        assert!(received_folder_of(root, &upper).is_some());
        for other in [
            root.join("not-an-offer").join("x"),
            root.join(hex.to_uppercase()).join("x"),
            root.join(format!("{hex}-0BADF00D")).join("x"),
            root.join(format!("{hex}-0badf00")).join("x"),
            root.join(format!("{hex}x0badf00d")).join("x"),
            PathBuf::from(r"C:\Users\u\Documents\a.txt"),
            root.to_path_buf(),
        ] {
            assert_eq!(received_folder_of(root, &other), None, "{other:?}");
        }
    }

    /// `decide_fetch` with no retired offer.
    fn decide_current(
        member: bool,
        served: Option<&Served>,
        request: &FetchRequest,
        load: ServeLoad,
    ) -> Result<(ServeJob, ServeLimit, OfferId), FetchStatus> {
        decide_fetch(member, served, &[], |_| false, request, load)
    }

    /// A retired large offer is served only file by file, to a member pulling
    /// it, never past the member check, and within the large quota; the
    /// current offer is looked up first.
    #[test]
    fn a_retired_offer_is_served_only_to_its_pulling_member() {
        use hyphen_proto::v1::fetch_request::Item;
        let (tmp_old, tmp_new) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (old, new) = (OfferId([7; 16]), OfferId([8; 16]));
        let retired = [Arc::new(one_file_offer(tmp_old.path(), old, true))];
        let current = one_file_offer(tmp_new.path(), new, false);
        let ask = |member: bool, live: bool, item, load| {
            let request = FetchRequest {
                offer_id: old.0.to_vec(),
                item: Some(item),
            };
            let pull_live = |offer: OfferId| live && offer == old;
            decide_fetch(member, Some(&current), &retired, pull_live, &request, load)
                .map(|(job, limit, offer)| (matches!(job, ServeJob::File(_, 0)), limit, offer))
        };
        let none = ServeLoad::default();
        let file = || Item::FileIndex(0);
        let idle = ServeLimit::Idle(LARGE_IDLE_TIMEOUT);
        assert_eq!(ask(true, true, file(), none), Ok((true, idle, old)));
        // Not a member (switched off, revoked, sharing stopped...): Gone, pull or not.
        assert_eq!(ask(false, true, file(), none), Err(FetchStatus::Gone));
        // No live pull of this member: Gone.
        assert_eq!(ask(true, false, file(), none), Err(FetchStatus::Gone));
        // Anything but a file: Gone.
        assert_eq!(
            ask(true, true, Item::AllFiles(true), none),
            Err(FetchStatus::Gone)
        );
        assert_eq!(
            ask(true, true, Item::Image(true), none),
            Err(FetchStatus::Gone)
        );
        // Out of range: BadRequest; past the large quota: Busy.
        assert_eq!(
            ask(true, true, Item::FileIndex(1), none),
            Err(FetchStatus::BadRequest)
        );
        let full = ServeLoad {
            large: MAX_LARGE_SERVES,
            ..none
        };
        assert_eq!(ask(true, true, file(), full), Err(FetchStatus::Busy));
        // Item D: a retired offer that is not large is served the same way (file
        // by file, to its puller), under the version 1 limit and quota.
        let small = [Arc::new(Served {
            large: false,
            ..(*retired[0]).clone()
        })];
        let ask_small = |live: bool, item, load| {
            let request = FetchRequest {
                offer_id: old.0.to_vec(),
                item: Some(item),
            };
            decide_fetch(true, None, &small, |_| live, &request, load)
                .map(|(job, limit, offer)| (matches!(job, ServeJob::File(_, 0)), limit, offer))
        };
        let total = ServeLimit::Total(IMMEDIATE_DEADLINE);
        assert_eq!(ask_small(true, file(), none), Ok((true, total, old)));
        assert_eq!(ask_small(false, file(), none), Err(FetchStatus::Gone));
        assert_eq!(
            ask_small(true, Item::AllFiles(true), none),
            Err(FetchStatus::Gone)
        );
        let v1_full = ServeLoad {
            total: MAX_SERVES,
            ..none
        };
        assert_eq!(ask_small(true, file(), v1_full), Err(FetchStatus::Busy));
        assert!(ask_small(true, file(), full).is_ok(), "large quota used");
        // The current offer is served to anyone (who is a member), pull or not.
        let request = FetchRequest {
            offer_id: new.0.to_vec(),
            item: Some(file()),
        };
        assert!(decide_fetch(true, Some(&current), &retired, |_| false, &request, none).is_ok());
    }

    #[test]
    fn fetches_are_decided_from_our_own_offer_only() {
        use hyphen_proto::v1::fetch_request::Item;
        /// `decide_fetch` with `total` / `of_peer` v1 serves running, its job only.
        fn decide(
            member: bool,
            served: Option<&Served>,
            request: &FetchRequest,
            total: usize,
            of_peer: usize,
        ) -> Result<ServeJob, FetchStatus> {
            let load = ServeLoad {
                total,
                of_peer,
                ..ServeLoad::default()
            };
            decide_current(member, served, request, load).map(|(job, _, _)| job)
        }
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a"), b"aaa").unwrap();
        let files = Arc::new(
            crate::transfer::source::scan(&[tmp.path().join("a")], ScanLimits::V1).unwrap(),
        );
        let offer = OfferId([7; 16]);
        let served = Served {
            offer,
            large: false,
            files: Some(files),
            png: None,
            image: None,
        };
        let req = |id: OfferId, item| FetchRequest {
            offer_id: id.0.to_vec(),
            item: Some(item),
        };
        let all = req(offer, Item::AllFiles(true));
        let status = |r: Result<ServeJob, FetchStatus>| r.err();
        assert!(matches!(
            decide(true, Some(&served), &all, 0, 0),
            Ok(ServeJob::AllFiles(_))
        ));
        assert!(matches!(
            decide(true, Some(&served), &req(offer, Item::FileIndex(0)), 0, 0),
            Ok(ServeJob::File(_, 0))
        ));
        // Not an authenticated member on its live connection, nothing served, another
        // offer, an item we did not capture: Gone.
        assert_eq!(
            status(decide(false, Some(&served), &all, 0, 0)),
            Some(FetchStatus::Gone)
        );
        assert_eq!(
            status(decide(true, None, &all, 0, 0)),
            Some(FetchStatus::Gone)
        );
        assert_eq!(
            status(decide(
                true,
                Some(&served),
                &req(OfferId([8; 16]), Item::AllFiles(true)),
                0,
                0
            )),
            Some(FetchStatus::Gone)
        );
        assert_eq!(
            status(decide(
                true,
                Some(&served),
                &req(offer, Item::Image(true)),
                0,
                0
            )),
            Some(FetchStatus::Gone)
        );
        // A file index out of range, a malformed request: BadRequest.
        assert_eq!(
            status(decide(
                true,
                Some(&served),
                &req(offer, Item::FileIndex(1)),
                0,
                0
            )),
            Some(FetchStatus::BadRequest)
        );
        let malformed = FetchRequest {
            offer_id: vec![7; 3],
            item: Some(Item::AllFiles(true)),
        };
        assert_eq!(
            status(decide(true, Some(&served), &malformed, 0, 0)),
            Some(FetchStatus::BadRequest)
        );
        // The caps: Busy.
        assert_eq!(
            status(decide(true, Some(&served), &all, MAX_SERVES, 0)),
            Some(FetchStatus::Busy)
        );
        assert_eq!(
            status(decide(true, Some(&served), &all, 1, MAX_SERVES_PER_PEER)),
            Some(FetchStatus::Busy)
        );
        assert!(decide(
            true,
            Some(&served),
            &all,
            MAX_SERVES - 1,
            MAX_SERVES_PER_PEER - 1
        )
        .is_ok());
        // An image we serve.
        let image = Served {
            offer,
            large: false,
            files: None,
            png: Some(bytes::Bytes::from_static(b"png")),
            image: None,
        };
        assert!(matches!(
            decide(true, Some(&image), &req(offer, Item::Image(true)), 0, 0),
            Ok(ServeJob::Image(_))
        ));
        assert_eq!(
            status(decide(true, Some(&image), &all, 0, 0)),
            Some(FetchStatus::Gone)
        );
    }

    /// A served offer of one file `a` ("aaa"), large (listed without its hash)
    /// or not.
    fn one_file_offer(tmp: &Path, offer: OfferId, large: bool) -> Served {
        std::fs::write(tmp.join("a"), b"aaa").unwrap();
        let limits = if large {
            ScanLimits {
                hash_up_to: 0,
                large_allowed: true,
            }
        } else {
            ScanLimits::V1
        };
        let files = Arc::new(crate::transfer::source::scan(&[tmp.join("a")], limits).unwrap());
        assert_eq!(files.manifest.is_large(), large);
        Served {
            offer,
            large,
            files: Some(files),
            png: None,
            image: None,
        }
    }

    /// Large file serves (idle-bounded) count against their own caps only, and
    /// v1 serves (total deadline) against theirs: neither kind starves the other.
    #[test]
    fn large_serves_have_their_own_quota() {
        use hyphen_proto::v1::fetch_request::Item;
        let (tmp_large, tmp_v1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let offer = OfferId([7; 16]);
        let large = one_file_offer(tmp_large.path(), offer, true);
        let v1 = one_file_offer(tmp_v1.path(), offer, false);
        let file = FetchRequest {
            offer_id: offer.0.to_vec(),
            item: Some(Item::FileIndex(0)),
        };
        let limit = |served: &Served, load: ServeLoad| {
            decide_current(true, Some(served), &file, load).map(|(_, limit, _)| limit)
        };
        let idle = Ok(ServeLimit::Idle(LARGE_IDLE_TIMEOUT));
        let total = Ok(ServeLimit::Total(IMMEDIATE_DEADLINE));
        let none = ServeLoad::default();
        assert_eq!(limit(&large, none), idle);
        assert_eq!(limit(&v1, none), total);
        // Every large slot taken (two of them by this peer): a v1 serve is
        // still granted.
        let large_full = ServeLoad {
            large: MAX_LARGE_SERVES,
            large_of_peer: MAX_LARGE_SERVES_PER_PEER,
            ..none
        };
        assert_eq!(limit(&v1, large_full), total);
        assert_eq!(limit(&large, large_full), Err(FetchStatus::Busy));
        // Every v1 slot taken (two of them by this peer): a large serve is still
        // granted.
        let v1_full = ServeLoad {
            total: MAX_SERVES,
            of_peer: MAX_SERVES_PER_PEER,
            ..none
        };
        assert_eq!(limit(&large, v1_full), idle);
        assert_eq!(limit(&v1, v1_full), Err(FetchStatus::Busy));
        // The third large serve of one peer: Busy; another peer's is granted.
        let two_of_peer = ServeLoad {
            large: MAX_LARGE_SERVES_PER_PEER,
            large_of_peer: MAX_LARGE_SERVES_PER_PEER,
            ..none
        };
        assert_eq!(limit(&large, two_of_peer), Err(FetchStatus::Busy));
        let two_of_other = ServeLoad {
            large: MAX_LARGE_SERVES - 1,
            large_of_peer: MAX_LARGE_SERVES_PER_PEER - 1,
            ..none
        };
        assert_eq!(limit(&large, two_of_other), idle);
    }

    /// A manifest hashed under an older, higher cap and served as a large offer:
    /// its files are idle-bounded within the large quota, while a receiver whose
    /// cap allows the version 1 way still pulls it whole, under the total
    /// deadline and within the v1 quota.
    #[test]
    fn the_limit_follows_the_served_offer_not_its_hashes() {
        use hyphen_proto::v1::fetch_request::Item;
        let tmp = tempfile::tempdir().unwrap();
        let offer = OfferId([7; 16]);
        let served = Served {
            large: true,
            ..one_file_offer(tmp.path(), offer, false)
        };
        let ask = |item, load| {
            let request = FetchRequest {
                offer_id: offer.0.to_vec(),
                item: Some(item),
            };
            decide_current(true, Some(&served), &request, load).map(|(_, limit, _)| limit)
        };
        let none = ServeLoad::default();
        let idle = Ok(ServeLimit::Idle(LARGE_IDLE_TIMEOUT));
        let total = Ok(ServeLimit::Total(IMMEDIATE_DEADLINE));
        assert_eq!(ask(Item::FileIndex(0), none), idle);
        assert_eq!(ask(Item::AllFiles(true), none), total);
        let v1_full = ServeLoad {
            total: MAX_SERVES,
            ..none
        };
        assert_eq!(ask(Item::FileIndex(0), v1_full), idle);
        assert_eq!(ask(Item::AllFiles(true), v1_full), Err(FetchStatus::Busy));
    }

    /// The one-stream download of a whole offer is only for hashed manifests:
    /// asked of one without hashes, it is a bad request (and would be an unbounded
    /// serve).
    #[test]
    fn all_files_of_an_unhashed_manifest_is_refused() {
        use hyphen_proto::v1::fetch_request::Item;
        let (tmp_large, tmp_v1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let offer = OfferId([7; 16]);
        let all = FetchRequest {
            offer_id: offer.0.to_vec(),
            item: Some(Item::AllFiles(true)),
        };
        let large = one_file_offer(tmp_large.path(), offer, true);
        assert_eq!(
            decide_current(true, Some(&large), &all, ServeLoad::default()).err(),
            Some(FetchStatus::BadRequest)
        );
        let v1 = one_file_offer(tmp_v1.path(), offer, false);
        assert!(matches!(
            decide_current(true, Some(&v1), &all, ServeLoad::default()),
            Ok((
                ServeJob::AllFiles(_),
                ServeLimit::Total(IMMEDIATE_DEADLINE),
                _
            ))
        ));
    }

    #[test]
    fn immediate_writes_wait_for_local_copies_but_not_forever() {
        let max = IMMEDIATE_DEADLINE;
        assert_eq!(hold_immediate(false, Duration::ZERO, max), Hold::Go);
        assert_eq!(hold_immediate(false, max * 2, max), Hold::Go);
        assert_eq!(hold_immediate(true, Duration::ZERO, max), Hold::Wait);
        assert_eq!(
            hold_immediate(true, max - Duration::from_millis(1), max),
            Hold::Wait
        );
        assert_eq!(hold_immediate(true, max, max), Hold::GiveUp);
    }

    /// A drained offer whose files download has one paste waiting on `rx`.
    fn drained(
        id: u8,
    ) -> (
        RemoteOffer,
        std::sync::mpsc::Receiver<Result<Rendered, FetchFailure>>,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        let abort = tokio::spawn(std::future::pending::<()>()).abort_handle();
        let offer = RemoteOffer {
            offer: OfferId([id; 16]),
            from: DeviceId([1; 32]),
            parts: RemoteParts {
                files: None,
                image: None,
                large: false,
            },
            immediate: false,
            content: None,
            files: Slot::Running {
                waiters: vec![tx],
                abort,
                token: u64::from(id),
            },
            image: Slot::Idle,
            held_since: None,
            placement: u64::from(id),
            folders: folder_names_of(vec![format!("folder-{id}")]),
        };
        (offer, rx)
    }

    #[tokio::test]
    async fn draining_is_capped_and_the_oldest_paste_fails() {
        let mut draining = Vec::new();
        let mut waits = Vec::new();
        for id in 1..=MAX_DRAINING as u8 {
            let (offer, rx) = drained(id);
            assert!(push_draining(&mut draining, offer).is_none());
            waits.push(rx);
        }
        let (newest, _rx) = drained(9);
        let evicted = push_draining(&mut draining, newest).expect("over the cap");
        assert_eq!(evicted.offer, OfferId([1; 16]), "the oldest goes");
        assert_eq!(draining.len(), MAX_DRAINING);
        drop(evicted);
        assert_eq!(waits[0].try_recv().unwrap(), Err(FetchFailure::SourceGone));
        // The others still wait.
        assert!(waits[1].try_recv().is_err());
    }

    #[tokio::test]
    async fn purges_keep_the_drained_offers() {
        let (a, _rx_a) = drained(1);
        let (c, _rx_c) = drained(3);
        let draining = vec![a, c];
        let names = |keep: Vec<FolderNames>| -> Vec<String> {
            let mut all: Vec<String> = keep.iter().flat_map(|k| lock(k).clone()).collect();
            all.sort();
            all
        };
        let b = folder_names_of(vec!["folder-2".into()]);
        assert_eq!(
            names(purge_keep(&[Arc::clone(&b)], &draining)),
            ["folder-1", "folder-2", "folder-3"]
        );
        // A local copy keeps nothing of its own, the drained offers still.
        assert_eq!(names(purge_keep(&[], &draining)), ["folder-1", "folder-3"]);
        assert_eq!(names(purge_keep(&[Arc::clone(&b)], &[])), ["folder-2"]);
        // A placement also keeps what is still on the clipboard (C5); one list
        // given twice counts once.
        let d = folder_names_of(vec!["folder-4".into()]);
        let kept = purge_keep(&[Arc::clone(&d), Arc::clone(&b), b], &[]);
        assert_eq!(kept.len(), 2);
        assert_eq!(names(kept), ["folder-2", "folder-4"]);
    }

    #[test]
    fn sweep_age_keeps_folders_under_purge_age() {
        assert_eq!(SWEEP_AGE + PURGE_INTERVAL, PURGE_AGE);
        assert_eq!(MAX_SERVES, 4);
        assert_eq!(MAX_SERVES_PER_PEER, 2);
        assert!(DOWNLOAD_DEADLINE < RENDER_TIMEOUT);
    }

    #[test]
    fn backoff_bounds() {
        assert_eq!(BACKOFF_MIN, Duration::from_secs(1));
        assert_eq!(BACKOFF_MAX, Duration::from_secs(60));
        let mut b = BACKOFF_MIN;
        for _ in 0..10 {
            b = (b * 2).min(BACKOFF_MAX);
        }
        assert_eq!(b, BACKOFF_MAX);
    }
}
