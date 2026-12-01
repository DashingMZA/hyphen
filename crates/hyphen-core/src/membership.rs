//! Signed, replicated log of group membership, and the causal rules that say who
//! is a member.
//!
//! The log is a set of signed entries (`Genesis`, `Add`, `Revoke`, `Checkpoint`)
//! forming a DAG: every entry names the entries its signer saw. Every
//! peer-supplied entry is checked (lengths, payload decoding, parents, signature)
//! and then **validated on its own past** before it is stored; the derived state
//! is a function of the stored set, so it never depends on merge order.
//!
//! ## Format (Hyphen 0.2.0, file `group.pb`)
//!
//! - An entry is a `SignedEntry { payload, signer, signature }` whose signature is
//!   Ed25519 over `b"hyphen-entry/2" || payload`. Hyphen 0.1.x signed over
//!   `b"hyphen-entry/1" || payload`: the two contexts differ, so no 0.1.x entry
//!   verifies here and no entry of ours verifies in 0.1.x, even when the same device
//!   key signed both. This is the security boundary of the break with 0.1.x: an old
//!   peer can never inject an entry, whatever else it does.
//! - Its id is `blake3(b"hyphen-entry-id/2" || signer (32 bytes) || payload)`
//!   ([`entry_id`]): the signature is not hashed, so an id names one signed content,
//!   and the domain differs from every other hash of the payload.
//! - `Entry.parents` names the ids of the heads its signer saw ([`Membership::heads`]):
//!   none for the Genesis, 1 to [`MAX_PARENTS`] distinct 32-byte ids otherwise; any
//!   other entry is dropped by `check`. The payload bound
//!   ([`MAX_ENTRY_PAYLOAD_BYTES`]) is unchanged: an entry carries its own content
//!   first (a name, say), then as many parents as fit. When the heads do not all
//!   fit, a chain of `Checkpoint`s is signed first (each names up to
//!   [`MAX_PARENTS`] ids, the previous link first) and the entry names only the
//!   last link: never a silent subset of the heads. A local operation signs the
//!   chain and its entry together and merges them in one `merge` call.
//! - A `Checkpoint` names its parents and changes nothing else. `Revoke` has no
//!   `keeps` any more (field 2 is reserved): soundness replaces it.
//! - `created_ms` is informational: no rule reads it (backdating changes nothing).
//! - `group.pb` holds a `StoredGroup` (the entries, this machine's `strict` flag
//!   and approvals: a local record, never sent) inside an envelope checked before
//!   decoding (local trust rule 10).
//! - The 0.1.x log file (`membership.pb`) is never read: at start the node renames
//!   it to `membership-0.1.pb.old` ([`Membership::set_aside_old_file`]), so the app
//!   can tell "old group" from "corrupt file" and tell the user to create a new
//!   group; it is deleted once a new group exists.
//!
//! ## The membership function `active(P)`
//!
//! `W` is the stored set of the group: its Genesis `G` (the founder `F` is its
//! signer) and the entries that name it, directly or not. `past(e)` is the
//! transitive closure of `e`'s parents. For **any** set `P` of valid entries
//! (past-closed or not, so that a local view can evaluate a subset):
//!
//! - `revoked(P)` = the subjects of the Revokes in `P` (self-revocations included);
//! - an Add `a ∈ P` (signer `s`, subject `t`) is **sound in `P`** iff every Revoke
//!   in `P` whose subject is `s` has `a` in its past;
//! - `admitted(P)` = the devices reachable from `F` over the edges `s → t` of the
//!   sound Adds of `P` (`F` included: the least set containing `F` and closed
//!   under those edges, one graph search);
//! - `active(P)` = `admitted(P) \ revoked(P)`. Nothing ranks or truncates it.
//!
//! ## Rules
//!
//! 1. *Validity, on the past only.* `G` is valid. Any other entry `e` of the group
//!    is valid iff every parent is valid (stored, or valid earlier in the same
//!    batch), `|past(e)| ≤ MAX_ENTRIES`, and: for an Add or a Revoke, its signer is
//!    in `active(past(e))` (and, for an Add, `|active(past(e))| < MAX_MEMBERS`: a
//!    full group refuses admissions); for a Checkpoint, its signer *has been
//!    admitted* in its past (it is `F` or the subject of an Add of `past(e)`;
//!    being active is not required). A Checkpoint changes nothing but the past of
//!    its descendants, whose own validity is judged on their own signer, so this
//!    weaker rule grants no authority: it only lets every link of a chain be valid
//!    whatever the shape of the signer's admission path, and still refuses every
//!    never-admitted key. Validity depends only on `past(e)`, which `e`'s id fixes:
//!    once valid, valid forever, in any order and in any set.
//! 2. *Storage.* `merge` runs `check` on every received copy that is not
//!    byte-identical to a copy already stored or already checked in the batch (at
//!    most one signature check per received copy), then deduplicates **valid
//!    copies only** by id: an invalid copy (a corrupted signature, say) never hides
//!    a valid copy of the same id, in either order, in one batch or across batches.
//!    When two valid copies of one id differ (only the signature can), the one with
//!    the smallest signature bytes is kept, also replacing a stored one, so
//!    `entries()` does not depend on arrival order. Then exactly the valid entries
//!    of the batch are stored: an entry whose parent is neither stored nor valid in
//!    the batch, or that is invalid itself, is dropped with its descendants. Peers
//!    always send their whole log, which is past-closed, so honest entries arrive
//!    with their past (an entry received before its parent is dropped and comes
//!    back with the sender's next full log). Before saturation nothing stored is
//!    ever dropped.
//! 3. *State.* Without local trust (strict mode off): `active_members()` =
//!    `active(W)`, `revoked()` = `revoked(W)`; under strict mode, the same function
//!    on the counted set of the local view (below). A member's `MemberInfo` takes
//!    its name and `introduced_by` from the sound Add of the evaluated set reaching
//!    it with the smallest id among those whose signer is admitted (founder: the
//!    Genesis name, `None`); `introducer_revoked` = its introducer is revoked there.
//! 4. *Revoked only grows, until saturation.* `revoked(W)` is a union over the
//!    stored Revokes and `W` only grows while the log is not saturated, so until
//!    then nothing removes a device from it, and a device in it is never active.
//!    Saturation is the exception: the kept prefix (rule 6) may lack Revokes that
//!    were stored before, so `revoked()` can shrink at that moment, and a saturated
//!    log may show fewer revocations than an unsaturated replica. Nobody is active
//!    in a saturated log, so this revives no one; but a consumer must check
//!    `is_saturated()` before drawing any conclusion from a revocation appearing
//!    or disappearing.
//! 5. *Ids and order.* `entries()` is in id order; the topological order of a merge
//!    breaks ties by id (smallest first); on an empty log the group is the valid
//!    Genesis with the smallest id.
//! 6. *Saturation.* If the stored set plus the valid entries of a batch exceeds
//!    `MAX_ENTRIES`, the log keeps the first [`MAX_STORED_ENTRIES`] entries of the
//!    linear extension "parents first, smallest id first among the ready entries"
//!    and is **saturated**. A log is saturated iff it stores more than
//!    `MAX_ENTRIES` entries: a fact about the stored (or transmitted) entries
//!    alone, since a prefix is past-closed and every kept entry is valid by its own
//!    past, also after `save`/`load`. A saturated log has no active member,
//!    `merge` returns `MergeOutcome::default()` and stores nothing, and local
//!    operations return [`MembershipError::LogFull`]. Any log that merges a
//!    saturated log saturates (it then holds more than `MAX_ENTRIES` valid
//!    entries). The user creates a new group (the node says so).
//! 7. *Overfull.* [`Membership::is_overfull`] iff more than [`OVERFULL_MEMBERS`]
//!    members are active. Membership is unaffected (members can still revoke, so
//!    the group can recover); the node stops sharing and pairing meanwhile.
//! 8. *Local operations* (`add`, `revoke`, `retire`, `checkpoint`, `pin`): compute
//!    the heads (those of the clean set `C`, every stored head for a pin) and the
//!    chain, check every entry to be signed with rule 1 (on the past it will have)
//!    and that `|W| +` the entries to sign `≤ MAX_ENTRIES`, otherwise return the
//!    error without signing anything; then sign and `merge` once. The heads of a
//!    chain come in this order: first one head whose past (itself included)
//!    contains an Add of the signer (any head for the founder), then the others in
//!    id order. Every link is a Checkpoint whose past contains that Add, so it is
//!    valid; the final entry has the heads' whole past as its own, where the signer
//!    is active (checked there: the precondition of `add`, `revoke` and `retire`).
//!    Hence an active member can always sign a chain, whatever the number and
//!    spread of the proofs of its admission path; the only limit is `LogFull`.
//!    `retire` (identity rotation, node.rs) signs a self-revocation and has no
//!    `LastPeer` rule: a group of two may lose its retiring member. Once stored it
//!    is final (rule 4): no later or concurrent entry makes its subject active.
//!
//! ## Local trust: « Exiger un appairage direct »
//!
//! Each machine evaluates the stored set with its own [`LocalTrust`]: `me`, the
//! `strict` flag and the `approved` devices (every direct pairing, every member the
//! user turns sharing on for). It is stored with the log and never sent; nothing
//! here changes what is stored, sent or valid. With `W` the stored set:
//!
//! 1. *Accepted history* `AH` = ⋃ `{x} ∪ past(x)` over the stored entries `x`
//!    signed by `me`. Nothing else extends it, not even an Add whose subject is
//!    `me`.
//! 2. *Suspended* `S` (strict only) = the Adds and Revokes signed by neither `me`
//!    nor an approved device and not in `AH` (self-revocations included). A
//!    Checkpoint grants and removes nothing, so it is never a suspension root (user
//!    decision of 2026-11-30): an introduced machine's join pin holds nothing back.
//!    Only Adds and Revokes can be in `S`; a foreign Checkpoint does not extend `AH`.
//! 3. *Clean set* `C` = the entries `e` with `({e} ∪ past(e)) ∩ S = ∅`: past-closed;
//!    `C = W` without strict mode. What is built on a suspended entry waits, a
//!    Checkpoint included (one over a suspended self-revocation too, although that
//!    retirement already counts through `SR(W)`). Compared with suspending foreign
//!    Checkpoints, `S` only lost Checkpoints, so `C` and `J` can only be larger: the
//!    only extra effect is that Adds and Revokes of approved signers (or of `me`)
//!    built on a foreign Checkpoint over clean entries count at once. A foreign
//!    Checkpoint itself changes no view (it admits and revokes nothing); a
//!    Checkpoint of a never-admitted key is invalid and never stored.
//! 4. *Local view* = `active(C ∪ SR(W))`, `SR(W)` being every stored
//!    self-revocation, in `C` or not: a self-revocation applies in full on every
//!    machine (it revokes its subject and judges its subject's Adds, exactly as in
//!    the global view; the machines its signer added outside its past are removed,
//!    possibly this one, which is intended). The Revokes that count are
//!    `J = Revokes(C) ∪ SR(W)`; Adds come from `C` only; every other suspended
//!    entry has no effect. `active_members`, `is_active`, `revoked` and
//!    `MemberInfo` come from this view; the global view `active(W)` is computed
//!    too (rule 12). A saturated log has no active member whatever the trust.
//! 5. *Heads.* [`Membership::heads`] = the maximal entries of `C`. Every automatic
//!    entry (`add`, `revoke`, `retire`, `checkpoint`, chains) names them, so its
//!    past is inside `C`: `AH` only grows by entries of `C`, and `S` and `C` are
//!    unchanged except for the new entry itself. A suspended retirement is never
//!    named (it counts through `SR(W)`; naming it would accept its suspended
//!    ancestors).
//! 6. *Pins.* [`Membership::pin`] signs a Checkpoint (chain if needed) naming every
//!    stored head: its past is `W`, which is thereby accepted. An ordinary
//!    Checkpoint; called after a join and every time strict mode is turned on.
//! 7. *Pending.* [`Membership::pending`] = the entries of `W \ C` that are Adds of
//!    a subject not active locally, or Revokes of another device than their signer;
//!    `waits_for` = the signers of `S ∩ ({e} ∪ past(e))`.
//!    [`Membership::paused`] = the machines active locally but not in `active(W)`,
//!    other than `me`: the subjects of pending Revokes and the machines those
//!    Revokes un-admit without naming them. A pure function of the log and the
//!    trust, so it survives restarts. Every such difference comes from pending
//!    Revokes (an Add outside `C` only adds globally; a Revoke outside `C` that is
//!    not a self-revocation is pending), so it ends when their signers are
//!    approved (the counted Revokes are then all of `W`'s, and the local Adds a
//!    subset of `W`'s) or strict mode is turned off (`C = W`). Fail-closed.
//! 8. A clone carries its trust (presentations are judged with it).
//! 9. *The counted sets never shrink* (outside saturation): an arriving entry
//!    changes neither the past nor the status of an older entry (`approved` and
//!    `AH` only grow); `approve` only shrinks `S`; `set_strict(false)` makes `C = W`;
//!    `set_strict(true)` from off always pins first (so `S = ∅` right after); no
//!    operation removes an approval; the trust is restored from `group.pb`, never
//!    recomputed. So `C`, `W`, `SR(W)` and `J` only grow: local `revoked()` only
//!    grows and no revocation is ever un-applied; an admission judged by a larger
//!    `J` can only lose soundness.
//! 10. *No partial recovery.* `load` accepts `group.pb` only if the envelope
//!     (`b"HYPHEN-GROUP\0"`, version 1 (u32 LE), payload length (u64 LE) equal to the
//!     bytes after the header, BLAKE3-256 of the payload), the `StoredGroup`
//!     decoding, every entry (all of them check and re-validate, none dropped, at
//!     most [`MAX_STORED_ENTRIES`]) and every approval (32 bytes, at most
//!     [`MAX_APPROVED`]) pass; anything else is corruption: the file is set aside
//!     whole (`group.pb.corrupt-<unix ms>`) and [`LoadOutcome::Corrupt`] returned.
//!     `save` writes a flushed temporary file renamed over `group.pb` in one step.
//! 11. *Liveness.* `approve` accepts any device, revoked or not (a revoked key
//!     stays revoked; the changes it signed while a member count); turning strict
//!     mode off then on accepts everything (pin).
//! 12. *Signing requires being a member in both views.* `add`, `revoke` and
//!     `retire` return [`MembershipError::RemovedElsewhere`] (nothing signed) unless
//!     `me` is active locally and in `active(W)`. Then no stored Revoke has `me` as
//!     subject, and an entry signed on the heads of `C` is globally valid (`me` is
//!     active in `active(C)`, since the local view is `active(C ∪ SR(W)) ⊆
//!     active(C)`) and, for an Add, globally sound: it means on every machine what
//!     the UI says. `pin` (a Checkpoint) stays allowed.
//! 13. *This PC removed by its introducer's retirement.* A stored retirement
//!     without `me`'s admission in its past un-admits `me` here as everywhere (not
//!     revoked: being paired again from another member brings it back).
//!
//! Accepted risk: any machine ever added, revoked since or not, can sign any
//! number of concurrent Checkpoints. They grant nothing, but those over a clean
//! past become heads of `C`, so the next automatic entry may need a chain of
//! checkpoints to name them. Without strict mode this is already so; the entry
//! cap ([`MAX_ENTRIES`]) bounds it.
//!
//! ## Properties
//!
//! - (i) **Order independence.** Validity is a property of an entry and its past
//!   alone (rule 1). For deliveries of past-closed sets (every frame an honest peer
//!   sends), the stored set after any sequence and split of deliveries is exactly
//!   the valid entries of their union while that union has at most `MAX_ENTRIES`
//!   valid entries: each valid entry's past is inside the frame that carried it, so
//!   it is stored whatever was delivered before, and nothing stored is dropped. The
//!   derived state is a function of the stored set. Past saturation, every replica
//!   that saturated is in the same observable state (no active member, nothing
//!   merged) whatever prefix it kept; which prefix does not converge, and nothing
//!   depends on it.
//! - (ii) **Never back, never added by a revoked or a never-admitted key.** A device
//!   in `revoked(W)` stays there while the log is not saturated (rule 4) and is
//!   never active; a saturated log has no active member at all. A device is active
//!   only if reached from `F` by a chain of sound Adds of valid entries. A key never
//!   named by a valid Add is never reached; its own entries are invalid (it is
//!   active, or admitted, in no past) and never stored. An Add by `s` is sound only
//!   if it is in the past of **every** Revoke of `s`; once a Revoke `r` of `s` is
//!   stored, no entry made afterwards can be in `past(r)` (that needs a BLAKE3
//!   preimage), so nothing `s` signs after `r`, with whatever backdated parents,
//!   ever admits, and unsound stays unsound as `W` grows (soundness only loses
//!   from more Revokes). A helper key admitted by such an unsound Add is not
//!   reachable; its Adds are not edges from an admitted signer; its Revokes, valid
//!   in its old past, count (below).
//! - (iii) **What a hostile member or a revoked key can still do.** An active
//!   hostile member (or anyone with its stolen key) can add machines until the
//!   group holds 10 (more only through simultaneous branches; above 16 the group
//!   stops sharing), remove any machine including the founder, and fill the log
//!   until it saturates (about a thousand signatures): the group then stops. A
//!   revoked machine (or its stolen key) can still remove machines and fill the log
//!   by naming a past from before its removal (also through helper keys it "adds"
//!   from that past, and with Checkpoints on any past, which change nothing), but
//!   it can never add a member, come back, or undo a removal. Its entries reach a
//!   machine that already knows its removal only through a member that relays them
//!   (an accomplice, or a machine that has not heard of the removal yet), since
//!   that machine refuses its presentation. Recovery in every case: leave the
//!   group on every machine and create a new one.
//! - (iv) **Bounds.** The log holds at most [`MAX_STORED_ENTRIES`] entries and the
//!   wire pre-scan refuses a frame of more, so one merge orders at most
//!   `2 × MAX_STORED_ENTRIES` entries (stored + one frame) and validates at most
//!   one frame's worth, with the cost below.
//! - (v) **No loop.** `merge` is one topological pass with one evaluation per new
//!   entry, plus one evaluation of the result; no stored entry is dropped before
//!   saturation, so a signed chain is never dropped again to re-create the heads it
//!   merged; saturation is terminal.
//!
//! ## Algorithm and bound
//!
//! A merge sorts the union `U` (stored entries, then the valid new copies) by id,
//! and orders it with Kahn's algorithm over parents (a min-heap of ids: smallest
//! ready id first) from `G`; an entry whose parents never all become valid
//! (missing, invalid, or an id cycle, impossible without a hash collision) is never
//! ready, hence dropped. Each entry taken gets the next *position* and its past as
//! a bitset over the positions before it (the OR of each parent's past and
//! position). Stored entries are not re-validated (their validity is fixed); each
//! new entry is validated by computing `active(past(e))` directly from the
//! definition on that bitset: (1) the Revokes and Adds whose bit is set; (2) for
//! every revoked signer of an Add, `I_s` = the AND of the past bitsets of the
//! Revokes of `s` (an Add of `s` is sound iff its bit is set in `I_s`; a signer
//! without Revokes has all its Adds sound); (3) one graph search from `F` over the
//! sound Adds; (4) `active = admitted \ revoked`. This is the definition restated
//! (soundness ⇔ membership in the intersection of the revocations' pasts), and no
//! view is ever united with another. The order of the valid entries is exactly the
//! saturation order of rule 6, so the pass stops as soon as
//! [`MAX_STORED_ENTRIES`] entries are valid: the bitsets have that many bits
//! (16 words) and at most that many entries hold one. Cost per new entry: one scan
//! of its bitset (≤ 1 001 bits), at most 16 word ANDs per Revoke in its past, one
//! bit test per Add, a search over at most one edge per Add; for a full frame
//! (≤ 1 000 new entries) about 10⁷ word operations, plus the evaluation of the
//! result: `AH`, `S` and `C` as bitsets (one pass of 16-word operations per
//! entry), then two evaluations of `active` (the global view on `W`, the local
//! view on `C ∪ SR(W)`) and the pending changes (one 16-word AND per entry outside
//! `C`). Memory: about 130 KB of bitsets plus O(|U|) scratch. Nothing iterates to
//! a fixed point.
//!
//! A merge into a log without a group keeps nothing unless the batch itself holds
//! a Genesis: entries received before any Genesis are dropped, not buffered. Peers
//! always send their full log, so the next exchange brings them back. Each entry is
//! bounded in bytes ([`MAX_ENTRY_PAYLOAD_BYTES`], names of [`MAX_NAME_BYTES`]), so a
//! stored log never exceeds [`MAX_LOG_BYTES`] once encoded: it always fits in one
//! frame. Larger entries are refused like invalid ones.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::io;
use std::path::Path;

use hyphen_proto::v1::{
    entry::Kind, Add, Checkpoint, Entry, Genesis, Revoke, SignedEntry, StoredGroup,
};
use prost::Message;

use crate::identity::{verify, DeviceId, Identity};
use crate::store::{quarantine, write_atomic};

pub type GroupId = [u8; 16];
/// An Add is valid only if its signer's past has fewer active members (rule 1):
/// a full group refuses admissions, by the same rule on every machine.
pub const MAX_MEMBERS: usize = 10;
/// More active members than this: the node shares nothing until members are
/// removed (rule 7).
pub const OVERFULL_MEMBERS: usize = 16;
/// Most entries of a usable log (Genesis included); a saturated log stores
/// [`MAX_STORED_ENTRIES`] (rule 6).
pub const MAX_ENTRIES: usize = 1000;
/// Entries stored by a saturated log, the most a log ever holds.
pub const MAX_STORED_ENTRIES: usize = MAX_ENTRIES + 1;
/// Longest device name (Genesis `founder_name`, Add `subject_name`) in UTF-8
/// bytes, a protocol bound 4× the node's own 64-byte name limit (room for 64
/// characters of any width). Longer names are refused, as invalid entries.
pub const MAX_NAME_BYTES: usize = 256;
/// Largest signed payload (`Entry`) accepted; an Add with a name of
/// [`MAX_NAME_BYTES`] and one parent takes about 330 bytes, a Checkpoint with
/// [`MAX_PARENTS`] parents about 507.
pub const MAX_ENTRY_PAYLOAD_BYTES: usize = 512;
/// Upper bound of one stored `SignedEntry` once encoded: payload, 32-byte signer
/// and 64-byte signature, each with its tag and length.
const MAX_SIGNED_ENTRY_BYTES: usize =
    (1 + 2 + MAX_ENTRY_PAYLOAD_BYTES) + (1 + 1 + 32) + (1 + 1 + 64);
/// Upper bound of a whole log (a saturated one included) once encoded as a
/// `MembershipSync` inside an `Envelope` (each entry with its tag and length, plus
/// the envelope's own): a stored log always fits in one frame, and in the 1 MiB a
/// presenting peer may send.
pub const MAX_LOG_BYTES: usize = MAX_STORED_ENTRIES * (1 + 2 + MAX_SIGNED_ENTRY_BYTES) + 16;
const _: () = assert!(MAX_LOG_BYTES <= 1024 * 1024);
const _: () = assert!(MAX_LOG_BYTES < hyphen_proto::MAX_FRAME_LEN);

/// Signature context of every entry (Hyphen 0.2.0; 0.1.x used `hyphen-entry/1`).
const SIGN_CONTEXT: &[u8] = b"hyphen-entry/2";
/// Domain of [`entry_id`].
const ID_CONTEXT: &[u8] = b"hyphen-entry-id/2";
/// The log file of this version.
pub const FILE_NAME: &str = "group.pb";
/// 0.1.x log: never read.
pub const OLD_FILE_NAME: &str = "membership.pb";
/// Where a 0.1.x log is set aside, unread.
pub const OLD_FILE_SET_ASIDE: &str = "membership-0.1.pb.old";

/// Id of an entry: see [`entry_id`].
pub type EntryId = [u8; 32];
/// Most parents an entry names.
pub const MAX_PARENTS: usize = 14;
/// Encoded size of one parent in an `Entry`: tag, length (32) and the id.
const PARENT_FIELD_BYTES: usize = 1 + 1 + 32;

/// `blake3(b"hyphen-entry-id/2" || signer (32 bytes) || payload)`; the signature
/// is not hashed.
pub fn entry_id(e: &SignedEntry) -> EntryId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ID_CONTEXT);
    hasher.update(&e.signer);
    hasher.update(&e.payload);
    *hasher.finalize().as_bytes()
}

#[derive(Clone, Debug, PartialEq)]
pub struct MemberInfo {
    pub id: DeviceId,
    pub name: String,
    /// `None` for the founder.
    pub introduced_by: Option<DeviceId>,
    pub introducer_revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipError {
    NoGroup,
    AlreadyInGroup,
    NotMember,
    SelfRevoke,
    LastPeer,
    GroupFull,
    /// The subject has been revoked from this group and cannot be added again.
    Revoked,
    /// The operation would take the log past [`MAX_ENTRIES`], or the log is
    /// saturated (rule 6): nothing was signed.
    LogFull,
    /// This machine is active locally but not in the global view of the stored log
    /// (local trust rule 12): it cannot add, remove or retire; nothing was signed.
    RemovedElsewhere,
}

/// The local trust of this machine for its group («Exiger un appairage direct»),
/// stored with the log in `group.pb` and never sent.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LocalTrust {
    /// This machine: the pasts of its own entries are the accepted history.
    pub me: Option<DeviceId>,
    /// "Exiger un appairage direct".
    pub strict: bool,
    /// Machines whose changes count without being in the accepted history.
    pub approved: BTreeSet<DeviceId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingKind {
    Add { subject: DeviceId },
    Revoke { subject: DeviceId },
}

/// A change of another machine that waits under strict mode (local trust rule 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingChange {
    pub id: EntryId,
    pub signer: DeviceId,
    pub kind: PendingKind,
    /// Signers of the suspended entries this change waits for (itself included
    /// when suspended).
    pub waits_for: BTreeSet<DeviceId>,
}

/// What [`Membership::load`] found.
// Returned once per start; boxing the log would only add an allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum LoadOutcome {
    /// No `group.pb` (or one without any entry).
    NoGroup,
    Loaded(Membership),
    /// `group.pb` failed one of the checks of local trust rule 10: it was moved to
    /// `group.pb.corrupt-<unix ms>` and is never read again.
    Corrupt,
}

/// Most approved devices: every device named by a stored entry (a signer or a
/// subject) can be approved, and a log names at most this many.
pub const MAX_APPROVED: usize = 2 * MAX_STORED_ENTRIES + 1;
/// `group.pb` starts with this magic, then the format version (u32 LE), the
/// payload length (u64 LE) and the BLAKE3 of the payload.
const GROUP_FILE_MAGIC: &[u8; 13] = b"HYPHEN-GROUP\0";
const GROUP_FILE_VERSION: u32 = 1;
const GROUP_FILE_HEADER: usize = GROUP_FILE_MAGIC.len() + 4 + 8 + 32;
/// Largest `StoredGroup` payload: a saturated log, the strict flag and
/// [`MAX_APPROVED`] approvals, each with its tag and length.
const MAX_GROUP_PAYLOAD_BYTES: usize =
    MAX_STORED_ENTRIES * (1 + 2 + MAX_SIGNED_ENTRY_BYTES) + 2 + MAX_APPROVED * (1 + 1 + 32);

#[derive(Debug, Default, PartialEq)]
pub struct MergeOutcome {
    pub joined: Vec<MemberInfo>,
    /// Members active before the merge and not after (all of them when the log
    /// saturates).
    pub revoked: Vec<DeviceId>,
    /// The stored entry set changed (the group was adopted, an entry was stored,
    /// a smaller valid signature replaced a stored one, or the log saturated).
    pub changed: bool,
}

/// Structurally validated content of an entry.
#[derive(Clone, Debug)]
enum Parsed {
    Genesis { founder_name: String },
    Add { subject: DeviceId, name: String },
    Revoke { subject: DeviceId },
    Checkpoint,
}

/// A stored entry (the Genesis included), valid by its own past.
#[derive(Clone, Debug)]
struct Stored {
    signed: SignedEntry,
    signer: DeviceId,
    parents: Vec<EntryId>,
    parsed: Parsed,
}

/// An entry whose signature, lengths, parents and payload have been checked.
struct Checked {
    id: EntryId,
    group_id: GroupId,
    stored: Stored,
}

#[derive(Clone, Debug)]
struct Group {
    id: GroupId,
    founder: DeviceId,
    founder_name: String,
    genesis_id: EntryId,
}

/// State derived from the entry set and the trust (rule 3, local trust rules 1–7).
#[derive(Clone, Debug, Default)]
struct Derived {
    /// The local view: `revoked(P)` and `active(P)` for `P = C ∪ SR(W)` (empty
    /// when saturated), sorted by id. Without strict mode `P = W`.
    revoked: BTreeSet<DeviceId>,
    active: BTreeMap<DeviceId, MemberInfo>,
    /// The global view: `revoked(W)` and `active(W)` (empty when saturated).
    global_revoked: BTreeSet<DeviceId>,
    global_active: BTreeSet<DeviceId>,
    /// `AH`, `S`, `C` and `J = Revokes(C) ∪ SR(W)`, as entry ids (`C` gives the
    /// heads; the others are read by the tests).
    #[cfg_attr(not(test), allow(dead_code))]
    accepted: BTreeSet<EntryId>,
    #[cfg_attr(not(test), allow(dead_code))]
    suspended: BTreeSet<EntryId>,
    clean: BTreeSet<EntryId>,
    #[cfg_attr(not(test), allow(dead_code))]
    judging: BTreeSet<EntryId>,
    /// Local trust rule 7, in id order.
    pending: Vec<PendingChange>,
    /// Signers of the suspended Revokes (self-revocations included).
    suspended_revokers: BTreeSet<DeviceId>,
}

/// Work of one merge (logged; tests read it).
#[derive(Clone, Copy, Debug, Default)]
struct Cost {
    /// Entries taken by the topological pass.
    ordered: usize,
    /// Evaluations of `active(P)`.
    evaluations: usize,
    /// 64-bit word operations on bitsets plus edges visited.
    operations: u64,
}

/// The group membership log: a set of valid entries for one group.
#[derive(Clone, Debug, Default)]
pub struct Membership {
    group: Option<Group>,
    /// Every stored entry (the Genesis included), by id.
    entries: BTreeMap<EntryId, Stored>,
    /// This machine's trust (stored in `group.pb`, carried by clones).
    trust: LocalTrust,
    derived: Derived,
    /// `merge` calls so far (tests: a local operation merges once).
    #[cfg(test)]
    merge_calls: usize,
    /// Work of the last merge that ordered entries.
    #[cfg(test)]
    last_cost: Cost,
}

/// Decodes and checks one peer-supplied entry. Never panics; `None` means dropped.
/// Byte bounds ([`MAX_ENTRY_PAYLOAD_BYTES`], [`MAX_NAME_BYTES`], 64-byte
/// signature) come first, before any signature check.
fn check(e: &SignedEntry) -> Option<Checked> {
    if e.payload.len() > MAX_ENTRY_PAYLOAD_BYTES || e.signature.len() != 64 {
        return None;
    }
    let signer = DeviceId::from_slice(&e.signer)?;
    let mut msg = Vec::with_capacity(SIGN_CONTEXT.len() + e.payload.len());
    msg.extend_from_slice(SIGN_CONTEXT);
    msg.extend_from_slice(&e.payload);
    if !verify(&signer, &msg, &e.signature) {
        return None;
    }
    let entry = Entry::decode(e.payload.as_slice()).ok()?;
    let group_id = GroupId::try_from(entry.group_id.as_slice()).ok()?;
    let parsed = match entry.kind? {
        Kind::Genesis(g) => Parsed::Genesis {
            founder_name: g.founder_name,
        },
        Kind::Add(a) => Parsed::Add {
            subject: DeviceId::from_slice(&a.subject)?,
            name: a.subject_name,
        },
        Kind::Revoke(r) => Parsed::Revoke {
            subject: DeviceId::from_slice(&r.subject)?,
        },
        Kind::Checkpoint(Checkpoint {}) => Parsed::Checkpoint,
    };
    if let Parsed::Genesis { founder_name: name } | Parsed::Add { name, .. } = &parsed {
        if name.len() > MAX_NAME_BYTES {
            return None;
        }
    }
    let parents = checked_parents(&entry.parents, matches!(parsed, Parsed::Genesis { .. }))?;
    Some(Checked {
        id: entry_id(e),
        group_id,
        stored: Stored {
            signed: e.clone(),
            signer,
            parents,
            parsed,
        },
    })
}

/// The parents of an entry if they follow the rules: none for a Genesis, 1 to
/// [`MAX_PARENTS`] otherwise, each exactly 32 bytes, no duplicate.
fn checked_parents(raw: &[Vec<u8>], genesis: bool) -> Option<Vec<EntryId>> {
    let allowed = if genesis { 0..=0 } else { 1..=MAX_PARENTS };
    if !allowed.contains(&raw.len()) {
        return None;
    }
    let parents: Vec<EntryId> = raw
        .iter()
        .map(|p| EntryId::try_from(p.as_slice()).ok())
        .collect::<Option<_>>()?;
    let distinct: BTreeSet<&EntryId> = parents.iter().collect();
    (distinct.len() == parents.len()).then_some(parents)
}

/// Whether `candidate`, a valid copy of the same entry as `current` (same id),
/// replaces it: the smallest signature bytes win (rule 2), so the kept copy does
/// not depend on arrival order.
fn prefer_copy(current: &SignedEntry, candidate: &SignedEntry) -> bool {
    candidate.signature < current.signature
}

/// Most parents `entry` (encoded without them) can name and stay within
/// [`MAX_ENTRY_PAYLOAD_BYTES`], at most [`MAX_PARENTS`].
fn parent_room(entry: &Entry) -> usize {
    let base = entry.encoded_len();
    (MAX_ENTRY_PAYLOAD_BYTES.saturating_sub(base) / PARENT_FIELD_BYTES).min(MAX_PARENTS)
}

fn parent_bytes(ids: &[EntryId]) -> Vec<Vec<u8>> {
    ids.iter().map(|id| id.to_vec()).collect()
}

/// `name` cut to at most [`MAX_NAME_BYTES`] on a character boundary, so that an
/// entry we sign is never one we would refuse.
fn bounded_name(name: &str) -> &str {
    let mut end = name.len().min(MAX_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

fn sign(identity: &Identity, entry: &Entry) -> SignedEntry {
    let payload = entry.encode_to_vec();
    let mut msg = Vec::with_capacity(SIGN_CONTEXT.len() + payload.len());
    msg.extend_from_slice(SIGN_CONTEXT);
    msg.extend_from_slice(&payload);
    SignedEntry {
        signature: identity.sign(&msg).to_vec(),
        signer: identity.device_id().0.to_vec(),
        payload,
    }
}

// --- Evaluation (module doc, "Algorithm and bound") ---

/// Words of a past bitset: one bit per position of a [`Dag`], which holds at most
/// [`MAX_STORED_ENTRIES`] entries.
const WORDS: usize = MAX_STORED_ENTRIES.div_ceil(64);
type Bits = [u64; WORDS];
/// "No index" in the linked lists of [`Eval`].
const NONE: u32 = u32::MAX;
/// Device number of the founder in every [`Dag`].
const FOUNDER: u32 = 0;

fn has_bit(bits: &Bits, i: usize) -> bool {
    bits[i / 64] & (1 << (i % 64)) != 0
}

fn set_bit(bits: &mut Bits, i: usize) {
    bits[i / 64] |= 1 << (i % 64);
}

fn count(bits: &Bits) -> usize {
    bits.iter().map(|w| w.count_ones() as usize).sum()
}

#[derive(Clone, Copy, PartialEq)]
enum NodeKind {
    Genesis,
    Add,
    Revoke,
    Checkpoint,
}

/// One entry in a [`Dag`]: devices as small numbers.
#[derive(Clone, Copy)]
struct Node {
    signer: u32,
    /// The subject of an Add or a Revoke, else [`NONE`].
    subject: u32,
    kind: NodeKind,
}

/// Valid entries in a topological order (parents first), each with its past as a
/// bitset over the positions before it; devices numbered from the founder (0).
struct Dag {
    ids: Vec<EntryId>,
    nodes: Vec<Node>,
    past: Vec<Bits>,
    position: BTreeMap<EntryId, u32>,
    devices: Vec<DeviceId>,
    device_numbers: BTreeMap<DeviceId, u32>,
}

impl Dag {
    fn new(founder: DeviceId) -> Self {
        let mut dag = Dag {
            ids: Vec::new(),
            nodes: Vec::new(),
            past: Vec::new(),
            position: BTreeMap::new(),
            devices: Vec::new(),
            device_numbers: BTreeMap::new(),
        };
        dag.device(founder);
        dag
    }

    fn len(&self) -> usize {
        self.nodes.len()
    }

    fn device(&mut self, id: DeviceId) -> u32 {
        if let Some(&n) = self.device_numbers.get(&id) {
            return n;
        }
        let n = self.devices.len() as u32;
        self.devices.push(id);
        self.device_numbers.insert(id, n);
        n
    }

    fn node(&mut self, signer: DeviceId, parsed: &Parsed) -> Node {
        let signer = self.device(signer);
        let (kind, subject) = match parsed {
            Parsed::Genesis { .. } => (NodeKind::Genesis, NONE),
            Parsed::Add { subject, .. } => (NodeKind::Add, self.device(*subject)),
            Parsed::Revoke { subject } => (NodeKind::Revoke, self.device(*subject)),
            Parsed::Checkpoint => (NodeKind::Checkpoint, NONE),
        };
        Node {
            signer,
            subject,
            kind,
        }
    }

    /// Adds `positions` and their pasts to `bits`.
    fn extend_past(&self, bits: &mut Bits, positions: impl Iterator<Item = u32>, cost: &mut Cost) {
        for p in positions {
            for (w, x) in bits.iter_mut().zip(&self.past[p as usize]) {
                *w |= x;
            }
            set_bit(bits, p as usize);
            cost.operations += WORDS as u64;
        }
    }

    fn push(&mut self, id: EntryId, node: Node, past: Bits) {
        self.position.insert(id, self.nodes.len() as u32);
        self.ids.push(id);
        self.nodes.push(node);
        self.past.push(past);
    }

    /// Every position.
    fn all(&self) -> Bits {
        let mut bits = [0; WORDS];
        for i in 0..self.len() {
            set_bit(&mut bits, i);
        }
        bits
    }

    /// `device` is the founder or the subject of an Add of `set` (a Checkpoint's
    /// signer "has been admitted", rule 1).
    fn named_by_an_add(&self, device: u32, set: &Bits, cost: &mut Cost) -> bool {
        if device == FOUNDER {
            return true;
        }
        ones(set).any(|i| {
            cost.operations += 1;
            let node = self.nodes[i];
            node.kind == NodeKind::Add && node.subject == device
        })
    }

    /// Rule 1 for an entry other than the group's Genesis, given its past.
    fn valid(&self, node: Node, past: &Bits, eval: &mut Eval, cost: &mut Cost) -> bool {
        if count(past) > MAX_ENTRIES {
            return false;
        }
        match node.kind {
            NodeKind::Genesis => false,
            NodeKind::Checkpoint => self.named_by_an_add(node.signer, past, cost),
            NodeKind::Add | NodeKind::Revoke => {
                eval.run(self, past, cost);
                eval.is_active(node.signer)
                    && (node.kind != NodeKind::Add || eval.active < MAX_MEMBERS)
            }
        }
    }
}

/// Positions set in `bits`, in increasing order.
fn ones(bits: &Bits) -> impl Iterator<Item = usize> + '_ {
    bits.iter().enumerate().flat_map(|(w, &word)| {
        let mut x = word;
        std::iter::from_fn(move || {
            (x != 0).then(|| {
                let i = w * 64 + x.trailing_zeros() as usize;
                x &= x - 1;
                i
            })
        })
    })
}

/// Working memory of one evaluation of `active(P)`, reused across evaluations:
/// a per-device mark is set when it equals `stamp`.
#[derive(Default)]
struct Eval {
    stamp: u32,
    revoked: Vec<u32>,
    signs_adds: Vec<u32>,
    admitted: Vec<u32>,
    slot_stamp: Vec<u32>,
    slot: Vec<u32>,
    first_stamp: Vec<u32>,
    first: Vec<u32>,
    /// `I_s` of each revoked signer of an Add.
    inter: Vec<Bits>,
    /// Positions of the Adds of `P`, with their soundness and the next sound Add
    /// of the same signer (linked lists headed by `first`).
    adds: Vec<u32>,
    sound: Vec<bool>,
    next: Vec<u32>,
    revokes: Vec<u32>,
    stack: Vec<u32>,
    /// `|active(P)|`.
    active: usize,
}

impl Eval {
    /// Computes `active(set)` from the definition (module doc).
    fn run(&mut self, dag: &Dag, set: &Bits, cost: &mut Cost) {
        cost.evaluations += 1;
        let devices = dag.devices.len();
        if self.revoked.len() < devices {
            for marks in [
                &mut self.revoked,
                &mut self.signs_adds,
                &mut self.admitted,
                &mut self.slot_stamp,
                &mut self.slot,
                &mut self.first_stamp,
                &mut self.first,
            ] {
                marks.resize(devices, 0);
            }
        }
        self.stamp = self.stamp.wrapping_add(1);
        if self.stamp == 0 {
            for marks in [
                &mut self.revoked,
                &mut self.signs_adds,
                &mut self.admitted,
                &mut self.slot_stamp,
                &mut self.first_stamp,
            ] {
                marks.fill(0);
            }
            self.stamp = 1;
        }
        let s = self.stamp;
        // (1) The Adds and Revokes of the set.
        self.adds.clear();
        self.revokes.clear();
        cost.operations += WORDS as u64;
        for i in ones(set) {
            cost.operations += 1;
            let node = dag.nodes[i];
            match node.kind {
                NodeKind::Add => {
                    self.adds.push(i as u32);
                    self.signs_adds[node.signer as usize] = s;
                }
                NodeKind::Revoke => self.revokes.push(i as u32),
                NodeKind::Genesis | NodeKind::Checkpoint => {}
            }
        }
        // (2) revoked(P), and I_s for every revoked signer of an Add.
        let mut slots = 0usize;
        for &r in &self.revokes {
            let t = dag.nodes[r as usize].subject as usize;
            self.revoked[t] = s;
            if self.signs_adds[t] != s {
                continue;
            }
            cost.operations += WORDS as u64;
            let past = &dag.past[r as usize];
            if self.slot_stamp[t] != s {
                self.slot_stamp[t] = s;
                self.slot[t] = slots as u32;
                if self.inter.len() <= slots {
                    self.inter.push([0; WORDS]);
                }
                self.inter[slots] = *past;
                slots += 1;
            } else {
                for (w, x) in self.inter[self.slot[t] as usize].iter_mut().zip(past) {
                    *w &= x;
                }
            }
        }
        self.sound.clear();
        self.next.clear();
        for (k, &a) in self.adds.iter().enumerate() {
            cost.operations += 1;
            let signer = dag.nodes[a as usize].signer as usize;
            let sound = self.slot_stamp[signer] != s
                || has_bit(&self.inter[self.slot[signer] as usize], a as usize);
            self.sound.push(sound);
            if sound {
                let head = if self.first_stamp[signer] == s {
                    self.first[signer]
                } else {
                    NONE
                };
                self.next.push(head);
                self.first_stamp[signer] = s;
                self.first[signer] = k as u32;
            } else {
                self.next.push(NONE);
            }
        }
        // (3) admitted(P): one search from the founder over the sound Adds.
        // (4) active = admitted \ revoked, counted on the way.
        self.active = 0;
        self.stack.clear();
        self.admitted[FOUNDER as usize] = s;
        self.active += usize::from(self.revoked[FOUNDER as usize] != s);
        self.stack.push(FOUNDER);
        while let Some(d) = self.stack.pop() {
            let d = d as usize;
            let mut k = if self.first_stamp[d] == s {
                self.first[d]
            } else {
                NONE
            };
            while k != NONE {
                cost.operations += 1;
                let t = dag.nodes[self.adds[k as usize] as usize].subject as usize;
                if self.admitted[t] != s {
                    self.admitted[t] = s;
                    self.active += usize::from(self.revoked[t] != s);
                    self.stack.push(t as u32);
                }
                k = self.next[k as usize];
            }
        }
    }

    fn is_admitted(&self, device: u32) -> bool {
        self.admitted
            .get(device as usize)
            .is_some_and(|&m| m == self.stamp)
    }

    fn is_active(&self, device: u32) -> bool {
        self.is_admitted(device) && self.revoked[device as usize] != self.stamp
    }
}

/// Orders `stored ∪ batch` (ids disjoint) parents first, smallest ready id first,
/// from the group's Genesis, validating each new entry on its past (rules 1, 2);
/// stops once [`MAX_STORED_ENTRIES`] entries are valid (rule 6). The result holds
/// exactly the entries to keep.
fn resolve(
    group: &Group,
    stored: &BTreeMap<EntryId, Stored>,
    batch: &BTreeMap<EntryId, Stored>,
    cost: &mut Cost,
) -> Dag {
    let mut items: Vec<(&EntryId, &Stored, bool)> = stored
        .iter()
        .map(|(id, s)| (id, s, true))
        .chain(batch.iter().map(|(id, s)| (id, s, false)))
        .collect();
    items.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let index = |id: &EntryId| items.binary_search_by(|x| x.0.cmp(id)).ok();
    let mut waiting: Vec<usize> = Vec::with_capacity(items.len());
    let mut children: Vec<Vec<u32>> = vec![Vec::new(); items.len()];
    for (u, (_, s, _)) in items.iter().enumerate() {
        waiting.push(s.parents.len());
        for p in &s.parents {
            if let Some(pu) = index(p) {
                children[pu].push(u as u32);
            }
        }
    }
    let mut position: Vec<u32> = vec![NONE; items.len()];
    let mut ready: BinaryHeap<Reverse<u32>> = BinaryHeap::new();
    if let Some(g) = index(&group.genesis_id) {
        ready.push(Reverse(g as u32));
    }
    let mut dag = Dag::new(group.founder);
    let mut eval = Eval::default();
    while let Some(Reverse(u)) = ready.pop() {
        let u = u as usize;
        cost.ordered += 1;
        let (id, s, is_stored) = items[u];
        let node = dag.node(s.signer, &s.parsed);
        let mut past = [0; WORDS];
        // Ready: every parent is in `items` and valid, hence has a position.
        let parents = s
            .parents
            .iter()
            .filter_map(|p| index(p).map(|pu| position[pu]))
            .filter(|&p| p != NONE);
        dag.extend_past(&mut past, parents, cost);
        let valid = is_stored || *id == group.genesis_id || dag.valid(node, &past, &mut eval, cost);
        if !valid {
            continue;
        }
        position[u] = dag.len() as u32;
        dag.push(*id, node, past);
        if dag.len() == MAX_STORED_ENTRIES {
            break;
        }
        for &c in &children[u] {
            waiting[c as usize] -= 1;
            if waiting[c as usize] == 0 {
                ready.push(Reverse(c));
            }
        }
    }
    dag
}

/// Ranges of `heads` named by each link of a checkpoint chain: the first link
/// names up to [`MAX_PARENTS`] of them, each next link the previous one first,
/// then up to `MAX_PARENTS - 1` more. One link at least.
fn chain_shape(heads: usize) -> Vec<std::ops::Range<usize>> {
    let mut links = Vec::new();
    let mut start = 0;
    loop {
        let room = if links.is_empty() {
            MAX_PARENTS
        } else {
            MAX_PARENTS - 1
        };
        let end = heads.min(start + room);
        links.push(start..end);
        start = end;
        if start >= heads {
            return links;
        }
    }
}

impl Membership {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn create_group(identity: &Identity, founder_name: &str, now_ms: u64) -> Self {
        let mut group_id = [0u8; 16];
        getrandom::fill(&mut group_id).expect("OS random number generator unavailable");
        let genesis = sign(
            identity,
            &Entry {
                group_id: group_id.to_vec(),
                created_ms: now_ms,
                kind: Some(Kind::Genesis(Genesis {
                    founder_name: bounded_name(founder_name).to_string(),
                })),
                parents: Vec::new(),
            },
        );
        Self::from_entries(vec![genesis])
    }

    pub fn from_entries(entries: Vec<SignedEntry>) -> Self {
        let mut m = Self::empty();
        m.merge(entries);
        m
    }

    /// Loads `group.pb` ([`FILE_NAME`]) from `dir`, the log and the trust of `me`;
    /// a 0.1.x `membership.pb` is never read.
    ///
    /// Missing file → [`LoadOutcome::NoGroup`]. A file that fails any check of
    /// local trust rule 10 (envelope, exact length, BLAKE3, decoding, every entry
    /// valid and stored, at most [`MAX_STORED_ENTRIES`] entries, approvals of 32
    /// bytes) is moved to `group.pb.corrupt-<unix ms>` → [`LoadOutcome::Corrupt`]:
    /// nothing of it is used. Any other I/O error, including a failed quarantine,
    /// is returned so that a later `save` cannot destroy the file. At most
    /// `GROUP_FILE_HEADER + MAX_GROUP_PAYLOAD_BYTES + 1` bytes are read.
    pub fn load(dir: &Path, me: DeviceId) -> io::Result<LoadOutcome> {
        use std::io::Read;
        let path = dir.join(FILE_NAME);
        let mut bytes = Vec::new();
        match std::fs::File::open(&path) {
            Ok(f) => f
                .take((GROUP_FILE_HEADER + MAX_GROUP_PAYLOAD_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(LoadOutcome::NoGroup),
            Err(e) => return Err(e),
        };
        match decode_group_file(&bytes, me) {
            Some(Some(m)) => Ok(LoadOutcome::Loaded(m)),
            Some(None) => Ok(LoadOutcome::NoGroup),
            None => {
                quarantine(&path)?;
                tracing::warn!(
                    bytes = bytes.len(),
                    "group.pb is damaged: set aside, no group until paired again or recreated"
                );
                Ok(LoadOutcome::Corrupt)
            }
        }
    }

    /// True when `dir` holds a membership log file (valid or not).
    pub fn is_stored(dir: &Path) -> bool {
        dir.join(FILE_NAME).symlink_metadata().is_ok()
    }

    /// Deletes `group.pb` from `dir` (a missing file is not an error).
    pub fn delete(dir: &Path) -> io::Result<()> {
        remove_if_present(&dir.join(FILE_NAME))
    }

    /// Renames the 0.1.x log [`OLD_FILE_NAME`] to [`OLD_FILE_SET_ASIDE`] (replacing
    /// an earlier one) without reading it. `Ok(true)` if a file was set aside now,
    /// `Ok(false)` if there was none.
    pub fn set_aside_old_file(dir: &Path) -> io::Result<bool> {
        match std::fs::rename(dir.join(OLD_FILE_NAME), dir.join(OLD_FILE_SET_ASIDE)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// [`OLD_FILE_NAME`] or [`OLD_FILE_SET_ASIDE`] exists (neither is read): true
    /// even when the rename failed, so the old group is always reported.
    pub fn old_file_present(dir: &Path) -> bool {
        [OLD_FILE_NAME, OLD_FILE_SET_ASIDE]
            .iter()
            .any(|name| dir.join(name).symlink_metadata().is_ok())
    }

    /// Deletes [`OLD_FILE_SET_ASIDE`] (a missing file is not an error).
    pub fn delete_set_aside_old_file(dir: &Path) -> io::Result<()> {
        remove_if_present(&dir.join(OLD_FILE_SET_ASIDE))
    }

    /// Writes the entries and the trust to `group.pb` in one atomic replace (a
    /// flushed temporary file renamed over the old one, then flushed again): a
    /// failure before the rename leaves the old file; one after it (the last flush,
    /// `store::replaced_unflushed`) leaves the new one, durability unknown.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let stored = StoredGroup {
            entries: self.entries(),
            strict: self.trust.strict,
            approved: self.trust.approved.iter().map(|d| d.0.to_vec()).collect(),
        };
        write_atomic(&dir.join(FILE_NAME), &group_file(&stored.encode_to_vec()))
    }

    /// All stored entries (Genesis included), in id order.
    pub fn entries(&self) -> Vec<SignedEntry> {
        self.entries.values().map(|s| s.signed.clone()).collect()
    }

    /// Stores the valid entries of `entries` (rules 1, 2, 6) and recomputes the
    /// state (rule 3). A saturated log merges nothing.
    pub fn merge(&mut self, entries: Vec<SignedEntry>) -> MergeOutcome {
        #[cfg(test)]
        {
            self.merge_calls += 1;
        }
        if self.is_saturated() {
            return MergeOutcome::default();
        }
        // Checked copies, valid ones only, one per id (the smallest signature).
        // Copies identical to a stored one, or to one already checked, are skipped
        // before their signature check: peers resend their full log on every
        // connection, so only new entries cost a verification.
        let mut fresh: BTreeMap<EntryId, Checked> = BTreeMap::new();
        for e in &entries {
            if e.payload.len() > MAX_ENTRY_PAYLOAD_BYTES || e.signature.len() != 64 {
                continue;
            }
            let id = entry_id(e);
            let known = |s: &Stored| s.signed == *e;
            if self.entries.get(&id).is_some_and(known)
                || fresh.get(&id).is_some_and(|c| known(&c.stored))
            {
                continue;
            }
            let Some(c) = check(e) else { continue };
            match fresh.get(&id) {
                Some(current) if !prefer_copy(&current.stored.signed, e) => {}
                _ => {
                    fresh.insert(id, c);
                }
            }
        }
        let had_group = self.group.is_some();
        if self.group.is_none() {
            // The group is the valid Genesis with the smallest id (rule 5).
            self.group = fresh.values().find_map(|c| match &c.stored.parsed {
                Parsed::Genesis { founder_name } => Some(Group {
                    id: c.group_id,
                    founder: c.stored.signer,
                    founder_name: founder_name.clone(),
                    genesis_id: c.id,
                }),
                _ => None,
            });
        }
        let Some(group) = self.group.clone() else {
            return MergeOutcome::default();
        };
        // Other groups and competing Genesis entries are never valid here.
        fresh.retain(|id, c| {
            c.group_id == group.id
                && (!matches!(c.stored.parsed, Parsed::Genesis { .. }) || *id == group.genesis_id)
        });
        // A valid copy of a stored entry replaces it if its signature is smaller.
        let mut replaced = false;
        let mut batch: BTreeMap<EntryId, Stored> = BTreeMap::new();
        for (id, c) in fresh {
            match self.entries.get_mut(&id) {
                Some(stored) => {
                    if prefer_copy(&stored.signed, &c.stored.signed) {
                        stored.signed = c.stored.signed;
                        replaced = true;
                    }
                }
                None => {
                    batch.insert(id, c.stored);
                }
            }
        }
        if batch.is_empty() {
            return MergeOutcome {
                changed: replaced,
                ..MergeOutcome::default()
            };
        }
        let mut cost = Cost::default();
        let dag = resolve(&group, &self.entries, &batch, &mut cost);
        let kept: BTreeSet<EntryId> = dag.ids.iter().copied().collect();
        let changed = !had_group
            || replaced
            || kept.len() != self.entries.len()
            || self.entries.keys().any(|id| !kept.contains(id));
        let added = kept.len().saturating_sub(self.entries.len());
        self.entries.retain(|id, _| kept.contains(id));
        for (id, s) in batch {
            if kept.contains(&id) {
                self.entries.insert(id, s);
            }
        }
        let before = std::mem::take(&mut self.derived.active);
        self.recompute(&dag, &mut cost);
        if self.is_saturated() {
            tracing::warn!(
                stored = self.entries.len(),
                "membership log saturated: no member is active any more"
            );
        }
        tracing::debug!(
            added,
            ordered = cost.ordered,
            evaluations = cost.evaluations,
            operations = cost.operations,
            "membership merge"
        );
        #[cfg(test)]
        {
            self.last_cost = cost;
        }
        self.outcome(&before, changed)
    }

    /// The members that became active and inactive locally since `before`.
    fn outcome(&self, before: &BTreeMap<DeviceId, MemberInfo>, changed: bool) -> MergeOutcome {
        MergeOutcome {
            changed,
            joined: self
                .derived
                .active
                .values()
                .filter(|m| !before.contains_key(&m.id))
                .cloned()
                .collect(),
            revoked: before
                .keys()
                .filter(|id| !self.derived.active.contains_key(id))
                .copied()
                .collect(),
        }
    }

    /// Recomputes the derived state from the stored set and the trust (after a
    /// trust change): the members that became active and inactive, `changed` false.
    fn refresh(&mut self) -> MergeOutcome {
        let Some(group) = self.group.clone() else {
            return MergeOutcome::default();
        };
        let mut cost = Cost::default();
        let dag = resolve(&group, &self.entries, &BTreeMap::new(), &mut cost);
        let before = std::mem::take(&mut self.derived.active);
        self.recompute(&dag, &mut cost);
        self.outcome(&before, false)
    }

    pub fn group_id(&self) -> Option<GroupId> {
        self.group.as_ref().map(|g| g.id)
    }

    /// Active members of the local view (`active(C ∪ SR(W))`, local trust rule 4;
    /// `active(W)` without strict mode), sorted by device id. Empty when saturated.
    pub fn active_members(&self) -> Vec<MemberInfo> {
        self.derived.active.values().cloned().collect()
    }

    pub fn is_active(&self, id: &DeviceId) -> bool {
        self.derived.active.contains_key(id)
    }

    /// More than [`MAX_ENTRIES`] entries stored (rule 6): nobody is active,
    /// nothing merges, nothing is signed.
    pub fn is_saturated(&self) -> bool {
        self.entries.len() > MAX_ENTRIES
    }

    /// More than [`OVERFULL_MEMBERS`] active members (rule 7).
    pub fn is_overfull(&self) -> bool {
        self.derived.active.len() > OVERFULL_MEMBERS
    }

    /// Subjects of the Revokes of the local view (`revoked(C ∪ SR(W))`, rule 4 and
    /// local trust rule 4; `revoked(W)` without strict mode), for the UI. It only
    /// grows while the log is not saturated (local trust rule 9); a saturated
    /// log's kept prefix may lack stored Revokes (nobody is active then), so check
    /// [`Membership::is_saturated`] before drawing any conclusion from a
    /// revocation appearing or disappearing.
    pub fn revoked(&self) -> BTreeSet<DeviceId> {
        self.derived.revoked.clone()
    }

    /// The trust this log is evaluated with.
    pub fn trust(&self) -> &LocalTrust {
        &self.trust
    }

    /// Sets this machine (local trust rule 1), when the log is built for a join.
    /// Returns false and changes nothing if another `me` is already set: a
    /// different `me` has another accepted history, so `C` could shrink and an
    /// applied revocation come undone (rule 9). A new identity deletes `group.pb`
    /// instead. (A boolean rather than an error: only a caller's bug reaches it,
    /// and there is nothing to tell the user.)
    #[must_use]
    pub fn set_me(&mut self, me: DeviceId) -> bool {
        match self.trust.me {
            Some(current) => current == me,
            None => {
                self.trust.me = Some(me);
                self.refresh();
                true
            }
        }
    }

    /// Adds `id` to the approved devices (never removes anything; local trust rules
    /// 9 and 11): any device can be approved, revoked or not (a revoked key stays
    /// revoked; the changes it signed while a member count). Returns the members
    /// that became active / inactive locally, `changed` false. At most
    /// [`MAX_APPROVED`] devices: beyond (never reached by honest use, a log names
    /// fewer devices), nothing changes.
    pub fn approve(&mut self, id: DeviceId) -> MergeOutcome {
        if self.trust.approved.contains(&id) {
            return MergeOutcome::default();
        }
        if self.trust.approved.len() >= MAX_APPROVED {
            tracing::warn!("approval refused: too many approved devices");
            return MergeOutcome::default();
        }
        self.trust.approved.insert(id);
        self.refresh()
    }

    /// "Exiger un appairage direct" (local trust rule 9). Off: strict = false.
    /// Off → on: ALWAYS signs a [`Membership::pin`] first (its error is returned
    /// and nothing changes, `LogFull` near the cap), then strict = true; the
    /// outcome then has `changed` true (the pin was stored). On → on and off → off
    /// change nothing. `identity` must be this machine (`trust().me`).
    pub fn set_strict(
        &mut self,
        on: bool,
        identity: &Identity,
        now_ms: u64,
    ) -> Result<MergeOutcome, MembershipError> {
        if on == self.trust.strict {
            return Ok(MergeOutcome::default());
        }
        if !on {
            self.trust.strict = false;
            return Ok(self.refresh());
        }
        self.pin(identity, now_ms)?;
        self.trust.strict = true;
        let mut outcome = self.refresh();
        outcome.changed = true;
        Ok(outcome)
    }

    /// The end of a join (Task 10): signs a [`Membership::pin`] (the received
    /// history is accepted whole), approves `host` (the authenticated pairing
    /// peer) and sets the stored strict flag to `strict` directly: after the pin
    /// `S` is empty whatever the flag, so nothing that counts changes. Atomic: on
    /// an error nothing changed.
    pub fn join_pin(
        &mut self,
        identity: &Identity,
        host: DeviceId,
        strict: bool,
        now_ms: u64,
    ) -> Result<Vec<SignedEntry>, MembershipError> {
        let pin = self.pin(identity, now_ms)?;
        if self.trust.approved.len() < MAX_APPROVED {
            self.trust.approved.insert(host);
        }
        self.trust.strict = strict;
        self.refresh();
        Ok(pin)
    }

    /// Machines active locally but not in the global view `active(W)`, other than
    /// `me` (local trust rule 7): sharing with them is paused. Every such
    /// difference comes from pending Revokes (named subjects, and machines they
    /// un-admit without naming them), so it ends when those are approved or strict
    /// mode is turned off. Fail-closed: it can only pause more than the pending
    /// Revokes name.
    pub fn paused(&self) -> BTreeSet<DeviceId> {
        self.derived
            .active
            .keys()
            .filter(|d| !self.derived.global_active.contains(d) && Some(**d) != self.trust.me)
            .copied()
            .collect()
    }

    /// `me` is active locally but not in the global view of the stored log (local
    /// trust rule 12): `add`, `revoke` and `retire` return `RemovedElsewhere`.
    pub fn removed_elsewhere(&self) -> bool {
        self.trust
            .me
            .is_some_and(|me| self.is_active(&me) && !self.derived.global_active.contains(&me))
    }

    /// Adds and Revokes of other machines (self-revocations excepted) that wait
    /// under strict mode (local trust rule 7), in id order. Empty when saturated.
    pub fn pending(&self) -> Vec<PendingChange> {
        self.derived.pending.clone()
    }

    /// Signers of the suspended Revokes of the stored log, self-revocations
    /// included (local trust rule 2). Not the machines to approve when this one
    /// is [`Membership::removed_elsewhere`]: that removal can be signed by an
    /// approved machine (empty here then), see [`Membership::pending`].
    pub fn suspended_revokers(&self) -> BTreeSet<DeviceId> {
        self.derived.suspended_revokers.clone()
    }

    /// The name the stored log gives `id`, for texts about machines that may no
    /// longer be members: the Genesis name for the founder, else the name of the
    /// stored Add of `id` with the smallest id; `None` if no entry names it. A
    /// peer-chosen name: callers clean it before showing it.
    pub fn device_name(&self, id: &DeviceId) -> Option<String> {
        let group = self.group.as_ref()?;
        if group.founder == *id {
            return Some(group.founder_name.clone());
        }
        // `entries` is in id order: the first Add found has the smallest id.
        self.entries.values().find_map(|s| match &s.parsed {
            Parsed::Add { subject, name } if subject == id => Some(name.clone()),
            _ => None,
        })
    }

    /// Who added `id` according to the stored log, member or not: the signer of
    /// its stored Add with the smallest id, preferring a revoked signer (whose
    /// retirement can have un-admitted `id`, local trust rule 13). `None` when no
    /// other device's Add names `id` (never `id` itself).
    pub fn introducer_of(&self, id: &DeviceId) -> Option<DeviceId> {
        let signers = || {
            self.entries.values().filter_map(|s| match &s.parsed {
                Parsed::Add { subject, .. } if subject == id && s.signer != *id => Some(s.signer),
                _ => None,
            })
        };
        signers()
            .find(|d| self.derived.revoked.contains(d))
            .or_else(|| signers().next())
    }

    /// `id` signed at least one stored entry (the Genesis included).
    pub fn signed_any(&self, id: &DeviceId) -> bool {
        self.entries.values().any(|s| s.signer == *id)
    }

    /// `NotMember` unless `me` is active locally, then `RemovedElsewhere` unless it
    /// is also active in the global view (local trust rule 12).
    fn may_change_the_group(&self, me: &DeviceId) -> Result<(), MembershipError> {
        if !self.is_active(me) {
            return Err(MembershipError::NotMember);
        }
        if !self.derived.global_active.contains(me) {
            return Err(MembershipError::RemovedElsewhere);
        }
        Ok(())
    }

    /// Signs an Add of `subject` (rule 8) on the heads of the clean set. In this
    /// order: `LogFull` if the log is saturated; `NotMember` unless this machine is
    /// active locally, `RemovedElsewhere` unless it is also active globally;
    /// `Ok(())` without signing if the subject is active; `Revoked` if any stored
    /// Revoke names the subject; `GroupFull` with [`MAX_MEMBERS`] active; `LogFull`
    /// if the entries would not fit.
    pub fn add(
        &mut self,
        identity: &Identity,
        subject: DeviceId,
        name: &str,
        now_ms: u64,
    ) -> Result<(), MembershipError> {
        let group_id = self.group_id().ok_or(MembershipError::NoGroup)?;
        if self.is_saturated() {
            return Err(MembershipError::LogFull);
        }
        self.may_change_the_group(&identity.device_id())?;
        if self.is_active(&subject) {
            return Ok(());
        }
        if self.derived.global_revoked.contains(&subject) {
            return Err(MembershipError::Revoked);
        }
        if self.derived.active.len() >= MAX_MEMBERS {
            return Err(MembershipError::GroupFull);
        }
        let entry = Entry {
            group_id: group_id.to_vec(),
            created_ms: now_ms,
            kind: Some(Kind::Add(Add {
                subject: subject.0.to_vec(),
                subject_name: bounded_name(name).to_string(),
            })),
            parents: Vec::new(),
        };
        let heads = self.heads();
        self.sign_local(identity, now_ms, Some(entry), heads)
            .map(|_| ())
    }

    /// Signs a Revoke of `subject` (rule 8) on the heads of the clean set. In this
    /// order: `LogFull` if the log is saturated; `NotMember` unless this machine is
    /// active locally, `RemovedElsewhere` unless it is also active globally;
    /// `SelfRevoke` for this machine; `NotMember` unless the subject is active;
    /// `LastPeer` with two members left; `LogFull` if the entries would not fit.
    pub fn revoke(
        &mut self,
        identity: &Identity,
        subject: DeviceId,
        now_ms: u64,
    ) -> Result<(), MembershipError> {
        let group_id = self.group_id().ok_or(MembershipError::NoGroup)?;
        if self.is_saturated() {
            return Err(MembershipError::LogFull);
        }
        let me = identity.device_id();
        self.may_change_the_group(&me)?;
        if subject == me {
            return Err(MembershipError::SelfRevoke);
        }
        if !self.is_active(&subject) {
            return Err(MembershipError::NotMember);
        }
        if self.derived.active.len() <= 2 {
            return Err(MembershipError::LastPeer);
        }
        let entry = Entry {
            group_id: group_id.to_vec(),
            created_ms: now_ms,
            kind: Some(Kind::Revoke(Revoke {
                subject: subject.0.to_vec(),
            })),
            parents: Vec::new(),
        };
        // The entry cap (LogFull) is checked in `sign_local`, before anything is
        // signed.
        let heads = self.heads();
        self.sign_local(identity, now_ms, Some(entry), heads)
            .map(|_| ())
    }

    /// Signs this machine's permanent retirement, a self-revocation (`Revoke` whose
    /// subject is its signer), on the heads of the clean set (rule 8; Task 13 uses
    /// it for identity rotation). `LogFull` if the log is saturated or the entries
    /// would not fit; `NotMember` unless this machine is active locally;
    /// `RemovedElsewhere` unless it is also active globally (local trust rule 12);
    /// no `LastPeer` rule. Returns the retirement (signed last, after any chain).
    pub fn retire(
        &mut self,
        identity: &Identity,
        now_ms: u64,
    ) -> Result<SignedEntry, MembershipError> {
        let group_id = self.group_id().ok_or(MembershipError::NoGroup)?;
        if self.is_saturated() {
            return Err(MembershipError::LogFull);
        }
        let me = identity.device_id();
        self.may_change_the_group(&me)?;
        let entry = Entry {
            group_id: group_id.to_vec(),
            created_ms: now_ms,
            kind: Some(Kind::Revoke(Revoke {
                subject: me.0.to_vec(),
            })),
            parents: Vec::new(),
        };
        let heads = self.heads();
        let mut signed = self.sign_local(identity, now_ms, Some(entry), heads)?;
        Ok(signed.pop().expect("the retirement is signed last"))
    }

    /// Entries this machine's automatic entries build on (local trust rule 5): the
    /// maximal entries of the clean set `C` (every stored entry with no stored
    /// child without strict mode; Genesis included, entries of revoked signers
    /// too: survivors need their past), in id order. Empty without a group.
    pub fn heads(&self) -> Vec<EntryId> {
        let clean = &self.derived.clean;
        let named: BTreeSet<&EntryId> = clean
            .iter()
            .filter_map(|id| self.entries.get(id))
            .flat_map(|s| &s.parents)
            .collect();
        clean
            .iter()
            .filter(|id| !named.contains(id))
            .copied()
            .collect()
    }

    /// Every stored entry with no stored child, in id order: what a pin names.
    fn stored_heads(&self) -> Vec<EntryId> {
        let named: BTreeSet<&EntryId> = self.entries.values().flat_map(|s| &s.parents).collect();
        self.entries
            .keys()
            .filter(|id| !named.contains(id))
            .copied()
            .collect()
    }

    /// Signs the chain of checkpoints that names every head of the clean set (each
    /// link names up to [`MAX_PARENTS`] ids, the previous link of the chain
    /// first), merges it in one `merge` call and returns it. Atomic: nothing is
    /// signed on an error (rule 8). The signer must have been admitted in that
    /// past (rule 1), not necessarily be active: `NotMember` otherwise; `LogFull`
    /// if the log is saturated or the chain would not fit.
    pub fn checkpoint(
        &mut self,
        identity: &Identity,
        now_ms: u64,
    ) -> Result<Vec<SignedEntry>, MembershipError> {
        self.group_id().ok_or(MembershipError::NoGroup)?;
        if self.is_saturated() {
            return Err(MembershipError::LogFull);
        }
        let heads = self.heads();
        self.sign_local(identity, now_ms, None, heads)
    }

    /// Signs a Checkpoint (a chain if needed) naming EVERY head of the stored set
    /// (local trust rule 6): its past is the whole stored history, which this
    /// machine thereby accepts. Called only at the end of a join and when strict
    /// mode is turned on (Task 10). Same atomicity, validity and `LogFull` rules as
    /// `checkpoint`; allowed while `removed_elsewhere()` (only being admitted
    /// counts). `identity` must be this machine (`trust().me`): `NotMember`
    /// otherwise.
    pub fn pin(
        &mut self,
        identity: &Identity,
        now_ms: u64,
    ) -> Result<Vec<SignedEntry>, MembershipError> {
        self.group_id().ok_or(MembershipError::NoGroup)?;
        if self.is_saturated() {
            return Err(MembershipError::LogFull);
        }
        if self.trust.me != Some(identity.device_id()) {
            return Err(MembershipError::NotMember);
        }
        let heads = self.stored_heads();
        self.sign_local(identity, now_ms, None, heads)
    }

    /// The heads in chain order (rule 8): first the smallest head whose past
    /// (itself included) holds an Add of `me` (unchanged for the founder), then
    /// the others in id order.
    fn chain_heads(dag: &Dag, me: DeviceId, mut heads: Vec<EntryId>) -> Vec<EntryId> {
        let Some(&me) = dag.device_numbers.get(&me) else {
            return heads;
        };
        if me == FOUNDER {
            return heads;
        }
        let mut mine: Bits = [0; WORDS];
        for (i, node) in dag.nodes.iter().enumerate() {
            if node.kind == NodeKind::Add && node.subject == me {
                set_bit(&mut mine, i);
            }
        }
        let holds_mine = |id: &EntryId| {
            let p = dag.position[id] as usize;
            has_bit(&mine, p) || dag.past[p].iter().zip(&mine).any(|(a, b)| a & b != 0)
        };
        if let Some(k) = heads.iter().position(holds_mine) {
            let first = heads.remove(k);
            heads.insert(0, first);
        }
        heads
    }

    /// Signs `entry` (without parents yet; `None`: a checkpoint chain only) on the
    /// heads `base` (id order), with the checkpoint chain it needs when they do not fit
    /// in it (the entry then names only the chain's last link), after checking
    /// every entry to sign with rule 1 and the entry cap; merges everything in one
    /// `merge` call and returns every entry signed. Nothing is signed on an error.
    fn sign_local(
        &mut self,
        identity: &Identity,
        now_ms: u64,
        entry: Option<Entry>,
        base: Vec<EntryId>,
    ) -> Result<Vec<SignedEntry>, MembershipError> {
        let group = self.group.clone().ok_or(MembershipError::NoGroup)?;
        let me = identity.device_id();
        // Under strict mode only this machine signs: its entries are what extends
        // the accepted history (local trust rule 1).
        if self.trust.strict && self.trust.me != Some(me) {
            return Err(MembershipError::NotMember);
        }
        let signing = match &entry {
            None => chain_shape(base.len()).len(),
            Some(e) if base.len() <= parent_room(e).max(1) => 1,
            Some(_) => chain_shape(base.len()).len() + 1,
        };
        if self.entries.len() + signing > MAX_ENTRIES {
            return Err(MembershipError::LogFull);
        }
        let mut cost = Cost::default();
        let dag = resolve(&group, &self.entries, &BTreeMap::new(), &mut cost);
        // The past every entry signed here builds on: `base` and its pasts (the
        // clean set for automatic entries, the stored set for a pin).
        let mut base_past: Bits = [0; WORDS];
        dag.extend_past(
            &mut base_past,
            base.iter().map(|h| dag.position[h]),
            &mut cost,
        );
        let heads = Self::chain_heads(&dag, me, base.clone());
        let chained = match &entry {
            None => true,
            Some(e) => heads.len() > parent_room(e).max(1),
        };
        let shape = if chained {
            chain_shape(heads.len())
        } else {
            Vec::new()
        };
        // Rule 1 on the past each link will have: the heads it names so far, their
        // pasts and the earlier links (Checkpoints: they count only in its size).
        let me_number = dag.device_numbers.get(&me).copied();
        let mut past: Bits = [0; WORDS];
        for (k, range) in shape.iter().enumerate() {
            let positions = heads[range.clone()].iter().map(|h| dag.position[h]);
            dag.extend_past(&mut past, positions, &mut cost);
            let admitted = me_number.is_some_and(|n| dag.named_by_an_add(n, &past, &mut cost));
            if !admitted || count(&past) + k > MAX_ENTRIES {
                return Err(MembershipError::NotMember);
            }
        }
        // The final entry's past is `base_past` plus the chain, which changes
        // nothing that counts: the signer must be active there.
        if let Some(e) = &entry {
            let mut eval = Eval::default();
            eval.run(&dag, &base_past, &mut cost);
            if !me_number.is_some_and(|n| eval.is_active(n)) {
                return Err(MembershipError::NotMember);
            }
            if matches!(e.kind, Some(Kind::Add(_))) && eval.active >= MAX_MEMBERS {
                return Err(MembershipError::GroupFull);
            }
        }
        let mut signed = if chained {
            checkpoint_chain(identity, &group.id[..], now_ms, &heads)
        } else {
            Vec::new()
        };
        if let Some(mut e) = entry {
            e.parents = match signed.last() {
                Some(link) => parent_bytes(&[entry_id(link)]),
                None => parent_bytes(&base),
            };
            signed.push(sign(identity, &e));
        }
        self.merge(signed.clone());
        debug_assert!(signed
            .iter()
            .all(|e| self.entries.contains_key(&entry_id(e))));
        Ok(signed)
    }

    /// Recomputes the state from the stored set and the trust (rule 3, local trust
    /// rules 1–7), `dag` being the stored set's order: `AH`, `S`, `C` and the
    /// counted set `C ∪ SR(W)` as bitsets, then the global view `active(W)`, the
    /// local view `active(C ∪ SR(W))` and the pending changes.
    fn recompute(&mut self, dag: &Dag, cost: &mut Cost) {
        let Some(group) = self.group.clone() else {
            self.derived = Derived::default();
            return;
        };
        let n = dag.len();
        let number = |d: &DeviceId| dag.device_numbers.get(d).copied();
        let me = self.trust.me.as_ref().and_then(number);
        let approved: BTreeSet<u32> = self.trust.approved.iter().filter_map(number).collect();
        // AH: the entries of `me` and their pasts.
        let mut accepted: Bits = [0; WORDS];
        for i in 0..n {
            if Some(dag.nodes[i].signer) == me {
                for (w, x) in accepted.iter_mut().zip(&dag.past[i]) {
                    *w |= x;
                }
                set_bit(&mut accepted, i);
            }
        }
        // S (strict only): the Adds and Revokes signed by neither `me` nor an
        // approved device, not in AH. A Checkpoint grants and removes nothing, so it
        // is never a root (user decision of 2026-11-30); one over a suspended entry
        // is still outside C below, since C examines the whole past.
        let mut suspended: Bits = [0; WORDS];
        if self.trust.strict {
            for (i, node) in dag.nodes.iter().enumerate() {
                if matches!(node.kind, NodeKind::Add | NodeKind::Revoke)
                    && Some(node.signer) != me
                    && !approved.contains(&node.signer)
                    && !has_bit(&accepted, i)
                {
                    set_bit(&mut suspended, i);
                }
            }
        }
        // C: no suspended entry in `{e} ∪ past(e)`; the counted set adds SR(W).
        let mut clean: Bits = [0; WORDS];
        let mut counted: Bits = [0; WORDS];
        let mut judging: Bits = [0; WORDS];
        for (i, node) in dag.nodes.iter().enumerate() {
            let touches = has_bit(&suspended, i)
                || dag.past[i].iter().zip(&suspended).any(|(a, b)| a & b != 0);
            let retirement = node.kind == NodeKind::Revoke && node.subject == node.signer;
            if !touches {
                set_bit(&mut clean, i);
            }
            if !touches || retirement {
                set_bit(&mut counted, i);
                if node.kind == NodeKind::Revoke {
                    set_bit(&mut judging, i);
                }
            }
        }
        cost.operations += (2 * n * WORDS) as u64;
        let saturated = self.is_saturated();
        let device = |n: u32| dag.devices[n as usize];
        let revoked_in = |set: &Bits| -> BTreeSet<DeviceId> {
            ones(set)
                .filter(|&i| dag.nodes[i].kind == NodeKind::Revoke)
                .map(|i| device(dag.nodes[i].subject))
                .collect()
        };
        let mut eval = Eval::default();
        // The global view `active(W)` (local trust rule 12).
        let mut global_active = BTreeSet::new();
        if !saturated {
            eval.run(dag, &dag.all(), cost);
            global_active = (0..dag.devices.len() as u32)
                .filter(|&d| eval.is_active(d))
                .map(device)
                .collect();
        }
        let global_revoked = revoked_in(&dag.all());
        // The local view `active(C ∪ SR(W))` (local trust rule 4).
        let revoked = revoked_in(&counted);
        let mut active = BTreeMap::new();
        if !saturated {
            eval.run(dag, &counted, cost);
            // Per subject, the sound Add with the smallest id whose signer is admitted.
            let mut introductions: BTreeMap<u32, (EntryId, u32)> = BTreeMap::new();
            for (k, &a) in eval.adds.iter().enumerate() {
                let node = dag.nodes[a as usize];
                if !eval.sound[k] || !eval.is_admitted(node.signer) {
                    continue;
                }
                let id = dag.ids[a as usize];
                introductions
                    .entry(node.subject)
                    .and_modify(|best| {
                        if id < best.0 {
                            *best = (id, node.signer);
                        }
                    })
                    .or_insert((id, node.signer));
            }
            for (n, &device) in dag.devices.iter().enumerate() {
                let n = n as u32;
                if !eval.is_active(n) {
                    continue;
                }
                let info = if n == FOUNDER {
                    MemberInfo {
                        id: device,
                        name: group.founder_name.clone(),
                        introduced_by: None,
                        introducer_revoked: false,
                    }
                } else {
                    // Every admitted device but the founder has a sound Add from an
                    // admitted signer.
                    let Some(&(id, signer)) = introductions.get(&n) else {
                        continue;
                    };
                    let name = match self.entries.get(&id).map(|s| &s.parsed) {
                        Some(Parsed::Add { name, .. }) => name.clone(),
                        _ => String::new(),
                    };
                    let introducer = dag.devices[signer as usize];
                    MemberInfo {
                        id: device,
                        name,
                        introduced_by: Some(introducer),
                        introducer_revoked: revoked.contains(&introducer),
                    }
                };
                active.insert(device, info);
            }
        }
        // Local trust rule 7: entries outside C that are Adds of a subject not
        // active locally, or Revokes of another device than their signer.
        let mut pending = Vec::new();
        if !saturated {
            for (i, node) in dag.nodes.iter().enumerate() {
                if has_bit(&clean, i) {
                    continue;
                }
                let kind = match node.kind {
                    NodeKind::Add if !active.contains_key(&device(node.subject)) => {
                        PendingKind::Add {
                            subject: device(node.subject),
                        }
                    }
                    NodeKind::Revoke if node.subject != node.signer => PendingKind::Revoke {
                        subject: device(node.subject),
                    },
                    _ => continue,
                };
                let mut waits: Bits = dag.past[i];
                set_bit(&mut waits, i);
                for (w, s) in waits.iter_mut().zip(&suspended) {
                    *w &= s;
                }
                pending.push(PendingChange {
                    id: dag.ids[i],
                    signer: device(node.signer),
                    kind,
                    waits_for: ones(&waits).map(|j| device(dag.nodes[j].signer)).collect(),
                });
            }
            pending.sort_by_key(|c| c.id);
        }
        let suspended_revokers = ones(&suspended)
            .filter(|&i| dag.nodes[i].kind == NodeKind::Revoke)
            .map(|i| device(dag.nodes[i].signer))
            .collect();
        let ids = |bits: &Bits| -> BTreeSet<EntryId> { ones(bits).map(|i| dag.ids[i]).collect() };
        self.derived = Derived {
            suspended_revokers,
            revoked,
            active,
            global_revoked,
            global_active,
            accepted: ids(&accepted),
            suspended: ids(&suspended),
            clean: ids(&clean),
            judging: ids(&judging),
            pending,
        };
    }

    /// The same log evaluated with `trust` (tests: a trust set without a pin).
    #[cfg(test)]
    fn with_trust(mut self, trust: LocalTrust) -> Self {
        self.trust = trust;
        self.refresh();
        self
    }

    /// `AH` (local trust rule 1).
    #[cfg(test)]
    fn accepted_ids(&self) -> BTreeSet<EntryId> {
        self.derived.accepted.clone()
    }

    /// `S` (local trust rule 2).
    #[cfg(test)]
    fn suspended_ids(&self) -> BTreeSet<EntryId> {
        self.derived.suspended.clone()
    }

    /// `C` (local trust rule 3): the entries whose Adds and Revokes count.
    #[cfg(test)]
    fn counted_ids(&self) -> BTreeSet<EntryId> {
        self.derived.clean.clone()
    }

    /// `J = Revokes(C) ∪ SR(W)` (local trust rule 9): the Revokes that revoke and
    /// judge soundness locally.
    #[cfg(test)]
    fn judging_ids(&self) -> BTreeSet<EntryId> {
        self.derived.judging.clone()
    }
}

/// Checkpoints signed by `identity` that name every id of `heads`, in order, with
/// the shape of [`chain_shape`]. One link at least.
fn checkpoint_chain(
    identity: &Identity,
    group_id: &[u8],
    now_ms: u64,
    heads: &[EntryId],
) -> Vec<SignedEntry> {
    let mut chain: Vec<SignedEntry> = Vec::new();
    for range in chain_shape(heads.len()) {
        let mut parents: Vec<EntryId> = chain.last().map(entry_id).into_iter().collect();
        parents.extend_from_slice(&heads[range]);
        let link = sign(
            identity,
            &Entry {
                group_id: group_id.to_vec(),
                created_ms: now_ms,
                kind: Some(Kind::Checkpoint(Checkpoint {})),
                parents: parent_bytes(&parents),
            },
        );
        // A Checkpoint with MAX_PARENTS parents takes at most 507 bytes.
        debug_assert!(link.payload.len() <= MAX_ENTRY_PAYLOAD_BYTES);
        chain.push(link);
    }
    chain
}

/// The bytes of `group.pb` for `payload` (an encoded `StoredGroup`): magic,
/// version (u32 LE), payload length (u64 LE), BLAKE3-256 of the payload, payload.
fn group_file(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(GROUP_FILE_HEADER + payload.len());
    out.extend_from_slice(GROUP_FILE_MAGIC);
    out.extend_from_slice(&GROUP_FILE_VERSION.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(blake3::hash(payload).as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Local trust rule 10 on the bytes of `group.pb`: `None` if anything is wrong
/// (the file is then corrupt as a whole), `Some(None)` for a valid file without
/// entries, else the log with the stored trust of `me`. Never panics; the work is
/// bounded by the payload bound and [`MAX_STORED_ENTRIES`].
fn decode_group_file(bytes: &[u8], me: DeviceId) -> Option<Option<Membership>> {
    let (header, payload) = bytes.split_at_checked(GROUP_FILE_HEADER)?;
    let (magic, rest) = header.split_at(GROUP_FILE_MAGIC.len());
    let (version, rest) = rest.split_at(4);
    let (length, hash) = rest.split_at(8);
    if magic != GROUP_FILE_MAGIC
        || u32::from_le_bytes(version.try_into().ok()?) != GROUP_FILE_VERSION
        || u64::from_le_bytes(length.try_into().ok()?) != payload.len() as u64
        || payload.len() > MAX_GROUP_PAYLOAD_BYTES
        || blake3::hash(payload).as_bytes() != hash
    {
        return None;
    }
    let stored = StoredGroup::decode(payload).ok()?;
    if stored.entries.len() > MAX_STORED_ENTRIES || stored.approved.len() > MAX_APPROVED {
        return None;
    }
    let approved: BTreeSet<DeviceId> = stored
        .approved
        .iter()
        .map(|a| DeviceId::from_slice(a))
        .collect::<Option<_>>()?;
    if stored.entries.is_empty() {
        return Some(None);
    }
    let count = stored.entries.len();
    let mut m = Membership::from_entries(stored.entries);
    // Every entry re-validates with the stored set as its own union: none dropped
    // (a duplicate, an invalid entry or one of another group is corruption).
    if m.group.is_none() || m.entries.len() != count {
        return None;
    }
    m.trust = LocalTrust {
        me: Some(me),
        strict: stored.strict,
        approved,
    };
    m.refresh();
    Some(Some(m))
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use hyphen_proto::v1::{
        entry::Kind, Add, Checkpoint, Entry, Genesis, MembershipSync, Revoke, SignedEntry,
    };
    use prost::Message;

    fn ids() -> (Identity, Identity, Identity, Identity) {
        (
            Identity::generate("pc-a"),
            Identity::generate("pc-b"),
            Identity::generate("pc-c"),
            Identity::generate("pc-d"),
        )
    }

    // --- Helpers signing raw entries (also used by the causal-rule tests) ---

    fn signed_with(context: &[u8], identity: &Identity, entry: &Entry) -> SignedEntry {
        let payload = entry.encode_to_vec();
        let mut msg = context.to_vec();
        msg.extend_from_slice(&payload);
        SignedEntry {
            payload,
            signer: identity.device_id().0.to_vec(),
            signature: identity.sign(&msg).to_vec(),
        }
    }

    /// `entry` signed as this version signs (`hyphen-entry/2`).
    fn v2_signed(identity: &Identity, entry: &Entry) -> SignedEntry {
        signed_with(b"hyphen-entry/2", identity, entry)
    }

    /// `entry` signed as Hyphen 0.1.x signed (`hyphen-entry/1`).
    fn old_signed(identity: &Identity, entry: &Entry) -> SignedEntry {
        signed_with(b"hyphen-entry/1", identity, entry)
    }

    fn ids_of(parents: &[&SignedEntry]) -> Vec<Vec<u8>> {
        parents.iter().map(|p| entry_id(p).to_vec()).collect()
    }

    fn v2_add(
        signer: &Identity,
        gid: &GroupId,
        ms: u64,
        subject: &Identity,
        parents: &[&SignedEntry],
    ) -> SignedEntry {
        v2_signed(
            signer,
            &Entry {
                group_id: gid.to_vec(),
                created_ms: ms,
                kind: Some(Kind::Add(Add {
                    subject: subject.device_id().0.to_vec(),
                    subject_name: "n".into(),
                })),
                parents: ids_of(parents),
            },
        )
    }

    fn v2_revoke_raw(
        signer: &Identity,
        gid: &GroupId,
        ms: u64,
        subject: [u8; 32],
        parents: &[&SignedEntry],
    ) -> SignedEntry {
        v2_signed(
            signer,
            &Entry {
                group_id: gid.to_vec(),
                created_ms: ms,
                kind: Some(Kind::Revoke(Revoke {
                    subject: subject.to_vec(),
                })),
                parents: ids_of(parents),
            },
        )
    }

    fn v2_revoke(
        signer: &Identity,
        gid: &GroupId,
        ms: u64,
        subject: &Identity,
        parents: &[&SignedEntry],
    ) -> SignedEntry {
        v2_revoke_raw(signer, gid, ms, subject.device_id().0, parents)
    }

    fn v2_checkpoint(
        signer: &Identity,
        gid: &GroupId,
        ms: u64,
        parents: &[&SignedEntry],
    ) -> SignedEntry {
        v2_signed(
            signer,
            &Entry {
                group_id: gid.to_vec(),
                created_ms: ms,
                kind: Some(Kind::Checkpoint(Checkpoint {})),
                parents: ids_of(parents),
            },
        )
    }

    fn decoded(e: &SignedEntry) -> Entry {
        Entry::decode(e.payload.as_slice()).unwrap()
    }

    fn parents_of(e: &SignedEntry) -> Vec<EntryId> {
        decoded(e)
            .parents
            .iter()
            .map(|p| EntryId::try_from(p.as_slice()).unwrap())
            .collect()
    }

    /// The stored Add of `subject`.
    fn add_of(m: &Membership, subject: &Identity) -> SignedEntry {
        let subject = subject.device_id().0.to_vec();
        m.entries()
            .into_iter()
            .find(|e| matches!(decoded(e).kind, Some(Kind::Add(a)) if a.subject == subject))
            .expect("no Add of the subject")
    }

    fn active_set(m: &Membership) -> BTreeSet<DeviceId> {
        m.active_members().into_iter().map(|x| x.id).collect()
    }

    /// A group founded by `a`, plus the given entries (the closure gets the group
    /// id and the Genesis), loaded in both orders.
    fn build(
        a: &Identity,
        extra: impl FnOnce(&GroupId, &SignedEntry) -> Vec<SignedEntry>,
    ) -> Membership {
        let base = Membership::create_group(a, "pc-a", 1);
        let gid = base.group_id().unwrap();
        let genesis = base.entries().remove(0);
        let mut all = base.entries();
        all.extend(extra(&gid, &genesis));
        let forward = Membership::from_entries(all.clone());
        let backward = Membership::from_entries(all.into_iter().rev().collect());
        assert_eq!(forward.active_members(), backward.active_members());
        forward
    }

    // --- 0.2.0 format: ids, parents, checkpoints, the break with 0.1.x ---

    #[test]
    fn new_entries_carry_parents() {
        let (a, b, c, _) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        let genesis = m.entries().remove(0);
        assert!(decoded(&genesis).parents.is_empty());
        assert_eq!(m.heads(), vec![entry_id(&genesis)]);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        let add_b = add_of(&m, &b);
        assert_eq!(parents_of(&add_b), vec![entry_id(&genesis)]);
        m.add(&a, c.device_id(), "pc-c", 3).unwrap();
        let add_c = add_of(&m, &c);
        assert_eq!(parents_of(&add_c), vec![entry_id(&add_b)]);
        assert_eq!(m.heads(), vec![entry_id(&add_c)]);
        // The parents survive a reload.
        let reloaded = Membership::from_entries(m.entries());
        assert_eq!(reloaded.heads(), m.heads());
    }

    #[test]
    fn entry_id_ignores_the_signature_and_is_domain_separated() {
        let (a, ..) = ids();
        let e = Membership::create_group(&a, "pc-a", 1).entries().remove(0);
        let mut other_signature = e.clone();
        other_signature.signature[0] ^= 1;
        assert_eq!(entry_id(&e), entry_id(&other_signature));
        let mut v2 = b"hyphen-entry-id/2".to_vec();
        v2.extend_from_slice(&e.signer);
        v2.extend_from_slice(&e.payload);
        assert_eq!(entry_id(&e), *blake3::hash(&v2).as_bytes());
        assert_ne!(entry_id(&e), *blake3::hash(&e.payload).as_bytes());
        let mut v1 = b"hyphen-entry-id/1".to_vec();
        v1.extend_from_slice(&e.signer);
        v1.extend_from_slice(&e.payload);
        assert_ne!(entry_id(&e), *blake3::hash(&v1).as_bytes());
        // The signer is part of the id.
        let (b, ..) = ids();
        let resigned = v2_signed(&b, &decoded(&e));
        assert_ne!(entry_id(&e), entry_id(&resigned));
    }

    #[test]
    fn parent_rules_are_enforced() {
        let (a, b, ..) = ids();
        let m = Membership::create_group(&a, "pc-a", 1);
        let g = m.group_id().unwrap();
        let genesis = m.entries().remove(0);
        let add_entry = |parents: Vec<Vec<u8>>| Entry {
            group_id: g.to_vec(),
            created_ms: 2,
            kind: Some(Kind::Add(Add {
                subject: b.device_id().0.to_vec(),
                subject_name: "pc-b".into(),
            })),
            parents,
        };
        let distinct = |n: u8| (0..n).map(|i| vec![i; 32]).collect::<Vec<_>>();
        let gid_parent = vec![entry_id(&genesis).to_vec()];
        let refused = vec![
            v2_signed(&a, &add_entry(distinct(15))),
            v2_signed(&a, &add_entry(vec![vec![1; 31]])),
            v2_signed(&a, &add_entry(vec![vec![1; 32], vec![1; 32]])),
            v2_signed(&a, &add_entry(Vec::new())),
            v2_revoke(&a, &g, 3, &b, &[]),
            v2_checkpoint(&a, &g, 4, &[]),
        ];
        for e in refused {
            let mut copy = m.clone();
            let out = copy.merge(vec![e]);
            assert_eq!(out, MergeOutcome::default());
            assert_eq!(copy.entries(), m.entries());
        }
        // A Genesis with a parent defines no group.
        let genesis_with_parent = v2_signed(
            &b,
            &Entry {
                group_id: vec![9; 16],
                created_ms: 1,
                kind: Some(Kind::Genesis(Genesis {
                    founder_name: "pc-b".into(),
                })),
                parents: gid_parent.clone(),
            },
        );
        assert_eq!(
            Membership::from_entries(vec![genesis_with_parent]).group_id(),
            None
        );
        // The bounds themselves (15 parents never fit the payload bound anyway).
        assert!(checked_parents(&distinct(15), false).is_none());
        assert!(checked_parents(&distinct(14), false).is_some());
        assert!(checked_parents(&[], false).is_none());
        assert!(checked_parents(&[], true).is_some());
        assert!(checked_parents(&gid_parent, true).is_none());
        // The same Add with one valid parent is stored.
        let mut ok = m.clone();
        ok.merge(vec![v2_signed(&a, &add_entry(gid_parent))]);
        assert!(ok.is_active(&b.device_id()));
    }

    #[test]
    fn old_signatures_never_verify_and_ours_never_verify_as_old() {
        let (a, b, ..) = ids();
        let m = Membership::create_group(&a, "pc-a", 1);
        let g = m.group_id().unwrap();
        let genesis = m.entries().remove(0);
        let old_genesis = old_signed(&a, &decoded(&genesis));
        assert_eq!(old_genesis.payload, genesis.payload, "same payload bytes");
        assert_eq!(Membership::from_entries(vec![old_genesis]).group_id(), None);
        let valid_add = v2_add(&a, &g, 2, &b, &[&genesis]);
        let old_add = old_signed(&a, &decoded(&valid_add));
        assert_eq!(old_add.payload, valid_add.payload);
        let mut merged = m.clone();
        assert_eq!(merged.merge(vec![old_add]), MergeOutcome::default());
        assert!(!merged.is_active(&b.device_id()));
        assert_eq!(merged.entries(), m.entries());
        // Ours, checked as 0.1.x checks.
        for e in [&genesis, &valid_add] {
            let mut msg = b"hyphen-entry/1".to_vec();
            msg.extend_from_slice(&e.payload);
            assert!(!verify(&a.device_id(), &msg, &e.signature));
        }
        // The control: the v2 Add is accepted.
        merged.merge(vec![valid_add]);
        assert!(merged.is_active(&b.device_id()));
    }

    /// A group {h, b, c} whose log has 40 heads: 40 concurrent checkpoints of h,
    /// each signed on its own copy of one state.
    fn forty_heads() -> (Membership, Identity, Identity) {
        let (h, b, c, _) = ids();
        let mut m = Membership::create_group(&h, "pc-h", 1);
        m.add(&h, b.device_id(), "pc-b", 2).unwrap();
        m.add(&h, c.device_id(), "pc-c", 3).unwrap();
        let base = m.clone();
        for i in 0..40 {
            let mut copy = base.clone();
            let chain = copy.checkpoint(&h, 100 + i).unwrap();
            assert_eq!(chain.len(), 1);
            m.merge(chain);
        }
        assert_eq!(m.heads().len(), 40);
        (m, h, b)
    }

    #[test]
    fn entries_fit_the_payload_bound() {
        let (mut m, h, b) = forty_heads();
        let heads: BTreeSet<EntryId> = m.heads().into_iter().collect();
        let before: BTreeSet<EntryId> = m.entries().iter().map(entry_id).collect();
        m.revoke(&h, b.device_id(), 500).unwrap();
        assert!(!m.is_active(&b.device_id()));
        for e in m.entries() {
            assert!(e.payload.len() <= MAX_ENTRY_PAYLOAD_BYTES);
            assert!(parents_of(&e).len() <= MAX_PARENTS);
        }
        let new: BTreeMap<EntryId, SignedEntry> = m
            .entries()
            .into_iter()
            .map(|e| (entry_id(&e), e))
            .filter(|(id, _)| !before.contains(id))
            .collect();
        let revoke = new
            .values()
            .find(|e| matches!(decoded(e).kind, Some(Kind::Revoke(_))))
            .unwrap()
            .clone();
        let revoke_parents = parents_of(&revoke);
        assert_eq!(revoke_parents.len(), 1, "only the last link");
        // Walking the chain back reaches every head.
        let mut reached: BTreeSet<EntryId> = BTreeSet::new();
        let mut stack = revoke_parents;
        while let Some(id) = stack.pop() {
            match new.get(&id) {
                Some(link) => {
                    assert!(matches!(decoded(link).kind, Some(Kind::Checkpoint(_))));
                    stack.extend(parents_of(link));
                }
                None => {
                    reached.insert(id);
                }
            }
        }
        assert_eq!(reached, heads);
        assert_eq!(
            new.len(),
            1 + 3,
            "three links (14 + 13 + 13) and the Revoke"
        );
        assert_eq!(m.heads(), vec![entry_id(&revoke)]);
    }

    #[test]
    fn checkpoint_is_one_merge() {
        let (mut m, h, _) = forty_heads();
        let calls = m.merge_calls;
        let chain = m.checkpoint(&h, 900).unwrap();
        assert_eq!(m.merge_calls - calls, 1);
        assert_eq!(chain.len(), 3);
        assert_eq!(m.heads(), vec![entry_id(chain.last().unwrap())]);
        // The links name the previous one first.
        assert_eq!(parents_of(&chain[1])[0], entry_id(&chain[0]));
        assert_eq!(parents_of(&chain[2])[0], entry_id(&chain[1]));
        // Without a group, or by a non-member: an error, nothing signed.
        let (x, ..) = ids();
        assert_eq!(
            Membership::empty().checkpoint(&x, 1),
            Err(MembershipError::NoGroup)
        );
        let entries = m.entries();
        assert_eq!(m.checkpoint(&x, 1), Err(MembershipError::NotMember));
        assert_eq!(m.entries(), entries);
    }

    #[test]
    fn old_membership_file_is_set_aside_unread() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join(OLD_FILE_NAME);
        std::fs::write(&old, b"not a log").unwrap();
        assert!(Membership::old_file_present(dir.path()));
        assert!(Membership::set_aside_old_file(dir.path()).unwrap());
        assert_eq!(
            std::fs::read(dir.path().join(OLD_FILE_SET_ASIDE)).unwrap(),
            b"not a log"
        );
        assert!(!old.exists());
        assert!(Membership::old_file_present(dir.path()));
        assert!(matches!(
            Membership::load(dir.path(), Identity::generate("me").device_id()).unwrap(),
            LoadOutcome::NoGroup
        ));
        let names = |d: &Path| -> Vec<String> {
            std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(names(dir.path()), vec![OLD_FILE_SET_ASIDE.to_string()]);
        assert!(!Membership::set_aside_old_file(dir.path()).unwrap());
        // A later set-aside replaces the earlier one.
        std::fs::write(&old, b"again").unwrap();
        assert!(Membership::set_aside_old_file(dir.path()).unwrap());
        assert_eq!(
            std::fs::read(dir.path().join(OLD_FILE_SET_ASIDE)).unwrap(),
            b"again"
        );
        Membership::delete_set_aside_old_file(dir.path()).unwrap();
        assert!(names(dir.path()).is_empty());
        assert!(!Membership::old_file_present(dir.path()));
        Membership::delete_set_aside_old_file(dir.path()).unwrap();
    }

    #[test]
    fn the_log_file_is_group_pb() {
        let (a, ..) = ids();
        let dir = tempfile::tempdir().unwrap();
        Membership::create_group(&a, "pc-a", 1)
            .save(dir.path())
            .unwrap();
        assert!(dir.path().join("group.pb").exists());
        assert!(!dir.path().join("membership.pb").exists());
        assert!(Membership::is_stored(dir.path()));
        // A 0.1.x file alone is not a stored log.
        let old = tempfile::tempdir().unwrap();
        std::fs::write(old.path().join("membership.pb"), b"x").unwrap();
        assert!(!Membership::is_stored(old.path()));
        Membership::delete(dir.path()).unwrap();
        assert!(!Membership::is_stored(dir.path()));
    }

    // --- Basic operations ---

    #[test]
    fn founder_is_active() {
        let (a, ..) = ids();
        let m = Membership::create_group(&a, "pc-a", 1);
        assert!(m.is_active(&a.device_id()));
        assert_eq!(m.active_members()[0].introduced_by, None);
    }

    #[test]
    fn add_then_roundtrip_through_entries() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        let m2 = Membership::from_entries(m.entries());
        assert!(m2.is_active(&b.device_id()));
        assert_eq!(m2.group_id(), m.group_id());
    }

    #[test]
    fn forged_signature_is_dropped() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        let mut entries = m.entries();
        for e in &mut entries {
            e.signature[0] ^= 1;
        }
        assert_eq!(Membership::from_entries(entries).group_id(), None);
    }

    #[test]
    fn outsider_cannot_add() {
        let (a, b, c, _) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        assert_eq!(
            m.add(&c, b.device_id(), "pc-b", 2),
            Err(MembershipError::NotMember)
        );
        assert!(!m.is_active(&b.device_id()));
    }

    #[test]
    fn revocation_wins_in_any_merge_order() {
        let (a, b, c, _) = ids();
        let mut base = Membership::create_group(&a, "pc-a", 1);
        base.add(&a, b.device_id(), "pc-b", 2).unwrap();
        base.add(&a, c.device_id(), "pc-c", 3).unwrap();
        let mut with_revoke = Membership::from_entries(base.entries());
        with_revoke.revoke(&a, b.device_id(), 4).unwrap();
        let all = with_revoke.entries();
        let forward = Membership::from_entries(all.clone());
        let backward = Membership::from_entries(all.into_iter().rev().collect());
        assert!(!forward.is_active(&b.device_id()));
        assert_eq!(forward.active_members(), backward.active_members());
    }

    #[test]
    fn self_revoke_and_last_peer_are_refused() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        assert_eq!(
            m.revoke(&a, a.device_id(), 3),
            Err(MembershipError::SelfRevoke)
        );
        assert_eq!(
            m.revoke(&a, b.device_id(), 3),
            Err(MembershipError::LastPeer)
        );
    }

    #[test]
    fn merge_reports_changes_and_ignores_other_groups() {
        let (a, b, c, _) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        let mut remote = Membership::from_entries(m.entries());
        remote.add(&a, b.device_id(), "pc-b", 2).unwrap();
        let out = m.merge(remote.entries());
        assert_eq!(out.joined.len(), 1);
        assert_eq!(out.joined[0].introduced_by, Some(a.device_id()));
        let other = Membership::create_group(&c, "pc-c", 1);
        assert_eq!(m.merge(other.entries()), MergeOutcome::default());
    }

    #[test]
    fn eleventh_member_is_refused() {
        let (a, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        for i in 0..9 {
            m.add(&a, Identity::generate("x").device_id(), "x", 2 + i)
                .unwrap();
        }
        assert_eq!(
            m.add(&a, Identity::generate("y").device_id(), "y", 99),
            Err(MembershipError::GroupFull)
        );
    }

    #[test]
    fn corrupted_log_is_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("group.pb"), [0xff; 40]).unwrap();
        let me = Identity::generate("me").device_id();
        assert!(matches!(
            Membership::load(dir.path(), me).unwrap(),
            LoadOutcome::Corrupt
        ));
        assert!(!dir.path().join("group.pb").exists());
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().any(|n| n.starts_with("group.pb.corrupt-")),
            "{names:?}"
        );
    }

    #[test]
    fn save_then_load() {
        let (a, ..) = ids();
        let dir = tempfile::tempdir().unwrap();
        let m = Membership::create_group(&a, "pc-a", 1);
        m.save(dir.path()).unwrap();
        let reloaded = loaded(dir.path(), &a);
        assert_eq!(reloaded.group_id(), m.group_id());
        assert_eq!(reloaded.entries(), m.entries());
        assert_eq!(reloaded.trust().me, Some(a.device_id()));
        // The file is the envelope of Task 9 rule 10.
        let bytes = std::fs::read(dir.path().join(FILE_NAME)).unwrap();
        assert_eq!(&bytes[..13], b"HYPHEN-GROUP\0");
        assert_eq!(&bytes[13..17], &1u32.to_le_bytes());
        let len = u64::from_le_bytes(bytes[17..25].try_into().unwrap()) as usize;
        assert_eq!(len, bytes.len() - GROUP_FILE_HEADER);
        assert_eq!(
            &bytes[25..57],
            blake3::hash(&bytes[GROUP_FILE_HEADER..]).as_bytes()
        );
    }

    // --- Additional hardening tests (beyond the brief) ---

    #[test]
    fn malformed_entries_are_dropped_without_panic() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        let gid = m.group_id().unwrap().to_vec();
        let parent = vec![entry_id(&m.entries()[0]).to_vec()];
        let bad_subject = Entry {
            group_id: gid.clone(),
            created_ms: 2,
            kind: Some(Kind::Add(Add {
                subject: vec![1; 31],
                subject_name: "x".into(),
            })),
            parents: parent.clone(),
        };
        let bad_revoke = Entry {
            group_id: gid.clone(),
            created_ms: 2,
            kind: Some(Kind::Revoke(Revoke {
                subject: vec![0; 3],
            })),
            parents: parent.clone(),
        };
        let no_kind = Entry {
            group_id: gid.clone(),
            created_ms: 2,
            kind: None,
            parents: parent.clone(),
        };
        let bad_group = Entry {
            group_id: vec![0; 15],
            created_ms: 2,
            kind: Some(Kind::Genesis(Genesis {
                founder_name: "x".into(),
            })),
            parents: Vec::new(),
        };
        let mut entries: Vec<SignedEntry> = [bad_subject, bad_revoke, no_kind, bad_group]
            .iter()
            .map(|e| v2_signed(&a, e))
            .collect();
        entries.push(SignedEntry {
            payload: vec![0xff; 20],
            signer: a.device_id().0.to_vec(),
            signature: vec![0; 64],
        });
        let mut short_signer = v2_signed(
            &a,
            &Entry {
                group_id: gid,
                created_ms: 3,
                kind: Some(Kind::Add(Add {
                    subject: b.device_id().0.to_vec(),
                    subject_name: "pc-b".into(),
                })),
                parents: parent,
            },
        );
        short_signer.signer.pop();
        entries.push(short_signer);
        let before = m.entries();
        assert_eq!(m.merge(entries.clone()), MergeOutcome::default());
        assert_eq!(m.entries(), before);
        assert_eq!(Membership::from_entries(entries).group_id(), None);
    }

    #[test]
    fn competing_genesis_for_same_group_is_ignored() {
        let (a, _, c, d) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 10);
        let gid = m.group_id().unwrap().to_vec();
        // c forges an earlier Genesis for a's group id, then adds d.
        let forged_genesis = v2_signed(
            &c,
            &Entry {
                group_id: gid.clone(),
                created_ms: 0,
                kind: Some(Kind::Genesis(Genesis {
                    founder_name: "evil".into(),
                })),
                parents: Vec::new(),
            },
        );
        let forged_add = v2_signed(
            &c,
            &Entry {
                group_id: gid,
                created_ms: 1,
                kind: Some(Kind::Add(Add {
                    subject: d.device_id().0.to_vec(),
                    subject_name: "pc-d".into(),
                })),
                parents: ids_of(&[&forged_genesis]),
            },
        );
        // c's Add names the forged Genesis, which is not stored: neither is stored.
        let before = m.entries();
        let out = m.merge(vec![forged_genesis, forged_add]);
        assert!(out.joined.is_empty() && out.revoked.is_empty());
        assert_eq!(m.entries(), before);
        assert!(!m.is_active(&c.device_id()));
        assert!(!m.is_active(&d.device_id()));
        // The forged Genesis is not retained, so a reload does not switch founder.
        let reloaded = Membership::from_entries(m.entries());
        assert!(reloaded.is_active(&a.device_id()));
        assert!(!reloaded.is_active(&c.device_id()));
    }

    #[test]
    fn duplicate_entries_are_deduplicated_and_ordered() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        let entries = m.entries();
        let mut doubled = entries.clone();
        doubled.extend(entries.iter().rev().cloned());
        assert_eq!(m.merge(doubled.clone()), MergeOutcome::default());
        assert_eq!(m.entries(), entries);
        assert_eq!(Membership::from_entries(doubled).entries(), entries);
        // In id order (rule 5).
        let ids: Vec<EntryId> = entries.iter().map(entry_id).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        let names: Vec<String> = m.active_members().into_iter().map(|x| x.name).collect();
        assert!(names.contains(&"pc-a".to_string()) && names.contains(&"pc-b".to_string()));
    }

    // --- Validity on the entry's own past ---

    #[test]
    fn genesis_tie_break_is_order_independent() {
        let (a, c, ..) = ids();
        let ga = Membership::create_group(&a, "pc-a", 1).entries().remove(0);
        // The same Genesis payload re-signed by another key is a distinct valid Genesis.
        let gc = v2_signed(&c, &decoded(&ga));
        assert_eq!(gc.payload, ga.payload);
        let x = Membership::from_entries(vec![ga.clone(), gc.clone()]);
        let y = Membership::from_entries(vec![gc.clone(), ga.clone()]);
        // The Genesis with the smallest id wins (created_ms is read by no rule).
        let expected = if entry_id(&ga) < entry_id(&gc) {
            a.device_id()
        } else {
            c.device_id()
        };
        assert_eq!(active_set(&x), BTreeSet::from([expected]));
        assert_eq!(x.active_members(), y.active_members());
        assert_eq!(x.entries(), y.entries());
    }

    #[test]
    fn revoked_machine_is_never_reinstated() {
        let (a, b, c, r) = ids();
        let x = Identity::generate("x");
        // r (added by b) revokes c concurrently with c's admission of x; x then
        // revokes r. Both revocations count; c's Add of x is not in the past of
        // c's revocation, so x is not admitted; neither r nor c comes back.
        let m = build(&a, |g, gen| {
            let add_b = v2_add(&a, g, 2, &b, &[gen]);
            let add_c = v2_add(&a, g, 3, &c, &[&add_b]);
            let add_r = v2_add(&b, g, 4, &r, &[&add_c]);
            let add_x = v2_add(&c, g, 5, &x, &[&add_r]);
            let revoke_r = v2_revoke(&x, g, 6, &r, &[&add_x]);
            let revoke_c = v2_revoke(&r, g, 7, &c, &[&add_r]);
            vec![add_b, add_c, add_r, add_x, revoke_r, revoke_c]
        });
        assert_eq!(m.entries().len(), 7, "every entry is valid in its past");
        assert_eq!(
            active_set(&m),
            BTreeSet::from([a.device_id(), b.device_id()])
        );
        assert_eq!(m.revoked(), BTreeSet::from([r.device_id(), c.device_id()]));
    }

    #[test]
    fn outsiders_adding_each_other_are_not_admitted() {
        let (h, o, p, _) = ids();
        let m = build(&h, |g, gen| {
            vec![v2_add(&o, g, 2, &p, &[gen]), v2_add(&p, g, 3, &o, &[gen])]
        });
        assert_eq!(m.entries().len(), 1, "an outsider's entry was stored");
        assert_eq!(active_set(&m), BTreeSet::from([h.device_id()]));
        // Also next to a real member, and in a cycle through it.
        let (x, y) = (Identity::generate("x"), Identity::generate("y"));
        let m = build(&h, |g, gen| {
            let add_p = v2_add(&h, g, 2, &p, &[gen]);
            vec![
                add_p.clone(),
                v2_add(&x, g, 3, &y, &[&add_p]),
                v2_add(&y, g, 4, &x, &[&add_p]),
                v2_add(&y, g, 5, &p, &[&add_p]),
            ]
        });
        assert_eq!(m.entries().len(), 2);
        assert_eq!(
            active_set(&m),
            BTreeSet::from([h.device_id(), p.device_id()])
        );
    }

    #[test]
    fn adding_a_revoked_machine_is_refused() {
        let (a, b, c, _) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        m.add(&a, c.device_id(), "pc-c", 3).unwrap();
        m.revoke(&a, b.device_id(), 4).unwrap();
        assert_eq!(
            m.add(&a, b.device_id(), "pc-b", 5),
            Err(MembershipError::Revoked)
        );
        assert!(!m.is_active(&b.device_id()));
    }

    #[test]
    fn three_batches_in_different_sequences_agree() {
        let (a, b, c, d) = ids();
        let e = Identity::generate("e");
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let add_b = v2_add(&a, &g, 2, &b, &[&gen]);
        let add_c = v2_add(&a, &g, 3, &c, &[&gen]);
        let batch1 = {
            let mut v = base.entries();
            v.extend([add_b.clone(), add_c.clone()]);
            v
        };
        // b adds d, then a revokes b with d's admission in its past: d stays.
        let add_d = v2_add(&b, &g, 4, &d, &[&add_b]);
        let revoke_b = v2_revoke(&a, &g, 5, &b, &[&add_d, &add_c]);
        let batch2 = vec![add_d, revoke_b];
        // b's Add of e is concurrent with b's revocation (unsound); c's counts.
        let batch3 = vec![
            v2_add(&b, &g, 6, &e, &[&add_b]),
            v2_add(&c, &g, 7, &e, &[&add_c]),
        ];
        let mut x = Membership::from_entries(batch1.clone());
        x.merge(batch2.clone());
        x.merge(batch3.clone());
        let mut y = Membership::from_entries(batch1);
        y.merge(batch3);
        y.merge(batch2);
        assert_eq!(x.active_members(), y.active_members());
        assert_eq!(x.entries(), y.entries());
        assert_eq!(
            active_set(&x),
            BTreeSet::from([a.device_id(), c.device_id(), d.device_id(), e.device_id()])
        );
        let e_info = x
            .active_members()
            .into_iter()
            .find(|m| m.id == e.device_id())
            .unwrap();
        assert_eq!(e_info.introduced_by, Some(c.device_id()));
    }

    #[test]
    fn load_reports_non_notfound_errors() {
        let dir = tempfile::tempdir().unwrap();
        // A directory in place of the file: reading it fails with an error other than NotFound.
        std::fs::create_dir(dir.path().join("group.pb")).unwrap();
        let me = Identity::generate("me").device_id();
        assert!(Membership::load(dir.path(), me).is_err());
        assert!(dir.path().join("group.pb").exists());
        let empty = tempfile::tempdir().unwrap();
        assert!(matches!(
            Membership::load(empty.path(), me).unwrap(),
            LoadOutcome::NoGroup
        ));
    }

    #[test]
    fn known_entries_are_skipped_but_forged_copies_still_refused() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        let g = m.group_id().unwrap();
        let gen = m.entries().remove(0);
        m.merge(vec![v2_add(&a, &g, 2, &b, &[&gen])]);
        let log = m.entries();
        assert_eq!(m.merge(log.clone()), MergeOutcome::default());
        assert_eq!(m.entries(), log);
        // Same payload and signer, another (invalid) signature: not "known".
        let mut forged = log[1].clone();
        forged.signature[0] ^= 1;
        m.merge(vec![forged]);
        assert_eq!(m.entries(), log);
    }

    #[test]
    fn entries_before_any_genesis_are_dropped_deterministically() {
        let (a, b, ..) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let genesis = base.entries();
        let add_b = v2_add(&a, &g, 2, &b, &[&genesis[0]]);
        // In one batch, the position of the Genesis does not matter.
        let mut before = genesis.clone();
        before.insert(0, add_b.clone());
        let mut after = genesis.clone();
        after.push(add_b.clone());
        let x = Membership::from_entries(before);
        let y = Membership::from_entries(after);
        assert_eq!(x.entries(), y.entries());
        assert!(x.is_active(&b.device_id()));
        // An earlier batch without any Genesis is dropped, not buffered...
        let mut m = Membership::empty();
        assert_eq!(m.merge(vec![add_b.clone()]), MergeOutcome::default());
        assert_eq!(m.group_id(), None);
        assert!(m.entries().is_empty());
        m.merge(genesis.clone());
        assert!(!m.is_active(&b.device_id()));
        assert_eq!(m.entries(), genesis);
        // ...and the full log sent at the next exchange brings it back.
        m.merge(x.entries());
        assert_eq!(m.entries(), x.entries());
    }

    // --- Change detection, byte bounds ---

    #[test]
    fn merge_reports_whether_the_entry_set_changed() {
        let (a, b, ..) = ids();
        let mut empty = Membership::empty();
        let base = Membership::create_group(&a, "pc-a", 1);
        assert!(empty.merge(base.entries()).changed, "adopting a group");
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let mut m = Membership::from_entries(base.entries());
        assert!(m.merge(vec![v2_add(&a, &g, 2, &b, &[&gen])]).changed);
        assert!(!m.merge(vec![v2_add(&a, &g, 2, &b, &[&gen])]).changed);
        let other = Membership::create_group(&b, "pc-b", 1);
        assert!(!m.merge(other.entries()).changed);
    }

    /// `entry` signed by `signer`, its payload padded with an unknown field (which
    /// the decoder skips) to exactly `len` bytes.
    fn padded_entry(signer: &Identity, entry: &Entry, len: usize) -> SignedEntry {
        let mut payload = entry.encode_to_vec();
        let room = len - payload.len();
        let n = (0..room)
            .rev()
            .find(|&n| 1 + prost::encoding::encoded_len_varint(n as u64) + n == room)
            .expect("no padding fits");
        prost::encoding::encode_key(15, prost::encoding::WireType::LengthDelimited, &mut payload);
        prost::encoding::encode_varint(n as u64, &mut payload);
        payload.extend_from_slice(&vec![0x55; n]);
        assert_eq!(payload.len(), len);
        let mut msg = b"hyphen-entry/2".to_vec();
        msg.extend_from_slice(&payload);
        SignedEntry {
            payload,
            signer: signer.device_id().0.to_vec(),
            signature: signer.sign(&msg).to_vec(),
        }
    }

    fn named_add(
        gid: &GroupId,
        ms: u64,
        subject: &Identity,
        name: String,
        parent: &SignedEntry,
    ) -> Entry {
        Entry {
            group_id: gid.to_vec(),
            created_ms: ms,
            kind: Some(Kind::Add(Add {
                subject: subject.device_id().0.to_vec(),
                subject_name: name,
            })),
            parents: ids_of(&[parent]),
        }
    }

    #[test]
    fn oversized_names_and_payloads_are_refused() {
        let (a, b, c, d) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        let g = m.group_id().unwrap();
        let gen = m.entries().remove(0);
        let huge = v2_signed(&a, &named_add(&g, 2, &b, "x".repeat(4 * 1024 * 1024), &gen));
        let long = v2_signed(
            &a,
            &named_add(&g, 3, &c, "é".repeat(MAX_NAME_BYTES / 2 + 1), &gen),
        );
        let max = v2_signed(
            &a,
            &named_add(&g, 4, &d, "é".repeat(MAX_NAME_BYTES / 2), &gen),
        );
        m.merge(vec![huge, long, max.clone()]);
        assert!(!m.is_active(&b.device_id()), "multi-MiB name accepted");
        assert!(
            !m.is_active(&c.device_id()),
            "name over MAX_NAME_BYTES accepted"
        );
        assert!(m.is_active(&d.device_id()));
        assert_eq!(m.entries().len(), 2);
        // The payload bound counts unknown fields too.
        let (e, f) = (Identity::generate("e"), Identity::generate("f"));
        let over = padded_entry(
            &a,
            &named_add(&g, 5, &e, "e".into(), &gen),
            MAX_ENTRY_PAYLOAD_BYTES + 1,
        );
        let at = padded_entry(
            &a,
            &named_add(&g, 6, &f, "f".into(), &gen),
            MAX_ENTRY_PAYLOAD_BYTES,
        );
        m.merge(vec![over, at]);
        assert!(
            !m.is_active(&e.device_id()),
            "payload over the bound accepted"
        );
        assert!(m.is_active(&f.device_id()));
        // An oversized Genesis defines no group.
        let genesis = v2_signed(
            &b,
            &Entry {
                group_id: vec![9; 16],
                created_ms: 1,
                kind: Some(Kind::Genesis(Genesis {
                    founder_name: "g".repeat(MAX_NAME_BYTES + 1),
                })),
                parents: Vec::new(),
            },
        );
        assert_eq!(Membership::from_entries(vec![genesis]).group_id(), None);
    }

    #[test]
    fn local_entries_are_bounded_too() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, &"é".repeat(MAX_NAME_BYTES), 1);
        m.add(&a, b.device_id(), &"n".repeat(10 * MAX_NAME_BYTES), 2)
            .unwrap();
        assert!(m.is_active(&a.device_id()) && m.is_active(&b.device_id()));
        assert!(m
            .active_members()
            .iter()
            .all(|i| i.name.len() <= MAX_NAME_BYTES));
        // Every entry we signed is one we accept, parents included.
        for e in m.entries() {
            assert!(e.payload.len() <= MAX_ENTRY_PAYLOAD_BYTES);
            assert!(check(&e).is_some());
        }
    }

    #[test]
    fn a_log_at_the_cap_with_maximal_entries_fits_in_one_frame() {
        use hyphen_proto::v1::{envelope::Body, Envelope};
        let (a, ..) = ids();
        let genesis = padded_entry(
            &a,
            &Entry {
                group_id: vec![7; 16],
                created_ms: u64::MAX,
                kind: Some(Kind::Genesis(Genesis {
                    founder_name: "é".repeat(MAX_NAME_BYTES / 2),
                })),
                parents: Vec::new(),
            },
            MAX_ENTRY_PAYLOAD_BYTES,
        );
        let g: GroupId = [7; 16];
        let mut all = vec![genesis.clone()];
        for i in 0..MAX_ENTRIES as u64 {
            let s = Identity::generate("s");
            let add = named_add(
                &g,
                u64::MAX - 1 - i,
                &s,
                "é".repeat(MAX_NAME_BYTES / 2),
                &genesis,
            );
            all.push(padded_entry(&a, &add, MAX_ENTRY_PAYLOAD_BYTES));
        }
        // 1 000 concurrent valid Adds and the Genesis: the largest stored log, a
        // saturated one (rule 6), still fits in one frame.
        let m = Membership::from_entries(all);
        assert!(m.is_saturated());
        assert_eq!(m.entries().len(), MAX_STORED_ENTRIES);
        assert!(m
            .entries()
            .iter()
            .all(|e| e.payload.len() == MAX_ENTRY_PAYLOAD_BYTES));
        let env = Envelope {
            body: Some(Body::Membership(MembershipSync {
                entries: m.entries(),
            })),
        };
        let len = env.encoded_len();
        // MAX_LOG_BYTES itself is checked at compile time (1 MiB, frame cap).
        assert!(len <= MAX_LOG_BYTES, "{len} > {MAX_LOG_BYTES}");
    }

    #[test]
    fn a_member_cannot_grow_the_log_past_one_frame() {
        use hyphen_proto::v1::{envelope::Body, Envelope};
        let (a, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        let g = m.group_id().unwrap();
        let gen = m.entries().remove(0);
        // Signed Adds whose names add up to more than a frame.
        let name = "n".repeat(hyphen_proto::MAX_FRAME_LEN / (MAX_ENTRIES - 1) + 1);
        let flood: Vec<SignedEntry> = (0..MAX_ENTRIES as u64 - 1)
            .map(|i| {
                v2_signed(
                    &a,
                    &named_add(&g, 2 + i, &Identity::generate("s"), name.clone(), &gen),
                )
            })
            .collect();
        m.merge(flood);
        let len = Envelope {
            body: Some(Body::Membership(MembershipSync {
                entries: m.entries(),
            })),
        }
        .encoded_len();
        assert!(len <= MAX_LOG_BYTES, "log of {len} bytes accepted");
    }

    #[test]
    fn add_of_active_member_is_noop() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        let n = m.entries().len();
        let heads = m.heads();
        m.add(&a, b.device_id(), "pc-b", 3).unwrap();
        assert_eq!(m.entries().len(), n);
        // Nothing signed: not even a checkpoint chain.
        assert_eq!(m.heads(), heads);
        assert_eq!(
            Membership::empty().add(&a, b.device_id(), "pc-b", 1),
            Err(MembershipError::NoGroup)
        );
    }

    #[test]
    fn an_add_with_the_longest_name_still_names_its_heads() {
        // A name of MAX_NAME_BYTES leaves room for a few parents only: more heads
        // go through a checkpoint chain, never a subset of them.
        let (a, b, c, _) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        let base = m.clone();
        for i in 0..6 {
            let mut copy = base.clone();
            m.merge(copy.checkpoint(&a, 10 + i).unwrap());
        }
        let heads: BTreeSet<EntryId> = m.heads().into_iter().collect();
        assert_eq!(heads.len(), 6);
        let name = "n".repeat(MAX_NAME_BYTES);
        let calls = m.merge_calls;
        m.add(&a, c.device_id(), &name, 20).unwrap();
        assert_eq!(m.merge_calls - calls, 1);
        let add_c = add_of(&m, &c);
        assert!(add_c.payload.len() <= MAX_ENTRY_PAYLOAD_BYTES);
        let room = parent_room(&Entry {
            parents: Vec::new(),
            ..decoded(&add_c)
        });
        assert!((1..6).contains(&room), "{room}");
        let parents = parents_of(&add_c);
        assert_eq!(parents.len(), 1);
        let link = m
            .entries()
            .into_iter()
            .find(|e| entry_id(e) == parents[0])
            .unwrap();
        assert!(matches!(decoded(&link).kind, Some(Kind::Checkpoint(_))));
        assert_eq!(
            parents_of(&link).into_iter().collect::<BTreeSet<_>>(),
            heads
        );
        assert!(m.is_active(&c.device_id()));
    }

    // --- Causal authority (Task 8): notation `X:+Y[p]`, `X:−Y[p]`, `X:CP[p]` ---

    /// Multiplier for wall-clock bounds (`HYPHEN_TEST_TIME_SCALE`, at least 1).
    fn time_scale() -> u32 {
        std::env::var("HYPHEN_TEST_TIME_SCALE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
            .max(1)
    }

    /// A group founded by `h`: the log, its id and its Genesis.
    fn founded(h: &Identity) -> (Membership, GroupId, SignedEntry) {
        let m = Membership::create_group(h, "pc-h", 1);
        let gid = m.group_id().unwrap();
        let g = m.entries().remove(0);
        (m, gid, g)
    }

    fn ids_set(xs: &[&Identity]) -> BTreeSet<DeviceId> {
        xs.iter().map(|x| x.device_id()).collect()
    }

    fn assert_same_state(x: &Membership, y: &Membership) {
        assert_eq!(x.active_members(), y.active_members());
        assert_eq!(x.revoked(), y.revoked());
        assert_eq!(x.entries(), y.entries());
    }

    /// `{e} ∪ past(e)` within `all` (what the signer of `e` held right after
    /// signing it, when `all` holds its past).
    fn closure_in(all: &[SignedEntry], e: &SignedEntry) -> Vec<SignedEntry> {
        let by_id: BTreeMap<EntryId, &SignedEntry> = all.iter().map(|x| (entry_id(x), x)).collect();
        let mut seen = BTreeSet::new();
        let mut stack = vec![entry_id(e)];
        let mut out = Vec::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(x) = by_id.get(&id) {
                out.push((*x).clone());
                stack.extend(parents_of(x));
            }
        }
        out
    }

    /// "Any order": `from_entries(all)` (and reversed), checked equal to the
    /// delivery of the successive full logs of the replicas that built the entries
    /// (each entry with its past) in forward and reverse order and in two
    /// interleavings. Returns `from_entries(all)`.
    fn any_order(all: Vec<SignedEntry>) -> Membership {
        let expected = Membership::from_entries(all.clone());
        assert_same_state(
            &Membership::from_entries(all.iter().rev().cloned().collect()),
            &expected,
        );
        let logs: Vec<Vec<SignedEntry>> = all.iter().map(|e| closure_in(&all, e)).collect();
        let n = logs.len();
        let forward: Vec<usize> = (0..n).collect();
        let reverse: Vec<usize> = (0..n).rev().collect();
        let outside_in: Vec<usize> = (0..n)
            .map(|i| if i % 2 == 0 { i / 2 } else { n - 1 - i / 2 })
            .collect();
        let evens_then_odds: Vec<usize> = (0..n).step_by(2).chain((1..n).step_by(2)).collect();
        for order in [forward, reverse, outside_in, evens_then_odds] {
            let mut m = Membership::empty();
            for i in order {
                m.merge(logs[i].clone());
            }
            assert_same_state(&m, &expected);
        }
        expected
    }

    /// Runs `f` on its own thread and fails if it takes longer than `bound` ×
    /// `HYPHEN_TEST_TIME_SCALE`.
    fn within<T: Send + 'static>(
        bound: std::time::Duration,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(bound * time_scale())
            .expect("the operation did not finish in time")
    }

    /// Base of the revoked-signer tests: `aB=H:+B[g]`, `aR=H:+R[aB]`, `rR=B:−R[aR]`.
    fn revoked_r() -> (Identity, Identity, Identity, GroupId, Vec<SignedEntry>) {
        let (h, b, r, _) = ids();
        let (_, gid, g) = founded(&h);
        let a_b = v2_add(&h, &gid, 2, &b, &[&g]);
        let a_r = v2_add(&h, &gid, 3, &r, &[&a_b]);
        let r_r = v2_revoke(&b, &gid, 4, &r, &[&a_r]);
        (h, b, r, gid, vec![g, a_b, a_r, r_r])
    }

    #[test]
    fn revoked_signer_later_entry_is_not_stored() {
        let (h, b, r, gid, base) = revoked_r();
        let x = v2_revoke(&r, &gid, 5, &b, &[&base[3]]);
        let mut all = base;
        all.push(x.clone());
        let m = any_order(all);
        assert!(!m.entries().contains(&x));
        assert_eq!(active_set(&m), ids_set(&[&h, &b]));
        assert_eq!(m.revoked(), ids_set(&[&r]));
    }

    #[test]
    fn revoked_signer_backdated_revoke_still_counts() {
        let (h, b, r, gid, base) = revoked_r();
        let x = v2_revoke(&r, &gid, 5, &b, &[&base[2]]);
        let mut all = base;
        all.push(x.clone());
        let m = any_order(all);
        assert!(m.entries().contains(&x));
        assert_eq!(active_set(&m), ids_set(&[&h]));
        assert_eq!(m.revoked(), ids_set(&[&b, &r]));
    }

    #[test]
    fn revoked_signer_cannot_add_by_backdating() {
        let (h, b, r, gid, base) = revoked_r();
        let (x, y) = (Identity::generate("x"), Identity::generate("y"));
        let run = |ms: u64| {
            let add_x = v2_add(&r, &gid, ms, &x, &[&base[2]]);
            let add_y = v2_add(&x, &gid, ms + 1, &y, &[&add_x]);
            let revoke_h = v2_revoke(&x, &gid, ms + 2, &h, &[&add_x]);
            let mut all = base.clone();
            all.extend([add_x.clone(), add_y.clone(), revoke_h.clone()]);
            let m = any_order(all);
            for e in [&add_x, &add_y, &revoke_h] {
                assert!(m.entries().contains(e), "valid in its past, not stored");
            }
            assert!(!m.is_active(&x.device_id()));
            assert!(!m.is_active(&y.device_id()));
            // Removal through a helper key (decision 1).
            assert_eq!(m.revoked(), ids_set(&[&r, &h]));
            assert_eq!(active_set(&m), ids_set(&[&b]));
            (active_set(&m), m.revoked())
        };
        // Backdating the Add's timestamp changes nothing.
        assert_eq!(run(10), run(0));
    }

    #[test]
    fn concurrent_mutual_revocations_remove_both() {
        let (h, a, b, c) = ids();
        let (_, gid, g) = founded(&h);
        let add_a = v2_add(&h, &gid, 2, &a, &[&g]);
        let add_b = v2_add(&h, &gid, 3, &b, &[&add_a]);
        let add_c = v2_add(&h, &gid, 4, &c, &[&add_b]);
        let r1 = v2_revoke(&a, &gid, 5, &b, &[&add_c]);
        let r2 = v2_revoke(&b, &gid, 6, &a, &[&add_c]);
        let m = any_order(vec![g, add_a, add_b, add_c, r1, r2]);
        assert_eq!(m.revoked(), ids_set(&[&a, &b]));
        assert_eq!(active_set(&m), ids_set(&[&h, &c]));
    }

    #[test]
    fn adds_made_before_a_revocation_survive_it() {
        let (h, b, c, _) = ids();
        let (_, gid, g) = founded(&h);
        let add_b = v2_add(&h, &gid, 2, &b, &[&g]);
        let add_c = v2_add(&b, &gid, 3, &c, &[&add_b]);
        let r = v2_revoke(&h, &gid, 4, &b, &[&add_c]);
        let m = any_order(vec![g, add_b, add_c, r]);
        assert_eq!(active_set(&m), ids_set(&[&h, &c]));
        let info = m
            .active_members()
            .into_iter()
            .find(|i| i.id == c.device_id())
            .unwrap();
        assert_eq!(info.introduced_by, Some(b.device_id()));
        assert!(info.introducer_revoked);
    }

    /// `aB=H:+B[g]`, `r=H:−B[aB]`, `aC=B:+C[aB]`.
    fn concurrent_add() -> (Identity, Identity, Identity, GroupId, Vec<SignedEntry>) {
        let (h, b, c, _) = ids();
        let (_, gid, g) = founded(&h);
        let add_b = v2_add(&h, &gid, 2, &b, &[&g]);
        let r = v2_revoke(&h, &gid, 3, &b, &[&add_b]);
        let add_c = v2_add(&b, &gid, 4, &c, &[&add_b]);
        (h, b, c, gid, vec![g, add_b, r, add_c])
    }

    #[test]
    fn add_concurrent_with_the_signers_revocation_does_not_admit() {
        let (h, _b, c, _, all) = concurrent_add();
        let m = any_order(all.clone());
        assert!(m.entries().contains(&all[3]), "valid in its past");
        assert!(!m.is_active(&c.device_id()));
        assert_eq!(active_set(&m), ids_set(&[&h]));
    }

    #[test]
    fn unsound_admission_is_not_laundered_by_a_later_add() {
        let (h, _b, c, gid, mut all) = concurrent_add();
        let d = Identity::generate("d");
        let add_d = v2_add(&c, &gid, 5, &d, &[&all[3]]);
        all.push(add_d.clone());
        let m = any_order(all);
        assert!(m.entries().contains(&add_d), "c is active in its past");
        assert!(!m.is_active(&c.device_id()));
        assert!(!m.is_active(&d.device_id()));
        assert_eq!(active_set(&m), ids_set(&[&h]));
    }

    #[test]
    fn combined_past_recomputes_soundness() {
        let (h, a, b, _) = ids();
        let (_, gid, g) = founded(&h);
        let add_a = v2_add(&h, &gid, 2, &a, &[&g]);
        let add_b = v2_add(&a, &gid, 3, &b, &[&add_a]);
        let r = v2_revoke(&h, &gid, 4, &a, &[&add_a]);
        let e = v2_revoke(&b, &gid, 5, &h, &[&add_b, &r]);
        let m = any_order(vec![g, add_a, add_b, r, e.clone()]);
        assert!(
            !m.entries().contains(&e),
            "b is not active in the combined past"
        );
        assert_eq!(active_set(&m), ids_set(&[&h]));
        assert_eq!(m.revoked(), ids_set(&[&a]));
        assert!(!m.is_active(&b.device_id()));
    }

    #[test]
    fn revocation_before_an_add_wins() {
        let (h, b, x, _) = ids();
        let (_, gid, g) = founded(&h);
        let r = v2_revoke(&h, &gid, 2, &x, &[&g]);
        let add_b = v2_add(&h, &gid, 3, &b, &[&r]);
        let add_x = v2_add(&b, &gid, 4, &x, &[&add_b]);
        let mut m = any_order(vec![g, r, add_b, add_x]);
        assert!(!m.is_active(&x.device_id()));
        let entries = m.entries();
        assert_eq!(
            m.add(&h, x.device_id(), "x", 5),
            Err(MembershipError::Revoked)
        );
        assert_eq!(m.entries(), entries, "something was signed");
    }

    #[test]
    fn revocations_are_never_undone_by_later_entries() {
        let (h, b, c, _) = ids();
        let (_, gid, g) = founded(&h);
        let add_b = v2_add(&h, &gid, 2, &b, &[&g]);
        let add_c = v2_add(&h, &gid, 3, &c, &[&add_b]);
        let r = v2_revoke(&b, &gid, 4, &h, &[&add_c]);
        let s = v2_revoke(&c, &gid, 5, &b, &[&add_c]);
        let base = vec![g, add_b, add_c, r];
        let first = {
            let mut m = Membership::empty();
            m.merge(closure_in(&[base.clone(), vec![s.clone()]].concat(), &s));
            m.merge(base.clone());
            m
        };
        let last = {
            let mut m = Membership::from_entries(base.clone());
            assert!(!m.is_active(&h.device_id()));
            m.merge(vec![s.clone()]);
            m
        };
        let mut all = base;
        all.push(s);
        let m = any_order(all);
        for x in [&m, &first, &last] {
            assert_eq!(x.revoked(), ids_set(&[&h, &b]));
            assert_eq!(active_set(x), ids_set(&[&c]));
        }
    }

    /// `aᵢ=H:+Bᵢ[aᵢ₋₁]` (`a₀=g`) for i = 1..=n: the log entries and the Bᵢ.
    fn chain_of_adds(
        h: &Identity,
        gid: &GroupId,
        g: &SignedEntry,
        n: usize,
    ) -> (Vec<SignedEntry>, Vec<Identity>) {
        let members: Vec<Identity> = (0..n)
            .map(|i| Identity::generate(&format!("b{i}")))
            .collect();
        let mut all = vec![g.clone()];
        for (i, b) in members.iter().enumerate() {
            let prev = all.last().unwrap().clone();
            all.push(v2_add(h, gid, 2 + i as u64, b, &[&prev]));
        }
        (all, members)
    }

    #[test]
    fn full_group_refuses_further_adds() {
        let h = Identity::generate("h");
        let (_, gid, g) = founded(&h);
        let (mut all, bs) = chain_of_adds(&h, &gid, &g, 9);
        let b10 = Identity::generate("b10");
        let a10 = v2_add(&h, &gid, 0, &b10, &[all.last().unwrap()]);
        all.push(a10.clone());
        let mut m = any_order(all);
        assert!(!m.entries().contains(&a10));
        assert!(!m.is_active(&b10.device_id()));
        assert_eq!(m.active_members().len(), MAX_MEMBERS);
        assert!(bs.iter().all(|b| m.is_active(&b.device_id())));
        let entries = m.entries();
        assert_eq!(
            m.add(&h, b10.device_id(), "b10", 99),
            Err(MembershipError::GroupFull)
        );
        assert_eq!(m.entries(), entries);
    }

    #[test]
    fn concurrent_admissions_never_evict() {
        let h = Identity::generate("h");
        let (_, gid, g) = founded(&h);
        let (mut all, bs) = chain_of_adds(&h, &gid, &g, 7);
        let a7 = all.last().unwrap().clone();
        let (x, y, z) = (
            Identity::generate("x"),
            Identity::generate("y"),
            Identity::generate("z"),
        );
        let new = [
            v2_add(&h, &gid, 0, &x, &[&a7]),
            v2_add(&bs[0], &gid, 0, &y, &[&a7]),
            v2_add(&bs[1], &gid, 0, &z, &[&a7]),
        ];
        all.extend(new.iter().cloned());
        let mut m = any_order(all);
        assert!(new.iter().all(|e| m.entries().contains(e)));
        assert_eq!(m.active_members().len(), 11);
        assert!(m.is_active(&h.device_id()));
        assert!(bs.iter().all(|b| m.is_active(&b.device_id())));
        assert!(!m.is_overfull());
        let w = Identity::generate("w");
        assert_eq!(
            m.add(&h, w.device_id(), "w", 50),
            Err(MembershipError::GroupFull)
        );
    }

    #[test]
    fn overfull_group_is_reported_and_recovers() {
        let h = Identity::generate("h");
        let (_, gid, g) = founded(&h);
        let (mut all, bs) = chain_of_adds(&h, &gid, &g, 8);
        let a8 = all.last().unwrap().clone();
        let newcomers: Vec<Identity> = (0..8).map(|_| Identity::generate("n")).collect();
        let signers: Vec<&Identity> = std::iter::once(&h).chain(bs.iter().take(7)).collect();
        for (signer, n) in signers.iter().zip(&newcomers) {
            all.push(v2_add(signer, &gid, 20, n, &[&a8]));
        }
        let mut m = Membership::from_entries(all);
        assert_eq!(m.active_members().len(), 17);
        assert!(m.is_overfull());
        m.revoke(&h, newcomers[0].device_id(), 30).unwrap();
        assert_eq!(m.active_members().len(), OVERFULL_MEMBERS);
        assert!(!m.is_overfull());
    }

    #[test]
    fn entries_without_their_parents_are_not_stored() {
        let (h, b, d, _) = ids();
        let (mut m, gid, g) = founded(&h);
        let add_b = v2_add(&h, &gid, 2, &b, &[&g]);
        m.merge(vec![add_b.clone()]);
        let c = v2_checkpoint(&h, &gid, 3, &[&add_b]);
        let add_d = v2_add(&h, &gid, 4, &d, &[&c]);
        let before = m.entries();
        m.merge(vec![add_d.clone()]);
        assert_eq!(m.entries(), before);
        assert!(!m.is_active(&d.device_id()));
        m.merge(vec![c.clone(), add_d.clone()]);
        assert!(m.entries().contains(&c) && m.entries().contains(&add_d));
        assert!(m.is_active(&d.device_id()));
    }

    #[test]
    fn an_invalid_ancestor_invalidates_its_descendants() {
        let (h, o, d, _) = ids();
        let (_, gid, g) = founded(&h);
        let cp = v2_checkpoint(&o, &gid, 2, &[&g]);
        let add_d = v2_add(&h, &gid, 3, &d, &[&cp]);
        let m = any_order(vec![g, cp, add_d]);
        assert_eq!(m.entries().len(), 1);
        assert!(!m.is_active(&d.device_id()));
    }

    #[test]
    fn founder_retiring_keeps_the_group() {
        let (h, b, c, d) = ids();
        let (_, gid, g) = founded(&h);
        let add_b = v2_add(&h, &gid, 2, &b, &[&g]);
        let add_c = v2_add(&b, &gid, 3, &c, &[&add_b]);
        let f = v2_revoke(&h, &gid, 4, &h, &[&add_c]);
        let mut m = any_order(vec![g, add_b, add_c, f.clone()]);
        assert_eq!(m.revoked(), ids_set(&[&h]));
        assert_eq!(active_set(&m), ids_set(&[&b, &c]));
        assert_eq!(m.heads(), vec![entry_id(&f)]);
        let chain = m.checkpoint(&b, 5).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(parents_of(&chain[0]), vec![entry_id(&f)]);
        assert!(m.entries().contains(&chain[0]));
        m.add(&b, d.device_id(), "pc-d", 6).unwrap();
        assert_eq!(active_set(&m), ids_set(&[&b, &c, &d]));
    }

    #[test]
    fn a_survivor_can_checkpoint_after_its_introducer_leaves() {
        let (h, b, c, _) = ids();
        let (_, gid, g) = founded(&h);
        let a = v2_add(&h, &gid, 2, &b, &[&g]);
        let bc = v2_add(&b, &gid, 3, &c, &[&a]);
        let r = v2_revoke(&b, &gid, 4, &b, &[&bc]);
        let mut m = any_order(vec![g, a, bc, r.clone()]);
        assert_eq!(m.heads(), vec![entry_id(&r)]);
        let chain = m.checkpoint(&c, 5).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(parents_of(&chain[0]), vec![entry_id(&r)]);
        assert!(m.entries().contains(&chain[0]));
        assert!(m.is_active(&c.device_id()));
        assert_eq!(m.revoked(), ids_set(&[&b]));
    }

    #[test]
    fn heads_are_the_maximal_stored_entries() {
        let (_h, b, r, gid, base) = revoked_r();
        let x = v2_revoke(&r, &gid, 5, &b, &[&base[2]]);
        let mut all = base.clone();
        all.push(x.clone());
        let m = Membership::from_entries(all);
        let heads: BTreeSet<EntryId> = m.heads().into_iter().collect();
        assert_eq!(heads, BTreeSet::from([entry_id(&base[3]), entry_id(&x)]));
    }

    #[test]
    fn chain_links_are_valid_when_my_admission_is_in_one_branch() {
        let (h, me, ..) = ids();
        let (_, gid, g) = founded(&h);
        let add_me = v2_add(&h, &gid, 2, &me, &[&g]);
        // The head above my admission gets a large id; 29 heads beside it, smaller.
        let mine = (3..)
            .map(|ms| v2_checkpoint(&h, &gid, ms, &[&add_me]))
            .find(|c| entry_id(c)[0] >= 0x80)
            .unwrap();
        let others: Vec<SignedEntry> = (1_000..)
            .map(|ms| v2_checkpoint(&h, &gid, ms, &[&g]))
            .filter(|c| entry_id(c) < entry_id(&mine))
            .take(29)
            .collect();
        let mut all = vec![g, add_me, mine.clone()];
        all.extend(others);
        let mut m = Membership::from_entries(all);
        assert_eq!(m.heads().len(), 30);
        assert_eq!(m.heads().last(), Some(&entry_id(&mine)));
        let chain = m.checkpoint(&me, 5_000).unwrap();
        assert_eq!(chain.len(), 3);
        assert!(chain.iter().all(|link| m.entries().contains(link)));
        assert_eq!(m.heads(), vec![entry_id(chain.last().unwrap())]);
        assert!(m.is_active(&me.device_id()));
    }

    #[test]
    fn sixteen_members_with_scattered_proofs_can_all_checkpoint() {
        let h = Identity::generate("h");
        let (_, gid, g) = founded(&h);
        let x: Vec<Identity> = (1..=16)
            .map(|i| Identity::generate(&format!("x{i}")))
            .collect();
        // a₁=H:+X₁[g]; aᵢ=H:+Xᵢ[a₁] (i=2…15); eᵢ=Xᵢ:+Xᵢ₊₁[aᵢ] (i=1…15); r=H:−H[a₁].
        let a1 = v2_add(&h, &gid, 2, &x[0], &[&g]);
        let mut adds = vec![a1.clone()];
        for (i, xi) in x.iter().enumerate().take(15).skip(1) {
            adds.push(v2_add(&h, &gid, 2 + i as u64, xi, &[&a1]));
        }
        let mut all = vec![g];
        all.extend(adds.iter().cloned());
        for i in 0..15 {
            all.push(v2_add(&x[i], &gid, 20 + i as u64, &x[i + 1], &[&adds[i]]));
        }
        all.push(v2_revoke(&h, &gid, 40, &h, &[&a1]));
        let m = any_order(all);
        assert_eq!(m.revoked(), ids_set(&[&h]));
        assert_eq!(
            active_set(&m),
            x.iter().map(Identity::device_id).collect::<BTreeSet<_>>()
        );
        assert_eq!(m.heads().len(), 16);
        let x16 = &x[15];
        let stored_all = |copy: &Membership, signed: &[SignedEntry]| {
            signed.iter().all(|e| copy.entries().contains(e))
        };
        let mut copy = m.clone();
        let chain = copy.checkpoint(x16, 50).unwrap();
        assert!(chain.len() >= 2);
        assert!(stored_all(&copy, &chain));
        let mut copy = m.clone();
        let before: BTreeSet<EntryId> = copy.entries().iter().map(entry_id).collect();
        copy.revoke(x16, x[0].device_id(), 51).unwrap();
        let new: Vec<SignedEntry> = copy
            .entries()
            .into_iter()
            .filter(|e| !before.contains(&entry_id(e)))
            .collect();
        assert!(
            new.len() >= 3,
            "a chain of two links or more, then the Revoke"
        );
        assert!(!copy.is_active(&x[0].device_id()));
        for xi in &x[..15] {
            let mut copy = m.clone();
            let chain = copy.checkpoint(xi, 52).unwrap();
            assert!(stored_all(&copy, &chain));
        }
        // An outsider's checkpoint on the same heads is not stored.
        let o = Identity::generate("o");
        let mut copy = m.clone();
        let entries = copy.entries();
        copy.merge(checkpoint_chain(&o, &gid[..], 53, &m.heads()));
        assert_eq!(copy.entries(), entries);
        // Task 13: X₁₆ retires through a chain; every link is stored, X₁₆ revoked.
        let mut copy = m.clone();
        let before: BTreeSet<EntryId> = copy.entries().iter().map(entry_id).collect();
        let retire = copy.retire(x16, 54).unwrap();
        let new: Vec<SignedEntry> = copy
            .entries()
            .into_iter()
            .filter(|e| !before.contains(&entry_id(e)))
            .collect();
        assert!(
            new.len() >= 3,
            "a chain of two links or more, then the retirement"
        );
        assert!(new.contains(&retire));
        assert!(copy.revoked().contains(&x16.device_id()));
        assert!(!copy.is_active(&x16.device_id()));
        assert_eq!(
            Membership::from_entries(copy.entries()).entries(),
            copy.entries(),
            "every link is valid by its own past"
        );
    }

    #[test]
    fn a_revoked_signers_checkpoint_changes_nothing() {
        let (_h, b, r, gid, mut base) = revoked_r();
        let x = v2_revoke(&r, &gid, 5, &b, &[&base[2]]);
        base.push(x.clone());
        let k = v2_checkpoint(&r, &gid, 6, &[&base[3], &x]);
        let y = v2_add(&r, &gid, 7, &Identity::generate("y"), &[&k]);
        let reference = Membership::from_entries(base.clone());
        let mut all = base;
        all.extend([k.clone(), y]);
        let m = any_order(all);
        let mut expected = reference.entries();
        expected.push(k);
        expected.sort_by_key(entry_id);
        assert_eq!(m.entries(), expected);
        assert_eq!(m.active_members(), reference.active_members());
        assert_eq!(m.revoked(), reference.revoked());
    }

    #[test]
    fn an_invalid_copy_never_shadows_a_valid_one() {
        let (h, r, d, _) = ids();
        let (mut base, gid, g) = founded(&h);
        let add_r = v2_add(&h, &gid, 2, &r, &[&g]);
        base.merge(vec![add_r.clone()]);
        let rv = v2_revoke(&h, &gid, 3, &r, &[&add_r]);
        let add_d = v2_add(&h, &gid, 4, &d, &[&rv]);
        let mut forged = rv.clone();
        forged.signature[0] ^= 1;
        assert_eq!(entry_id(&forged), entry_id(&rv));
        let batches: Vec<Vec<Vec<SignedEntry>>> = vec![
            vec![vec![forged.clone(), rv.clone(), add_d.clone()]],
            vec![vec![rv.clone(), forged.clone(), add_d.clone()]],
            vec![vec![forged.clone()], vec![rv.clone(), add_d.clone()]],
            vec![vec![rv.clone(), add_d.clone()], vec![forged.clone()]],
        ];
        let mut results = Vec::new();
        for sequence in batches {
            let mut m = base.clone();
            for batch in sequence {
                m.merge(batch);
            }
            assert_eq!(m.revoked(), ids_set(&[&r]));
            assert!(m.entries().contains(&rv) && m.entries().contains(&add_d));
            assert!(m.is_active(&d.device_id()));
            results.push(m.entries());
        }
        assert!(results.windows(2).all(|w| w[0] == w[1]));
    }

    #[test]
    fn the_smallest_signature_wins_between_valid_copies() {
        let copy = |sig: u8| SignedEntry {
            payload: vec![1],
            signer: vec![2; 32],
            signature: vec![sig; 64],
        };
        assert!(prefer_copy(&copy(5), &copy(4)));
        assert!(!prefer_copy(&copy(4), &copy(5)));
        assert!(!prefer_copy(&copy(4), &copy(4)));
    }

    /// `aR=H:+R[g]`, `aA=H:+A[aR]`, `r=A:−R[aA]` and `n` distinct `qᵢ=R:−A[aA]`.
    fn revocation_flood(n: usize) -> (Identity, Identity, Identity, Vec<SignedEntry>) {
        let (h, r, a, _) = ids();
        let (_, gid, g) = founded(&h);
        let add_r = v2_add(&h, &gid, 2, &r, &[&g]);
        let add_a = v2_add(&h, &gid, 3, &a, &[&add_r]);
        let rv = v2_revoke(&a, &gid, 4, &r, &[&add_a]);
        let mut all = vec![g, add_r, add_a.clone(), rv];
        all.extend((0..n as u64).map(|i| v2_revoke(&r, &gid, 100 + i, &a, &[&add_a])));
        (h, r, a, all)
    }

    #[test]
    fn cap_drops_nothing_below_saturation() {
        let (h, r, a, all) = revocation_flood(996);
        let m = Membership::from_entries(all.clone());
        assert_eq!(m.entries().len(), MAX_ENTRIES);
        assert!(!m.is_saturated());
        assert_eq!(m.revoked(), ids_set(&[&a, &r]));
        assert_eq!(active_set(&m), ids_set(&[&h]));
        let dir = tempfile::tempdir().unwrap();
        m.save(dir.path()).unwrap();
        assert_same_state(&loaded(dir.path(), &h), &m);
        // Ten past-closed batches: each carries the base and its share of the flood.
        let (base, flood) = all.split_at(4);
        let mut batched = Membership::empty();
        for chunk in flood.chunks(flood.len().div_ceil(10)) {
            let mut batch = base.to_vec();
            batch.extend_from_slice(chunk);
            batched.merge(batch);
        }
        assert_same_state(&batched, &m);
    }

    #[test]
    fn log_with_too_many_valid_entries_saturates() {
        let (h, r, a, all) = revocation_flood(997);
        let mut m = Membership::from_entries(all.clone());
        assert!(m.is_saturated());
        assert!(m.active_members().is_empty());
        assert!(!m.is_active(&h.device_id()));
        let kept = m.entries();
        assert_eq!(kept.len(), MAX_STORED_ENTRIES);
        let kept_ids: BTreeSet<EntryId> = kept.iter().map(entry_id).collect();
        for e in &kept {
            assert!(
                parents_of(e).iter().all(|p| kept_ids.contains(p)),
                "not past-closed"
            );
        }
        // Nothing merges any more, nothing is signed.
        let gid = m.group_id().unwrap();
        let extra = v2_checkpoint(&h, &gid, 9_999, &[&all[0]]);
        assert_eq!(m.merge(vec![extra]), MergeOutcome::default());
        assert_eq!(m.merge(all.clone()), MergeOutcome::default());
        assert_eq!(m.entries(), kept);
        let x = Identity::generate("x");
        assert_eq!(
            m.add(&h, x.device_id(), "x", 1),
            Err(MembershipError::LogFull)
        );
        assert_eq!(
            m.revoke(&h, a.device_id(), 1),
            Err(MembershipError::LogFull)
        );
        assert_eq!(m.checkpoint(&h, 1), Err(MembershipError::LogFull));
        assert_eq!(m.entries(), kept);
        let dir = tempfile::tempdir().unwrap();
        m.save(dir.path()).unwrap();
        let reloaded = loaded(dir.path(), &h);
        assert!(reloaded.is_saturated());
        assert_eq!(reloaded.entries(), kept);
        assert!(reloaded.active_members().is_empty());
        let fresh = Membership::from_entries(kept.clone());
        assert!(fresh.is_saturated());
        assert!(!fresh.is_active(&r.device_id()));
    }

    #[test]
    fn saturation_prefix_never_revives_a_revoked_key() {
        let (h, r, b, _) = ids();
        let (_, gid, g) = founded(&h);
        let add_r = v2_add(&h, &gid, 2, &r, &[&g]);
        // aB and rR get ids in the upper half, so that R's entries below are easy to find.
        let add_b = (3..)
            .map(|ms| v2_add(&h, &gid, ms, &b, &[&add_r]))
            .find(|e| entry_id(e)[0] >= 0x80)
            .unwrap();
        let r_r = (10..)
            .map(|ms| v2_revoke(&b, &gid, ms, &r, &[&add_b]))
            .find(|e| entry_id(e)[0] >= 0x80)
            .unwrap();
        let bound = entry_id(&add_b).min(entry_id(&r_r));
        let mut flood: Vec<SignedEntry> = (1_000..)
            .map(|ms| v2_revoke(&r, &gid, ms, &b, &[&add_r]))
            .filter(|e| entry_id(e) < bound)
            .take(999)
            .collect();
        flood.push(
            (100_000..)
                .map(|ms| v2_checkpoint(&r, &gid, ms, &[&add_r]))
                .find(|e| entry_id(e) < bound)
                .unwrap(),
        );
        let base = vec![g.clone(), add_r.clone(), add_b.clone(), r_r.clone()];
        let honest = Membership::from_entries(base.clone());
        assert!(!honest.is_active(&r.device_id()));
        let mut all = base;
        all.extend(flood.iter().cloned());
        assert_eq!(all.len(), 1_004);
        let mut merged = honest.clone();
        merged.merge(flood.clone());
        let union = Membership::from_entries(all);
        let mut smallest: Vec<EntryId> = flood.iter().map(entry_id).collect();
        smallest.sort();
        let expected: BTreeSet<EntryId> = smallest[..999]
            .iter()
            .copied()
            .chain([entry_id(&g), entry_id(&add_r)])
            .collect();
        let dir = tempfile::tempdir().unwrap();
        union.save(dir.path()).unwrap();
        let reloaded = loaded(dir.path(), &h);
        let prefix_alone = Membership::from_entries(union.entries());
        for m in [&union, &merged, &reloaded, &prefix_alone] {
            assert!(m.is_saturated());
            let kept: BTreeSet<EntryId> = m.entries().iter().map(entry_id).collect();
            assert_eq!(kept, expected);
            assert!(!kept.contains(&entry_id(&add_b)) && !kept.contains(&entry_id(&r_r)));
            assert!(!m.revoked().contains(&r.device_id()));
            assert!(!m.is_active(&r.device_id()));
            assert!(m.active_members().is_empty());
        }
    }

    #[test]
    fn saturated_replicas_with_different_prefixes_both_share_nothing() {
        let (h, a, b, _) = ids();
        let (_, gid, g) = founded(&h);
        let add_a = v2_add(&h, &gid, 2, &a, &[&g]);
        let add_b = v2_add(&h, &gid, 3, &b, &[&add_a]);
        let mut all = vec![g, add_a, add_b.clone()];
        all.extend((0..996).map(|i| v2_checkpoint(&h, &gid, 10 + i, &[&add_b])));
        let base = Membership::from_entries(all);
        assert_eq!(base.entries().len(), 999);
        let extend = |subject: &Identity, ms: u64| {
            let rv = v2_revoke(&h, &gid, ms, subject, &[&add_b]);
            let c1 = v2_checkpoint(&h, &gid, ms + 1, &[&rv]);
            let c2 = v2_checkpoint(&h, &gid, ms + 2, &[&c1]);
            let mut m = base.clone();
            m.merge(vec![rv, c1, c2]);
            m
        };
        let mut one = extend(&a, 5_000);
        let mut two = extend(&b, 6_000);
        assert!(one.is_saturated() && two.is_saturated());
        assert_ne!(one.entries(), two.entries());
        assert!(one.active_members().is_empty() && two.active_members().is_empty());
        let (e1, e2) = (one.entries(), two.entries());
        assert_eq!(one.merge(e2.clone()), MergeOutcome::default());
        assert_eq!(two.merge(e1.clone()), MergeOutcome::default());
        assert_eq!(one.entries(), e1);
        assert_eq!(two.entries(), e2);
    }

    /// `g` + `n` concurrent `cᵢ=H:CP[g]`: `n` heads.
    fn concurrent_checkpoints(n: u64) -> (Identity, Membership) {
        let h = Identity::generate("h");
        let (_, gid, g) = founded(&h);
        let mut all = vec![g.clone()];
        all.extend((0..n).map(|i| v2_checkpoint(&h, &gid, 10 + i, &[&g])));
        (h, Membership::from_entries(all))
    }

    #[test]
    fn checkpoint_near_the_cap_fails_without_signing() {
        use std::time::Duration;
        // `aB=H:+B[g]`, `aC=H:+C[aB]` and 997 concurrent `cᵢ=H:CP[aC]`: 1 000
        // entries, 997 heads, three members (so that a real member can be revoked).
        let h = Identity::generate("h");
        let (b, c) = (Identity::generate("b"), Identity::generate("c"));
        let (_, gid, g) = founded(&h);
        let add_b = v2_add(&h, &gid, 2, &b, &[&g]);
        let add_c = v2_add(&h, &gid, 3, &c, &[&add_b]);
        let mut all = vec![g, add_b, add_c.clone()];
        all.extend((0..997).map(|i| v2_checkpoint(&h, &gid, 10 + i, &[&add_c])));
        let m = Membership::from_entries(all);
        assert_eq!(m.entries().len(), MAX_ENTRIES);
        assert_eq!(m.heads().len(), 997);
        assert_eq!(chain_shape(997).len(), 77);
        let entries = m.entries();
        let (result, mut m, h) = within(Duration::from_secs(1), move || {
            let mut m = m;
            let result = m.checkpoint(&h, 5_000);
            (result, m, h)
        });
        assert_eq!(result, Err(MembershipError::LogFull));
        assert_eq!(m.entries(), entries);
        let x = Identity::generate("x");
        assert_eq!(
            m.add(&h, x.device_id(), "x", 1),
            Err(MembershipError::LogFull)
        );
        assert_eq!(
            m.revoke(&h, b.device_id(), 1),
            Err(MembershipError::LogFull)
        );
        // The refusals that need no chain come first, as before the cap.
        assert_eq!(
            m.revoke(&h, x.device_id(), 1),
            Err(MembershipError::NotMember)
        );
        assert_eq!(
            m.revoke(&h, h.device_id(), 1),
            Err(MembershipError::SelfRevoke)
        );
        assert_eq!(m.entries(), entries);
        // 900 heads: 70 links fit.
        let (h, mut m) = concurrent_checkpoints(900);
        let chain = m.checkpoint(&h, 5_000).unwrap();
        assert_eq!(chain.len(), 70);
        assert_eq!(m.heads().len(), 1);
        assert_eq!(m.entries().len(), 901 + 70);
    }

    // --- Local trust (Task 9): X is `me`, H approved unless stated ---

    /// `entries` evaluated with the trust of `me`: strict, `approved`, no pin.
    fn strict_log(me: &Identity, approved: &[&Identity], entries: Vec<SignedEntry>) -> Membership {
        Membership::from_entries(entries).with_trust(LocalTrust {
            me: Some(me.device_id()),
            strict: true,
            approved: ids_set(approved),
        })
    }

    /// The global view of the same stored set (Task 8's function, no trust).
    fn global(m: &Membership) -> Membership {
        Membership::from_entries(m.entries())
    }

    fn id_set(es: &[&SignedEntry]) -> BTreeSet<EntryId> {
        es.iter().map(|e| entry_id(e)).collect()
    }

    fn change(e: &SignedEntry, kind: PendingKind, waits: &[&Identity]) -> PendingChange {
        PendingChange {
            id: entry_id(e),
            signer: DeviceId::from_slice(&e.signer).unwrap(),
            kind,
            waits_for: ids_set(waits),
        }
    }

    fn sorted(mut changes: Vec<PendingChange>) -> Vec<PendingChange> {
        changes.sort_by_key(|c| c.id);
        changes
    }

    /// Entries stored by `after` and not by `before`.
    fn new_entries(before: &[SignedEntry], after: &Membership) -> Vec<SignedEntry> {
        let old: BTreeSet<EntryId> = before.iter().map(entry_id).collect();
        after
            .entries()
            .into_iter()
            .filter(|e| !old.contains(&entry_id(e)))
            .collect()
    }

    fn loaded(dir: &Path, me: &Identity) -> Membership {
        match Membership::load(dir, me.device_id()).unwrap() {
            LoadOutcome::Loaded(m) => m,
            other => panic!("not loaded: {other:?}"),
        }
    }

    /// `g`, `aX=H:+X[g]`, `p=X:CP[aX]`, `aZ=H:+Z[p]`.
    fn joined_x() -> (Identity, Identity, Identity, GroupId, Vec<SignedEntry>) {
        let (h, x, z, _) = ids();
        let (_, gid, g) = founded(&h);
        let a_x = v2_add(&h, &gid, 2, &x, &[&g]);
        let p = v2_checkpoint(&x, &gid, 3, &[&a_x]);
        let a_z = v2_add(&h, &gid, 4, &z, &[&p]);
        (h, x, z, gid, vec![g, a_x, p, a_z])
    }

    /// User decision of 2026-11-30, its limits: a Checkpoint over a suspended entry
    /// (a suspended self-revocation included, which already counts through SR(W))
    /// stays suspended with its descendants; a foreign Checkpoint over clean entries
    /// is clean and holds nothing back.
    #[test]
    fn a_checkpoint_over_a_suspended_entry_stays_suspended() {
        let (h, x, z, gid, base) = joined_x();
        let (d, e) = (Identity::generate("d"), Identity::generate("e"));
        let z_out = v2_revoke(&z, &gid, 5, &z, &[&base[3]]);
        let k = v2_checkpoint(&h, &gid, 6, &[&z_out]);
        let add_d = v2_add(&h, &gid, 7, &d, &[&k]);
        let k_z = v2_checkpoint(&z, &gid, 8, &[&base[3]]);
        let add_e = v2_add(&h, &gid, 9, &e, &[&k_z]);
        let mut all = base.clone();
        all.extend([
            z_out.clone(),
            k.clone(),
            add_d.clone(),
            k_z.clone(),
            add_e.clone(),
        ]);
        let m = strict_log(&x, &[&h], all);
        assert_eq!(m.suspended_ids(), id_set(&[&z_out]));
        let mut clean: Vec<&SignedEntry> = base.iter().collect();
        clean.extend([&k_z, &add_e]);
        assert_eq!(m.counted_ids(), id_set(&clean));
        assert!(
            m.revoked().contains(&z.device_id()),
            "the retirement counts"
        );
        assert!(!m.is_active(&d.device_id()));
        assert!(m.is_active(&e.device_id()));
        assert_eq!(
            m.pending(),
            vec![change(
                &add_d,
                PendingKind::Add {
                    subject: d.device_id()
                },
                &[&z]
            )]
        );
        // Only an Add or Revoke signer is ever to be approved.
        assert!(m.pending().iter().all(|c| c.waits_for == ids_set(&[&z])));
    }

    /// User decision of 2026-11-30: a Checkpoint grants and removes nothing, so it
    /// is never a suspension root. B is strict and approves A; A introduces C, whose
    /// join pin is a Checkpoint; A's later Add of V and removal of D apply at B
    /// without approving C.
    #[test]
    fn an_introduced_machines_join_pin_does_not_hold_back_approved_changes() {
        let (a, b, c, d) = ids();
        let v = Identity::generate("v");
        let (_, gid, g) = founded(&a);
        let a_b = v2_add(&a, &gid, 2, &b, &[&g]);
        let p_b = v2_checkpoint(&b, &gid, 3, &[&a_b]);
        let a_d = v2_add(&a, &gid, 4, &d, &[&p_b]);
        let a_c = v2_add(&a, &gid, 5, &c, &[&a_d]);
        let p_c = v2_checkpoint(&c, &gid, 6, &[&a_c]);
        let a_v = v2_add(&a, &gid, 7, &v, &[&p_c]);
        let r_d = v2_revoke(&a, &gid, 8, &d, &[&a_v]);
        let all = vec![g, a_b, p_b, a_d, a_c, p_c, a_v, r_d.clone()];
        let m = strict_log(&b, &[&a], all.clone());
        assert!(
            m.suspended_ids().is_empty(),
            "the join pin is not suspended"
        );
        assert_eq!(
            m.counted_ids(),
            m.entries().iter().map(entry_id).collect::<BTreeSet<_>>()
        );
        assert!(m.is_active(&v.device_id()));
        assert!(!m.is_active(&d.device_id()));
        assert!(m.revoked().contains(&d.device_id()));
        assert!(m.is_active(&c.device_id()));
        assert!(m.pending().is_empty() && m.paused().is_empty());
        assert_eq!(active_set(&m), active_set(&global(&m)));
        // C's own Add is still a suspension root, with its descendants (a
        // Checkpoint of C over it, and A's Add built on that Checkpoint).
        let (q, w) = (Identity::generate("q"), Identity::generate("w"));
        let a_q = v2_add(&c, &gid, 9, &q, &[&r_d]);
        let cp = v2_checkpoint(&c, &gid, 10, &[&a_q]);
        let a_w = v2_add(&a, &gid, 11, &w, &[&cp]);
        let mut more = all;
        more.extend([a_q.clone(), cp.clone(), a_w.clone()]);
        let m = strict_log(&b, &[&a], more);
        assert_eq!(m.suspended_ids(), id_set(&[&a_q]));
        assert!(!m.counted_ids().contains(&entry_id(&cp)));
        assert!(!m.counted_ids().contains(&entry_id(&a_w)));
        assert!(!m.is_active(&q.device_id()) && !m.is_active(&w.device_id()));
        assert!(m.is_active(&v.device_id()) && !m.is_active(&d.device_id()));
        let add = |x: &Identity| PendingKind::Add {
            subject: x.device_id(),
        };
        assert_eq!(
            m.pending(),
            sorted(vec![
                change(&a_q, add(&q), &[&c]),
                change(&a_w, add(&w), &[&c])
            ])
        );
    }

    #[test]
    fn introduced_member_cannot_revoke_under_strict_mode() {
        let (h, x, z, gid, base) = joined_x();
        let r = v2_revoke(&z, &gid, 5, &h, &[&base[3]]);
        let s = v2_revoke(&z, &gid, 6, &x, &[&base[3]]);
        let mut all = base;
        all.extend([r.clone(), s.clone()]);
        let m = strict_log(&x, &[&h], all.clone());
        assert_eq!(active_set(&m), ids_set(&[&h, &x, &z]));
        assert_eq!(m.suspended_ids(), id_set(&[&r, &s]));
        let revoke = |d: &Identity| PendingKind::Revoke {
            subject: d.device_id(),
        };
        assert_eq!(
            m.pending(),
            sorted(vec![
                change(&r, revoke(&h), &[&z]),
                change(&s, revoke(&x), &[&z])
            ])
        );
        let off = Membership::from_entries(all).with_trust(LocalTrust {
            me: Some(x.device_id()),
            strict: false,
            approved: ids_set(&[&h]),
        });
        assert_eq!(off.revoked(), ids_set(&[&h, &x]));
        assert_eq!(active_set(&off), ids_set(&[&z]));
        assert!(off.pending().is_empty());
    }

    #[test]
    fn a_second_admission_of_me_does_not_extend_the_accepted_history() {
        let (h, x, z, _) = ids();
        let (_, gid, g) = founded(&h);
        let a = v2_add(&h, &gid, 2, &x, &[&g]);
        let p = v2_checkpoint(&x, &gid, 3, &[&a]);
        let b = v2_add(&h, &gid, 4, &z, &[&p]);
        let r = v2_revoke(&z, &gid, 5, &h, &[&b]);
        let t = v2_add(&z, &gid, 6, &x, &[&r]);
        let base = vec![g, a, p, b.clone()];
        let mut apart = strict_log(&x, &[&h], base.clone());
        apart.merge(vec![r.clone()]);
        apart.merge(vec![t.clone()]);
        let mut together = strict_log(&x, &[&h], base);
        together.merge(vec![r.clone(), t.clone()]);
        for m in [&apart, &together] {
            assert!(m.entries().contains(&t), "t is valid");
            assert!(m.is_active(&h.device_id()));
            assert_eq!(
                m.pending(),
                vec![change(
                    &r,
                    PendingKind::Revoke {
                        subject: h.device_id()
                    },
                    &[&z]
                )]
            );
            assert!(!m.accepted_ids().contains(&entry_id(&r)));
            assert!(!m.accepted_ids().contains(&entry_id(&t)));
            assert_eq!(m.heads(), vec![entry_id(&b)]);
        }
        assert_eq!(apart.entries(), together.entries());
    }

    #[test]
    fn automatic_entries_never_pin_suspended_entries() {
        let (h, x, z, gid, base) = joined_x();
        let (w, d, q) = (
            Identity::generate("w"),
            Identity::generate("d"),
            Identity::generate("q"),
        );
        let a_w = v2_add(&h, &gid, 5, &w, &[&base[3]]);
        let r = v2_revoke(&z, &gid, 6, &w, &[&a_w]);
        let add_d = v2_add(&h, &gid, 7, &d, &[&r]);
        let mut all = base;
        all.extend([a_w.clone(), r.clone(), add_d.clone()]);
        let mut m = strict_log(&x, &[&h], all);
        assert!(m.entries().contains(&add_d));
        assert!(m.is_active(&w.device_id()));
        assert!(!m.is_active(&d.device_id()));
        let expected = sorted(vec![
            change(
                &r,
                PendingKind::Revoke {
                    subject: w.device_id(),
                },
                &[&z],
            ),
            change(
                &add_d,
                PendingKind::Add {
                    subject: d.device_id(),
                },
                &[&z],
            ),
        ]);
        assert_eq!(m.pending(), expected);
        assert_eq!(m.heads(), vec![entry_id(&a_w)]);
        let suspended = m.suspended_ids();
        let before = m.entries();
        let chain = m.checkpoint(&x, 10).unwrap();
        m.add(&x, q.device_id(), "q", 11).unwrap();
        let new = new_entries(&before, &m);
        assert_eq!(new.len(), 2);
        assert!(new.contains(&chain[0]));
        let log = m.entries();
        for e in &new {
            let past = id_set(&closure_in(&log, e).iter().collect::<Vec<_>>());
            assert!(!past.contains(&entry_id(&r)) && !past.contains(&entry_id(&add_d)));
        }
        assert_eq!(m.pending(), expected);
        assert_eq!(m.suspended_ids(), suspended);
        assert!(m.is_active(&w.device_id()));
        let out = m.approve(z.device_id());
        assert!(!m.is_active(&w.device_id()));
        assert!(m.is_active(&d.device_id()) && m.is_active(&q.device_id()));
        assert!(out.revoked.contains(&w.device_id()));
        assert!(out.joined.iter().any(|i| i.id == d.device_id()));
        assert!(!out.changed);
    }

    #[test]
    fn introduced_member_cannot_add_under_strict_mode() {
        let (h, x, z, gid, mut all) = joined_x();
        let q = Identity::generate("q");
        let add_q = v2_add(&z, &gid, 5, &q, &[&all[3]]);
        all.push(add_q.clone());
        let m = strict_log(&x, &[&h], all);
        assert!(!m.is_active(&q.device_id()));
        assert_eq!(
            m.pending(),
            vec![change(
                &add_q,
                PendingKind::Add {
                    subject: q.device_id()
                },
                &[&z]
            )]
        );
    }

    #[test]
    fn approval_makes_suspended_changes_count() {
        let (h, x, z, gid, mut all) = joined_x();
        all.push(v2_revoke(&z, &gid, 5, &h, &[&all[3]]));
        let mut m = strict_log(&x, &[&h], all);
        assert!(m.is_active(&h.device_id()));
        assert_eq!(m.paused(), ids_set(&[&h]));
        let out = m.approve(z.device_id());
        assert!(!m.is_active(&h.device_id()));
        assert!(m.revoked().contains(&h.device_id()));
        assert!(out.revoked.contains(&h.device_id()));
        assert!(m.paused().is_empty());
        assert!(m.pending().is_empty());
        assert!(m.trust().approved.contains(&z.device_id()));
    }

    /// Controller ruling (review of Task 9, I1): `paused()` holds every machine
    /// active here but not in the global view, also one that a pending revocation
    /// un-admits without naming it.
    #[test]
    fn a_machine_unadmitted_by_a_pending_revocation_is_paused() {
        let (h, x, i, z) = ids();
        let q = Identity::generate("q");
        let (_, gid, g) = founded(&h);
        let a_x = v2_add(&h, &gid, 2, &x, &[&g]);
        let p = v2_checkpoint(&x, &gid, 3, &[&a_x]);
        let a_i = v2_add(&h, &gid, 4, &i, &[&p]);
        let a_z = v2_add(&h, &gid, 5, &z, &[&a_i]);
        let a_q = v2_add(&i, &gid, 6, &q, &[&a_i]);
        let r = v2_revoke(&z, &gid, 7, &i, &[&a_z]);
        let m = strict_log(&x, &[&h, &i], vec![g, a_x, p, a_i, a_z, a_q, r.clone()]);
        assert_eq!(m.suspended_ids(), id_set(&[&r]));
        assert_eq!(active_set(&m), ids_set(&[&h, &x, &i, &z, &q]));
        assert_eq!(active_set(&global(&m)), ids_set(&[&h, &x, &z]));
        assert_eq!(m.paused(), ids_set(&[&i, &q]));
        assert!(!m.removed_elsewhere());
        assert_eq!(
            m.pending(),
            vec![change(
                &r,
                PendingKind::Revoke {
                    subject: i.device_id()
                },
                &[&z]
            )]
        );
        // Resolved by approving the signer, or by turning strict mode off.
        let mut approved = m.clone();
        approved.approve(z.device_id());
        assert!(approved.paused().is_empty());
        assert_eq!(active_set(&approved), ids_set(&[&h, &x, &z]));
        let mut off = m.clone();
        off.set_strict(false, &x, 10).unwrap();
        assert!(off.paused().is_empty());
        assert_eq!(active_set(&off), ids_set(&[&h, &x, &z]));
    }

    /// Review of Task 9, M1: `me` cannot be changed once set (it would shrink `C`).
    #[test]
    fn changing_me_never_shrinks_the_counted_set() {
        let (h, x, z, w) = ids();
        let y = Identity::generate("y");
        let (_, gid, g) = founded(&h);
        let a_z = v2_add(&h, &gid, 2, &z, &[&g]);
        let a_w = v2_add(&h, &gid, 3, &w, &[&a_z]);
        let r_w = v2_revoke(&z, &gid, 4, &w, &[&a_w]);
        let a_x = v2_add(&h, &gid, 5, &x, &[&r_w]);
        let p = v2_checkpoint(&x, &gid, 6, &[&a_x]);
        let mut m = strict_log(&x, &[&h], vec![g, a_z, a_w, r_w, a_x, p]);
        assert!(!m.is_active(&w.device_id()));
        let counted = m.counted_ids();
        assert!(!m.set_me(y.device_id()), "another me was accepted");
        assert_eq!(m.trust().me, Some(x.device_id()));
        assert_eq!(m.counted_ids(), counted);
        assert!(!m.is_active(&w.device_id()));
        assert!(m.set_me(x.device_id()), "the same me is refused");
        let mut fresh = Membership::from_entries(m.entries());
        assert!(fresh.set_me(x.device_id()));
        assert_eq!(fresh.trust().me, Some(x.device_id()));
    }

    /// Review of Task 9, M2: under strict mode only `me` signs (its entries are
    /// what extends the accepted history).
    #[test]
    fn only_this_machine_signs_under_strict_mode() {
        let (h, x, _, _, all) = joined_x();
        let d = Identity::generate("d");
        let mut m = strict_log(&x, &[&h], all);
        assert!(m.is_active(&h.device_id()));
        let entries = m.entries();
        assert_eq!(m.checkpoint(&h, 10), Err(MembershipError::NotMember));
        assert_eq!(
            m.add(&h, d.device_id(), "d", 10),
            Err(MembershipError::NotMember)
        );
        assert_eq!(m.pin(&h, 10), Err(MembershipError::NotMember));
        assert_eq!(m.entries(), entries);
        m.add(&x, d.device_id(), "d", 11).unwrap();
        assert!(m.is_active(&d.device_id()));
    }

    #[test]
    fn a_remote_revocation_of_an_approved_signer_does_not_unapply_its_changes() {
        let (h, x, z, gid, mut base) = joined_x();
        let v = Identity::generate("v");
        let a_v = v2_add(&h, &gid, 5, &v, &[&base[3]]);
        let r = v2_revoke(&z, &gid, 6, &v, &[&a_v]);
        base.push(a_v.clone());
        let check = |m: &Membership| {
            assert!(!m.is_active(&v.device_id()));
            assert!(!m.is_active(&z.device_id()));
            assert!(m.revoked().is_superset(&ids_set(&[&v, &z])));
            assert!(m.trust().approved.contains(&z.device_id()));
            assert!(m.pending().is_empty());
        };
        for t in [
            v2_revoke(&h, &gid, 7, &z, &[&a_v]),
            v2_revoke(&z, &gid, 8, &z, &[&a_v]),
        ] {
            let mut m = strict_log(&x, &[&h, &z], base.clone());
            m.merge(vec![r.clone()]);
            assert!(!m.is_active(&v.device_id()));
            // No entry signed by X in between.
            m.merge(vec![t.clone()]);
            check(&m);
            let dir = tempfile::tempdir().unwrap();
            m.save(dir.path()).unwrap();
            let reloaded = loaded(dir.path(), &x);
            check(&reloaded);
            assert_eq!(reloaded.trust(), m.trust());
            let mut one = strict_log(&x, &[&h, &z], base.clone());
            one.merge(vec![r.clone(), t.clone()]);
            check(&one);
            assert_eq!(one.entries(), m.entries());
        }
    }

    #[test]
    fn an_unapproved_retirement_applies_in_full() {
        let (h, x, z, q) = ids();
        let d = Identity::generate("d");
        let (_, gid, g) = founded(&h);
        let a_z = v2_add(&h, &gid, 2, &z, &[&g]);
        let a_q = v2_add(&z, &gid, 3, &q, &[&a_z]);
        let a_x = v2_add(&h, &gid, 4, &x, &[&a_q]);
        let p = v2_checkpoint(&x, &gid, 5, &[&a_x]);
        let s = v2_revoke(&z, &gid, 6, &z, &[&a_z]);
        let all = vec![
            g.clone(),
            a_z.clone(),
            a_q.clone(),
            a_x.clone(),
            p.clone(),
            s.clone(),
        ];
        let mut m = strict_log(&x, &[&h], all);
        let history = id_set(&[&g, &a_z, &a_q, &a_x, &p]);
        assert_eq!(m.accepted_ids(), history);
        assert_eq!(m.suspended_ids(), id_set(&[&s]));
        assert_eq!(m.counted_ids(), history);
        assert_eq!(m.judging_ids(), id_set(&[&s]));
        assert_eq!(m.revoked(), ids_set(&[&z]));
        assert!(!m.is_active(&q.device_id()), "aQ is not in past(s)");
        assert_eq!(active_set(&m), ids_set(&[&h, &x]));
        assert_eq!(active_set(&global(&m)), ids_set(&[&h, &x]));
        assert!(!m.removed_elsewhere());
        assert_eq!(m.heads(), vec![entry_id(&p)]);
        let chain = m.checkpoint(&x, 10).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(parents_of(&chain[0]), vec![entry_id(&p)]);
        assert!(!m.accepted_ids().contains(&entry_id(&s)));
        m.add(&x, d.device_id(), "d", 11).unwrap();
        let add_d = add_of(&m, &d);
        let g_view = global(&m);
        assert!(g_view.entries().contains(&add_d), "globally valid");
        assert!(g_view.is_active(&d.device_id()), "globally sound");
        assert!(m.is_active(&d.device_id()));
        assert!(m.pending().is_empty());
        let out = m.approve(z.device_id());
        assert_eq!(
            m.counted_ids(),
            m.entries().iter().map(entry_id).collect::<BTreeSet<_>>()
        );
        assert_eq!(active_set(&m), ids_set(&[&h, &x, &d]));
        assert!(out.joined.is_empty() && out.revoked.is_empty());
    }

    #[test]
    fn a_retirement_that_ignores_my_admission_removes_me() {
        let (h, x, z, q) = ids();
        let (_, gid, g) = founded(&h);
        let a_z = v2_add(&h, &gid, 2, &z, &[&g]);
        let a_x = v2_add(&z, &gid, 3, &x, &[&a_z]);
        let p = v2_checkpoint(&x, &gid, 4, &[&a_x]);
        let s = v2_revoke(&z, &gid, 5, &z, &[&a_z]);
        let mut m = strict_log(
            &x,
            &[&h],
            vec![g.clone(), a_z.clone(), a_x.clone(), p.clone(), s.clone()],
        );
        assert_eq!(m.suspended_ids(), id_set(&[&s]));
        assert_eq!(m.counted_ids(), id_set(&[&g, &a_z, &a_x, &p]));
        assert_eq!(m.judging_ids(), id_set(&[&s]));
        assert_eq!(active_set(&m), ids_set(&[&h]));
        assert_eq!(active_set(&global(&m)), ids_set(&[&h]));
        assert!(!m.revoked().contains(&x.device_id()), "not revoked");
        let entries = m.entries();
        assert_eq!(
            m.add(&x, q.device_id(), "q", 10),
            Err(MembershipError::NotMember)
        );
        assert_eq!(
            m.revoke(&x, h.device_id(), 10),
            Err(MembershipError::NotMember)
        );
        assert_eq!(m.retire(&x, 10), Err(MembershipError::NotMember));
        assert_eq!(m.entries(), entries);
        // Leaving, then being paired again from H.
        let mut host = Membership::from_entries(m.entries());
        host.add(&h, x.device_id(), "x", 20).unwrap();
        let mut again = Membership::from_entries(host.entries()).with_trust(LocalTrust {
            me: Some(x.device_id()),
            strict: false,
            approved: BTreeSet::new(),
        });
        again.join_pin(&x, h.device_id(), true, 21).unwrap();
        assert!(again.trust().strict);
        assert_eq!(
            again.trust().approved,
            ids_set(&[&h]),
            "the host is approved"
        );
        assert!(again.is_active(&x.device_id()));
        assert!(global(&again).is_active(&x.device_id()));
        again.add(&x, q.device_id(), "q", 22).unwrap();
        let add_q = add_of(&again, &q);
        let g_view = global(&again);
        assert!(g_view.entries().contains(&add_q));
        assert!(g_view.is_active(&q.device_id()));
    }

    #[test]
    fn a_retirement_behind_a_suspended_ancestor_still_applies_in_full() {
        let (h, x, u, q) = ids();
        let d = Identity::generate("d");
        let (_, gid, g) = founded(&h);
        let a_x = v2_add(&h, &gid, 2, &x, &[&g]);
        let p = v2_checkpoint(&x, &gid, 3, &[&a_x]);
        let a_u = v2_add(&h, &gid, 4, &u, &[&p]);
        // The suspended ancestor is an Add of U (unapproved): since the decision of
        // 2026-11-30 a Checkpoint of U (Codex's original `u=U:CP[aU]`) is no root.
        let k = Identity::generate("k");
        let cu = v2_add(&u, &gid, 5, &k, &[&a_u]);
        let s = v2_revoke(&h, &gid, 6, &h, &[&cu]);
        let a_q = v2_add(&h, &gid, 7, &q, &[&a_u]);
        let all = vec![
            g.clone(),
            a_x.clone(),
            p.clone(),
            a_u.clone(),
            cu.clone(),
            s.clone(),
            a_q.clone(),
        ];
        let mut m = strict_log(&x, &[&h], all);
        assert_eq!(m.entries().len(), 7);
        assert_eq!(m.accepted_ids(), id_set(&[&g, &a_x, &p]));
        assert_eq!(m.suspended_ids(), id_set(&[&cu]));
        assert_eq!(m.counted_ids(), id_set(&[&g, &a_x, &p, &a_u, &a_q]));
        assert_eq!(m.judging_ids(), id_set(&[&s]));
        assert_eq!(m.revoked(), ids_set(&[&h]));
        assert_eq!(active_set(&m), ids_set(&[&x, &u]));
        // Globally U's Add of K is sound (U has no Revoke): K waits here.
        assert_eq!(active_set(&global(&m)), ids_set(&[&x, &u, &k]));
        assert!(m.paused().is_empty());
        assert_eq!(
            m.pending(),
            vec![change(
                &cu,
                PendingKind::Add {
                    subject: k.device_id()
                },
                &[&u]
            )]
        );
        assert!(!m.is_active(&q.device_id()));
        assert_eq!(m.heads(), vec![entry_id(&a_q)]);
        let chain = m.checkpoint(&x, 10).unwrap();
        assert_eq!(parents_of(&chain[0]), vec![entry_id(&a_q)]);
        assert!(!m.accepted_ids().contains(&entry_id(&cu)));
        assert_eq!(m.suspended_ids(), id_set(&[&cu]));
        m.add(&x, d.device_id(), "d", 11).unwrap();
        let add_d = add_of(&m, &d);
        let g_view = global(&m);
        assert!(g_view.entries().contains(&add_d));
        assert!(g_view.is_active(&d.device_id()) && m.is_active(&d.device_id()));
        // Codex's original entries: U's Checkpoint is clean now, the retirement is in
        // C and applies in full as before (Q still not admitted).
        let cp_u = v2_checkpoint(&u, &gid, 5, &[&a_u]);
        let s = v2_revoke(&h, &gid, 6, &h, &[&cp_u]);
        let m = strict_log(
            &x,
            &[&h],
            vec![g, a_x, p, a_u, cp_u, s.clone(), a_q.clone()],
        );
        assert!(m.suspended_ids().is_empty());
        assert!(m.counted_ids().contains(&entry_id(&s)));
        assert_eq!(m.revoked(), ids_set(&[&h]));
        assert_eq!(active_set(&m), ids_set(&[&x, &u]));
        assert_eq!(active_set(&global(&m)), ids_set(&[&x, &u]));
        assert_eq!(m.heads(), sorted_ids(&[&s, &a_q]));
    }

    fn sorted_ids(es: &[&SignedEntry]) -> Vec<EntryId> {
        id_set(es).into_iter().collect()
    }

    #[test]
    fn a_machine_removed_elsewhere_cannot_change_the_group() {
        let (h, x, z, gid, mut all) = joined_x();
        let q = Identity::generate("q");
        let r = v2_revoke(&z, &gid, 5, &x, &[&all[3]]);
        all.push(r.clone());
        let m = strict_log(&x, &[&h], all.clone());
        assert_eq!(m.suspended_ids(), id_set(&[&r]));
        assert_eq!(
            m.counted_ids(),
            id_set(&all[..4].iter().collect::<Vec<_>>())
        );
        assert!(m.judging_ids().is_empty());
        assert_eq!(active_set(&m), ids_set(&[&h, &x, &z]));
        assert_eq!(active_set(&global(&m)), ids_set(&[&h, &z]));
        let refuses = |mut m: Membership| {
            assert!(m.removed_elsewhere());
            let entries = m.entries();
            assert_eq!(
                m.add(&x, q.device_id(), "q", 10),
                Err(MembershipError::RemovedElsewhere)
            );
            assert_eq!(
                m.revoke(&x, h.device_id(), 10),
                Err(MembershipError::RemovedElsewhere)
            );
            assert_eq!(m.retire(&x, 10), Err(MembershipError::RemovedElsewhere));
            assert_eq!(m.entries(), entries);
            let mut pinned = m.clone();
            let pin = pinned.pin(&x, 11).unwrap();
            assert!(global(&pinned).entries().contains(pin.last().unwrap()));
            // The pin accepts the whole stored history, the removal included.
            assert!(!pinned.is_active(&x.device_id()));
            m
        };
        let mut m = refuses(m);
        m.approve(z.device_id());
        assert!(!m.is_active(&x.device_id()));
        assert!(m.revoked().contains(&x.device_id()));
        assert!(!m.removed_elsewhere());
        // Variant: X admitted by I, whose revocation does not cover that admission.
        let i = Identity::generate("i");
        let (_, gid, g) = founded(&h);
        let a_i = v2_add(&h, &gid, 2, &i, &[&g]);
        let a_z = v2_add(&h, &gid, 3, &z, &[&a_i]);
        let a_x = v2_add(&i, &gid, 4, &x, &[&a_i]);
        let p = v2_checkpoint(&x, &gid, 5, &[&a_x]);
        let r = v2_revoke(&z, &gid, 6, &i, &[&a_z]);
        let m = strict_log(&x, &[&h, &i], vec![g, a_i, a_z, a_x, p, r.clone()]);
        assert_eq!(m.suspended_ids(), id_set(&[&r]));
        assert_eq!(active_set(&m), ids_set(&[&h, &i, &z, &x]));
        assert_eq!(active_set(&global(&m)), ids_set(&[&h, &z]));
        assert!(!global(&m).revoked().contains(&x.device_id()));
        refuses(m);
    }

    // --- Task 13: retirement (identity rotation) ---

    /// Task 9's fixture of `a_machine_removed_elsewhere_cannot_change_the_group`:
    /// a removed-elsewhere machine signs no retirement.
    #[test]
    fn retire_when_removed_elsewhere_is_refused() {
        let (h, x, z, gid, mut all) = joined_x();
        all.push(v2_revoke(&z, &gid, 5, &x, &[&all[3]]));
        let mut m = strict_log(&x, &[&h], all);
        assert!(m.removed_elsewhere());
        let entries = m.entries();
        assert_eq!(m.retire(&x, 10), Err(MembershipError::RemovedElsewhere));
        assert_eq!(m.entries(), entries);
        assert!(m.is_active(&x.device_id()));
    }

    #[test]
    fn retire_by_a_non_member_is_refused() {
        let (h, b, o, _) = ids();
        let (mut m, _, _) = founded(&h);
        m.add(&h, b.device_id(), "pc-b", 2).unwrap();
        let entries = m.entries();
        assert_eq!(m.retire(&o, 3), Err(MembershipError::NotMember));
        assert_eq!(m.entries(), entries);
        // A retired machine is no member any more: it cannot retire again.
        m.retire(&b, 4).unwrap();
        let entries = m.entries();
        assert_eq!(m.retire(&b, 5), Err(MembershipError::NotMember));
        assert_eq!(m.entries(), entries);
        // Without a group: nothing to retire from.
        assert_eq!(
            Membership::empty().retire(&h, 6),
            Err(MembershipError::NoGroup)
        );
    }

    #[test]
    fn retire_near_the_cap_signs_nothing() {
        let (h, b, _, _) = ids();
        let (_, gid, g) = founded(&h);
        let add_b = v2_add(&h, &gid, 2, &b, &[&g]);
        // One head: the retirement alone would be the 1 001st entry.
        let mut all = vec![g, add_b];
        for ms in 3.. {
            if all.len() == MAX_ENTRIES {
                break;
            }
            let last = all.last().unwrap().clone();
            all.push(v2_checkpoint(&h, &gid, ms, &[&last]));
        }
        let mut m = Membership::from_entries(all);
        assert_eq!(m.entries().len(), MAX_ENTRIES);
        assert_eq!(m.heads().len(), 1);
        let entries = m.entries();
        assert_eq!(m.retire(&b, 5_000), Err(MembershipError::LogFull));
        assert_eq!(m.entries(), entries);
        assert!(m.is_active(&b.device_id()));
        // Many heads: the chain would not fit either.
        let (h, b, c) = (
            Identity::generate("h"),
            Identity::generate("b"),
            Identity::generate("c"),
        );
        let (_, gid, g) = founded(&h);
        let add_b = v2_add(&h, &gid, 2, &b, &[&g]);
        let add_c = v2_add(&h, &gid, 3, &c, &[&add_b]);
        let mut all = vec![g, add_b, add_c.clone()];
        all.extend((0..997).map(|i| v2_checkpoint(&h, &gid, 10 + i, &[&add_c])));
        let mut m = Membership::from_entries(all);
        let entries = m.entries();
        assert_eq!(m.retire(&b, 5_000), Err(MembershipError::LogFull));
        assert_eq!(m.entries(), entries);
    }

    /// Task 10: `save`/`load` keep the stored trust (`strict`, `approved`); a
    /// `group.pb` written without trust fields loads non-strict, with no approval.
    #[test]
    fn stored_trust_roundtrips() {
        let (h, x, z, _gid, all) = joined_x();
        let dir = tempfile::tempdir().unwrap();
        let m = strict_log(&x, &[&h, &z], all.clone());
        m.save(dir.path()).unwrap();
        let back = loaded(dir.path(), &x);
        assert_eq!(back.trust(), m.trust());
        assert!(back.trust().strict);
        assert_eq!(back.trust().approved, ids_set(&[&h, &z]));
        // Without trust fields (a StoredGroup of entries only).
        let bare = StoredGroup {
            entries: all,
            strict: false,
            approved: Vec::new(),
        };
        std::fs::write(
            dir.path().join(FILE_NAME),
            group_file(&bare.encode_to_vec()),
        )
        .unwrap();
        let back = loaded(dir.path(), &x);
        assert!(!back.trust().strict);
        assert!(back.trust().approved.is_empty());
        assert_eq!(back.trust().me, Some(x.device_id()));
    }

    /// Task 10b: who added a device, for the text of a lost admission: the signer
    /// of its Add, preferring one that left the group (rule 13).
    #[test]
    fn introducer_of_names_who_added_a_device() {
        let [h, z, x] = ["h", "z", "x"].map(Identity::generate);
        let mut log = Membership::create_group(&h, "h", 1);
        assert_eq!(log.introducer_of(&h.device_id()), None);
        log.add(&h, z.device_id(), "z", 2).unwrap();
        let mut retired = Membership::from_entries(log.entries());
        retired.retire(&z, 3).unwrap();
        log.add(&z, x.device_id(), "x", 4).unwrap();
        assert_eq!(log.introducer_of(&x.device_id()), Some(z.device_id()));
        // Z's retirement did not see that addition: X is not admitted any more,
        // and Z is still who added it.
        log.merge(retired.entries());
        assert!(!log.is_active(&x.device_id()));
        assert_eq!(log.introducer_of(&x.device_id()), Some(z.device_id()));
        // An addition a device signed of itself never makes it its own
        // introducer.
        let mut own = Membership::create_group(&h, "h", 1);
        let genesis = own.entries()[0].clone();
        let of_itself = v2_add(&h, &own.group_id().unwrap(), 2, &h, &[&genesis]);
        own.merge(vec![of_itself]);
        assert_eq!(own.entries().len(), 2, "the entry is valid");
        assert_eq!(own.introducer_of(&h.device_id()), None);
        assert_eq!(
            log.introducer_of(&Identity::generate("s").device_id()),
            None
        );
    }

    /// Task 10's texts name machines that may no longer be members: the name the log
    /// gives a device (Genesis, else its Add with the smallest id), whether it signed
    /// an entry, and the signers of the suspended Revokes (« Retirée ailleurs »).
    #[test]
    fn names_signers_and_suspended_removals_of_the_log() {
        let (h, x, z, gid, mut all) = joined_x();
        let stranger = Identity::generate("s");
        let r = v2_revoke(&z, &gid, 5, &x, &[&all[3]]);
        all.push(r.clone());
        let m = strict_log(&x, &[&h], all.clone());
        assert_eq!(m.device_name(&h.device_id()).as_deref(), Some("pc-h"));
        assert!(m.device_name(&z.device_id()).is_some());
        assert_eq!(m.device_name(&stranger.device_id()), None);
        assert!(m.signed_any(&h.device_id()));
        assert!(m.signed_any(&z.device_id()));
        assert!(m.signed_any(&x.device_id()), "the pin");
        assert!(!m.signed_any(&stranger.device_id()));
        assert!(m.removed_elsewhere());
        assert_eq!(m.suspended_revokers(), ids_set(&[&z]));
        // A suspended self-revocation counts as a suspended Revoke too.
        let w = v2_revoke(&z, &gid, 6, &z, &[&all[3]]);
        let mut with_w = all.clone();
        with_w.push(w);
        assert_eq!(
            strict_log(&x, &[&h], with_w).suspended_revokers(),
            ids_set(&[&z])
        );
        // Approved, or strict off: nothing is suspended.
        assert!(strict_log(&x, &[&h, &z], all.clone())
            .suspended_revokers()
            .is_empty());
        assert!(global(&m).suspended_revokers().is_empty());
    }

    #[test]
    fn set_strict_on_always_pins() {
        let h = Identity::generate("h");
        let (_, gid, g) = founded(&h);
        let mut all = vec![g.clone()];
        all.extend((0..3).map(|i| v2_checkpoint(&h, &gid, 2 + i, &[&g])));
        let mut m = Membership::from_entries(all).with_trust(LocalTrust {
            me: Some(h.device_id()),
            strict: false,
            approved: BTreeSet::new(),
        });
        let heads: BTreeSet<EntryId> = m.heads().into_iter().collect();
        assert_eq!(heads.len(), 3);
        let before = m.entries();
        let out = m.set_strict(true, &h, 10).unwrap();
        assert!(m.trust().strict && out.changed);
        let pin = new_entries(&before, &m);
        assert_eq!(pin.len(), 1);
        assert!(matches!(decoded(&pin[0]).kind, Some(Kind::Checkpoint(_))));
        assert_eq!(
            parents_of(&pin[0]).into_iter().collect::<BTreeSet<_>>(),
            heads
        );
        let entries = m.entries();
        assert_eq!(m.set_strict(true, &h, 11).unwrap(), MergeOutcome::default());
        assert_eq!(m.entries(), entries);
        m.set_strict(false, &h, 12).unwrap();
        assert!(!m.trust().strict);
        assert_eq!(m.entries(), entries);
        m.set_strict(true, &h, 13).unwrap();
        let second = new_entries(&entries, &m);
        assert_eq!(second.len(), 1);
        assert_eq!(parents_of(&second[0]), vec![entry_id(&pin[0])]);
        // At the cap: refused, strict stays off, nothing signed.
        let mut chain = vec![g];
        for i in 0..MAX_ENTRIES as u64 - 1 {
            let prev = chain.last().unwrap().clone();
            chain.push(v2_checkpoint(&h, &gid, 100 + i, &[&prev]));
        }
        let mut full = Membership::from_entries(chain).with_trust(LocalTrust {
            me: Some(h.device_id()),
            strict: false,
            approved: BTreeSet::new(),
        });
        assert_eq!(full.entries().len(), MAX_ENTRIES);
        let entries = full.entries();
        assert_eq!(
            full.set_strict(true, &h, 5_000),
            Err(MembershipError::LogFull)
        );
        assert!(!full.trust().strict);
        assert_eq!(full.entries(), entries);
    }

    #[test]
    fn strict_off_then_on_never_resurrects() {
        let (h, x, z, q) = ids();
        let (_, gid, g) = founded(&h);
        let a_z = v2_add(&h, &gid, 2, &z, &[&g]);
        let a_q = v2_add(&z, &gid, 3, &q, &[&a_z]);
        let a_x = v2_add(&h, &gid, 4, &x, &[&a_q]);
        let p = v2_checkpoint(&x, &gid, 5, &[&a_x]);
        let s = v2_revoke(&z, &gid, 6, &z, &[&a_z]);
        let all = vec![g, a_z, a_q, a_x, p.clone(), s.clone()];
        for automatic in [false, true] {
            let mut m = strict_log(&x, &[&h], all.clone());
            let mut top = p.clone();
            if automatic {
                top = m.checkpoint(&x, 7).unwrap().remove(0);
                assert_eq!(parents_of(&top), vec![entry_id(&p)]);
            }
            let stored: BTreeSet<EntryId> = m.entries().iter().map(entry_id).collect();
            let mut without_s = stored.clone();
            without_s.remove(&entry_id(&s));
            assert_eq!(m.counted_ids(), without_s);
            assert_eq!(m.judging_ids(), id_set(&[&s]));
            assert!(!m.is_active(&q.device_id()));
            let mut counted = m.counted_ids();
            m.set_strict(false, &x, 8).unwrap();
            assert_eq!(m.counted_ids(), stored);
            assert!(m.counted_ids().is_superset(&counted));
            assert!(!m.is_active(&q.device_id()));
            counted = m.counted_ids();
            let before = m.entries();
            m.set_strict(true, &x, 9).unwrap();
            let pin = new_entries(&before, &m);
            assert_eq!(pin.len(), 1);
            assert_eq!(
                parents_of(&pin[0]).into_iter().collect::<BTreeSet<_>>(),
                id_set(&[&top, &s])
            );
            assert!(m.suspended_ids().is_empty());
            assert_eq!(
                m.counted_ids(),
                m.entries().iter().map(entry_id).collect::<BTreeSet<_>>()
            );
            assert!(m.counted_ids().is_superset(&counted));
            assert!(!m.is_active(&q.device_id()));
            assert!(m.revoked().contains(&z.device_id()));
        }
    }

    #[test]
    fn history_before_my_pin_is_not_reevaluated() {
        let (h, x, z, w) = ids();
        let (_, gid, g) = founded(&h);
        let a_z = v2_add(&h, &gid, 2, &z, &[&g]);
        let a_w = v2_add(&h, &gid, 3, &w, &[&a_z]);
        let r_w = v2_revoke(&z, &gid, 4, &w, &[&a_w]);
        let a_x = v2_add(&h, &gid, 5, &x, &[&r_w]);
        let p = v2_checkpoint(&x, &gid, 6, &[&a_x]);
        let mut m = strict_log(&x, &[&h], vec![g, a_z, a_w, r_w, a_x, p.clone()]);
        assert!(m.suspended_ids().is_empty());
        assert!(!m.is_active(&w.device_id()));
        let u = v2_revoke(&z, &gid, 7, &h, &[&p]);
        m.merge(vec![u.clone()]);
        assert!(!m.is_active(&w.device_id()));
        assert!(m.is_active(&h.device_id()));
        assert_eq!(
            m.pending(),
            vec![change(
                &u,
                PendingKind::Revoke {
                    subject: h.device_id()
                },
                &[&z]
            )]
        );
    }

    #[test]
    fn pin_accepts_the_whole_received_history() {
        let (h, x, z, w) = ids();
        let (_, gid, g) = founded(&h);
        let a_z = v2_add(&h, &gid, 2, &z, &[&g]);
        let a_w = v2_add(&h, &gid, 3, &w, &[&a_z]);
        let r_w = v2_revoke(&z, &gid, 4, &w, &[&a_w]);
        let a_x = v2_add(&h, &gid, 5, &x, &[&r_w]);
        let mut m = strict_log(&x, &[&h], vec![g, a_z, a_w, r_w.clone(), a_x.clone()]);
        assert_eq!(m.suspended_ids(), id_set(&[&r_w]));
        assert!(m.is_active(&w.device_id()));
        let pin = m.pin(&x, 6).unwrap();
        assert_eq!(pin.len(), 1);
        assert_eq!(parents_of(&pin[0]), vec![entry_id(&a_x)]);
        assert!(!m.is_active(&w.device_id()));
        assert!(m.is_active(&x.device_id()));
        assert!(m.pending().is_empty());
        assert!(m.suspended_ids().is_empty());
    }

    #[test]
    fn self_revocation_of_an_unapproved_member_always_counts() {
        let (h, x, z, gid, base) = joined_x();
        let z_out = v2_revoke(&z, &gid, 5, &z, &[&base[3]]);
        let mut all = base.clone();
        all.push(z_out.clone());
        let m = strict_log(&x, &[&h], all);
        assert_eq!(m.suspended_ids(), id_set(&[&z_out]));
        assert_eq!(m.counted_ids(), id_set(&base.iter().collect::<Vec<_>>()));
        assert_eq!(m.revoked(), ids_set(&[&z]));
        assert_eq!(active_set(&m), ids_set(&[&h, &x]));
        assert!(m.pending().is_empty());
        // Z adds Q, then retires with that addition in its past.
        let q = Identity::generate("q");
        let add_q = v2_add(&z, &gid, 6, &q, &[&base[3]]);
        let z_out = v2_revoke(&z, &gid, 7, &z, &[&add_q]);
        let mut all = base.clone();
        all.extend([add_q.clone(), z_out.clone()]);
        let mut m = strict_log(&x, &[&h], all);
        assert_eq!(m.suspended_ids(), id_set(&[&add_q, &z_out]));
        assert_eq!(m.counted_ids(), id_set(&base.iter().collect::<Vec<_>>()));
        assert_eq!(m.revoked(), ids_set(&[&z]));
        assert!(!m.is_active(&q.device_id()));
        assert_eq!(active_set(&m), ids_set(&[&h, &x]));
        assert_eq!(
            m.pending(),
            vec![change(
                &add_q,
                PendingKind::Add {
                    subject: q.device_id()
                },
                &[&z]
            )]
        );
        // Z is revoked: approving it is still allowed (rule 11).
        let out = m.approve(z.device_id());
        assert!(m.suspended_ids().is_empty());
        assert_eq!(
            m.counted_ids(),
            m.entries().iter().map(entry_id).collect::<BTreeSet<_>>()
        );
        assert!(m.is_active(&q.device_id()));
        assert!(out.joined.iter().any(|i| i.id == q.device_id()));
        assert!(!m.is_active(&z.device_id()));
        assert_eq!(active_set(&m), active_set(&global(&m)));
    }

    /// Paths of the quarantined group files in `dir`.
    fn quarantined_groups(dir: &Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("group.pb.corrupt-")
            })
            .collect()
    }

    #[test]
    fn a_damaged_group_file_is_never_read_partially() {
        let (h, z, v, _) = ids();
        let (_, gid, g) = founded(&h);
        let a_z = v2_add(&h, &gid, 2, &z, &[&g]);
        let a_v = v2_add(&h, &gid, 3, &v, &[&a_z]);
        let r = v2_revoke(&z, &gid, 4, &v, &[&a_v]);
        let m = Membership::from_entries(vec![g, a_z, a_v, r]).with_trust(LocalTrust {
            me: Some(h.device_id()),
            strict: true,
            approved: ids_set(&[&h, &z]),
        });
        assert!(m.revoked().contains(&v.device_id()));
        let dir = tempfile::tempdir().unwrap();
        m.save(dir.path()).unwrap();
        let path = dir.path().join(FILE_NAME);
        let intact = std::fs::read(&path).unwrap();
        let reloaded = loaded(dir.path(), &h);
        assert!(reloaded.revoked().contains(&v.device_id()));
        assert_eq!(reloaded.trust(), m.trust());
        let me = h.device_id();
        // `load` on `bytes` written as `group.pb` in `dir`: Corrupt, and the bytes
        // set aside unchanged.
        let corrupt_in = |dir: &Path, bytes: &[u8]| {
            let path = dir.join(FILE_NAME);
            std::fs::write(&path, bytes).unwrap();
            let outcome = Membership::load(dir, me).unwrap();
            assert!(
                matches!(outcome, LoadOutcome::Corrupt),
                "damaged file loaded: {outcome:?}"
            );
            let set_aside = quarantined_groups(dir);
            assert_eq!(set_aside.len(), 1);
            assert_eq!(std::fs::read(&set_aside[0]).unwrap(), bytes);
            assert!(!path.exists());
            std::fs::remove_file(&set_aside[0]).unwrap();
        };
        let corrupt = |bytes: &[u8]| corrupt_in(dir.path(), bytes);
        // Every truncation, every single-bit flip and one appended byte, through
        // the file (several folders in parallel: each case renames a file).
        let mut damaged: Vec<Vec<u8>> = (0..intact.len()).map(|n| intact[..n].to_vec()).collect();
        for i in 0..intact.len() {
            for bit in 0..8 {
                let mut flipped = intact.clone();
                flipped[i] ^= 1 << bit;
                damaged.push(flipped);
            }
        }
        let mut longer = intact.clone();
        longer.push(0);
        damaged.push(longer);
        std::thread::scope(|s| {
            for chunk in damaged.chunks(damaged.len().div_ceil(8)) {
                let corrupt_in = &corrupt_in;
                s.spawn(move || {
                    let dir = tempfile::tempdir().unwrap();
                    for bytes in chunk {
                        corrupt_in(dir.path(), bytes);
                    }
                });
            }
        });
        // A valid envelope around a payload whose entry fails `check`.
        let mut stored = StoredGroup::decode(&intact[GROUP_FILE_HEADER..]).unwrap();
        stored.entries[1].signature[0] ^= 1;
        corrupt(&group_file(&stored.encode_to_vec()));
        // ... around an approval that is not a device id.
        let mut stored = StoredGroup::decode(&intact[GROUP_FILE_HEADER..]).unwrap();
        stored.approved[0].pop();
        corrupt(&group_file(&stored.encode_to_vec()));
        // ... around an entry that does not re-validate (an outsider's checkpoint).
        let mut stored = StoredGroup::decode(&intact[GROUP_FILE_HEADER..]).unwrap();
        let first = stored.entries[0].clone();
        stored
            .entries
            .push(v2_checkpoint(&Identity::generate("o"), &gid, 9, &[&first]));
        corrupt(&group_file(&stored.encode_to_vec()));
        // A temp file of an interrupted save next to the intact file is ignored.
        std::fs::write(&path, &intact).unwrap();
        std::fs::write(dir.path().join(".group.pb.1.0.tmp"), &intact[..10]).unwrap();
        let reloaded = loaded(dir.path(), &h);
        assert!(reloaded.revoked().contains(&v.device_id()));
        assert_eq!(reloaded.entries(), m.entries());
    }

    #[test]
    fn a_change_built_on_an_unapproved_retirement_waits_until_approved() {
        let (h, x, z, gid, mut all) = joined_x();
        let d = Identity::generate("d");
        let z_out = v2_revoke(&z, &gid, 5, &z, &[&all[3]]);
        let add_d = v2_add(&h, &gid, 6, &d, &[&z_out]);
        all.extend([z_out.clone(), add_d.clone()]);
        let mut m = strict_log(&x, &[&h], all);
        assert!(m.entries().contains(&add_d));
        assert_eq!(m.suspended_ids(), id_set(&[&z_out]));
        assert!(!m.counted_ids().contains(&entry_id(&add_d)));
        assert!(!m.is_active(&d.device_id()));
        assert!(m.revoked().contains(&z.device_id()));
        assert_eq!(
            m.pending(),
            vec![change(
                &add_d,
                PendingKind::Add {
                    subject: d.device_id()
                },
                &[&z]
            )]
        );
        m.approve(z.device_id());
        assert!(m.is_active(&d.device_id()));
        assert!(!m.is_active(&z.device_id()));
        assert!(m.pending().is_empty());
    }

    #[test]
    fn direct_host_changes_count_under_strict_mode() {
        let (h, x, _, gid, mut all) = joined_x();
        let d = Identity::generate("d");
        all.truncate(3);
        all.push(v2_add(&h, &gid, 5, &d, &[&all[2]]));
        let m = strict_log(&x, &[&h], all);
        assert!(m.is_active(&d.device_id()));
        assert!(m.pending().is_empty());
    }

    #[test]
    fn strict_presentation_of_an_unapproved_introduction_is_refused() {
        let (h, x, z, gid, all) = joined_x();
        let q = Identity::generate("q");
        let m = strict_log(&x, &[&h], all.clone());
        let mut candidate = m.clone();
        assert_eq!(candidate.trust(), m.trust(), "a clone carries its trust");
        candidate.merge(vec![v2_add(&z, &gid, 5, &q, &[&all[3]])]);
        assert!(!candidate.is_active(&q.device_id()));
        assert!(!m.is_active(&q.device_id()));
    }

    /// Splitmix64: a deterministic generator for the fixtures below.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// One entry of a generated branch, with what the fixture needs to keep it
    /// valid by construction: the members revoked in its past (`mask`, one bit
    /// per member) and its past as a bitset over the pool (sizes stay ≤ the cap).
    struct Built {
        entry: SignedEntry,
        mask: u16,
        past: Vec<u64>,
    }

    /// `n` valid Revokes and Checkpoints of the 10 `members`, every one on top of
    /// `pool[0]` (the last of the 9 Adds, so every Add is in every Revoke's past
    /// and all are sound): a member is active in a past iff it is not in its mask.
    /// A quarter of the parent picks come from the oldest tenth of the pool
    /// (backdated), a quarter from the 8 newest entries (long chains, large pasts);
    /// Revokes with large pasts target the first five members, so that the other
    /// five stay active in pasts full of Revokes (the costly evaluations). Three
    /// Checkpoints in four merge current heads.
    fn random_branches(
        members: &[Identity],
        gid: &GroupId,
        rng: &mut Rng,
        pool: &mut Vec<Built>,
        n: usize,
        ms: &mut u64,
    ) -> Vec<SignedEntry> {
        const FULL: u16 = (1 << 10) - 1;
        const BASE_PAST: usize = 9; // g, a₁ … a₈ below pool[0]
        let words = (pool.len() + n).div_ceil(64);
        let mut out = Vec::with_capacity(n);
        // Pool entries no other pool entry names yet.
        let mut heads: Vec<usize> = (0..pool.len()).collect();
        for _ in 0..n {
            let revoke = rng.below(10) < 4;
            let mut parents: BTreeSet<usize> = BTreeSet::new();
            // Most Checkpoints merge current heads, as members do: the branches
            // keep joining, so late pasts cover most of the log.
            let merging = !revoke && rng.below(4) != 0;
            for _ in 0..1 + rng.below(4) {
                if merging {
                    parents.insert(heads[rng.below(heads.len())]);
                    continue;
                }
                for _ in 0..8 {
                    let i = match rng.below(4) {
                        0 => rng.below(pool.len().div_ceil(10)),
                        1 => pool.len() - 1 - rng.below(pool.len().min(8)),
                        _ => rng.below(pool.len()),
                    };
                    if !revoke || pool[i].mask != FULL {
                        parents.insert(i);
                        break;
                    }
                }
            }
            if parents.is_empty() {
                parents.insert(0);
            }
            let past_of = |parents: &BTreeSet<usize>| {
                let mut mask = 0u16;
                let mut past = vec![0u64; words];
                for &p in parents {
                    mask |= pool[p].mask;
                    for (w, x) in past.iter_mut().zip(&pool[p].past) {
                        *w |= x;
                    }
                    past[p / 64] |= 1 << (p % 64);
                }
                let size = BASE_PAST + past.iter().map(|w| w.count_ones() as usize).sum::<usize>();
                (mask, past, size)
            };
            let (mut mask, mut past, mut size) = past_of(&parents);
            if size > MAX_ENTRIES {
                // Keep every past within the cap: back to the base.
                parents = BTreeSet::from([0]);
                (mask, past, size) = past_of(&parents);
            }
            let refs: Vec<&SignedEntry> = parents.iter().map(|&p| &pool[p].entry).collect();
            *ms += 1;
            let free: Vec<usize> = (0..10).filter(|i| mask & (1 << i) == 0).collect();
            let entry = if revoke && !free.is_empty() {
                let signer = free[rng.below(free.len())];
                let subject = if size < 100 && rng.below(4) == 0 {
                    rng.below(10)
                } else {
                    rng.below(5)
                };
                let e = v2_revoke(&members[signer], gid, *ms, &members[subject], &refs);
                mask |= 1 << subject;
                e
            } else {
                v2_checkpoint(&members[rng.below(10)], gid, *ms, &refs)
            };
            heads.retain(|h| !parents.contains(h));
            heads.push(pool.len());
            pool.push(Built {
                entry: entry.clone(),
                mask,
                past,
            });
            out.push(entry);
        }
        out
    }

    #[test]
    fn full_adversarial_log_is_resolved_within_bound() {
        use std::time::{Duration, Instant};
        let h = Identity::generate("h");
        let (_, gid, g) = founded(&h);
        // Each member adds the next (aᵢ = Bᵢ₋₁:+Bᵢ[aᵢ₋₁], B₀ = H): nine signers of
        // Adds, so that a Revoke of almost any member costs an intersection.
        let members: Vec<Identity> = std::iter::once(h)
            .chain((1..10).map(|i| Identity::generate(&format!("b{i}"))))
            .collect();
        let mut base = vec![g.clone()];
        for i in 1..10 {
            let prev = base.last().unwrap().clone();
            base.push(v2_add(
                &members[i - 1],
                &gid,
                1 + i as u64,
                &members[i],
                &[&prev],
            ));
        }
        let start_pool = || {
            vec![Built {
                entry: base.last().unwrap().clone(),
                mask: 0,
                past: Vec::new(),
            }]
        };
        let mut rng = Rng(0x4859_5048_454E);
        let mut ms = 1_000;
        let mut stored_entries = base.clone();
        stored_entries.extend(random_branches(
            &members,
            &gid,
            &mut rng,
            &mut start_pool(),
            MAX_ENTRIES - base.len(),
            &mut ms,
        ));
        let mut frame = vec![g];
        frame.extend(random_branches(
            &members,
            &gid,
            &mut rng,
            &mut start_pool(),
            MAX_ENTRIES,
            &mut ms,
        ));
        let revokes = stored_entries
            .iter()
            .filter(|e| matches!(decoded(e).kind, Some(Kind::Revoke(_))))
            .count();
        let distinct_parents: BTreeSet<Vec<EntryId>> =
            stored_entries.iter().map(parents_of).collect();
        // The frame passes the wire pre-scan (1 001 entries).
        let wire = hyphen_proto::v1::Envelope {
            body: Some(hyphen_proto::v1::envelope::Body::Membership(
                MembershipSync {
                    entries: frame.clone(),
                },
            )),
        }
        .encode_to_vec();
        assert!(crate::wire::frame_within_caps(&wire));
        assert_eq!(frame.len(), MAX_STORED_ENTRIES);

        let started = Instant::now();
        let m = Membership::from_entries(stored_entries);
        let build_time = started.elapsed();
        let build_cost = m.last_cost;
        assert_eq!(
            m.entries().len(),
            MAX_ENTRIES,
            "the stored log lost entries"
        );
        assert_eq!(m.active_members().len() + m.revoked().len(), 10);
        // Every merge below also evaluates a strict local view (Task 9): a machine
        // that signed nothing and approved two members, so that most of the log is
        // suspended or built on suspended entries.
        let trust = LocalTrust {
            me: Some(Identity::generate("me").device_id()),
            strict: true,
            approved: [0, 1].iter().map(|&i| members[i].device_id()).collect(),
        };
        let mut m = m.with_trust(trust.clone());
        let suspended = m.suspended_ids().len();
        assert!(suspended > 100, "only {suspended} suspended entries");
        // The pass stops once MAX_STORED_ENTRIES entries are valid, so how many
        // frame entries it evaluates depends on the (random) ids. The same frame
        // merged into the 10 base entries alone validates 991 of them (every Revoke
        // with a full evaluation of `active`): the most one frame can cost.
        let mut small = Membership::from_entries(base.clone()).with_trust(trust);
        let started = Instant::now();
        small.merge(frame.clone());
        let small_time = started.elapsed();
        let small_cost = small.last_cost;
        assert!(small.is_saturated());
        assert_eq!(small_cost.ordered, MAX_STORED_ENTRIES, "{small_cost:?}");

        // The worst case: the Genesis and 1 000 validly signed Revokes of an
        // outsider, each naming 13 parents: the heads of the stored log that cover
        // the largest past, then other stored entries. None is valid, so the pass never stops early and every one
        // costs a full evaluation of `active` on a past of about 1 000 entries.
        let log = m.entries();
        let mut chosen: Vec<EntryId> = Vec::new();
        let mut covered: BTreeSet<EntryId> = BTreeSet::new();
        let closures: Vec<(EntryId, BTreeSet<EntryId>)> = m
            .stored_heads()
            .into_iter()
            .map(|h| {
                let e = log.iter().find(|e| entry_id(e) == h).unwrap();
                (h, closure_in(&log, e).iter().map(entry_id).collect())
            })
            .collect();
        for _ in 0..13.min(closures.len()) {
            let (h, c) = closures
                .iter()
                .filter(|(h, _)| !chosen.contains(h))
                .max_by_key(|(_, c)| c.difference(&covered).count())
                .unwrap();
            chosen.push(*h);
            covered.extend(c.iter().copied());
        }
        let heads_named = chosen.len();
        // Fewer than 13 heads: other stored entries fill the 13 parents.
        for e in &log {
            if chosen.len() == 13 {
                break;
            }
            if !chosen.contains(&entry_id(e)) {
                chosen.push(entry_id(e));
            }
        }
        assert_eq!(chosen.len(), 13);
        assert!(
            covered.len() >= 900,
            "pasts of only {} entries",
            covered.len()
        );
        let outsider = Identity::generate("outsider");
        let mut flood = vec![log
            .iter()
            .find(|e| decoded(e).parents.is_empty())
            .unwrap()
            .clone()];
        for i in 0..MAX_ENTRIES {
            let e = v2_signed(
                &outsider,
                &Entry {
                    group_id: gid.to_vec(),
                    created_ms: 50_000 + i as u64,
                    kind: Some(Kind::Revoke(Revoke {
                        subject: members[i % 10].device_id().0.to_vec(),
                    })),
                    parents: parent_bytes(&chosen),
                },
            );
            assert!(e.payload.len() <= MAX_ENTRY_PAYLOAD_BYTES);
            flood.push(e);
        }
        assert!(crate::wire::frame_within_caps(
            &hyphen_proto::v1::Envelope {
                body: Some(hyphen_proto::v1::envelope::Body::Membership(
                    MembershipSync {
                        entries: flood.clone()
                    }
                )),
            }
            .encode_to_vec()
        ));
        let mut worst = m.clone();
        let started = Instant::now();
        let outcome = worst.merge(flood);
        let worst_time = started.elapsed();
        let worst_cost = worst.last_cost;
        assert!(!outcome.changed && !worst.is_saturated());
        assert_eq!(worst.entries(), log);
        assert!(worst_cost.evaluations > MAX_ENTRIES, "{worst_cost:?}");
        println!(
            "full_adversarial_log ({}): stored log plus 1 000 invalid outsider Revokes naming \
             {} parents ({heads_named} heads; pasts of {} entries) in {worst_time:?} ({} entries \
             ordered, {} evaluations, {} operations)",
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
            chosen.len(),
            covered.len(),
            worst_cost.ordered,
            worst_cost.evaluations,
            worst_cost.operations,
        );
        assert!(
            worst_time <= Duration::from_secs(3) * time_scale(),
            "merge took {worst_time:?}"
        );

        let started = Instant::now();
        m.merge(frame);
        let merge_time = started.elapsed();
        let cost = m.last_cost;
        assert!(m.is_saturated());
        assert_eq!(m.entries().len(), MAX_STORED_ENTRIES);
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        println!(
            "full_adversarial_log ({profile}): stored log of {} entries ({revokes} Revokes, \
             {} distinct parent sets, {suspended} suspended in the strict local view) built \
             in {build_time:?} ({} evaluations, {} operations); \
             merge of the 1 001-entry frame in {merge_time:?} ({} entries ordered, {} evaluations, \
             {} operations); same frame into the 10 base entries in {small_time:?} ({} entries \
             ordered, {} evaluations, {} operations)",
            MAX_ENTRIES,
            distinct_parents.len(),
            build_cost.evaluations,
            build_cost.operations,
            cost.ordered,
            cost.evaluations,
            cost.operations,
            small_cost.ordered,
            small_cost.evaluations,
            small_cost.operations,
        );
        assert!(revokes >= 350, "only {revokes} Revokes");
        let bound = Duration::from_secs(3) * time_scale();
        for time in [merge_time, small_time] {
            assert!(time <= bound, "merge took {time:?} (bound {bound:?})");
        }
    }

    /// Property tests of the causal rules over random scripts: 6 identities
    /// (founder + 5) building concurrent branches on 3 replicas, plus 2 keys that
    /// no honest signer ever adds. Every state is compared with a naive reference
    /// evaluator written from the definition, independent of the bitset code.
    mod causal_properties {
        use super::*;
        use proptest::prelude::*;
        use proptest::strategy::ValueTree;

        const HONEST: usize = 6;
        const KEYS: usize = 8;

        /// Who a script plays with.
        #[derive(Clone, Copy)]
        struct Cast {
            /// Keys `0..honest` only ever add each other; the others are outsiders.
            honest: usize,
            keys: usize,
            /// Keys `1..=founding` are members before the script, on every replica
            /// (key `i` added by key `i / 2`).
            founding: usize,
        }

        const SMALL: Cast = Cast {
            honest: HONEST,
            keys: KEYS,
            founding: 0,
        };

        /// A group one place short of full, with more honest keys than places:
        /// [`MAX_MEMBERS`] is out of reach of [`SMALL`].
        const CROWDED: Cast = Cast {
            honest: 16,
            keys: 18,
            founding: MAX_MEMBERS - 2,
        };

        fn config() -> proptest::test_runner::Config {
            proptest::test_runner::Config {
                cases: 64,
                failure_persistence: None,
                max_shrink_iters: 16,
                max_shrink_time: 30_000 * time_scale(),
                ..Default::default()
            }
        }

        #[derive(Clone, Debug)]
        enum Op {
            /// Replica `to` becomes a copy of replica `from`.
            Fork { from: usize, to: usize },
            /// Replica `to` merges the full log of replica `from`.
            Sync { from: usize, to: usize },
            /// `signer` signs an entry on the heads of `replica` (as many as fit).
            Sign {
                replica: usize,
                signer: usize,
                kind: u8,
                subject: usize,
            },
            /// `signer` signs on one older stored entry of `replica`.
            Stale {
                replica: usize,
                signer: usize,
                kind: u8,
                subject: usize,
                pick: usize,
            },
            /// `signer` signs on a parent that exists nowhere.
            Dangling {
                replica: usize,
                signer: usize,
                kind: u8,
                subject: usize,
                seed: u8,
            },
        }

        fn op() -> impl Strategy<Value = Op> {
            prop_oneof![
                1 => (0..3usize, 0..3usize).prop_map(|(from, to)| Op::Fork { from, to }),
                2 => (0..3usize, 0..3usize).prop_map(|(from, to)| Op::Sync { from, to }),
                6 => (0..3usize, 0..2 * KEYS, 0..3u8, 0..KEYS).prop_map(|(replica, signer, kind, subject)| {
                    Op::Sign { replica, signer, kind, subject }
                }),
                3 => (0..3usize, 0..2 * KEYS, 0..3u8, 0..KEYS, any::<usize>()).prop_map(
                    |(replica, signer, kind, subject, pick)| Op::Stale { replica, signer, kind, subject, pick }
                ),
                1 => (0..3usize, 0..2 * KEYS, 0..3u8, 0..KEYS, any::<u8>()).prop_map(
                    |(replica, signer, kind, subject, seed)| Op::Dangling { replica, signer, kind, subject, seed }
                ),
            ]
        }

        fn script() -> impl Strategy<Value = Vec<Op>> {
            prop::collection::vec(op(), 1..40)
        }

        /// What a script exercised, counted on the replicas while it ran.
        #[derive(Clone, Copy, Debug, Default)]
        struct Coverage {
            signed: usize,
            /// Signed entries the replica did not store (invalid on their past).
            refused: usize,
            /// Stored entries naming an older entry that was not a head.
            backdated: usize,
            /// Entries signed by a key already revoked on that replica, and how
            /// many of them were stored (valid on an older past).
            by_revoked_signer: usize,
            by_revoked_signer_stored: usize,
            /// Merges after which a replica had several heads (concurrent branches).
            concurrent: usize,
        }

        /// What a script produced.
        struct Run {
            keys: Vec<Identity>,
            genesis: SignedEntry,
            logs: Vec<Vec<SignedEntry>>,
            signed: Vec<SignedEntry>,
            coverage: Coverage,
            /// The retirement `run_retiring` signed (its subject and entry), if any.
            retirement: Option<(DeviceId, SignedEntry)>,
        }

        /// Scripts for [`CROWDED`]: mostly Adds, most of them of keys that did
        /// not found the group, signed by members, and merges of concurrent ones.
        fn crowded_script() -> impl Strategy<Value = Vec<Op>> {
            const K: usize = CROWDED.keys;
            // A signer pick below `K` names an active member (see `run_cast`).
            let signer = || prop_oneof![5 => 0..K, 1 => K..2 * K];
            let operation = || {
                let newcomer = CROWDED.founding + 1..CROWDED.honest;
                prop_oneof![
                    5 => (Just(0u8), newcomer),
                    1 => (Just(0u8), 0..K),
                    2 => (Just(1u8), 0..K),
                    1 => (Just(2u8), 0..K),
                ]
            };
            let op = prop_oneof![
                1 => (0..3usize, 0..3usize).prop_map(|(from, to)| Op::Fork { from, to }),
                2 => (0..3usize, 0..3usize).prop_map(|(from, to)| Op::Sync { from, to }),
                8 => (0..3usize, signer(), operation()).prop_map(
                    |(replica, signer, (kind, subject))| Op::Sign { replica, signer, kind, subject }
                ),
                2 => (0..3usize, signer(), operation(), any::<usize>()).prop_map(
                    |(replica, signer, (kind, subject), pick)| Op::Stale { replica, signer, kind, subject, pick }
                ),
            ];
            prop::collection::vec(op, 1..30)
        }

        /// [`SMALL`] with `founding` members besides the founder: small scripts
        /// seldom admit a third member by themselves.
        fn founded_cast(founding: usize) -> Cast {
            Cast { founding, ..SMALL }
        }

        fn run(script: &[Op]) -> Run {
            run_cast(script, SMALL, None)
        }

        /// [`run`], where before step `at` a member active on `replica` (the
        /// `pick`-th) signs its retirement there with [`Membership::retire`] (Task
        /// 13); the rest of the script then runs as usual (later and concurrent
        /// entries, forks, syncs).
        fn run_retiring(script: &[Op], retire: Option<(usize, usize, usize)>) -> Run {
            run_cast(script, SMALL, retire)
        }

        /// [`run`] with `cast`, and the retirement of [`run_retiring`].
        fn run_cast(script: &[Op], cast: Cast, retire: Option<(usize, usize, usize)>) -> Run {
            let keys: Vec<Identity> = (0..cast.keys)
                .map(|i| Identity::generate(&format!("k{i}")))
                .collect();
            let mut founder = Membership::create_group(&keys[0], "k0", 1);
            let gid = founder.group_id().unwrap();
            let genesis = founder.entries().remove(0);
            for i in 1..=cast.founding {
                founder
                    .add(&keys[i / 2], keys[i].device_id(), &format!("f{i}"), 1)
                    .unwrap();
            }
            let mut replicas = [founder.clone(), founder.clone(), founder];
            let mut signed = Vec::new();
            let mut archived: Vec<Vec<SignedEntry>> = Vec::new();
            let mut coverage = Coverage::default();
            let mut ms = 10;
            // The entry without parents yet.
            let unsigned = |signer: usize, kind: u8, subject: usize, ms: u64| {
                // Honest keys only ever add honest keys.
                let subject = if signer < cast.honest {
                    subject % cast.honest
                } else {
                    subject
                };
                let kind = match kind {
                    0 => Kind::Add(Add {
                        subject: keys[subject].device_id().0.to_vec(),
                        // One name per Add: members are compared by name too.
                        subject_name: format!("n{ms}"),
                    }),
                    1 => Kind::Revoke(Revoke {
                        subject: keys[subject].device_id().0.to_vec(),
                    }),
                    _ => Kind::Checkpoint(Checkpoint {}),
                };
                Entry {
                    group_id: gid.to_vec(),
                    created_ms: ms,
                    kind: Some(kind),
                    parents: Vec::new(),
                }
            };
            // Half the picks (`< KEYS`) name a member active on that replica, so that
            // scripts build real branches; the others any key (revoked, never
            // admitted, or one of the two outsiders).
            let pick_signer = |replica: &Membership, pick: usize| {
                if pick >= cast.keys {
                    return pick - cast.keys;
                }
                let active: Vec<usize> = (0..cast.keys)
                    .filter(|&k| replica.is_active(&keys[k].device_id()))
                    .collect();
                active.get(pick % active.len().max(1)).copied().unwrap_or(0)
            };
            let mut retirement = None;
            for (step, op) in script.iter().enumerate() {
                ms += 1;
                if let Some((_, replica, pick)) = retire.filter(|(at, ..)| *at == step) {
                    let k = pick_signer(&replicas[replica], pick % cast.keys);
                    if let Ok(entry) = replicas[replica].retire(&keys[k], ms) {
                        signed.push(entry.clone());
                        retirement = Some((keys[k].device_id(), entry));
                    }
                    ms += 1;
                }
                let (replica, signer, entry, backdated) = match *op {
                    Op::Fork { from, to } => {
                        // The overwritten log is still delivered (it was a replica's).
                        archived.push(replicas[to].entries());
                        replicas[to] = replicas[from].clone();
                        continue;
                    }
                    Op::Sync { from, to } => {
                        let log = replicas[from].entries();
                        replicas[to].merge(log);
                        coverage.concurrent += usize::from(replicas[to].heads().len() > 1);
                        continue;
                    }
                    Op::Sign {
                        replica,
                        signer,
                        kind,
                        subject,
                    } => {
                        let signer = pick_signer(&replicas[replica], signer);
                        let mut entry = unsigned(signer, kind, subject, ms);
                        // As many heads as fit the payload bound for this kind.
                        let mut heads = replicas[replica].heads();
                        heads.truncate(parent_room(&entry).max(1));
                        entry.parents = parent_bytes(&heads);
                        (replica, signer, entry, false)
                    }
                    Op::Stale {
                        replica,
                        signer,
                        kind,
                        subject,
                        pick,
                    } => {
                        let log = replicas[replica].entries();
                        let parent = entry_id(&log[pick % log.len()]);
                        let backdated = !replicas[replica].heads().contains(&parent);
                        let signer = pick_signer(&replicas[replica], signer);
                        let mut entry = unsigned(signer, kind, subject, ms);
                        entry.parents = parent_bytes(&[parent]);
                        (replica, signer, entry, backdated)
                    }
                    Op::Dangling {
                        replica,
                        signer,
                        kind,
                        subject,
                        seed,
                    } => {
                        let signer = pick_signer(&replicas[replica], signer);
                        let mut entry = unsigned(signer, kind, subject, ms);
                        entry.parents = vec![blake3::hash(&[seed]).as_bytes().to_vec()];
                        (replica, signer, entry, false)
                    }
                };
                let e = v2_signed(&keys[signer], &entry);
                assert!(
                    e.payload.len() <= MAX_ENTRY_PAYLOAD_BYTES,
                    "a script entry is oversized"
                );
                let revoked_signer = replicas[replica]
                    .revoked()
                    .contains(&keys[signer].device_id());
                signed.push(e.clone());
                replicas[replica].merge(vec![e.clone()]);
                let stored = replicas[replica].entries().contains(&e);
                coverage.signed += 1;
                coverage.refused += usize::from(!stored);
                coverage.backdated += usize::from(stored && backdated);
                coverage.by_revoked_signer += usize::from(revoked_signer);
                coverage.by_revoked_signer_stored += usize::from(revoked_signer && stored);
                coverage.concurrent += usize::from(replicas[replica].heads().len() > 1);
            }
            Run {
                keys,
                genesis,
                logs: archived
                    .into_iter()
                    .chain(replicas.iter().map(Membership::entries))
                    .collect(),
                signed,
                coverage,
                retirement,
            }
        }

        /// The deliveries of a case: for each replica log, a few past-closed
        /// subsets of it and the full log; plus every signed entry that no log
        /// holds (invalid in any set), in small batches; all shuffled.
        fn deliveries(run: &Run, seed: u64) -> Vec<Vec<SignedEntry>> {
            let mut rng = Rng(seed);
            let mut items = Vec::new();
            for log in &run.logs {
                for _ in 0..3 {
                    let mut subset = Vec::new();
                    let mut seen = BTreeSet::new();
                    for e in log {
                        if rng.below(3) == 0 {
                            for x in closure_in(log, e) {
                                if seen.insert(entry_id(&x)) {
                                    subset.push(x);
                                }
                            }
                        }
                    }
                    items.push(subset);
                }
                items.push(log.clone());
            }
            let stored: BTreeSet<EntryId> = run.logs.iter().flatten().map(entry_id).collect();
            let junk: Vec<SignedEntry> = run
                .signed
                .iter()
                .filter(|e| !stored.contains(&entry_id(e)))
                .cloned()
                .collect();
            for chunk in junk.chunks(3) {
                items.push(chunk.to_vec());
            }
            for i in (1..items.len()).rev() {
                items.swap(i, rng.below(i + 1));
            }
            items
        }

        fn union(run: &Run) -> Vec<SignedEntry> {
            run.logs.iter().flatten().cloned().collect()
        }

        #[derive(Clone, Copy, PartialEq)]
        enum RefKind {
            Genesis,
            Add(DeviceId),
            Revoke(DeviceId),
            Checkpoint,
        }

        /// Naive evaluation straight from the definition (plan, Task 8): pasts as
        /// explicit sets, soundness as "every Revoke of the signer in P has the Add
        /// in its past", the least admitted set by iteration, validity of each entry
        /// on its own past. It shares only the entry decoder (`check`) with the
        /// production code.
        struct Reference {
            founder: DeviceId,
            genesis: EntryId,
            entries: BTreeMap<EntryId, (DeviceId, Vec<EntryId>, RefKind)>,
            /// The name a Genesis or an Add gives (its founder's or its subject's).
            names: BTreeMap<EntryId, String>,
            pasts: BTreeMap<EntryId, Option<BTreeSet<EntryId>>>,
            valid: BTreeMap<EntryId, bool>,
        }

        /// The state the rules give: stored ids, active members, revoked devices.
        #[derive(Debug, PartialEq)]
        struct State {
            stored: BTreeSet<EntryId>,
            active: BTreeSet<DeviceId>,
            revoked: BTreeSet<DeviceId>,
            members: BTreeMap<DeviceId, MemberInfo>,
        }

        impl Reference {
            fn new(genesis: &SignedEntry, all: &[SignedEntry]) -> Self {
                let g = check(genesis).unwrap();
                let mut entries = BTreeMap::new();
                let mut names = BTreeMap::new();
                for e in all {
                    let Some(c) = check(e) else { continue };
                    if c.group_id != g.group_id {
                        continue;
                    }
                    if let Parsed::Genesis { founder_name: name } | Parsed::Add { name, .. } =
                        &c.stored.parsed
                    {
                        names.insert(c.id, name.clone());
                    }
                    let kind = match c.stored.parsed {
                        Parsed::Genesis { .. } => RefKind::Genesis,
                        Parsed::Add { subject, .. } => RefKind::Add(subject),
                        Parsed::Revoke { subject } => RefKind::Revoke(subject),
                        Parsed::Checkpoint => RefKind::Checkpoint,
                    };
                    entries.insert(c.id, (c.stored.signer, c.stored.parents, kind));
                }
                Reference {
                    founder: g.stored.signer,
                    genesis: g.id,
                    entries,
                    names,
                    pasts: BTreeMap::new(),
                    valid: BTreeMap::new(),
                }
            }

            /// `past(id)`, or `None` if an ancestor is missing.
            fn past(&mut self, id: &EntryId) -> Option<BTreeSet<EntryId>> {
                if let Some(p) = self.pasts.get(id) {
                    return p.clone();
                }
                let parents = self.entries.get(id)?.1.clone();
                let mut past = BTreeSet::new();
                let mut complete = true;
                for p in &parents {
                    match self.past(p) {
                        Some(pp) if self.entries.contains_key(p) => {
                            past.extend(pp);
                            past.insert(*p);
                        }
                        _ => complete = false,
                    }
                }
                let result = complete.then_some(past);
                self.pasts.insert(*id, result.clone());
                result
            }

            /// Every Revoke in `set` whose subject is `a`'s signer has `a` in its past.
            fn sound(&mut self, a: &EntryId, set: &BTreeSet<EntryId>) -> bool {
                let signer = self.entries[a].0;
                let revokes: Vec<EntryId> = set
                    .iter()
                    .filter(|r| self.entries[*r].2 == RefKind::Revoke(signer))
                    .copied()
                    .collect();
                revokes
                    .iter()
                    .all(|r| self.past(r).is_some_and(|p| p.contains(a)))
            }

            /// `(active(set), revoked(set))`.
            fn active(
                &mut self,
                set: &BTreeSet<EntryId>,
            ) -> (BTreeSet<DeviceId>, BTreeSet<DeviceId>) {
                let revoked: BTreeSet<DeviceId> = set
                    .iter()
                    .filter_map(|e| match self.entries[e].2 {
                        RefKind::Revoke(t) => Some(t),
                        _ => None,
                    })
                    .collect();
                let admitted = self.admitted(set);
                let active = admitted.difference(&revoked).copied().collect();
                (active, revoked)
            }

            /// `admitted(set)`: the least set holding the founder and closed under
            /// the sound Adds of `set`.
            fn admitted(&mut self, set: &BTreeSet<EntryId>) -> BTreeSet<DeviceId> {
                let adds: Vec<EntryId> = set
                    .iter()
                    .filter(|e| matches!(self.entries[*e].2, RefKind::Add(_)))
                    .copied()
                    .collect();
                let sound_ids: Vec<EntryId> =
                    adds.into_iter().filter(|a| self.sound(a, set)).collect();
                let sound: Vec<(DeviceId, DeviceId)> = sound_ids
                    .iter()
                    .filter_map(|a| match self.entries[a] {
                        (s, _, RefKind::Add(t)) => Some((s, t)),
                        _ => None,
                    })
                    .collect();
                let mut admitted = BTreeSet::from([self.founder]);
                loop {
                    let before = admitted.len();
                    for (s, t) in &sound {
                        if admitted.contains(s) {
                            admitted.insert(*t);
                        }
                    }
                    if admitted.len() == before {
                        break;
                    }
                }
                admitted
            }

            /// The `MemberInfo` of each member of `active(set)` (plan, Task 8 rule
            /// 3): the name and introducer of the sound Add of `set` reaching it
            /// with the smallest id among those whose signer is admitted (founder:
            /// the Genesis name, no introducer); `introducer_revoked` = the
            /// introducer is in `revoked(set)`.
            fn members(&mut self, set: &BTreeSet<EntryId>) -> BTreeMap<DeviceId, MemberInfo> {
                let (active, revoked) = self.active(set);
                let admitted = self.admitted(set);
                let mut members = BTreeMap::new();
                for id in active {
                    let (name, introduced_by) = if id == self.founder {
                        (self.names[&self.genesis].clone(), None)
                    } else {
                        // `set` iterates in id order: the first match is the smallest.
                        let (add, signer) = set
                            .iter()
                            .find_map(|a| {
                                let (signer, _, kind) = self.entries[a].clone();
                                (kind == RefKind::Add(id)
                                    && admitted.contains(&signer)
                                    && self.sound(a, set))
                                .then_some((*a, signer))
                            })
                            .expect("an admitted device has a sound Add");
                        (self.names[&add].clone(), Some(signer))
                    };
                    let info = MemberInfo {
                        id,
                        name,
                        introduced_by,
                        introducer_revoked: introduced_by.is_some_and(|s| revoked.contains(&s)),
                    };
                    members.insert(id, info);
                }
                members
            }

            /// Task 9's local view, from its definition: the accepted history
            /// (pasts of `me`'s entries), the suspended entries, the clean set, the
            /// judging Revokes and `active(C ∪ SR(W))`.
            fn local(&mut self, stored: &BTreeSet<EntryId>, trust: &LocalTrust) -> LocalRef {
                let mut accepted = BTreeSet::new();
                for id in stored {
                    if Some(self.entries[id].0) == trust.me {
                        accepted.insert(*id);
                        accepted.extend(self.past(id).expect("stored entries are complete"));
                    }
                }
                let mut suspended = BTreeSet::new();
                if trust.strict {
                    for id in stored {
                        let (signer, _, kind) = self.entries[id].clone();
                        // Suspension roots: Adds and Revokes only (decision of
                        // 2026-11-30); the clean set below still looks at whole pasts.
                        let root = match kind {
                            RefKind::Add(_) | RefKind::Revoke(_) => true,
                            RefKind::Genesis | RefKind::Checkpoint => false,
                        };
                        if root
                            && Some(signer) != trust.me
                            && !trust.approved.contains(&signer)
                            && !accepted.contains(id)
                        {
                            suspended.insert(*id);
                        }
                    }
                }
                let mut clean = BTreeSet::new();
                let mut counted = BTreeSet::new();
                for id in stored {
                    let past = self.past(id).expect("stored entries are complete");
                    if !suspended.contains(id) && past.is_disjoint(&suspended) {
                        clean.insert(*id);
                        counted.insert(*id);
                    }
                    if let (s, _, RefKind::Revoke(t)) = &self.entries[id] {
                        if s == t {
                            counted.insert(*id);
                        }
                    }
                }
                let judging = counted
                    .iter()
                    .filter(|id| matches!(self.entries[*id].2, RefKind::Revoke(_)))
                    .copied()
                    .collect();
                let (active, revoked) = self.active(&counted);
                // Rule 7: Adds of a subject not active here, Revokes of another
                // device than their signer, outside C; waits for the signers of the
                // suspended entries of `{e} ∪ past(e)`.
                let mut pending = Vec::new();
                for id in stored.difference(&clean) {
                    let (signer, _, kind) = self.entries[id].clone();
                    let kind = match kind {
                        RefKind::Add(t) if !active.contains(&t) => PendingKind::Add { subject: t },
                        RefKind::Revoke(t) if t != signer => PendingKind::Revoke { subject: t },
                        _ => continue,
                    };
                    let mut within = self.past(id).expect("stored entries are complete");
                    within.insert(*id);
                    let waits_for = within
                        .intersection(&suspended)
                        .map(|e| self.entries[e].0)
                        .collect();
                    pending.push(PendingChange {
                        id: *id,
                        signer,
                        kind,
                        waits_for,
                    });
                }
                // The ruling on the review of Task 9 (I1): active here, not in the
                // global view, other than `me`.
                let (global, _) = self.active(stored);
                let paused = active
                    .difference(&global)
                    .filter(|d| Some(**d) != trust.me)
                    .copied()
                    .collect();
                LocalRef {
                    accepted,
                    suspended,
                    clean,
                    judging,
                    active,
                    revoked,
                    members: self.members(&counted),
                    pending,
                    paused,
                }
            }

            fn is_valid(&mut self, id: &EntryId) -> bool {
                if let Some(&v) = self.valid.get(id) {
                    return v;
                }
                let v = self.compute_valid(id);
                self.valid.insert(*id, v);
                v
            }

            fn compute_valid(&mut self, id: &EntryId) -> bool {
                let Some((signer, parents, kind)) = self.entries.get(id).cloned() else {
                    return false;
                };
                if *id == self.genesis {
                    return true;
                }
                if !parents.iter().all(|p| self.is_valid(p)) {
                    return false;
                }
                let Some(past) = self.past(id) else {
                    return false;
                };
                if past.len() > MAX_ENTRIES {
                    return false;
                }
                match kind {
                    RefKind::Genesis => false,
                    RefKind::Checkpoint => {
                        signer == self.founder
                            || past
                                .iter()
                                .any(|e| self.entries[e].2 == RefKind::Add(signer))
                    }
                    RefKind::Add(_) => {
                        let (active, _) = self.active(&past);
                        active.contains(&signer) && active.len() < MAX_MEMBERS
                    }
                    RefKind::Revoke(_) => self.active(&past).0.contains(&signer),
                }
            }

            fn state(&mut self) -> State {
                let ids: Vec<EntryId> = self.entries.keys().copied().collect();
                let stored: BTreeSet<EntryId> =
                    ids.into_iter().filter(|id| self.is_valid(id)).collect();
                assert!(stored.len() <= MAX_ENTRIES, "the scripts never saturate");
                let (active, revoked) = if stored.is_empty() {
                    (BTreeSet::new(), BTreeSet::new())
                } else {
                    self.active(&stored)
                };
                let members = if stored.is_empty() {
                    BTreeMap::new()
                } else {
                    self.members(&stored)
                };
                State {
                    stored,
                    active,
                    revoked,
                    members,
                }
            }

            /// Stored Adds that are not sound in the stored set.
            fn unsound_adds(&mut self) -> usize {
                let stored = self.state().stored;
                let adds: Vec<EntryId> = stored
                    .iter()
                    .filter(|e| matches!(self.entries[*e].2, RefKind::Add(_)))
                    .copied()
                    .collect();
                adds.iter().filter(|a| !self.sound(a, &stored)).count()
            }
        }

        fn state_of(m: &Membership) -> State {
            State {
                stored: m.entries().iter().map(entry_id).collect(),
                active: active_set(m),
                revoked: m.revoked(),
                members: members_of(m),
            }
        }

        fn members_of(m: &Membership) -> BTreeMap<DeviceId, MemberInfo> {
            m.active_members()
                .into_iter()
                .map(|info| (info.id, info))
                .collect()
        }

        fn reference(run: &Run, entries: &[SignedEntry]) -> State {
            Reference::new(&run.genesis, entries).state()
        }

        /// Task 9's sets and view (`AH`, `S`, `C`, `J`, local active and revoked).
        #[derive(Debug, PartialEq)]
        struct LocalRef {
            accepted: BTreeSet<EntryId>,
            suspended: BTreeSet<EntryId>,
            clean: BTreeSet<EntryId>,
            judging: BTreeSet<EntryId>,
            active: BTreeSet<DeviceId>,
            revoked: BTreeSet<DeviceId>,
            members: BTreeMap<DeviceId, MemberInfo>,
            pending: Vec<PendingChange>,
            paused: BTreeSet<DeviceId>,
        }

        fn local_of(m: &Membership) -> LocalRef {
            LocalRef {
                accepted: m.accepted_ids(),
                suspended: m.suspended_ids(),
                clean: m.counted_ids(),
                judging: m.judging_ids(),
                active: active_set(m),
                revoked: m.revoked(),
                members: members_of(m),
                pending: m.pending(),
                paused: m.paused(),
            }
        }

        /// The ruling of the review of Task 9 (I1): whatever this machine pauses,
        /// or its own removal elsewhere, comes from pending Revokes, and it ends when
        /// their signers' waits are approved or strict mode is turned off.
        fn pauses_resolve(m: &Membership, me: &Identity) -> Result<(), TestCaseError> {
            if !m.paused().is_empty() || m.removed_elsewhere() {
                prop_assert!(
                    m.pending()
                        .iter()
                        .any(|c| matches!(c.kind, PendingKind::Revoke { .. })),
                    "paused with no pending revocation"
                );
            }
            let mut approved = m.clone();
            for c in m.pending() {
                if matches!(c.kind, PendingKind::Revoke { .. }) {
                    for d in c.waits_for {
                        approved.approve(d);
                    }
                }
            }
            prop_assert!(approved.paused().is_empty() && !approved.removed_elsewhere());
            let mut off = m.clone();
            off.set_strict(false, me, 1).unwrap();
            prop_assert!(off.paused().is_empty() && !off.removed_elsewhere());
            Ok(())
        }

        /// The reference local view of `m`'s stored set under `m`'s trust.
        fn reference_local(run: &Run, m: &Membership) -> LocalRef {
            let entries = m.entries();
            let mut reference = Reference::new(&run.genesis, &entries);
            let stored = reference.state().stored;
            assert_eq!(
                stored,
                entries.iter().map(entry_id).collect::<BTreeSet<_>>()
            );
            reference.local(&stored, m.trust())
        }

        /// A step of `trust_changes_never_shrink_the_counted_set`.
        #[derive(Clone, Debug)]
        enum Step {
            /// The next delivery of the script's logs.
            Deliver,
            Approve(usize),
            Strict(bool),
            SaveLoad,
            /// An approved signer revokes `subject`, or itself, on the stored heads.
            Remote {
                signer: usize,
                subject: usize,
                retire: bool,
            },
            /// `me` signs an Add, a Revoke, a retirement or a checkpoint.
            Mine {
                kind: u8,
                subject: usize,
            },
            /// A member that is not approved revokes `me` (or `subject`) on the
            /// stored heads: under strict mode, `me` may then be removed elsewhere.
            Hostile {
                signer: usize,
                subject: Option<usize>,
            },
            /// [`revoke_that_unadmits`].
            Unadmit(usize),
        }

        fn step() -> impl Strategy<Value = Step> {
            prop_oneof![
                4 => Just(Step::Deliver),
                2 => (0..KEYS).prop_map(Step::Approve),
                2 => any::<bool>().prop_map(Step::Strict),
                1 => Just(Step::SaveLoad),
                2 => (any::<usize>(), 0..KEYS, any::<bool>())
                    .prop_map(|(signer, subject, retire)| Step::Remote { signer, subject, retire }),
                4 => (prop_oneof![Just(0u8), 0..4u8], 0..HONEST)
                    .prop_map(|(kind, subject)| Step::Mine { kind, subject }),
                3 => (any::<usize>(), prop::option::weighted(0.25, 0..KEYS))
                    .prop_map(|(signer, subject)| Step::Hostile { signer, subject }),
                2 => any::<usize>().prop_map(Step::Unadmit),
            ]
        }

        /// A Revoke of `subject` signed by `signer` on the stored heads of `m` (as
        /// many as fit).
        fn revoke_on_stored_heads(
            m: &Membership,
            signer: &Identity,
            subject: DeviceId,
            ms: u64,
        ) -> SignedEntry {
            let mut entry = Entry {
                group_id: m.group_id().unwrap().to_vec(),
                created_ms: ms,
                kind: Some(Kind::Revoke(Revoke {
                    subject: subject.0.to_vec(),
                })),
                parents: Vec::new(),
            };
            let mut heads = m.stored_heads();
            heads.truncate(parent_room(&entry).max(1));
            entry.parents = parent_bytes(&heads);
            v2_signed(signer, &entry)
        }

        /// A backdated hostile Revoke, when the stored log of `m` allows one: a
        /// member other than `me` and not approved revokes the signer of a stored
        /// Add `a` on `a`'s own parents, so that `a` is not in its past. Globally
        /// `a` becomes unsound and its subject (active in `m`) loses that
        /// admission, though no Revoke names it; under strict mode the Revoke
        /// waits, and the subject, unless admitted another way, is paused. `pick`
        /// chooses among the candidates.
        fn revoke_that_unadmits(
            run: &Run,
            m: &Membership,
            pick: usize,
            ms: u64,
        ) -> Option<SignedEntry> {
            let trust = m.trust();
            let log = m.entries();
            let mut candidates = Vec::new();
            for a in &log {
                let entry = decoded(a);
                let Some(Kind::Add(add)) = &entry.kind else {
                    continue;
                };
                let adder = DeviceId::from_slice(&a.signer).unwrap();
                let subject = DeviceId::from_slice(&add.subject).unwrap();
                if Some(subject) == trust.me || subject == adder || !m.is_active(&subject) {
                    continue;
                }
                // What a Revoke naming the parents of `a` is judged on.
                let mut before = closure_in(&log, a);
                before.retain(|e| entry_id(e) != entry_id(a));
                let before = Membership::from_entries(before);
                for key in &run.keys {
                    let id = key.device_id();
                    if Some(id) != trust.me
                        && id != adder
                        && id != subject
                        && !trust.approved.contains(&id)
                        && before.is_active(&id)
                    {
                        candidates.push((key, adder, entry.clone()));
                    }
                }
            }
            if candidates.is_empty() {
                return None;
            }
            let (key, adder, add) = candidates.swap_remove(pick % candidates.len());
            let revoke = Entry {
                group_id: add.group_id,
                created_ms: ms,
                kind: Some(Kind::Revoke(Revoke {
                    subject: adder.0.to_vec(),
                })),
                parents: add.parents,
            };
            Some(v2_signed(key, &revoke))
        }

        /// A machine is paused that no pending Revoke names: one of them un-admits
        /// it.
        fn pauses_an_unnamed_machine(view: &LocalRef) -> bool {
            view.paused.iter().any(|d| {
                !view
                    .pending
                    .iter()
                    .any(|c| c.kind == PendingKind::Revoke { subject: *d })
            })
        }

        /// `me` signs an operation of `kind` (0 Add, 1 Revoke, 2 retirement, 3
        /// checkpoint); true when an Add, a Revoke or a retirement was signed.
        fn sign_mine(
            m: &mut Membership,
            me: &Identity,
            kind: u8,
            subject: DeviceId,
            ms: u64,
        ) -> bool {
            let before = m.entries().len();
            let signed = match kind {
                0 => m.add(me, subject, "n", ms).is_ok(),
                1 => m.revoke(me, subject, ms).is_ok(),
                2 => m.retire(me, ms).is_ok(),
                _ => {
                    let _ = m.checkpoint(me, ms);
                    false
                }
            };
            signed && m.entries().len() > before
        }

        /// The scripts really exercise what the properties are about: concurrent
        /// branches, backdated entries, entries of revoked signers (stored when valid
        /// on an older past), refused entries and unsound admissions.
        #[test]
        fn causal_scripts_cover_the_interesting_cases() {
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            let strategy = script();
            let mut total = Coverage::default();
            let mut scripts_with = [0usize; 6];
            let mut unsound = 0;
            let cases = 64;
            for _ in 0..cases {
                let script = strategy.new_tree(&mut runner).unwrap().current();
                let run = run(&script);
                let c = run.coverage;
                let all: Vec<SignedEntry> = union(&run)
                    .into_iter()
                    .chain(run.signed.iter().cloned())
                    .collect();
                let u = Reference::new(&run.genesis, &all).unsound_adds();
                for (k, n) in [
                    c.concurrent,
                    c.backdated,
                    c.by_revoked_signer,
                    c.by_revoked_signer_stored,
                    c.refused,
                    u,
                ]
                .into_iter()
                .enumerate()
                {
                    scripts_with[k] += usize::from(n > 0);
                }
                unsound += u;
                total.signed += c.signed;
                total.refused += c.refused;
                total.backdated += c.backdated;
                total.by_revoked_signer += c.by_revoked_signer;
                total.by_revoked_signer_stored += c.by_revoked_signer_stored;
                total.concurrent += c.concurrent;
            }
            println!(
                "causal scripts ({cases}): {} entries signed, {} refused ({}%), {} backdated \
                 stored, {} by revoked signers ({} stored), {} merges with concurrent heads, \
                 {unsound} unsound stored Adds; scripts with each [concurrent, backdated, \
                 by revoked, by revoked stored, refused, unsound]: {scripts_with:?}",
                total.signed,
                total.refused,
                100 * total.refused / total.signed.max(1),
                total.backdated,
                total.by_revoked_signer,
                total.by_revoked_signer_stored,
                total.concurrent,
            );
            for (k, n) in scripts_with.iter().enumerate() {
                assert!(*n >= cases / 8, "category {k} in only {n} scripts");
            }
            let stored = total.signed - total.refused;
            assert!(
                stored * 5 >= total.signed,
                "fewer than 20% of the entries stored"
            );
            assert!(total.refused * 5 >= total.signed, "fewer than 20% refused");
        }

        /// Task 13: a retirement has no last-peer rule (a group of two may retire),
        /// and once a set holds it, its subject is revoked and never active again,
        /// whatever later or concurrent entries come (the scripts with a retirement
        /// signed part-way, delivered in any order).
        #[test]
        fn retire_ignores_last_peer_and_is_final() {
            let (h, b) = (Identity::generate("h"), Identity::generate("b"));
            let mut two = Membership::create_group(&h, "h", 1);
            two.add(&h, b.device_id(), "b", 2).unwrap();
            assert_eq!(two.active_members().len(), 2);
            let base = two.entries();
            let retire = two.retire(&b, 3).unwrap();
            assert!(two.entries().contains(&retire));
            assert!(two.revoked().contains(&b.device_id()));
            assert_eq!(two.active_members().len(), 1);
            // The founder too: the other one stays.
            let mut two = Membership::from_entries(base);
            two.retire(&h, 4).unwrap();
            assert!(two.revoked().contains(&h.device_id()));
            assert!(two.is_active(&b.device_id()));

            let mut runner = proptest::test_runner::TestRunner::new(config());
            let strategy = (
                script(),
                any::<u64>(),
                any::<usize>(),
                0..3usize,
                any::<usize>(),
            );
            let retired = std::cell::Cell::new(0);
            runner
                .run(&strategy, |(script, seed, at, replica, pick)| {
                    let at = at % script.len();
                    let run = run_retiring(&script, Some((at, replica, pick)));
                    let Some((subject, retire)) = run.retirement.clone() else {
                        return Ok(());
                    };
                    retired.set(retired.get() + 1);
                    let held = |m: &Membership| m.entries().contains(&retire);
                    let all: Vec<SignedEntry> = union(&run)
                        .into_iter()
                        .chain(run.signed.iter().cloned())
                        .collect();
                    let whole = Membership::from_entries(all);
                    prop_assert!(held(&whole));
                    prop_assert!(whole.revoked().contains(&subject));
                    prop_assert!(!whole.is_active(&subject));
                    for log in &run.logs {
                        let m = Membership::from_entries(log.clone());
                        if held(&m) {
                            prop_assert!(m.revoked().contains(&subject));
                            prop_assert!(!m.is_active(&subject));
                        }
                    }
                    let mut m = Membership::empty();
                    let mut seen = false;
                    for batch in deliveries(&run, seed) {
                        m.merge(batch);
                        seen |= held(&m);
                        if seen {
                            prop_assert!(held(&m));
                            prop_assert!(m.revoked().contains(&subject));
                            prop_assert!(!m.is_active(&subject));
                        }
                    }
                    prop_assert!(seen);
                    Ok(())
                })
                .unwrap();
            // The property was exercised, not skipped.
            let retired = retired.get();
            assert!(retired >= 16, "only {retired} scripts retired a member");
        }

        /// The scripts give the local-trust properties something to check: under
        /// strict mode (approved: the founder), suspended entries, suspended
        /// self-revocations, pending changes, a local view different from the
        /// global one, machines removed elsewhere, paused machines, and paused
        /// machines that no pending Revoke names (counted on the reference).
        #[test]
        fn strict_scripts_cover_the_interesting_cases() {
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            let strategy = script();
            let cases = 64;
            let mut with = [0usize; 7];
            let mut rng = Rng(0x5354_5249_4354);
            for i in 0..cases {
                let script = strategy.new_tree(&mut runner).unwrap().current();
                let run = run(&script);
                let me = &run.keys[1 + i % (HONEST - 1)];
                // As the proptests draw them: a few approved keys, often none.
                let approved_keys: Vec<usize> = (0..KEYS).filter(|_| rng.below(4) == 0).collect();
                let approved = approved_keys
                    .iter()
                    .map(|&k| run.keys[k].device_id())
                    .collect();
                // And a pin of `me` on one replica's log, when admitted there.
                let mut all = union(&run);
                let log = run.logs[rng.below(run.logs.len())].clone();
                let mut replica = Membership::from_entries(log).with_trust(LocalTrust {
                    me: Some(me.device_id()),
                    ..LocalTrust::default()
                });
                if let Ok(pin) = replica.pin(me, 100_000) {
                    all.extend(pin);
                }
                let m = Membership::from_entries(all).with_trust(LocalTrust {
                    me: Some(me.device_id()),
                    strict: true,
                    approved,
                });
                let suspended_retirement = m.suspended_ids().iter().any(|id| {
                    let e = &m.entries[id];
                    matches!(e.parsed, Parsed::Revoke { subject } if subject == e.signer)
                });
                let differs = active_set(&m) != active_set(&global(&m));
                // A hostile step as `trust_changes_never_shrink_the_counted_set`
                // draws them: an unapproved member revokes `me` on the stored heads.
                let mut hostile = m.clone();
                let gid = hostile.group_id().unwrap();
                if let Some(k) = (0..HONEST).find(|&k| {
                    let id = run.keys[k].device_id();
                    id != me.device_id()
                        && !hostile.trust().approved.contains(&id)
                        && global(&hostile).is_active(&id)
                }) {
                    let heads: Vec<SignedEntry> = hostile
                        .stored_heads()
                        .iter()
                        .take(MAX_PARENTS - 1)
                        .map(|h| hostile.entries[h].signed.clone())
                        .collect();
                    let refs: Vec<&SignedEntry> = heads.iter().collect();
                    hostile.merge(vec![v2_revoke(&run.keys[k], &gid, 200_000, me, &refs)]);
                    // And of another member: that one (and whom it alone admitted)
                    // is paused here.
                    if let Some(other) = (0..HONEST).map(|j| &run.keys[j]).find(|o| {
                        o.device_id() != me.device_id()
                            && o.device_id() != run.keys[k].device_id()
                            && hostile.is_active(&o.device_id())
                    }) {
                        hostile.merge(vec![v2_revoke(&run.keys[k], &gid, 200_001, other, &refs)]);
                    }
                }
                // And a backdated one, which un-admits without naming. It takes a
                // third active member, so the script runs again over a group of
                // four, where `me`, when admitted, first accepted every replica's
                // log (as a join does): those admissions count under strict mode.
                let founded = run_cast(&script, founded_cast(3), None);
                let joined = &founded.keys[1 + i % (HONEST - 1)];
                let mut accepted =
                    Membership::from_entries(union(&founded)).with_trust(LocalTrust {
                        me: Some(joined.device_id()),
                        ..LocalTrust::default()
                    });
                let _ = accepted.pin(joined, 150_000);
                let mut backdated = accepted.with_trust(LocalTrust {
                    me: Some(joined.device_id()),
                    strict: true,
                    approved: approved_keys
                        .iter()
                        .map(|&k| founded.keys[k].device_id())
                        .collect(),
                });
                if let Some(r) = revoke_that_unadmits(&founded, &backdated, i, 200_002) {
                    backdated.merge(vec![r]);
                }
                pauses_resolve(&m, me).unwrap();
                pauses_resolve(&hostile, me).unwrap();
                pauses_resolve(&backdated, joined).unwrap();
                let hostile_view = reference_local(&run, &hostile);
                assert_eq!(local_of(&hostile), hostile_view);
                let backdated_view = reference_local(&founded, &backdated);
                assert_eq!(local_of(&backdated), backdated_view);
                for (k, hit) in [
                    !m.suspended_ids().is_empty(),
                    suspended_retirement,
                    !m.pending().is_empty(),
                    differs,
                    hostile.removed_elsewhere(),
                    !m.paused().is_empty() || !hostile.paused().is_empty(),
                    [&hostile_view, &backdated_view]
                        .into_iter()
                        .any(pauses_an_unnamed_machine),
                ]
                .into_iter()
                .enumerate()
                {
                    with[k] += usize::from(hit);
                }
            }
            println!(
                "strict scripts ({cases}): with [suspended, suspended self-revocation, pending, \
                 local view ≠ global, removed elsewhere, paused, paused but unnamed]: {with:?}"
            );
            for (k, n) in with.iter().enumerate() {
                assert!(*n >= cases / 16, "category {k} in only {n} scripts");
            }
            // Only this shape tells `paused()` from the subjects of the pending
            // Revokes.
            assert!(
                with[6] >= cases / 8,
                "unnamed paused machines in only {} scripts",
                with[6]
            );
        }

        /// [`CROWDED`] reaches what [`SMALL`] cannot, the member cap, and there too
        /// the state matches the reference (without the cap in the production code
        /// it does not). Also counted: the cases where a `MemberInfo` field is not
        /// the obvious one.
        #[test]
        fn crowded_scripts_cover_full_groups() {
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            let strategy = crowded_script();
            let cases = 32;
            let mut with = [0usize; 6];
            for _ in 0..cases {
                let script = strategy.new_tree(&mut runner).unwrap().current();
                let run = run_cast(&script, CROWDED, None);
                let all: Vec<SignedEntry> = union(&run)
                    .into_iter()
                    .chain(run.signed.iter().cloned())
                    .collect();
                let mut reference = Reference::new(&run.genesis, &all);
                let state = reference.state();
                assert_eq!(state_of(&Membership::from_entries(all)), state);
                let mut hit = [false; 6];
                for e in &run.signed {
                    let id = entry_id(e);
                    let (signer, parents, kind) = reference.entries[&id].clone();
                    let RefKind::Add(subject) = kind else {
                        continue;
                    };
                    if !parents.iter().all(|p| reference.is_valid(p)) {
                        continue;
                    }
                    let past = reference.past(&id).expect("valid parents are complete");
                    let (active, _) = reference.active(&past);
                    if !active.contains(&signer) {
                        continue;
                    }
                    let newcomer = !active.contains(&subject);
                    // Refused for the cap alone.
                    hit[0] |= active.len() >= MAX_MEMBERS;
                    // Takes the last place.
                    hit[1] |= newcomer && active.len() == MAX_MEMBERS - 1;
                    // Takes a place that a removal freed.
                    hit[2] |= newcomer
                        && active.len() < MAX_MEMBERS
                        && reference.admitted(&past).len() >= MAX_MEMBERS;
                }
                // Concurrent admissions went past the cap: nobody is evicted.
                hit[3] = state.active.len() > MAX_MEMBERS;
                hit[4] = state.members.values().any(|m| m.introducer_revoked);
                // A member with several sound Adds: the smallest id must win.
                let admitted = reference.admitted(&state.stored);
                let mut introductions: BTreeMap<DeviceId, usize> = BTreeMap::new();
                for a in &state.stored {
                    if let (signer, _, RefKind::Add(subject)) = reference.entries[a].clone() {
                        if admitted.contains(&signer) && reference.sound(a, &state.stored) {
                            *introductions.entry(subject).or_default() += 1;
                        }
                    }
                }
                hit[5] = introductions
                    .iter()
                    .any(|(d, &n)| n > 1 && state.active.contains(d));
                for (n, hit) in with.iter_mut().zip(hit) {
                    *n += usize::from(hit);
                }
            }
            println!(
                "crowded scripts ({cases}): with [refused by the cap, last place taken, freed \
                 place taken, more than {MAX_MEMBERS} active, introducer revoked, several \
                 introductions]: {with:?}"
            );
            for (k, n) in with.iter().enumerate() {
                assert!(*n >= cases / 16, "category {k} in only {n} scripts");
            }
            assert!(with[0] >= cases / 2, "the cap alone refuses too rarely");
        }

        proptest! {
            #![proptest_config(config())]

            #[test]
            fn any_delivery_order_gives_the_same_state(script in script(), seed in any::<u64>()) {
                let run = run(&script);
                let all: Vec<SignedEntry> =
                    union(&run).into_iter().chain(run.signed.iter().cloned()).collect();
                let expected = reference(&run, &all);
                let from_union = Membership::from_entries(union(&run));
                prop_assert_eq!(&state_of(&from_union), &expected);
                // Entries that no replica stored are invalid in any set.
                let with_junk = Membership::from_entries(all);
                prop_assert_eq!(with_junk.entries(), from_union.entries());
                let mut m = Membership::empty();
                for batch in deliveries(&run, seed) {
                    m.merge(batch);
                }
                prop_assert_eq!(&state_of(&m), &expected);
                prop_assert_eq!(m.active_members(), from_union.active_members());
                prop_assert_eq!(m.entries(), from_union.entries());
            }

            #[test]
            fn revoked_devices_stay_revoked(script in script(), seed in any::<u64>()) {
                let run = run(&script);
                let mut m = Membership::empty();
                let mut delivered: Vec<SignedEntry> = Vec::new();
                let mut revoked = BTreeSet::new();
                for batch in deliveries(&run, seed) {
                    delivered.extend(batch.iter().cloned());
                    m.merge(batch);
                    prop_assert_eq!(&state_of(&m), &reference(&run, &delivered));
                    prop_assert!(m.revoked().is_superset(&revoked));
                    revoked = m.revoked();
                    for member in m.active_members() {
                        prop_assert!(!revoked.contains(&member.id));
                    }
                }
            }

            #[test]
            fn never_admitted_keys_never_become_active(script in script(), seed in any::<u64>()) {
                let run = run(&script);
                let outsiders: Vec<DeviceId> =
                    run.keys[HONEST..].iter().map(Identity::device_id).collect();
                let theirs = |entries: &[SignedEntry]| {
                    entries.iter().any(|e| outsiders.iter().any(|o| e.signer == o.0))
                };
                for log in &run.logs {
                    prop_assert!(!theirs(log));
                }
                let mut m = Membership::empty();
                for batch in deliveries(&run, seed) {
                    m.merge(batch);
                    prop_assert!(!theirs(&m.entries()));
                    for o in &outsiders {
                        prop_assert!(!m.is_active(o));
                    }
                }
                let all = Membership::from_entries(run.signed.clone());
                prop_assert!(!theirs(&all.entries()));
                prop_assert_eq!(&state_of(&all), &reference(&run, &run.signed));
            }

            /// The rules around full groups, which the other scripts never reach.
            #[test]
            fn full_groups_match_the_reference(script in crowded_script(), seed in any::<u64>()) {
                let run = run_cast(&script, CROWDED, None);
                let all: Vec<SignedEntry> =
                    union(&run).into_iter().chain(run.signed.iter().cloned()).collect();
                let expected = reference(&run, &all);
                prop_assert_eq!(&state_of(&Membership::from_entries(all)), &expected);
                let mut m = Membership::empty();
                for batch in deliveries(&run, seed) {
                    m.merge(batch);
                }
                prop_assert_eq!(&state_of(&m), &expected);
            }

            /// Task 9: under strict mode, a suspended entry counts only if it is a
            /// self-revocation, and then exactly as in the global view; `me`'s
            /// automatic entries never change what is suspended.
            #[test]
            fn strict_view_never_counts_a_suspended_change(
                script in script(),
                me in 0..HONEST,
                approved in prop::collection::btree_set(0..KEYS, 0..4),
                pins in prop::collection::vec(any::<usize>(), 0..3),
                unadmits in prop::collection::vec(any::<usize>(), 0..3),
                ops in prop::collection::vec((0..4u8, 0..HONEST), 0..6),
                founding in 0..4usize,
            ) {
                let run = run_cast(&script, founded_cast(founding), None);
                let me_key = &run.keys[me];
                let mut all = union(&run);
                let mut ms = 100_000;
                // Pins signed by `me` on some replica's log (when admitted there).
                for pick in pins {
                    let log = run.logs[pick % run.logs.len()].clone();
                    let mut replica = Membership::from_entries(log).with_trust(LocalTrust {
                        me: Some(me_key.device_id()),
                        ..LocalTrust::default()
                    });
                    ms += 1;
                    if let Ok(pin) = replica.pin(me_key, ms) {
                        all.extend(pin);
                    }
                }
                let trust = LocalTrust {
                    me: Some(me_key.device_id()),
                    strict: true,
                    approved: approved.iter().map(|&k| run.keys[k].device_id()).collect(),
                };
                let mut m = Membership::from_entries(all).with_trust(trust);
                for pick in unadmits {
                    ms += 1;
                    if let Some(r) = revoke_that_unadmits(&run, &m, pick, ms) {
                        m.merge(vec![r]);
                    }
                }
                let expected = reference_local(&run, &m);
                prop_assert_eq!(&local_of(&m), &expected);
                pauses_resolve(&m, me_key)?;
                let mut reference = Reference::new(&run.genesis, &m.entries());
                let kind_of = |r: &Reference, id: &EntryId| r.entries[id].clone();
                // No non-self Revoke of S revokes: every revoked device is the subject
                // of a clean Revoke or of a stored self-revocation.
                for d in m.revoked() {
                    let counted = expected.judging.iter().any(|id| {
                        let (s, _, k) = kind_of(&reference, id);
                        k == RefKind::Revoke(d) && (expected.clean.contains(id) || s == d)
                    });
                    prop_assert!(counted, "revoked by a suspended Revoke only");
                }
                // No Add of S admits: every active member but the founder is the
                // subject of a clean Add.
                for d in active_set(&m) {
                    let admitted_by_clean = d == reference.founder
                        || expected.clean.iter().any(|id| kind_of(&reference, id).2 == RefKind::Add(d));
                    prop_assert!(admitted_by_clean, "admitted by a suspended Add");
                }
                // A suspended self-revocation revokes its subject; besides the clean
                // set's own view, the only devices lost are its subjects and the
                // admissions that depended on their Adds.
                let retirements: BTreeSet<EntryId> = expected
                    .judging
                    .iter()
                    .filter(|id| {
                        let (s, _, k) = kind_of(&reference, id);
                        k == RefKind::Revoke(s)
                    })
                    .copied()
                    .collect();
                let retired: BTreeSet<DeviceId> =
                    retirements.iter().map(|id| kind_of(&reference, id).0).collect();
                prop_assert!(m.revoked().is_superset(&retired));
                let (clean_view, _) = reference.active(&expected.clean);
                let with_retirements: BTreeSet<EntryId> =
                    expected.clean.union(&retirements).copied().collect();
                let admitted = reference.admitted(&with_retirements);
                prop_assert!(clean_view.is_superset(&active_set(&m)));
                for d in clean_view.difference(&active_set(&m)) {
                    prop_assert!(retired.contains(d) || !admitted.contains(d));
                }
                // `me`'s automatic operations never change S, never name it, and are
                // valid in the global view.
                let suspended = m.suspended_ids();
                for (kind, subject) in ops {
                    ms += 1;
                    let before = m.entries();
                    sign_mine(&mut m, me_key, kind, run.keys[subject].device_id(), ms);
                    prop_assert_eq!(&m.suspended_ids(), &suspended);
                    let log = m.entries();
                    let global_view = Membership::from_entries(log.clone());
                    for e in new_entries(&before, &m) {
                        prop_assert_eq!(&e.signer, &me_key.device_id().0.to_vec());
                        prop_assert!(global_view.entries().contains(&e));
                        let past: BTreeSet<EntryId> =
                            closure_in(&log, &e).iter().map(entry_id).collect();
                        prop_assert!(past.is_disjoint(&suspended));
                    }
                    prop_assert_eq!(&local_of(&m), &reference_local(&run, &m));
                    pauses_resolve(&m, me_key)?;
                }
            }

            /// User decision of 2026-11-30: a Checkpoint is never a suspension root,
            /// so a Checkpoint of a foreign key (revoked, un-admitted or never approved
            /// alike) over clean entries is clean and, by itself, changes no view:
            /// adding one, or removing a stored one that nothing names, leaves the
            /// members, revocations, pending changes, pauses and "removed elsewhere"
            /// as they were.
            #[test]
            fn foreign_checkpoints_with_clean_pasts_change_no_view(
                script in script(),
                me in 0..HONEST,
                approved in prop::collection::btree_set(0..KEYS, 0..3),
                picks in prop::collection::vec((any::<usize>(), any::<usize>()), 1..4),
                founding in 0..4usize,
                retire in prop::option::of((any::<usize>(), 0..3usize, any::<usize>())),
            ) {
                // Sometimes with a retirement (Task 13), suspended or not.
                let retire = retire.map(|(at, replica, pick)| (at % script.len(), replica, pick));
                let run = run_cast(&script, founded_cast(founding), retire);
                let me_key = &run.keys[me];
                let trust = LocalTrust {
                    me: Some(me_key.device_id()),
                    strict: true,
                    approved: approved.iter().map(|&k| run.keys[k].device_id()).collect(),
                };
                let view = |m: &Membership| {
                    (m.active_members(), m.revoked(), m.pending(), m.paused(), m.removed_elsewhere())
                };
                let m = Membership::from_entries(union(&run)).with_trust(trust.clone());
                let base = view(&m);
                let gid = m.group_id().unwrap();
                let log = m.entries();
                let clean: Vec<EntryId> = m.counted_ids().into_iter().collect();
                let foreign: Vec<&Identity> = run
                    .keys
                    .iter()
                    .filter(|k| k.device_id() != me_key.device_id() && !trust.approved.contains(&k.device_id()))
                    .collect();
                let mut with = m.clone();
                let mut ms = 300_000;
                for (e_pick, k_pick) in picks {
                    if foreign.is_empty() {
                        break;
                    }
                    let parent = clean[e_pick % clean.len()];
                    let parent = log.iter().find(|x| entry_id(x) == parent).unwrap();
                    ms += 1;
                    let cp = v2_checkpoint(foreign[k_pick % foreign.len()], &gid, ms, &[parent]);
                    with.merge(vec![cp.clone()]);
                    if with.entries().contains(&cp) {
                        prop_assert!(with.counted_ids().contains(&entry_id(&cp)), "a clean Checkpoint is suspended");
                    }
                    prop_assert_eq!(&view(&with), &base);
                    prop_assert_eq!(&local_of(&with), &reference_local(&run, &with));
                }
                // Removing a stored foreign Checkpoint that nothing names.
                let stored = with.entries();
                let named: BTreeSet<EntryId> = stored.iter().flat_map(parents_of).collect();
                for e in &stored {
                    let foreign_leaf = matches!(decoded(e).kind, Some(Kind::Checkpoint(_)))
                        && !named.contains(&entry_id(e))
                        && foreign.iter().any(|k| e.signer == k.device_id().0.to_vec());
                    if !foreign_leaf {
                        continue;
                    }
                    let rest: Vec<SignedEntry> = stored.iter().filter(|x| *x != e).cloned().collect();
                    let without = Membership::from_entries(rest).with_trust(trust.clone());
                    prop_assert_eq!(&view(&without), &view(&with));
                }
            }

            /// Task 9 rule 9: whatever arrives and whatever the user does, the
            /// counted set `C`, the judging Revokes `J` and the local `revoked()` only
            /// grow, and `me` only signs entries that are globally valid and sound.
            #[test]
            fn trust_changes_never_shrink_the_counted_set(
                script in script(),
                seed in any::<u64>(),
                me in 0..HONEST,
                strict in any::<bool>(),
                approve_founder in any::<bool>(),
                join in prop::option::of(any::<usize>()),
                steps in prop::collection::vec(step(), 1..40),
                founding in 0..4usize,
            ) {
                let run = run_cast(&script, founded_cast(founding), None);
                let me_key = &run.keys[me];
                let mut batches = deliveries(&run, seed).into_iter();
                // Approving the founder (as a joiner whose host is the founder does)
                // makes `me` a member more often, so that it gets removed elsewhere.
                let approved = if approve_founder {
                    BTreeSet::from([run.keys[0].device_id()])
                } else {
                    BTreeSet::new()
                };
                let mut m = Membership::from_entries(vec![run.genesis.clone()]).with_trust(LocalTrust {
                    me: Some(me_key.device_id()),
                    strict,
                    approved,
                });
                // Or `me` starts as a joiner: a replica's log, then the join pin.
                if let Some(pick) = join {
                    let log = run.logs[pick % run.logs.len()].clone();
                    let mut joined = Membership::empty();
                    prop_assert!(joined.set_me(me_key.device_id()));
                    joined.merge(log);
                    let host = (0..HONEST)
                        .map(|k| run.keys[k].device_id())
                        .find(|id| *id != me_key.device_id() && joined.is_active(id));
                    if let (Some(host), true) = (host, joined.is_active(&me_key.device_id())) {
                        joined.join_pin(me_key, host, strict, 150_000).unwrap();
                        prop_assert_eq!(&joined.trust().approved, &BTreeSet::from([host]));
                        prop_assert_eq!(joined.trust().strict, strict);
                        prop_assert!(joined.suspended_ids().is_empty());
                        prop_assert_eq!(
                            joined.counted_ids(),
                            joined.entries().iter().map(entry_id).collect::<BTreeSet<_>>()
                        );
                        m = joined;
                    }
                }
                let dir = tempfile::tempdir().unwrap();
                let mut ms = 200_000u64;
                let mut counted = m.counted_ids();
                let mut judging = m.judging_ids();
                let mut revoked = m.revoked();
                for step in steps {
                    ms += 1;
                    match step {
                        Step::Deliver => {
                            if let Some(batch) = batches.next() {
                                m.merge(batch);
                            }
                        }
                        Step::Approve(k) => {
                            m.approve(run.keys[k].device_id());
                        }
                        Step::Strict(on) => {
                            let _ = m.set_strict(on, me_key, ms);
                        }
                        Step::SaveLoad => {
                            m.save(dir.path()).unwrap();
                            let trust = m.trust().clone();
                            m = loaded(dir.path(), me_key);
                            prop_assert_eq!(m.trust(), &trust);
                        }
                        Step::Remote { signer, subject, retire } => {
                            let approved: Vec<usize> = (0..KEYS)
                                .filter(|&k| m.trust().approved.contains(&run.keys[k].device_id()))
                                .collect();
                            if !approved.is_empty() {
                                let s = approved[signer % approved.len()];
                                let subject = if retire { s } else { subject };
                                let e = revoke_on_stored_heads(&m, &run.keys[s], run.keys[subject].device_id(), ms);
                                m.merge(vec![e]);
                            }
                        }
                        Step::Hostile { signer, subject } => {
                            let global_view = Membership::from_entries(m.entries());
                            let hostile: Vec<usize> = (0..KEYS)
                                .filter(|&k| {
                                    let id = run.keys[k].device_id();
                                    !m.trust().approved.contains(&id) && global_view.is_active(&id)
                                })
                                .filter(|&k| k != me)
                                .collect();
                            if !hostile.is_empty() {
                                let s = hostile[signer % hostile.len()];
                                let subject = subject.map_or(me_key.device_id(), |k| run.keys[k].device_id());
                                let e = revoke_on_stored_heads(&m, &run.keys[s], subject, ms);
                                m.merge(vec![e]);
                            }
                        }
                        Step::Unadmit(pick) => {
                            if let Some(r) = revoke_that_unadmits(&run, &m, pick, ms) {
                                m.merge(vec![r]);
                            }
                        }
                        Step::Mine { kind, subject } => {
                            let before = m.entries();
                            // An Add names a key that could still be admitted, when one exists.
                            let candidates: Vec<usize> = (0..HONEST)
                                .filter(|&k| {
                                    let id = run.keys[k].device_id();
                                    !m.is_active(&id) && !m.revoked().contains(&id)
                                })
                                .collect();
                            let subject = if kind == 0 && !candidates.is_empty() {
                                candidates[subject % candidates.len()]
                            } else {
                                subject
                            };
                            if sign_mine(&mut m, me_key, kind, run.keys[subject].device_id(), ms) {
                                let log = m.entries();
                                let stored: BTreeSet<EntryId> = log.iter().map(entry_id).collect();
                                let mut reference = Reference::new(&run.genesis, &log);
                                let global_active = reference.state().active;
                                for e in new_entries(&before, &m) {
                                    let id = entry_id(&e);
                                    prop_assert!(reference.is_valid(&id), "not globally valid");
                                    if let Some(Kind::Add(a)) = decoded(&e).kind {
                                        prop_assert!(reference.sound(&id, &stored), "not globally sound");
                                        // It admits its subject on every machine, as the UI says.
                                        let subject = DeviceId::from_slice(&a.subject).unwrap();
                                        prop_assert!(global_active.contains(&subject), "not admitted globally");
                                    }
                                }
                            }
                        }
                    }
                    prop_assert!(!m.is_saturated());
                    let now = (m.counted_ids(), m.judging_ids(), m.revoked());
                    prop_assert!(now.0.is_superset(&counted), "C shrank after {:?}", step);
                    prop_assert!(now.1.is_superset(&judging), "J shrank after {:?}", step);
                    prop_assert!(now.2.is_superset(&revoked), "revoked shrank after {:?}", step);
                    for member in m.active_members() {
                        prop_assert!(!now.2.contains(&member.id));
                    }
                    prop_assert_eq!(&local_of(&m), &reference_local(&run, &m));
                    pauses_resolve(&m, me_key)?;
                    (counted, judging, revoked) = now;
                }
            }
        }
    }

    /// Property tests of the entry decoder (`check`): peer-supplied bytes never
    /// make it panic, and what it accepts follows the parent rules.
    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn config() -> proptest::test_runner::Config {
            proptest::test_runner::Config {
                cases: 256,
                failure_persistence: None,
                ..Default::default()
            }
        }

        proptest! {
            #![proptest_config(config())]

            #[test]
            fn check_never_panics_on_arbitrary_bytes(
                payload in prop::collection::vec(any::<u8>(), 0..600),
                signer in prop::collection::vec(any::<u8>(), 0..40),
                signature in prop::collection::vec(any::<u8>(), 0..70),
            ) {
                let _ = check(&SignedEntry { payload, signer, signature });
            }

            /// Well-signed entries with arbitrary parents: accepted iff the parent
            /// rules hold (and the payload fits).
            #[test]
            fn signed_entries_follow_the_parent_rules(
                parents in prop::collection::vec(
                    prop::collection::vec(any::<u8>(), 30..34), 0..16),
                kind in 0u8..4,
            ) {
                let key = Identity::generate("p");
                let kind = match kind {
                    0 => Kind::Genesis(Genesis { founder_name: "g".into() }),
                    1 => Kind::Add(Add { subject: vec![7; 32], subject_name: "n".into() }),
                    2 => Kind::Revoke(Revoke { subject: vec![7; 32] }),
                    _ => Kind::Checkpoint(Checkpoint {}),
                };
                let genesis = matches!(kind, Kind::Genesis(_));
                let entry = Entry {
                    group_id: vec![1; 16],
                    created_ms: 1,
                    kind: Some(kind),
                    parents: parents.clone(),
                };
                let signed = v2_signed(&key, &entry);
                let fits = signed.payload.len() <= MAX_ENTRY_PAYLOAD_BYTES;
                let distinct: BTreeSet<&Vec<u8>> = parents.iter().collect();
                let rules = parents.iter().all(|p| p.len() == 32)
                    && distinct.len() == parents.len()
                    && if genesis { parents.is_empty() } else { (1..=MAX_PARENTS).contains(&parents.len()) };
                let checked = check(&signed);
                prop_assert_eq!(checked.is_some(), fits && rules);
                if let Some(c) = checked {
                    prop_assert_eq!(c.id, entry_id(&signed));
                    prop_assert_eq!(c.stored.parents.len(), parents.len());
                }
                // Never under the 0.1.x context.
                prop_assert!(check(&old_signed(&key, &entry)).is_none());
            }

            /// The `group.pb` decoder (bytes read from disk) never panics, on
            /// arbitrary bytes and on a valid envelope around an arbitrary payload.
            #[test]
            fn group_file_decoder_never_panics(
                bytes in prop::collection::vec(any::<u8>(), 0..2048),
                payload in prop::collection::vec(any::<u8>(), 0..2048),
            ) {
                let me = DeviceId([1; 32]);
                let _ = decode_group_file(&bytes, me);
                let _ = decode_group_file(&group_file(&payload), me);
            }

            /// Any change of one byte of a valid `group.pb`, any truncation and any
            /// appended bytes are refused as a whole.
            #[test]
            fn a_changed_group_file_is_refused(
                at in any::<usize>(),
                delta in 1u8..=255,
                cut in any::<usize>(),
                tail in prop::collection::vec(any::<u8>(), 1..8),
            ) {
                let (h, b) = (Identity::generate("h"), Identity::generate("b"));
                let mut m = Membership::create_group(&h, "h", 1);
                m.add(&h, b.device_id(), "b", 2).unwrap();
                let stored = StoredGroup {
                    entries: m.entries(),
                    strict: true,
                    approved: vec![b.device_id().0.to_vec()],
                };
                let file = group_file(&stored.encode_to_vec());
                let me = h.device_id();
                let intact = decode_group_file(&file, me);
                prop_assert!(intact.as_ref().is_some_and(|m| m.as_ref().is_some_and(|m| m.trust().strict)));
                let mut changed = file.clone();
                changed[at % file.len()] ^= delta;
                prop_assert!(decode_group_file(&changed, me).is_none());
                prop_assert!(decode_group_file(&file[..cut % file.len()], me).is_none());
                let mut longer = file.clone();
                longer.extend(tail);
                prop_assert!(decode_group_file(&longer, me).is_none());
            }
        }
    }
}
