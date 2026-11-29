//! Signed, replicated log of group membership.
//!
//! The log is a set of signed entries (`Genesis`, `Add`, `Revoke`, `Checkpoint`).
//! Every peer-supplied entry is validated (lengths, payload decoding, parents,
//! signature) before it is stored, and the derived state is a pure function of
//! the stored set, so the result never depends on merge order.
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
//! - A `Checkpoint` names its parents and changes nothing else.
//! - The 0.1.x log file (`membership.pb`) is never read: at start the node renames
//!   it to `membership-0.1.pb.old` ([`Membership::set_aside_old_file`]), so the app
//!   can tell "old group" from "corrupt file" and tell the user to create a new
//!   group; it is deleted once a new group exists.
//!
//! ## Evaluation
//!
//! Parents are checked for shape only and do not take part in the evaluation below
//! yet; Checkpoints have no effect on it.
//!
//! The group is defined by the first Genesis known (on an empty log: the smallest
//! valid Genesis by full entry key); its signer is the founder. Entries of other
//! groups, and any other Genesis, are ignored. Validity is stratified and grounded
//! (Checkpoints play no part):
//!
//! 1. `A` = closure from the founder over all stored `Add`s whose signer is in `A`
//!    (revocations ignored in this step).
//! 2. `Rv` = subjects of `Revoke`s whose signer is in `A` and differs from the
//!    subject. Self-revokes are ignored entirely, including their `keeps`.
//! 3. An `Add` is valid iff its signer is in `A` and either the signer is not in
//!    `Rv`, or the subject is in the `keeps` of some `Revoke` targeting that signer
//!    whose own signer is not in `Rv`.
//! 4. `A'` = closure from the founder over valid `Add`s only.
//! 5. Active members = `A' \ Rv` (the founder included, unless revoked).
//!
//! There is no iteration to a fixed point: each step uses only the previous ones.
//!
//! Bounds: at most [`MAX_ENTRIES`] entries are stored, Revokes included (the Genesis
//! is always kept; ineffective entries, Checkpoints included, are dropped first,
//! then Adds, largest entry
//! key first, then Revokes, see `enforce_entry_cap`), and at most
//! [`MAX_MEMBERS`] are active: the founder, then the members whose earliest valid
//! Add has the smallest entry key. The member bound is order independent. Past
//! the entry cap, membership is unchanged as long as the effective entries fit;
//! an entry dropped as ineffective that would become effective later (its signer
//! added afterwards) comes back only when a peer sends it again. Each entry is
//! bounded in bytes too ([`MAX_ENTRY_PAYLOAD_BYTES`], names of [`MAX_NAME_BYTES`]),
//! so a stored log never exceeds [`MAX_LOG_BYTES`] once encoded: it always fits
//! in one frame. Larger entries are refused like invalid ones.
//!
//! Accepted cost: a malicious member can make the log churn at the cap. Each
//! fresh batch of well-signed ineffective entries (outsider-signed, say) replaces
//! others, so it counts as a change: every receiver saves the log and rebroadcasts
//! it in full (up to [`MAX_LOG_BYTES`], about 618 KB) to its peers. Only members'
//! frames are merged this way, so it takes a member, who can be revoked.
//!
//! A merge into a log without a group keeps nothing unless the batch itself holds
//! a Genesis: entries received before any Genesis are dropped, not buffered. Peers
//! always send their full log, so the next exchange brings them back.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use hyphen_proto::v1::{
    entry::Kind, Add, Checkpoint, Entry, Genesis, MembershipSync, Revoke, SignedEntry,
};
use prost::Message;

use crate::identity::{verify, DeviceId, Identity};
use crate::store::{quarantine, write_atomic};

pub type GroupId = [u8; 16];
pub const MAX_MEMBERS: usize = 10;
/// Most entries stored (Genesis and Revokes included); surplus ineffective entries
/// go first, then `Add`s, then Revokes (see `Membership::enforce_entry_cap`).
pub const MAX_ENTRIES: usize = 1000;
/// Longest device name (Genesis `founder_name`, Add `subject_name`) in UTF-8
/// bytes, a protocol bound 4× the node's own 64-byte name limit (room for 64
/// characters of any width). Longer names are refused, as invalid entries.
pub const MAX_NAME_BYTES: usize = 256;
/// Largest signed payload (`Entry`) accepted; an Add with a name of
/// [`MAX_NAME_BYTES`] takes about 330 bytes, a Revoke keeping 10 machines about 410.
pub const MAX_ENTRY_PAYLOAD_BYTES: usize = 512;
/// Upper bound of one stored `SignedEntry` once encoded: payload, 32-byte signer
/// and 64-byte signature, each with its tag and length.
const MAX_SIGNED_ENTRY_BYTES: usize =
    (1 + 2 + MAX_ENTRY_PAYLOAD_BYTES) + (1 + 1 + 32) + (1 + 1 + 64);
/// Upper bound of a whole log once encoded as a `MembershipSync` inside an
/// `Envelope` (each entry with its tag and length, plus the envelope's own): an
/// accepted log always fits in one frame, and in the 1 MiB a presenting peer may send.
pub const MAX_LOG_BYTES: usize = MAX_ENTRIES * (1 + 2 + MAX_SIGNED_ENTRY_BYTES) + 16;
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

#[derive(Debug, PartialEq)]
pub enum MembershipError {
    NoGroup,
    AlreadyInGroup,
    NotMember,
    SelfRevoke,
    LastPeer,
    GroupFull,
    /// The subject has been revoked from this group and cannot be added again.
    Revoked,
}

#[derive(Debug, Default, PartialEq)]
pub struct MergeOutcome {
    pub joined: Vec<MemberInfo>,
    pub revoked: Vec<DeviceId>,
    /// The stored entry set changed (the group was adopted, an entry was kept or
    /// one was dropped by the cap). Not the same as a change of length: at the
    /// entry cap, a kept entry (a revocation) can replace a dropped one.
    pub changed: bool,
}

/// Key identifying one stored entry; its ordering gives `entries()` a deterministic order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EntryKey {
    created_ms: u64,
    payload: Vec<u8>,
    signer: DeviceId,
    signature: Vec<u8>,
}

impl EntryKey {
    fn to_signed(&self) -> SignedEntry {
        SignedEntry {
            payload: self.payload.clone(),
            signer: self.signer.0.to_vec(),
            signature: self.signature.clone(),
        }
    }
}

/// Structurally validated content of an entry.
#[derive(Clone, Debug)]
enum Parsed {
    Genesis {
        founder_name: String,
    },
    Add {
        subject: DeviceId,
        name: String,
    },
    Revoke {
        subject: DeviceId,
        keeps: BTreeSet<DeviceId>,
    },
    Checkpoint,
}

/// A stored entry other than the Genesis.
#[derive(Clone, Debug)]
struct Stored {
    id: EntryId,
    parents: Vec<EntryId>,
    parsed: Parsed,
}

/// An entry whose signature, lengths, parents and payload have been checked.
struct Checked {
    key: EntryKey,
    id: EntryId,
    group_id: GroupId,
    parents: Vec<EntryId>,
    parsed: Parsed,
}

#[derive(Clone, Debug)]
struct Group {
    id: GroupId,
    founder: DeviceId,
    founder_name: String,
    genesis: EntryKey,
    genesis_id: EntryId,
}

/// State derived from the entry set.
#[derive(Clone, Debug, Default)]
struct Derived {
    /// `Rv`: subjects of revokes that count.
    revoked: BTreeSet<DeviceId>,
    /// Valid adds (step 3) as (signer, subject), in entry order.
    valid_adds: Vec<(DeviceId, DeviceId)>,
    /// Active members, sorted by id.
    active: BTreeMap<DeviceId, MemberInfo>,
}

/// The group membership log: a set of valid entries for one group.
#[derive(Clone, Debug, Default)]
pub struct Membership {
    group: Option<Group>,
    /// Entries of `group` other than its Genesis.
    entries: BTreeMap<EntryKey, Stored>,
    derived: Derived,
    /// `merge` calls so far (tests: a local operation merges once).
    #[cfg(test)]
    merge_calls: usize,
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
            keeps: r
                .keeps
                .iter()
                .map(|k| DeviceId::from_slice(k))
                .collect::<Option<_>>()?,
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
        key: EntryKey {
            created_ms: entry.created_ms,
            payload: e.payload.clone(),
            signer,
            signature: e.signature.clone(),
        },
        id: entry_id(e),
        group_id,
        parents,
        parsed,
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

    /// Loads `group.pb` ([`FILE_NAME`]) from `dir`; a 0.1.x `membership.pb` is never read.
    ///
    /// Missing file → `Ok(empty)`. Undecodable content (or entries yielding no
    /// valid group) → the file is quarantined (`group.pb.corrupt-<unix ms>`) and
    /// `Ok(empty)` is returned. Any other I/O error, including a failed
    /// quarantine, is returned so that a later `save` cannot destroy the file.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let path = dir.join(FILE_NAME);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::empty()),
            Err(e) => return Err(e),
        };
        let decoded = MembershipSync::decode(bytes.as_slice());
        let m = match &decoded {
            Ok(sync) => Self::from_entries(sync.entries.clone()),
            Err(_) => Self::empty(),
        };
        let corrupt = match decoded {
            Err(_) => true,
            Ok(sync) => !sync.entries.is_empty() && m.group.is_none(),
        };
        if corrupt {
            quarantine(&path)?;
        }
        Ok(m)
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

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let sync = MembershipSync {
            entries: self.entries(),
        };
        write_atomic(&dir.join(FILE_NAME), &sync.encode_to_vec())
    }

    /// All stored entries (Genesis included), in a deterministic order.
    pub fn entries(&self) -> Vec<SignedEntry> {
        let Some(group) = &self.group else {
            return Vec::new();
        };
        let mut keys: Vec<&EntryKey> = self.entries.keys().collect();
        keys.push(&group.genesis);
        keys.sort();
        keys.into_iter().map(EntryKey::to_signed).collect()
    }

    pub fn merge(&mut self, entries: Vec<SignedEntry>) -> MergeOutcome {
        #[cfg(test)]
        {
            self.merge_calls += 1;
        }
        // Entries already stored (identical payload, signer and signature) are
        // skipped before their signature check: peers resend their full log on
        // every connection, so only new entries cost a verification.
        let checked: Vec<Checked> = {
            let mut known: BTreeSet<(&[u8], &[u8], &[u8])> = self
                .entries
                .keys()
                .map(|k| {
                    (
                        k.signature.as_slice(),
                        k.payload.as_slice(),
                        &k.signer.0[..],
                    )
                })
                .collect();
            if let Some(g) = &self.group {
                let k = &g.genesis;
                known.insert((
                    k.signature.as_slice(),
                    k.payload.as_slice(),
                    &k.signer.0[..],
                ));
            }
            entries
                .iter()
                .filter(|e| {
                    !known.contains(&(
                        e.signature.as_slice(),
                        e.payload.as_slice(),
                        e.signer.as_slice(),
                    ))
                })
                .filter_map(check)
                .collect()
        };
        let had_group = self.group.is_some();
        if self.group.is_none() {
            // The group is defined by the smallest valid Genesis by full entry key
            // (created_ms, payload, signer, signature): a total order, so the choice
            // does not depend on input order.
            self.group = checked
                .iter()
                .filter_map(|c| match &c.parsed {
                    Parsed::Genesis { founder_name } => Some((c, founder_name)),
                    _ => None,
                })
                .min_by(|(x, _), (y, _)| x.key.cmp(&y.key))
                .map(|(c, founder_name)| Group {
                    id: c.group_id,
                    founder: c.key.signer,
                    founder_name: founder_name.clone(),
                    genesis: c.key.clone(),
                    genesis_id: c.id,
                });
        }
        let Some(group) = &self.group else {
            return MergeOutcome::default();
        };
        let before = std::mem::take(&mut self.derived.active);
        let mut inserted: BTreeSet<EntryKey> = BTreeSet::new();
        for c in checked {
            // Other groups and competing Genesis entries are ignored.
            if c.group_id != group.id || matches!(c.parsed, Parsed::Genesis { .. }) {
                continue;
            }
            let stored = Stored {
                id: c.id,
                parents: c.parents,
                parsed: c.parsed,
            };
            if self.entries.insert(c.key.clone(), stored).is_none() {
                inserted.insert(c.key);
            }
        }
        let dropped = self.enforce_entry_cap();
        // Changed unless every new entry was dropped again and nothing older was.
        let changed = !had_group
            || dropped.iter().any(|k| !inserted.contains(k))
            || inserted.iter().any(|k| self.entries.contains_key(k));
        self.recompute();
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

    pub fn group_id(&self) -> Option<GroupId> {
        self.group.as_ref().map(|g| g.id)
    }

    /// Active members, sorted by device id.
    pub fn active_members(&self) -> Vec<MemberInfo> {
        self.derived.active.values().cloned().collect()
    }

    pub fn is_active(&self, id: &DeviceId) -> bool {
        self.derived.active.contains_key(id)
    }

    pub fn add(
        &mut self,
        identity: &Identity,
        subject: DeviceId,
        name: &str,
        now_ms: u64,
    ) -> Result<(), MembershipError> {
        let group_id = self.group_id().ok_or(MembershipError::NoGroup)?;
        if !self.is_active(&identity.device_id()) {
            return Err(MembershipError::NotMember);
        }
        if self.is_active(&subject) {
            return Ok(());
        }
        if self.derived.revoked.contains(&subject) {
            return Err(MembershipError::Revoked);
        }
        if self.derived.active.len() >= MAX_MEMBERS {
            return Err(MembershipError::GroupFull);
        }
        self.sign_on_heads(
            identity,
            Entry {
                group_id: group_id.to_vec(),
                created_ms: now_ms,
                kind: Some(Kind::Add(Add {
                    subject: subject.0.to_vec(),
                    subject_name: bounded_name(name).to_string(),
                })),
                parents: Vec::new(),
            },
        );
        Ok(())
    }

    pub fn revoke(
        &mut self,
        identity: &Identity,
        subject: DeviceId,
        now_ms: u64,
    ) -> Result<(), MembershipError> {
        let group_id = self.group_id().ok_or(MembershipError::NoGroup)?;
        let me = identity.device_id();
        if !self.is_active(&me) {
            return Err(MembershipError::NotMember);
        }
        if subject == me {
            return Err(MembershipError::SelfRevoke);
        }
        if !self.is_active(&subject) {
            return Err(MembershipError::NotMember);
        }
        if self.derived.active.len() <= 2 {
            return Err(MembershipError::LastPeer);
        }
        // Keep every active machine that the subject validly introduced.
        let keeps: BTreeSet<DeviceId> = self
            .derived
            .valid_adds
            .iter()
            .filter(|(signer, add_subject)| {
                *signer == subject && *add_subject != subject && self.is_active(add_subject)
            })
            .map(|&(_, s)| s)
            .collect();
        self.sign_on_heads(
            identity,
            Entry {
                group_id: group_id.to_vec(),
                created_ms: now_ms,
                kind: Some(Kind::Revoke(Revoke {
                    subject: subject.0.to_vec(),
                    keeps: keeps.iter().map(|k| k.0.to_vec()).collect(),
                })),
                parents: Vec::new(),
            },
        );
        Ok(())
    }

    /// Entries a new entry builds on: every stored entry with no stored child
    /// (Genesis included), in id order. Empty without a group.
    pub fn heads(&self) -> Vec<EntryId> {
        let Some(group) = &self.group else {
            return Vec::new();
        };
        let named: BTreeSet<&EntryId> = self.entries.values().flat_map(|s| &s.parents).collect();
        let ids: BTreeSet<EntryId> = std::iter::once(group.genesis_id)
            .chain(self.entries.values().map(|s| s.id))
            .filter(|id| !named.contains(id))
            .collect();
        ids.into_iter().collect()
    }

    /// Signs the chain of checkpoints that names every head (each link names up to
    /// [`MAX_PARENTS`] ids, the previous link of the chain first), merges it in
    /// one `merge` call and returns it. Atomic: nothing is signed on an error.
    pub fn checkpoint(
        &mut self,
        identity: &Identity,
        now_ms: u64,
    ) -> Result<Vec<SignedEntry>, MembershipError> {
        let group_id = self.group_id().ok_or(MembershipError::NoGroup)?;
        if !self.is_active(&identity.device_id()) {
            return Err(MembershipError::NotMember);
        }
        let chain = checkpoint_chain(identity, &group_id[..], now_ms, &self.heads());
        self.merge(chain.clone());
        Ok(chain)
    }

    /// Signs `entry` (without parents yet) on the current heads and merges it, in
    /// one `merge` call with the checkpoint chain it needs when the heads do not
    /// fit in it (the entry then names only the chain's last link). Returns every
    /// entry signed.
    fn sign_on_heads(&mut self, identity: &Identity, mut entry: Entry) -> Vec<SignedEntry> {
        let heads = self.heads();
        // At least one: a name is at most MAX_NAME_BYTES and a Revoke keeps at most
        // MAX_MEMBERS machines, which leaves room for 3 parents or more.
        let room = parent_room(&entry).max(1);
        let mut signed = if heads.len() <= room {
            entry.parents = parent_bytes(&heads);
            Vec::new()
        } else {
            let chain = checkpoint_chain(identity, &entry.group_id, entry.created_ms, &heads);
            let last = chain.last().map(entry_id).into_iter().collect::<Vec<_>>();
            entry.parents = parent_bytes(&last);
            chain
        };
        signed.push(sign(identity, &entry));
        self.merge(signed.clone());
        signed
    }

    /// Keeps at most `MAX_ENTRIES` stored entries (Genesis included), Revokes
    /// counted. Surplus goes in this order:
    /// 1. ineffective entries, smallest (oldest) key first: those whose signer is
    ///    not reachable from the founder over the stored `Add`s (step 1 of the
    ///    module doc), `Add`s that are not valid (step 3: signed by a revoked
    ///    machine that no counted revocation keeps them for) *and* whose removal
    ///    cannot shrink step 1's closure (their subject signs nothing, or is
    ///    reached over valid `Add`s alone), self-revokes, and `Revoke`s of a
    ///    machine that is neither the founder nor the subject of any stored `Add`.
    ///    Dropping any set of them leaves the closure of step 1, the counted
    ///    revocations and the valid `Add`s unchanged, hence who is active;
    /// 2. the remaining invalid `Add`s, then the valid ones, each largest key
    ///    first (the Genesis is always kept): a valid `Add` goes only once no
    ///    invalid one is left;
    /// 3. once no `Add` is left to drop, the `Revoke`s of a known machine (the
    ///    founder or an `Add` subject), smallest key first.
    ///
    /// Ineffective entries are classified on the log before the cap. As long as
    /// effective entries fit, only step 1 runs and membership is unchanged by the
    /// cap. Steps 2 and 3 only bound a flood of effective entries (only signers
    /// in the group can make them) and may then change membership: valid `Add`s
    /// go last among `Add`s because step 1 relies on them for the paths it keeps.
    ///
    /// Returns the keys dropped.
    fn enforce_entry_cap(&mut self) -> Vec<EntryKey> {
        let mut excess = (self.entries.len() + 1).saturating_sub(MAX_ENTRIES);
        if excess == 0 {
            return Vec::new();
        }
        let Some(founder) = self.group.as_ref().map(|g| g.founder) else {
            return Vec::new();
        };
        let adds = self
            .entries
            .iter()
            .filter_map(|(key, stored)| match &stored.parsed {
                Parsed::Add { subject, .. } => Some((key.signer, *subject)),
                _ => None,
            });
        let reachable = closure(founder, adds.clone());
        // Machines a Revoke can matter for: the founder and every Add subject.
        let known: BTreeSet<DeviceId> = adds.map(|(_, subject)| subject).chain([founder]).collect();
        // Valid Adds (step 3) of the uncapped log: an Add of a revoked signer
        // that nobody kept is ineffective too.
        self.recompute();
        let valid_adds: BTreeSet<(DeviceId, DeviceId)> =
            self.derived.valid_adds.iter().copied().collect();
        // An invalid Add still counts in step 1 (closure over all Adds): dropping
        // it could take its subject out of `A` and un-count that subject's
        // revocations. It is safe to drop only if its subject signs nothing, or is
        // reached from the founder over valid Adds alone (kept by this step).
        let reachable_by_valid = closure(founder, valid_adds.iter().copied());
        let signers: BTreeSet<DeviceId> = self.entries.keys().map(|k| k.signer).collect();
        let ineffective = |key: &EntryKey, parsed: &Parsed| {
            !reachable.contains(&key.signer)
                || match parsed {
                    Parsed::Revoke { subject, .. } => {
                        *subject == key.signer || !known.contains(subject)
                    }
                    Parsed::Add { subject, .. } => {
                        !valid_adds.contains(&(key.signer, *subject))
                            && (!signers.contains(subject) || reachable_by_valid.contains(subject))
                    }
                    // Checkpoints have no effect on the evaluation yet.
                    Parsed::Checkpoint => true,
                    Parsed::Genesis { .. } => false,
                }
        };
        let parsed = || self.entries.iter().map(|(k, s)| (k, &s.parsed));
        let ineffective_oldest_first = parsed().filter(|(k, p)| ineffective(k, p));
        let is_add = |p: &Parsed| matches!(p, Parsed::Add { .. });
        let is_valid_add = |k: &EntryKey, p: &Parsed| match p {
            Parsed::Add { subject, .. } => valid_adds.contains(&(k.signer, *subject)),
            _ => false,
        };
        let invalid_adds_largest_first = parsed()
            .rev()
            .filter(|(k, p)| is_add(p) && !is_valid_add(k, p) && !ineffective(k, p));
        let valid_adds_largest_first = parsed()
            .rev()
            .filter(|(k, p)| is_valid_add(k, p) && !ineffective(k, p));
        let revokes_oldest_first =
            parsed().filter(|(k, p)| matches!(p, Parsed::Revoke { .. }) && !ineffective(k, p));
        let mut surplus: Vec<EntryKey> = Vec::with_capacity(excess);
        for (key, _) in ineffective_oldest_first
            .chain(invalid_adds_largest_first)
            .chain(valid_adds_largest_first)
            .chain(revokes_oldest_first)
        {
            if excess == 0 {
                break;
            }
            surplus.push(key.clone());
            excess -= 1;
        }
        if !surplus.is_empty() {
            tracing::warn!(dropped = surplus.len(), "membership log over its entry cap");
        }
        for key in &surplus {
            self.entries.remove(key);
        }
        surplus
    }

    /// Computes the active members with the stratified rules of the module doc.
    fn recompute(&mut self) {
        let Some(group) = self.group.clone() else {
            self.derived = Derived::default();
            return;
        };
        let founder = group.founder;

        // Stored adds and revokes, in entry order (created_ms, then full key).
        let mut adds: Vec<(DeviceId, DeviceId, &str)> = Vec::new();
        let mut revokes: Vec<(DeviceId, DeviceId, &BTreeSet<DeviceId>)> = Vec::new();
        for (key, stored) in &self.entries {
            match &stored.parsed {
                Parsed::Add { subject, name } => adds.push((key.signer, *subject, name)),
                Parsed::Revoke { subject, keeps } => revokes.push((key.signer, *subject, keeps)),
                Parsed::Genesis { .. } | Parsed::Checkpoint => {}
            }
        }

        // 1. A: closure over all adds, revocations ignored.
        let a = closure(founder, adds.iter().map(|&(s, t, _)| (s, t)));

        // 2. Rv: revokes by a member of A, self-revokes ignored entirely.
        let counted: Vec<_> = revokes
            .iter()
            .filter(|(signer, subject, _)| a.contains(signer) && signer != subject)
            .collect();
        let revoked: BTreeSet<DeviceId> = counted.iter().map(|&&(_, subject, _)| subject).collect();
        // Keeps granted by revokers that are not themselves revoked: target → kept.
        let mut kept: BTreeMap<DeviceId, BTreeSet<DeviceId>> = BTreeMap::new();
        for &&(signer, subject, keeps) in &counted {
            if !revoked.contains(&signer) {
                kept.entry(subject)
                    .or_default()
                    .extend(keeps.iter().copied());
            }
        }

        // 3. Valid adds.
        let valid: Vec<(DeviceId, DeviceId, &str)> = adds
            .iter()
            .copied()
            .filter(|(signer, subject, _)| {
                a.contains(signer)
                    && (!revoked.contains(signer)
                        || kept.get(signer).is_some_and(|k| k.contains(subject)))
            })
            .collect();

        // 4. A': closure over valid adds only.
        let grounded = closure(founder, valid.iter().map(|&(s, t, _)| (s, t)));

        // Earliest valid add per subject whose signer is grounded, with its rank in
        // entry order (`valid` is sorted by entry key).
        let mut first_add: BTreeMap<DeviceId, (usize, DeviceId, &str)> = BTreeMap::new();
        for (rank, &(signer, subject, name)) in valid.iter().enumerate() {
            if grounded.contains(&signer) {
                first_add.entry(subject).or_insert((rank, signer, name));
            }
        }

        // 5. Active = A' \ Rv.
        let mut candidates: Vec<(usize, MemberInfo)> = grounded
            .iter()
            .filter(|id| !revoked.contains(id))
            .filter_map(|&id| {
                if id == founder {
                    let info = MemberInfo {
                        id,
                        name: group.founder_name.clone(),
                        introduced_by: None,
                        introducer_revoked: false,
                    };
                    // The founder ranks before every add.
                    return Some((0, info));
                }
                // Every non-founder of A' has a valid add from a member of A'.
                let &(rank, introducer, name) = first_add.get(&id)?;
                let info = MemberInfo {
                    id,
                    name: name.to_string(),
                    introduced_by: Some(introducer),
                    introducer_revoked: revoked.contains(&introducer),
                };
                Some((rank + 1, info))
            })
            .collect();
        // At most MAX_MEMBERS: the founder, then the earliest valid adds.
        candidates.sort_by_key(|(rank, _)| *rank);
        candidates.truncate(MAX_MEMBERS);
        let active = candidates
            .into_iter()
            .map(|(_, info)| (info.id, info))
            .collect();
        let valid_adds = valid.iter().map(|&(s, t, _)| (s, t)).collect();
        self.derived = Derived {
            revoked,
            valid_adds,
            active,
        };
    }
}

/// Checkpoints signed by `identity` that name every id of `heads`, in order: the
/// first link names up to [`MAX_PARENTS`] of them, each next link names the
/// previous one first, then up to `MAX_PARENTS - 1` more. One link at least.
fn checkpoint_chain(
    identity: &Identity,
    group_id: &[u8],
    now_ms: u64,
    heads: &[EntryId],
) -> Vec<SignedEntry> {
    let mut chain: Vec<SignedEntry> = Vec::new();
    let mut rest = heads;
    loop {
        let mut parents: Vec<EntryId> = chain.last().map(entry_id).into_iter().collect();
        let take = rest.len().min(MAX_PARENTS - parents.len());
        parents.extend_from_slice(&rest[..take]);
        rest = &rest[take..];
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
        if rest.is_empty() {
            return chain;
        }
    }
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Members reachable from `founder` through `(signer, subject)` edges.
fn closure(
    founder: DeviceId,
    edges: impl Iterator<Item = (DeviceId, DeviceId)>,
) -> BTreeSet<DeviceId> {
    let mut by_signer: BTreeMap<DeviceId, Vec<DeviceId>> = BTreeMap::new();
    for (signer, subject) in edges {
        by_signer.entry(signer).or_default().push(subject);
    }
    let mut reached = BTreeSet::from([founder]);
    let mut stack = vec![founder];
    while let Some(id) = stack.pop() {
        for &subject in by_signer.get(&id).into_iter().flatten() {
            if reached.insert(subject) {
                stack.push(subject);
            }
        }
    }
    reached
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use hyphen_proto::v1::{entry::Kind, Add, Checkpoint, Entry, Genesis, Revoke, SignedEntry};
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
        keeps: &[&Identity],
        parents: &[&SignedEntry],
    ) -> SignedEntry {
        v2_signed(
            signer,
            &Entry {
                group_id: gid.to_vec(),
                created_ms: ms,
                kind: Some(Kind::Revoke(Revoke {
                    subject: subject.to_vec(),
                    keeps: keeps.iter().map(|k| k.device_id().0.to_vec()).collect(),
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
        v2_revoke_raw(signer, gid, ms, subject.device_id().0, &[], parents)
    }

    /// A Revoke with `keeps` (v0.1.1 rules; removed with `keeps`).
    fn v2_revoke_keeping(
        signer: &Identity,
        gid: &GroupId,
        ms: u64,
        subject: &Identity,
        keeps: &[&Identity],
        parents: &[&SignedEntry],
    ) -> SignedEntry {
        v2_revoke_raw(signer, gid, ms, subject.device_id().0, keeps, parents)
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
        assert_eq!(Membership::load(dir.path()).unwrap().group_id(), None);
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

    // --- v0.1.1 rules (evaluation unchanged), entries re-signed with parents ---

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
    fn revoked_introducer_keeps_known_members_only() {
        let (a, b, c, d) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        m.add(&b, c.device_id(), "pc-c", 3).unwrap();
        let before_revocation = m.entries();
        m.revoke(&a, b.device_id(), 4).unwrap();
        let c_info = m
            .active_members()
            .into_iter()
            .find(|x| x.id == c.device_id())
            .unwrap();
        assert!(c_info.introducer_revoked);
        let mut stale = Membership::from_entries(before_revocation); // b's view, unaware of its revocation
        stale.add(&b, d.device_id(), "pc-d", 5).unwrap();
        m.merge(stale.entries());
        assert!(!m.is_active(&d.device_id()));
        assert!(m.is_active(&c.device_id()));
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
        assert_eq!(Membership::load(dir.path()).unwrap().group_id(), None);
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
        assert_eq!(
            Membership::load(dir.path()).unwrap().group_id(),
            m.group_id()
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
        let bad_keeps = Entry {
            group_id: gid.clone(),
            created_ms: 2,
            kind: Some(Kind::Revoke(Revoke {
                subject: b.device_id().0.to_vec(),
                keeps: vec![vec![0; 3]],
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
        let mut entries: Vec<SignedEntry> = [bad_subject, bad_keeps, no_kind, bad_group]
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
        // c's Add is stored (ineffective), so the entry set changes, not membership.
        let out = m.merge(vec![forged_genesis, forged_add]);
        assert!(out.joined.is_empty() && out.revoked.is_empty());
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
        let names: Vec<String> = m.active_members().into_iter().map(|x| x.name).collect();
        assert!(names.contains(&"pc-a".to_string()) && names.contains(&"pc-b".to_string()));
    }

    #[test]
    fn self_undermining_revoke_resolves_deterministically() {
        // c, introduced by b, revokes b without keeping itself (a modified client).
        // Under the grounded rules, c is in A so its revoke of b counts; b's add of c
        // is then invalid, so c is not grounded either. Only a remains.
        let (a, b, c, _) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        m.add(&b, c.device_id(), "pc-c", 3).unwrap();
        let gid = m.group_id().unwrap();
        let add_c = add_of(&m, &c);
        let rogue = v2_revoke(&c, &gid, 4, &b, &[&add_c]);
        let mut all = m.entries();
        all.push(rogue);
        let forward = Membership::from_entries(all.clone());
        let backward = Membership::from_entries(all.into_iter().rev().collect());
        assert_eq!(active_set(&forward), BTreeSet::from([a.device_id()]));
        assert_eq!(forward.active_members(), backward.active_members());
    }

    // --- Fix round 1: grounded validity rules ---

    #[test]
    fn self_revoke_with_keeps_cannot_admit_outsiders() {
        let (a, b, r, evil) = ids();
        let m = build(&a, |g, gen| {
            let add_b = v2_add(&a, g, 2, &b, &[gen]);
            let add_r = v2_add(&a, g, 3, &r, &[&add_b]);
            let revoke_r = v2_revoke(&a, g, 4, &r, &[&add_r]);
            let self_revoke = v2_revoke_keeping(&r, g, 5, &r, &[&evil], &[&revoke_r]);
            let add_evil = v2_add(&r, g, 6, &evil, &[&self_revoke]);
            vec![add_b, add_r, revoke_r, self_revoke, add_evil]
        });
        assert!(!m.is_active(&evil.device_id()));
        assert!(!m.is_active(&r.device_id()));
        assert_eq!(
            active_set(&m),
            BTreeSet::from([a.device_id(), b.device_id()])
        );
    }

    #[test]
    fn revoked_machines_cannot_keep_each_other() {
        let (a, b, r1, r2) = ids();
        let (e1, e2) = (Identity::generate("e1"), Identity::generate("e2"));
        let m = build(&a, |g, gen| {
            vec![
                v2_add(&a, g, 2, &b, &[gen]),
                v2_add(&a, g, 3, &r1, &[gen]),
                v2_add(&a, g, 4, &r2, &[gen]),
                v2_revoke(&a, g, 5, &r1, &[gen]),
                v2_revoke(&a, g, 6, &r2, &[gen]),
                v2_revoke_keeping(&r1, g, 7, &r2, &[&e2], &[gen]),
                v2_revoke_keeping(&r2, g, 8, &r1, &[&e1], &[gen]),
                v2_add(&r1, g, 9, &e1, &[gen]),
                v2_add(&r2, g, 10, &e2, &[gen]),
            ]
        });
        assert!(!m.is_active(&e1.device_id()));
        assert!(!m.is_active(&e2.device_id()));
        assert_eq!(
            active_set(&m),
            BTreeSet::from([a.device_id(), b.device_id()])
        );
    }

    #[test]
    fn genesis_tie_break_is_order_independent() {
        let (a, c, ..) = ids();
        let ga = Membership::create_group(&a, "pc-a", 1).entries().remove(0);
        // The same Genesis payload re-signed by another key is a distinct valid Genesis.
        let gc = v2_signed(&c, &decoded(&ga));
        assert_eq!(gc.payload, ga.payload);
        let x = Membership::from_entries(vec![ga.clone(), gc.clone()]);
        let y = Membership::from_entries(vec![gc, ga]);
        let expected = a.device_id().min(c.device_id());
        assert_eq!(active_set(&x), BTreeSet::from([expected]));
        assert_eq!(x.active_members(), y.active_members());
        assert_eq!(x.entries(), y.entries());
    }

    #[test]
    fn revoked_machine_is_never_reinstated() {
        let (a, b, c, r) = ids();
        let x = Identity::generate("x");
        let m = build(&a, |g, gen| {
            vec![
                v2_add(&a, g, 2, &b, &[gen]),
                v2_add(&a, g, 3, &c, &[gen]),
                v2_add(&b, g, 4, &r, &[gen]),
                v2_add(&c, g, 5, &x, &[gen]),
                v2_revoke(&x, g, 6, &r, &[gen]),
                v2_revoke(&r, g, 7, &c, &[gen]),
            ]
        });
        assert_eq!(
            active_set(&m),
            BTreeSet::from([a.device_id(), b.device_id()])
        );
    }

    #[test]
    fn circular_adds_are_not_grounded() {
        let (a, p, b, c) = ids();
        let (x, y) = (Identity::generate("x"), Identity::generate("y"));
        let m = build(&a, |g, gen| {
            vec![
                v2_add(&a, g, 2, &p, &[gen]),
                v2_add(&p, g, 3, &b, &[gen]),
                v2_add(&b, g, 4, &c, &[gen]),
                v2_add(&b, g, 5, &x, &[gen]),
                v2_add(&x, g, 6, &y, &[gen]),
                v2_add(&y, g, 7, &x, &[gen]),
                v2_revoke(&c, g, 8, &p, &[gen]),
            ]
        });
        assert_eq!(active_set(&m), BTreeSet::from([a.device_id()]));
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
        let batch1 = {
            let mut v = base.entries();
            v.extend([
                v2_add(&a, &g, 2, &b, &[&gen]),
                v2_add(&a, &g, 3, &c, &[&gen]),
            ]);
            v
        };
        let batch2 = vec![
            v2_add(&b, &g, 4, &d, &[&gen]),
            v2_revoke_keeping(&a, &g, 5, &b, &[&d], &[&gen]),
        ];
        let batch3 = vec![
            v2_add(&b, &g, 6, &e, &[&gen]),
            v2_add(&c, &g, 7, &e, &[&gen]),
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
        assert!(Membership::load(dir.path()).is_err());
        assert!(dir.path().join("group.pb").exists());
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(Membership::load(empty.path()).unwrap().group_id(), None);
    }

    #[test]
    fn stored_entries_are_capped_keeping_genesis_revokes_and_smallest_adds() {
        let (a, b, c, d) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let mut extra = vec![
            v2_add(&a, &g, 2, &b, &[&gen]),
            v2_add(&a, &g, 3, &c, &[&gen]),
            v2_add(&a, &g, 4, &d, &[&gen]),
        ];
        // Many re-adds of b, the largest keys of all (created late).
        for ms in 0..(MAX_ENTRIES as u64 + 100) {
            extra.push(v2_add(&a, &g, 1_000 + ms, &b, &[&gen]));
        }
        let revoke = v2_revoke(&a, &g, 1_000_000, &c, &[&gen]);
        extra.push(revoke.clone());
        let mut all = base.entries();
        all.extend(extra);

        let forward = Membership::from_entries(all.clone());
        let backward = Membership::from_entries(all.iter().rev().cloned().collect());
        let mut batched = Membership::from_entries(all[..600].to_vec());
        batched.merge(all[600..].to_vec());
        for m in [&forward, &backward, &batched] {
            let kept = m.entries();
            assert_eq!(kept.len(), MAX_ENTRIES);
            assert_eq!(kept, forward.entries());
            assert!(kept.contains(&base.entries()[0]), "genesis dropped");
            assert!(kept.contains(&revoke), "revoke dropped");
        }
        // The early adds survive: membership is unchanged by the cap.
        assert_eq!(
            active_set(&forward),
            BTreeSet::from([a.device_id(), b.device_id(), d.device_id()])
        );
        // The adds dropped are the ones with the largest keys.
        let last_kept = 1_000 + (MAX_ENTRIES as u64 - 6);
        let gid = g.to_vec();
        let has_add_at = |ms: u64| {
            forward.entries().iter().any(|e| {
                let entry = decoded(e);
                entry.group_id == gid
                    && entry.created_ms == ms
                    && matches!(entry.kind, Some(Kind::Add(_)))
            })
        };
        assert!(has_add_at(last_kept));
        assert!(!has_add_at(last_kept + 1));
    }

    #[test]
    fn revokes_count_in_the_entry_cap() {
        let (a, b, c, _) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let add_b = v2_add(&a, &g, 2, &b, &[&gen]);
        let add_c = v2_add(&a, &g, 3, &c, &[&gen]);
        let revoke_b = v2_revoke(&a, &g, 4, &b, &[&gen]);
        let mut all = base.entries();
        all.extend([add_b, add_c, revoke_b.clone()]);
        // A flood of revokes of machines that were never added.
        let flood = MAX_ENTRIES as u64 + 50;
        for i in 0..flood {
            let mut subject = [0xEE; 32];
            subject[..8].copy_from_slice(&i.to_be_bytes());
            all.push(v2_revoke_raw(&a, &g, 10 + i, subject, &[], &[&gen]));
        }
        let forward = Membership::from_entries(all.clone());
        let backward = Membership::from_entries(all.iter().rev().cloned().collect());
        for m in [&forward, &backward] {
            let kept = m.entries();
            assert_eq!(kept.len(), MAX_ENTRIES);
            assert_eq!(kept, forward.entries());
            assert!(kept.contains(&base.entries()[0]), "genesis dropped");
            assert!(
                kept.contains(&revoke_b),
                "revoke of a known machine dropped"
            );
        }
        // The ineffective revokes (never-added subjects) went first, oldest key
        // first; both adds are kept, so membership is unchanged by the flood.
        let total = 1 + 3 + flood as usize;
        let unknown_dropped = total - MAX_ENTRIES;
        let kept_ms: BTreeSet<u64> = forward
            .entries()
            .iter()
            .map(|e| decoded(e).created_ms)
            .collect();
        assert!(kept_ms.contains(&2) && kept_ms.contains(&3));
        assert!(!kept_ms.contains(&(10 + unknown_dropped as u64 - 1)));
        assert!(kept_ms.contains(&(10 + unknown_dropped as u64)));
        assert_eq!(
            active_set(&forward),
            BTreeSet::from([a.device_id(), c.device_id()])
        );
    }

    #[test]
    fn outsider_entries_go_before_any_effective_entry() {
        let (a, b, _, x) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let add_b = v2_add(&a, &g, 2, &b, &[&gen]);
        let mut all = base.entries();
        all.push(add_b.clone());
        // x is in no Add: its entries count for nothing, whatever their keys.
        for i in 0..(MAX_ENTRIES as u64 + 20) {
            let mut subject = [0xAB; 32];
            subject[..8].copy_from_slice(&i.to_be_bytes());
            let fake = Identity::generate("f");
            all.push(v2_add(&x, &g, 1_000_000 + i, &fake, &[&gen]));
            all.push(v2_revoke_raw(&x, &g, 1_000_000 + i, subject, &[], &[&gen]));
        }
        let m = Membership::from_entries(all);
        assert_eq!(m.entries().len(), MAX_ENTRIES);
        assert!(m.entries().contains(&add_b));
        assert_eq!(
            active_set(&m),
            BTreeSet::from([a.device_id(), b.device_id()])
        );
    }

    #[test]
    fn invalid_add_whose_subject_has_a_valid_path_goes_first() {
        let (a, r, m, _) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let add_r_m = v2_add(&r, &g, 3, &m, &[&gen]); // invalid once r is revoked
        let add_a_m = v2_add(&a, &g, 7, &m, &[&gen]); // valid path to m
        let mut all = base.entries();
        all.extend([
            v2_add(&a, &g, 2, &r, &[&gen]),
            add_r_m.clone(),
            v2_revoke(&a, &g, 4, &r, &[&gen]),
            add_a_m.clone(),
            // m signs something, so r -> m is not dropped for "signs nothing".
            v2_revoke_raw(&m, &g, 8, [0x42; 32], &[], &[&gen]),
        ]);
        // Exactly one entry over the cap, from an outsider (newer keys).
        let outsider = Identity::generate("o");
        let room = MAX_ENTRIES + 1 - all.len();
        for i in 0..room as u64 {
            let mut subject = [0x33; 32];
            subject[..8].copy_from_slice(&i.to_be_bytes());
            all.push(v2_revoke_raw(&outsider, &g, 100 + i, subject, &[], &[&gen]));
        }
        let before = Membership::from_entries(all.clone());
        let log = before.entries();
        assert_eq!(log.len(), MAX_ENTRIES);
        // The oldest ineffective entry is r -> m: m stays in A through a -> m.
        assert!(!log.contains(&add_r_m), "r -> m kept");
        assert!(log.contains(&add_a_m));
        assert!(before.is_active(&m.device_id()));
    }

    #[test]
    fn invalid_adds_go_before_valid_ones_when_effective_entries_overflow() {
        let (a, r, m, x) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let add_a_m = v2_add(&a, &g, 1_000_000_000, &m, &[&gen]); // valid, the largest key
        let revoke_x = v2_revoke(&m, &g, 6, &x, &[&gen]);
        let mut all = base.entries();
        all.extend([
            v2_add(&a, &g, 2, &r, &[&gen]),
            v2_add(&a, &g, 3, &x, &[&gen]),
            v2_add(&r, &g, 4, &m, &[&gen]),
            v2_revoke(&a, &g, 5, &r, &[&gen]),
            add_a_m.clone(),
            revoke_x.clone(),
        ]);
        // r (revoked) adds machines that each sign one Add: r -> s is invalid
        // but not safe to drop (s signs something, no valid path to s), and
        // s -> z is valid. Nothing here is ineffective but r -> m.
        let z = Identity::generate("z");
        for i in 0..520u64 {
            let s = Identity::generate("s");
            all.push(v2_add(&r, &g, 100 + i, &s, &[&gen]));
            all.push(v2_add(&s, &g, 100 + i, &z, &[&gen]));
        }
        let capped = Membership::from_entries(all);
        assert_eq!(capped.entries().len(), MAX_ENTRIES);
        assert!(capped.entries().contains(&add_a_m), "valid a -> m dropped");
        assert!(capped.entries().contains(&revoke_x));
        assert!(!capped.is_active(&x.device_id()), "x reactivated");
        assert!(capped.is_active(&m.device_id()));
    }

    #[test]
    fn dropping_an_invalid_add_never_reactivates_a_revoked_machine() {
        let (a, r, m, x) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let add_r_m = v2_add(&r, &g, 3, &m, &[&gen]);
        let revoke_x = v2_revoke(&m, &g, 5, &x, &[&gen]);
        let mut all = base.entries();
        all.extend([
            v2_add(&a, &g, 2, &r, &[&gen]),
            add_r_m.clone(), // invalid once r is revoked, but keeps m in A
            v2_add(&a, &g, 4, &x, &[&gen]),
            revoke_x.clone(), // m revokes the compromised x: counts while m is in A
            v2_revoke(&a, &g, 6, &r, &[&gen]),
        ]);
        let before = Membership::from_entries(all.clone());
        assert!(!before.is_active(&x.device_id()) && !before.is_active(&r.device_id()));
        // An outsider flood pushes the log over the cap.
        let outsider = Identity::generate("o");
        for i in 0..(MAX_ENTRIES as u64 + 20) {
            let mut subject = [0x31; 32];
            subject[..8].copy_from_slice(&i.to_be_bytes());
            all.push(v2_revoke_raw(&outsider, &g, 100 + i, subject, &[], &[&gen]));
        }
        let m_log = Membership::from_entries(all);
        assert_eq!(m_log.entries().len(), MAX_ENTRIES);
        assert!(m_log.entries().contains(&add_r_m), "r -> m dropped");
        assert!(
            m_log.entries().contains(&revoke_x),
            "m's revoke of x dropped"
        );
        assert!(!m_log.is_active(&x.device_id()), "x reactivated");
        assert_eq!(active_set(&m_log), active_set(&before));
    }

    #[test]
    fn a_revoked_members_add_flood_does_not_evict_a_newer_valid_add() {
        let (a, b, r, c) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let add_c = v2_add(&a, &g, 5_000_000, &c, &[&gen]); // newest key of all
        let mut all = base.entries();
        all.extend([
            v2_add(&a, &g, 2, &b, &[&gen]),
            v2_add(&a, &g, 3, &r, &[&gen]),
            v2_revoke(&a, &g, 4, &r, &[&gen]),
            add_c.clone(),
        ]);
        // r, revoked, still signs Adds with the smallest keys: all invalid.
        for i in 0..(MAX_ENTRIES as u64 + 20) {
            let mut subject = [0x77; 32];
            subject[..8].copy_from_slice(&i.to_be_bytes());
            all.push(v2_signed(
                &r,
                &Entry {
                    group_id: g.to_vec(),
                    created_ms: 5 + i,
                    kind: Some(Kind::Add(Add {
                        subject: subject.to_vec(),
                        subject_name: "f".into(),
                    })),
                    parents: ids_of(&[&gen]),
                },
            ));
        }
        let m = Membership::from_entries(all);
        assert_eq!(m.entries().len(), MAX_ENTRIES);
        assert!(m.entries().contains(&add_c), "valid newer Add evicted");
        assert_eq!(
            active_set(&m),
            BTreeSet::from([a.device_id(), b.device_id(), c.device_id()])
        );
    }

    #[test]
    fn a_revoked_founder_is_not_resurrected_by_a_flood() {
        let (a, b, ..) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let add_b = v2_add(&a, &g, 2, &b, &[&gen]);
        // b revokes the founder.
        let revoke_a = v2_revoke_keeping(&b, &g, 3, &a, &[&b], &[&add_b]); // keeps itself
        let mut all = base.entries();
        all.extend([add_b.clone(), revoke_a.clone()]);
        let before = Membership::from_entries(all.clone());
        assert!(!before.is_active(&a.device_id()) && before.is_active(&b.device_id()));
        // A flood of revokes of never-added machines, also signed by b (a member).
        for i in 0..(MAX_ENTRIES as u64 + 50) {
            let mut subject = [0xCD; 32];
            subject[..8].copy_from_slice(&i.to_be_bytes());
            all.push(v2_revoke_raw(&b, &g, 10 + i, subject, &[], &[&add_b]));
        }
        let m = Membership::from_entries(all);
        assert_eq!(m.entries().len(), MAX_ENTRIES);
        assert!(m.entries().contains(&add_b), "b's add dropped");
        assert!(m.entries().contains(&revoke_a), "founder's revoke dropped");
        assert!(!m.is_active(&a.device_id()), "founder resurrected");
        assert!(m.is_active(&b.device_id()));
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

    #[test]
    fn more_than_ten_valid_members_keeps_the_ten_earliest() {
        let (a, ..) = ids();
        let others: Vec<Identity> = (0..12).map(|_| Identity::generate("x")).collect();
        // Added out of order: created_ms decides, not the position in the log.
        let m = build(&a, |g, gen| {
            others
                .iter()
                .enumerate()
                .rev()
                .map(|(i, o)| v2_add(&a, g, 2 + i as u64, o, &[gen]))
                .collect()
        });
        let expected: BTreeSet<DeviceId> = std::iter::once(a.device_id())
            .chain(others[..MAX_MEMBERS - 1].iter().map(Identity::device_id))
            .collect();
        assert_eq!(active_set(&m), expected);
        assert_eq!(m.active_members().len(), MAX_MEMBERS);
    }

    #[test]
    fn founder_is_kept_even_when_others_fill_the_group() {
        let (a, b, ..) = ids();
        let others: Vec<Identity> = (0..12).map(|_| Identity::generate("x")).collect();
        // b (added by a) adds everyone else with timestamps before its own add.
        let m = build(&a, |g, gen| {
            let add_b = v2_add(&a, g, 500, &b, &[gen]);
            let mut v: Vec<SignedEntry> = others
                .iter()
                .enumerate()
                .map(|(i, o)| v2_add(&b, g, 2 + i as u64, o, &[&add_b]))
                .collect();
            v.push(add_b);
            v
        });
        assert!(m.is_active(&a.device_id()));
        assert_eq!(m.active_members().len(), MAX_MEMBERS);
    }

    // --- v0.1.1: change detection at the cap, byte bounds ---

    #[test]
    fn revocation_at_the_entry_cap_is_reported_as_a_change() {
        let (a, b, c, x) = ids();
        let base = Membership::create_group(&a, "pc-a", 1);
        let g = base.group_id().unwrap();
        let gen = base.entries().remove(0);
        let mut all = base.entries();
        all.extend([
            v2_add(&a, &g, 2, &b, &[&gen]),
            v2_add(&a, &g, 3, &c, &[&gen]),
        ]);
        // Ineffective padding (an outsider's revokes) up to exactly the cap.
        for i in 0..(MAX_ENTRIES - all.len()) as u64 {
            let mut subject = [0x21; 32];
            subject[..8].copy_from_slice(&i.to_be_bytes());
            all.push(v2_revoke_raw(&x, &g, 100 + i, subject, &[], &[&gen]));
        }
        let mut m = Membership::from_entries(all);
        assert_eq!(m.entries().len(), MAX_ENTRIES);
        let revoke_c = v2_revoke(&a, &g, 5_000, &c, &[&gen]);
        let out = m.merge(vec![revoke_c.clone()]);
        // Same length, different content: a change, and c is revoked.
        assert_eq!(m.entries().len(), MAX_ENTRIES);
        assert!(m.entries().contains(&revoke_c));
        assert!(
            out.changed,
            "a revocation at the cap is not reported as a change"
        );
        assert_eq!(out.revoked, vec![c.device_id()]);
        // Merging the same log again changes nothing.
        assert!(!m.merge(m.entries()).changed);
    }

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
        let m = Membership::from_entries(all);
        assert_eq!(m.entries().len(), MAX_ENTRIES);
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
                    2 => Kind::Revoke(Revoke { subject: vec![7; 32], keeps: Vec::new() }),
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
                    prop_assert_eq!(c.parents.len(), parents.len());
                }
                // Never under the 0.1.x context.
                prop_assert!(check(&old_signed(&key, &entry)).is_none());
            }
        }
    }
}
