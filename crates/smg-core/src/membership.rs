//! Signed, replicated log of group membership.
//!
//! The log is an unordered set of signed entries (`Genesis`, `Add`, `Revoke`).
//! Every peer-supplied entry is validated (lengths, payload decoding, signature
//! over `b"smg-entry/1" || payload`) before it is stored, and the derived state
//! (admitted and active members) is a pure function of the stored set, so the
//! result never depends on merge order.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use prost::Message;
use smg_proto::v1::{entry::Kind, Add, Entry, Genesis, MembershipSync, Revoke, SignedEntry};

use crate::identity::{verify, DeviceId, Identity};
use crate::store::{quarantine, write_atomic};

pub type GroupId = [u8; 16];
pub const MAX_MEMBERS: usize = 10;

const SIGN_CONTEXT: &[u8] = b"smg-entry/1";
const FILE_NAME: &str = "membership.pb";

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
}

#[derive(Debug, Default, PartialEq)]
pub struct MergeOutcome {
    pub joined: Vec<MemberInfo>,
    pub revoked: Vec<DeviceId>,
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
}

/// An entry whose signature, lengths and payload have been checked.
struct Checked {
    key: EntryKey,
    group_id: GroupId,
    parsed: Parsed,
}

#[derive(Clone, Debug)]
struct Group {
    id: GroupId,
    founder: DeviceId,
    founder_name: String,
    genesis: EntryKey,
}

/// State derived from the entry set.
#[derive(Clone, Debug, Default)]
struct Derived {
    admitted: BTreeSet<DeviceId>,
    /// Active members, sorted by id.
    active: BTreeMap<DeviceId, MemberInfo>,
}

/// The group membership log: a set of valid entries for one group.
#[derive(Clone, Debug, Default)]
pub struct Membership {
    group: Option<Group>,
    /// Entries of `group` other than its Genesis.
    entries: BTreeMap<EntryKey, Parsed>,
    derived: Derived,
}

/// Decodes and checks one peer-supplied entry. Never panics; `None` means dropped.
fn check(e: &SignedEntry) -> Option<Checked> {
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
    };
    Some(Checked {
        key: EntryKey {
            created_ms: entry.created_ms,
            payload: e.payload.clone(),
            signer,
            signature: e.signature.clone(),
        },
        group_id,
        parsed,
    })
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
                    founder_name: founder_name.to_string(),
                })),
            },
        );
        Self::from_entries(vec![genesis])
    }

    pub fn from_entries(entries: Vec<SignedEntry>) -> Self {
        let mut m = Self::empty();
        m.merge(entries);
        m
    }

    /// Loads `membership.pb` from `dir`. Missing or unreadable file → empty;
    /// corrupt file → quarantined (`membership.pb.corrupt`) and empty.
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(FILE_NAME);
        let Ok(bytes) = std::fs::read(&path) else {
            return Self::empty();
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
            let _ = quarantine(&path);
        }
        m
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
        let checked: Vec<Checked> = entries.iter().filter_map(check).collect();
        if self.group.is_none() {
            // The group is defined by the smallest valid Genesis (created_ms, payload).
            self.group = checked
                .iter()
                .filter_map(|c| match &c.parsed {
                    Parsed::Genesis { founder_name } => Some((c, founder_name)),
                    _ => None,
                })
                .min_by(|(x, _), (y, _)| {
                    (x.key.created_ms, &x.key.payload).cmp(&(y.key.created_ms, &y.key.payload))
                })
                .map(|(c, founder_name)| Group {
                    id: c.group_id,
                    founder: c.key.signer,
                    founder_name: founder_name.clone(),
                    genesis: c.key.clone(),
                });
        }
        let Some(group) = &self.group else {
            return MergeOutcome::default();
        };
        let before = std::mem::take(&mut self.derived.active);
        for c in checked {
            // Other groups and competing Genesis entries are ignored.
            if c.group_id != group.id || matches!(c.parsed, Parsed::Genesis { .. }) {
                continue;
            }
            self.entries.insert(c.key, c.parsed);
        }
        self.recompute();
        MergeOutcome {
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
        if self.derived.active.len() >= MAX_MEMBERS {
            return Err(MembershipError::GroupFull);
        }
        let entry = sign(
            identity,
            &Entry {
                group_id: group_id.to_vec(),
                created_ms: now_ms,
                kind: Some(Kind::Add(Add {
                    subject: subject.0.to_vec(),
                    subject_name: name.to_string(),
                })),
            },
        );
        self.merge(vec![entry]);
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
        let revocations = self.revocations(&self.derived.admitted);
        let keeps: BTreeSet<DeviceId> = self
            .valid_adds(&self.derived.admitted, &revocations)
            .filter(|(signer, add_subject, _)| {
                *signer == subject && self.is_active(add_subject) && *add_subject != subject
            })
            .map(|(_, s, _)| s)
            .collect();
        let entry = sign(
            identity,
            &Entry {
                group_id: group_id.to_vec(),
                created_ms: now_ms,
                kind: Some(Kind::Revoke(Revoke {
                    subject: subject.0.to_vec(),
                    keeps: keeps.iter().map(|k| k.0.to_vec()).collect(),
                })),
            },
        );
        self.merge(vec![entry]);
        Ok(())
    }

    /// Valid revokes given an admitted set: subject → union of their `keeps`.
    fn revocations(&self, admitted: &BTreeSet<DeviceId>) -> BTreeMap<DeviceId, BTreeSet<DeviceId>> {
        let mut out: BTreeMap<DeviceId, BTreeSet<DeviceId>> = BTreeMap::new();
        for (key, parsed) in &self.entries {
            if let Parsed::Revoke { subject, keeps } = parsed {
                if admitted.contains(&key.signer) {
                    out.entry(*subject)
                        .or_default()
                        .extend(keeps.iter().copied());
                }
            }
        }
        out
    }

    /// Valid adds (signer, subject, name) given an admitted set and its revocations,
    /// in entry order (created_ms, then payload).
    fn valid_adds<'a>(
        &'a self,
        admitted: &'a BTreeSet<DeviceId>,
        revocations: &'a BTreeMap<DeviceId, BTreeSet<DeviceId>>,
    ) -> impl Iterator<Item = (DeviceId, DeviceId, &'a str)> + 'a {
        self.entries
            .iter()
            .filter_map(move |(key, parsed)| match parsed {
                Parsed::Add { subject, name } => {
                    let signer_ok = admitted.contains(&key.signer)
                        && revocations
                            .get(&key.signer)
                            .is_none_or(|keeps| keeps.contains(subject));
                    signer_ok.then_some((key.signer, *subject, name.as_str()))
                }
                _ => None,
            })
    }

    /// One application of the admission rule.
    fn step(&self, founder: DeviceId, admitted: &BTreeSet<DeviceId>) -> BTreeSet<DeviceId> {
        let revocations = self.revocations(admitted);
        let mut next: BTreeSet<DeviceId> = self
            .valid_adds(admitted, &revocations)
            .map(|(_, s, _)| s)
            .collect();
        next.insert(founder);
        next
    }

    /// Computes the admitted set as a fixed point, then the active members.
    ///
    /// The admission rule is not monotone (a revocation can invalidate adds that
    /// made its own signer admitted). Iteration starts from `{founder}`; if it
    /// cycles instead of converging, the intersection of the cycle is taken, then
    /// shrunk until every remaining member is justified by a valid add. The
    /// result is a pure function of the entry set.
    fn recompute(&mut self) {
        let Some(group) = self.group.clone() else {
            self.derived = Derived::default();
            return;
        };
        let founder = group.founder;
        let mut history: Vec<BTreeSet<DeviceId>> = vec![BTreeSet::from([founder])];
        let cap = 2 * self.entries.len() + 4;
        let mut admitted = loop {
            let last = history.last().expect("history is never empty");
            let next = self.step(founder, last);
            if let Some(pos) = history.iter().position(|h| *h == next) {
                break history[pos..]
                    .iter()
                    .skip(1)
                    .fold(history[pos].clone(), |acc, h| &acc & h);
            }
            if history.len() >= cap {
                // Unreachable in practice; fall back to the most conservative answer.
                break BTreeSet::from([founder]);
            }
            history.push(next);
        };
        loop {
            let shrunk = &self.step(founder, &admitted) & &admitted;
            if shrunk == admitted {
                break;
            }
            admitted = shrunk;
        }

        let revocations = self.revocations(&admitted);
        let revoked: BTreeSet<DeviceId> = revocations.keys().copied().collect();
        // Earliest valid add per subject (entries iterate by created_ms, then payload).
        let mut first_add: BTreeMap<DeviceId, (DeviceId, String)> = BTreeMap::new();
        for (signer, subject, name) in self.valid_adds(&admitted, &revocations) {
            first_add
                .entry(subject)
                .or_insert_with(|| (signer, name.to_string()));
        }
        let active = admitted
            .iter()
            .filter(|id| !revoked.contains(id))
            .filter_map(|&id| {
                let info = if id == founder {
                    MemberInfo {
                        id,
                        name: group.founder_name.clone(),
                        introduced_by: None,
                        introducer_revoked: false,
                    }
                } else {
                    // Always present after the shrink loop above; skipped defensively.
                    let (introducer, name) = first_add.get(&id).cloned()?;
                    MemberInfo {
                        id,
                        name,
                        introduced_by: Some(introducer),
                        introducer_revoked: revoked.contains(&introducer),
                    }
                };
                Some((id, info))
            })
            .collect();
        self.derived = Derived { admitted, active };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use prost::Message;
    use smg_proto::v1::{entry::Kind, Add, Entry, Genesis, Revoke, SignedEntry};

    fn ids() -> (Identity, Identity, Identity, Identity) {
        (
            Identity::generate("pc-a"),
            Identity::generate("pc-b"),
            Identity::generate("pc-c"),
            Identity::generate("pc-d"),
        )
    }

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
        std::fs::write(dir.path().join("membership.pb"), [0xff; 40]).unwrap();
        assert_eq!(Membership::load(dir.path()).group_id(), None);
        assert!(dir.path().join("membership.pb.corrupt").exists());
    }

    #[test]
    fn save_then_load() {
        let (a, ..) = ids();
        let dir = tempfile::tempdir().unwrap();
        let m = Membership::create_group(&a, "pc-a", 1);
        m.save(dir.path()).unwrap();
        assert_eq!(Membership::load(dir.path()).group_id(), m.group_id());
    }

    // --- Additional hardening tests (beyond the brief) ---

    fn sign_entry(identity: &Identity, entry: &Entry) -> SignedEntry {
        let payload = entry.encode_to_vec();
        let mut msg = b"smg-entry/1".to_vec();
        msg.extend_from_slice(&payload);
        SignedEntry {
            payload,
            signer: identity.device_id().0.to_vec(),
            signature: identity.sign(&msg).to_vec(),
        }
    }

    #[test]
    fn malformed_entries_are_dropped_without_panic() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        let gid = m.group_id().unwrap().to_vec();
        let bad_subject = Entry {
            group_id: gid.clone(),
            created_ms: 2,
            kind: Some(Kind::Add(Add {
                subject: vec![1; 31],
                subject_name: "x".into(),
            })),
        };
        let bad_keeps = Entry {
            group_id: gid.clone(),
            created_ms: 2,
            kind: Some(Kind::Revoke(Revoke {
                subject: b.device_id().0.to_vec(),
                keeps: vec![vec![0; 3]],
            })),
        };
        let no_kind = Entry {
            group_id: gid.clone(),
            created_ms: 2,
            kind: None,
        };
        let bad_group = Entry {
            group_id: vec![0; 15],
            created_ms: 2,
            kind: Some(Kind::Genesis(Genesis {
                founder_name: "x".into(),
            })),
        };
        let mut entries: Vec<SignedEntry> = [bad_subject, bad_keeps, no_kind, bad_group]
            .iter()
            .map(|e| sign_entry(&a, e))
            .collect();
        entries.push(SignedEntry {
            payload: vec![0xff; 20],
            signer: a.device_id().0.to_vec(),
            signature: vec![0; 64],
        });
        let mut short_signer = sign_entry(
            &a,
            &Entry {
                group_id: gid,
                created_ms: 3,
                kind: Some(Kind::Add(Add {
                    subject: b.device_id().0.to_vec(),
                    subject_name: "pc-b".into(),
                })),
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
        let forged = [
            Entry {
                group_id: gid.clone(),
                created_ms: 0,
                kind: Some(Kind::Genesis(Genesis {
                    founder_name: "evil".into(),
                })),
            },
            Entry {
                group_id: gid,
                created_ms: 1,
                kind: Some(Kind::Add(Add {
                    subject: d.device_id().0.to_vec(),
                    subject_name: "pc-d".into(),
                })),
            },
        ];
        let entries: Vec<SignedEntry> = forged.iter().map(|e| sign_entry(&c, e)).collect();
        assert_eq!(m.merge(entries), MergeOutcome::default());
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
        // c, introduced by b, revokes b without keeping itself (a modified client):
        // naive iteration oscillates; the result must be conservative and stable.
        let (a, b, c, _) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        m.add(&b, c.device_id(), "pc-c", 3).unwrap();
        let gid = m.group_id().unwrap().to_vec();
        let rogue = sign_entry(
            &c,
            &Entry {
                group_id: gid,
                created_ms: 4,
                kind: Some(Kind::Revoke(Revoke {
                    subject: b.device_id().0.to_vec(),
                    keeps: vec![],
                })),
            },
        );
        let mut all = m.entries();
        all.push(rogue);
        let forward = Membership::from_entries(all.clone());
        let backward = Membership::from_entries(all.into_iter().rev().collect());
        assert!(forward.is_active(&b.device_id()));
        assert!(!forward.is_active(&c.device_id()));
        assert_eq!(forward.active_members(), backward.active_members());
    }

    #[test]
    fn add_of_active_member_is_noop() {
        let (a, b, ..) = ids();
        let mut m = Membership::create_group(&a, "pc-a", 1);
        m.add(&a, b.device_id(), "pc-b", 2).unwrap();
        let n = m.entries().len();
        m.add(&a, b.device_id(), "pc-b", 3).unwrap();
        assert_eq!(m.entries().len(), n);
        assert_eq!(
            Membership::empty().add(&a, b.device_id(), "pc-b", 1),
            Err(MembershipError::NoGroup)
        );
    }
}
