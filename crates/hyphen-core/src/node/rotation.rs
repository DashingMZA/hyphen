//! Identity rotation (Task 13, A11; plan decision 10): before a new key is made,
//! the old identity signs its own permanent retirement and has another member
//! acknowledge it.
//!
//! Steps, all on the central task ([`State::rotate_identity`]):
//!
//! 1. *Can it be retired here?* ([`RotationInfo::will_retire`]) Only in a group
//!    where this machine is active ([`RotationInfo::blocked`] says why not: a
//!    full or saturated log, this machine retired itself already, revoked, or no
//!    longer admitted), not removed elsewhere (local trust rule 12, which `retire`
//!    enforces too), with at least one connected active member
//!    ([`RotationInfo::reachable`]). Otherwise nothing is signed (a retirement no
//!    member receives would be lost with the log) and the identity is reset at
//!    once: [`Rotation::NotRetired`]. The window words its confirmation from this,
//!    and passes what the user confirmed ([`RotationExpect`]): a rotation
//!    confirmed as a retirement that can no longer retire does nothing
//!    (`RotationChanged`: the user is asked again); the other way round (it can
//!    retire now although the user was told it could not) it retires, the safer
//!    outcome.
//! 2. An unsaved membership state is saved first (`flush_unsaved`: if it still
//!    cannot be saved, the rotation is refused and nothing changes); step 1 is
//!    checked again on what that save adopted.
//! 3. `Membership::retire` on a copy (a chain first if needed), then the copy is
//!    **saved**. A failed save drops the copy: nothing is sent, the retirement is
//!    never kept pending as an unsaved state (unlike a revocation, it must not be
//!    applied later behind the user's back). Confirmed as a retirement, nothing
//!    else changes either (`RetirementNotSaved`: group and identity intact, the
//!    user retries); otherwise the identity is reset (`NotRetired`). The only
//!    reset without a retirement after one was confirmed is the end of the wait
//!    without acknowledgement (plan decision 10).
//!    A save that replaced `group.pb` but failed its final flush
//!    (`store::replaced_unflushed`, C4) is not "nothing changed": the retirement
//!    may be what a restart reads. Then, whatever was confirmed, the rotation ends
//!    with `RetirementMaybeSaved` (it may already be recorded; nothing is shared
//!    until the disk accepts the save): nothing is sent, no identity is created,
//!    and the retired copy becomes the unsaved state (`StorageFailed`, retried).
//!    A later successful save adopts it: this machine is then retired (reported
//!    `SelfRevoked`), its connections closed, the log not sent, exactly the
//!    state a crash during the wait leaves (see "Interruptions"): a new rotation
//!    then resets at once. Chosen over going on with the rotation (it would send
//!    a state not known to be saved) and over resetting the identity (the old key
//!    would be set aside while a retirement nobody received may stand on disk).
//!    A confirmation holds for one group: if the group is not the one it was
//!    given for (or one appeared), nothing is done (`RotationChanged`).
//! 4. The saved copy is adopted ([`State::adopt_retirement`], not `adopt`: this
//!    machine is no longer active, but its connections stay open for the
//!    acknowledgement, and no `SelfRevoked` is reported; `membership_version` is
//!    bumped, so a member log being merged off this task from the state before is
//!    stale and merged again on the retired state, never adopted over it, and one
//!    whose result arrives after the reset is dropped as another group's) and the log is sent to
//!    every established connection; the pairing window closes. While the rotation
//!    waits, nothing is shared with anybody (`sharing_stopped`), no new connection
//!    is accepted or dialed (this machine is not active; a presenter whose log was
//!    already being verified can still be judged, then its connection is closed,
//!    since nothing is established for a machine that is not active), and every user action that
//!    changes the group or its trust or opens pairing (leave, create the group or
//!    open pairing, join, add, revoke, approve or switch sharing on, « Exiger un
//!    appairage direct » on or off, a resume that reloads the settings, another
//!    reset or rotation) is refused with [`RotationInProgress`]. A join cannot be
//!    under way (this machine is in a group); a host pairing under way cannot add
//!    its joiner (`add_member` is refused).
//! 5. The acknowledgement is the first `MembershipSync` that holds the retirement
//!    and comes from a machine active in our log ([`State::note_retire_ack`], read
//!    before anything else is done with that log). A member stores only valid
//!    entries, revokes the subject of every stored self-revocation, suspended or
//!    not (local trust rule 4, user decision 5), and sends only saved states
//!    (node.rs, "saved before observable"): that member has applied and saved the
//!    retirement, and it spreads from there. No member signs anything for it. The
//!    wait always ends: at the acknowledgement or at [`RETIRE_WAIT`] (a timer
//!    task), or at shutdown (the caller gets `NodeError::is_stopped`).
//! 6. Only in the group the rotation started in (same `group_gen` and group id;
//!    otherwise nothing is set aside or reset and the caller gets
//!    `RotationAborted`), the old group log is set aside as
//!    `group.pb.retired-<unix ms>` (never read again; it keeps the retirement as
//!    evidence; only the latest such file is kept, `group.pb.corrupt-*` files are
//!    never touched) and the identity is reset as `reset_identity` does (the old
//!    key and certificate are set aside, never deleted; restart required):
//!    [`Rotation::Retired`] or [`Rotation::NotRetired`]. A failure there after an
//!    acknowledgement is `RetiredNotReset` (the retirement stands; the user
//!    retries the new identity).
//!
//! Interruptions: the old key is in use, and stored, until step 6. A crash or a
//! shutdown during the wait, or a failure in step 6, leaves `group.pb` holding the
//! saved retirement and the old identity: this machine is no longer active
//! (`RotationBlock::Retired`), so a new rotation signs nothing and resets at once;
//! the window then says that the retirement may not have been confirmed (never
//! that the old key stays accepted).
//!
//! Connections during the wait: they are kept for the acknowledgement. The
//! rotation alone never cuts one (`cut_off_unshareable`: offers queued or being
//! written to a member it shares with, decided before the rotation, are written,
//! and the retirement log queued behind them then goes out), while nothing new is
//! offered, accepted, served or downloaded. Another reason to stop sharing with a
//! peer (switched off, paused by a pending revocation, unapproved, the user's
//! pause, `StorageFailed`, saturated, overfull) still cuts that peer's offers,
//! and its connection if one is being written. A connection lost during the wait
//! is not re-established (this machine is not active: it neither accepts nor
//! dials); with no other member answering, the rotation ends `NotRetired` at
//! `RETIRE_WAIT`, and the window says the retirement was not confirmed.

use std::io;
use std::path::Path;
use std::time::Duration;

use hyphen_proto::v1::SignedEntry;
use tokio::sync::oneshot;

use super::{now_ms, Msg, NamedDevice, NodeError, State, CLOSE_REVOKED};
use crate::identity::DeviceId;
use crate::membership::{GroupId, Membership, MembershipError};

/// How long a rotation waits for a member to acknowledge the retirement.
pub const RETIRE_WAIT: Duration = Duration::from_secs(10);

/// Name prefix of the group log a rotation set aside (`group.pb.retired-<ms>`).
pub const RETIRED_LOG_PREFIX: &str = "group.pb.retired-";

/// Why this machine cannot sign its retirement in its group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationBlock {
    /// The log is at its entry cap: no entry fits (no removal either).
    LogFull,
    /// The log is saturated: nobody is active, the group shares nothing.
    Saturated,
    /// This machine already signed its retirement (an interrupted rotation).
    Retired,
    /// Another member removed this machine.
    Revoked,
    /// No longer admitted (its introducer retired without covering its addition).
    NotAdmitted,
}

/// What a rotation would do now (the window words its confirmation from it).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RotationInfo {
    /// A group log is stored (this machine may no longer be active in it).
    pub in_group: bool,
    /// Connected active members (every one is 0.2.0: decision 2); 0 while this
    /// machine is not active itself.
    pub reachable: usize,
    /// Local trust rule 12: `retire` would be refused; rotation then signs nothing
    /// (`NotRetired`).
    pub removed_elsewhere: bool,
    /// In a group: why this machine cannot sign its retirement at all.
    pub blocked: Option<RotationBlock>,
    /// The group (id) this describes, if any: a confirmation holds for it only.
    pub group: Option<GroupId>,
}

impl RotationInfo {
    /// A rotation now signs a retirement and waits for its acknowledgement.
    pub fn will_retire(&self) -> bool {
        self.in_group && self.blocked.is_none() && !self.removed_elsewhere && self.reachable > 0
    }
}

/// What the user confirmed (see the module header, step 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationExpect {
    /// The old identity is retired first: refused (`RotationChanged`) if it no
    /// longer can be.
    Retirement,
    /// The old identity is not retired: it is anyway if it now can be.
    NoRetirement,
}

/// How a rotation ended; either way the new identity is stored and the node must
/// be restarted to use it.
#[derive(Clone, Debug, PartialEq)]
pub enum Rotation {
    /// The old identity's retirement is saved by `acked_by`.
    Retired {
        acked_by: DeviceId,
        new_id: DeviceId,
    },
    /// No member acknowledged a retirement (none was signed, it could not be
    /// saved, or no member answered within `RETIRE_WAIT`): the old key may still
    /// be accepted by the other members.
    NotRetired { new_id: DeviceId },
}

/// A change of the group, its trust or a pairing refused while a rotation waits
/// for its acknowledgement. Carried as `NodeError::Io`; see
/// [`NodeError::is_rotation_in_progress`]. Its text is the French message shown.
#[derive(Debug)]
pub struct RotationInProgress;

impl std::fmt::Display for RotationInProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "La création d'une nouvelle identité est en cours : réessayez dans quelques secondes.",
        )
    }
}

impl std::error::Error for RotationInProgress {}

/// A rotation confirmed as a retirement whose retirement could not be saved:
/// nothing was signed, sent, left or reset. Carried as `NodeError::Io`; see
/// [`NodeError::is_retirement_not_saved`]. Its text is the French message shown.
#[derive(Debug)]
pub struct RetirementNotSaved;

impl std::fmt::Display for RetirementNotSaved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Hyphen n'a pas pu enregistrer le retrait de l'ancienne clé (disque plein ou accès \
             refusé) : rien n'a changé. Réessayez.",
        )
    }
}

impl std::error::Error for RetirementNotSaved {}

/// A retirement whose save replaced `group.pb` but failed its final flush: it may
/// already be recorded (a restart may read it). Nothing was sent, no identity was
/// created; the retired state is kept unsaved (`StorageFailed`: nothing shared
/// until a save succeeds, then adopted). Carried as `NodeError::Io`; see
/// [`NodeError::is_retirement_maybe_saved`]. Its text is the French message shown.
#[derive(Debug)]
pub struct RetirementMaybeSaved;

impl std::fmt::Display for RetirementMaybeSaved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Hyphen n'a pas pu confirmer l'enregistrement du retrait de l'ancienne clé : il est \
             peut-être déjà enregistré sur ce disque. Aucune nouvelle identité n'a été créée et \
             plus rien n'est partagé tant que le disque n'accepte pas l'enregistrement ; Hyphen \
             réessaie automatiquement.",
        )
    }
}

impl std::error::Error for RetirementMaybeSaved {}

/// What was confirmed no longer holds (the retirement confirmed can no longer be
/// made, or the group is not the one confirmed): nothing was done (the user is
/// asked again). See [`NodeError::is_rotation_changed`].
#[derive(Debug)]
pub struct RotationChanged;

impl std::fmt::Display for RotationChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the old identity can no longer be retired as confirmed; nothing done")
    }
}

impl std::error::Error for RotationChanged {}

/// The group changed while the rotation waited: nothing was set aside or reset.
/// See [`NodeError::is_rotation_aborted`].
#[derive(Debug)]
pub struct RotationAborted;

impl std::fmt::Display for RotationAborted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the group changed during the rotation; nothing reset")
    }
}

impl std::error::Error for RotationAborted {}

/// The retirement was acknowledged by `acked_by` (its id and raw log name), but
/// setting the old log aside or creating the new identity failed: the retirement
/// stands, the new identity is still to be created. See
/// [`NodeError::retired_not_reset`].
#[derive(Debug)]
pub struct RetiredNotReset {
    pub acked_by: NamedDevice,
}

impl std::fmt::Display for RetiredNotReset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("old identity retired, but the new identity could not be created")
    }
}

impl std::error::Error for RetiredNotReset {}

pub(super) fn in_progress() -> NodeError {
    NodeError::Io(io::Error::other(RotationInProgress))
}

/// A rotation waiting for its acknowledgement.
pub(super) struct Retiring {
    entry: SignedEntry,
    reply: oneshot::Sender<Result<Rotation, NodeError>>,
    /// The group it started in (step 6 checks it is still the same).
    group_gen: u64,
    group_id: Option<GroupId>,
}

/// `me` signed a stored self-revocation in `m` (an interrupted rotation).
fn retired_itself(m: &Membership, me: DeviceId) -> bool {
    use hyphen_proto::v1::entry::Kind;
    use prost::Message;
    m.entries().iter().any(|e| {
        e.signer == me.0
            && hyphen_proto::v1::Entry::decode(e.payload.as_slice())
                .ok()
                .and_then(|x| x.kind)
                .is_some_and(|k| matches!(k, Kind::Revoke(r) if r.subject == me.0))
    })
}

impl State {
    pub(super) fn rotation_info(&self) -> RotationInfo {
        let m = &self.membership;
        let me = self.me;
        let in_group = m.group_id().is_some();
        let blocked = if !in_group {
            None
        } else if m.is_saturated() {
            Some(RotationBlock::Saturated)
        } else if !m.is_active(&me) {
            Some(if retired_itself(m, me) {
                RotationBlock::Retired
            } else if m.revoked().contains(&me) {
                RotationBlock::Revoked
            } else {
                RotationBlock::NotAdmitted
            })
        } else if !m.removed_elsewhere()
            && m.clone().retire(&self.identity, now_ms()) == Err(MembershipError::LogFull)
        {
            // Signed on a copy that is dropped: nothing is stored or sent.
            Some(RotationBlock::LogFull)
        } else {
            None
        };
        let reachable = if blocked.is_none() && m.is_active(&me) {
            self.peers
                .keys()
                .filter(|id| **id != me && m.is_active(id))
                .count()
        } else {
            0
        };
        RotationInfo {
            in_group,
            reachable,
            removed_elsewhere: m.removed_elsewhere(),
            blocked,
            group: m.group_id(),
        }
    }

    /// While a rotation waits, every change of the group, its trust or a pairing
    /// is refused (module header, step 4).
    pub(super) fn check_not_rotating(&self) -> Result<(), NodeError> {
        match self.retiring {
            Some(_) => Err(in_progress()),
            None => Ok(()),
        }
    }

    /// See [`super::NodeHandle::rotate_identity_expecting`] and the module header.
    pub(super) fn rotate_identity(
        &mut self,
        expect: Option<(RotationExpect, Option<GroupId>)>,
        reply: oneshot::Sender<Result<Rotation, NodeError>>,
    ) {
        if let Err(e) = self
            .check_not_rotating()
            .and_then(|()| self.check_not_joining())
        {
            let _ = reply.send(Err(e));
            return;
        }
        // A confirmation holds for the group it was given in (or for no group).
        if expect.is_some_and(|(_, group)| group != self.membership.group_id()) {
            tracing::info!("the group changed since the rotation was confirmed: nothing done");
            let _ = reply.send(Err(NodeError::Io(io::Error::other(RotationChanged))));
            return;
        }
        match self.sign_retirement(expect.map(|(e, _)| e)) {
            Err(e) => {
                let _ = reply.send(Err(e));
            }
            Ok(None) => {
                let _ = reply.send(self.finish_rotation(None));
            }
            Ok(Some((retired, entry))) => {
                self.retiring = Some(Retiring {
                    entry,
                    reply,
                    group_gen: self.group_gen,
                    group_id: retired.group_id(),
                });
                self.adopt_retirement(retired);
                let tx = self.msg_tx.clone();
                self.tasks.spawn(async move {
                    tokio::time::sleep(RETIRE_WAIT).await;
                    let _ = tx.send(Msg::RetireTimeout);
                });
            }
        }
    }

    /// Steps 1–3: the saved log holding the retirement, and the retirement; `None`
    /// when nothing was signed or saved (reset at once). `RotationChanged` when
    /// the user confirmed a retirement that can no longer be made.
    fn sign_retirement(
        &mut self,
        expect: Option<RotationExpect>,
    ) -> Result<Option<(Membership, SignedEntry)>, NodeError> {
        let changed = || NodeError::Io(io::Error::other(RotationChanged));
        let wanted = expect == Some(RotationExpect::Retirement);
        let info = self.rotation_info();
        if !info.will_retire() {
            tracing::info!(
                in_group = info.in_group,
                removed_elsewhere = info.removed_elsewhere,
                blocked = ?info.blocked,
                "no member can acknowledge a retirement: nothing signed"
            );
            return if wanted { Err(changed()) } else { Ok(None) };
        }
        self.flush_unsaved()?;
        // What that save adopted may have changed what can be done.
        if !self.rotation_info().will_retire() {
            return if wanted { Err(changed()) } else { Ok(None) };
        }
        let mut m = self.membership.clone();
        let entry = match m.retire(&self.identity, now_ms()) {
            Ok(entry) => entry,
            Err(e) => {
                tracing::info!(error = ?e, "retirement refused: nothing signed");
                return if wanted { Err(changed()) } else { Ok(None) };
            }
        };
        if let Err(e) = self.save_group(&m) {
            if crate::store::replaced_unflushed(&e) {
                // C4: `group.pb` was replaced, its flush failed: the retirement may
                // be what a restart reads. Not "nothing changed": the retired state
                // is kept unsaved (`StorageFailed`: nothing is shared or sent from
                // it, retried, adopted at the first save that succeeds), and the
                // rotation ends here, whatever was confirmed: no identity is
                // created, nothing is sent (see step 3).
                tracing::warn!(kind = ?e.kind(), "retirement may be saved: nothing sent");
                self.storage_failure(m, &e);
                return Err(NodeError::Io(io::Error::new(
                    e.kind(),
                    RetirementMaybeSaved,
                )));
            }
            tracing::warn!(kind = ?e.kind(), "retirement not saved: nothing sent");
            // Confirmed as a retirement: nothing changes (the copy is dropped, the
            // group and the identity stay); the user retries. Otherwise the plan's
            // `NotRetired`.
            return match wanted {
                true => Err(NodeError::Io(io::Error::new(e.kind(), RetirementNotSaved))),
                false => Ok(None),
            };
        }
        tracing::info!(
            reachable = info.reachable,
            "retirement saved; waiting for a member"
        );
        Ok(Some((m, entry)))
    }

    /// Step 4: puts the SAVED log holding this machine's retirement in use. Only
    /// this machine stops being active (the retirement is signed on its heads,
    /// which hold all its own Adds); any other machine that did is dropped as
    /// `adopt` does. Connections stay open; the log goes to every one in use.
    fn adopt_retirement(&mut self, retired: Membership) {
        let me = self.me;
        let before: Vec<DeviceId> = self
            .membership
            .active_members()
            .into_iter()
            .map(|m| m.id)
            .filter(|id| *id != me)
            .collect();
        self.membership = retired;
        // The merge base changed: a member log merged off this task from the state
        // before is stale and merged again on this one (never adopted over it).
        self.membership_version += 1;
        self.window = None;
        let sync = self.sync_envelope();
        for id in before {
            if !self.membership.is_active(&id) {
                tracing::info!(peer = %id.short(), "member revoked");
                self.emit(super::NodeEvent::MemberRevoked(id));
                self.drop_peer_flushed(id, &sync, CLOSE_REVOKED);
            }
        }
        // `retiring` is set: nothing is shared with anybody any more.
        self.refresh_blocked(false);
        self.broadcast(&sync, None);
    }

    /// Step 5, for every member log received (before it is merged): `true` when it
    /// acknowledged the waiting retirement, which ended the rotation (the identity
    /// is reset and the group left: the log must not be used).
    pub(super) fn note_retire_ack(&mut self, from: DeviceId, entries: &[SignedEntry]) -> bool {
        let acked = self.retiring.as_ref().is_some_and(|r| {
            from != self.me && self.membership.is_active(&from) && entries.contains(&r.entry)
        });
        if !acked {
            return false;
        }
        tracing::info!(by = %from.short(), "retirement acknowledged");
        self.end_rotation(Some(from));
        true
    }

    /// No acknowledgement within `RETIRE_WAIT`.
    pub(super) fn on_retire_timeout(&mut self) {
        if self.retiring.is_some() {
            tracing::warn!("retirement not acknowledged in time");
            self.end_rotation(None);
        }
    }

    fn end_rotation(&mut self, acked: Option<DeviceId>) {
        let Some(r) = self.retiring.take() else {
            return;
        };
        // Defence in depth (the actions that could change it are refused): only
        // the group the rotation started in is set aside and left.
        if self.group_gen != r.group_gen || self.membership.group_id() != r.group_id {
            tracing::warn!("the group changed during the rotation: nothing reset");
            let _ = r
                .reply
                .send(Err(NodeError::Io(io::Error::other(RotationAborted))));
            self.refresh_blocked(false);
            return;
        }
        let named = acked.map(|id| (id, self.membership.device_name(&id).unwrap_or_default()));
        let result = self.finish_rotation(named);
        let _ = r.reply.send(result);
    }

    /// Step 6: sets the group log aside, then resets the identity.
    fn finish_rotation(&mut self, acked: Option<NamedDevice>) -> Result<Rotation, NodeError> {
        let result = self.set_aside_and_reset();
        match (result, acked) {
            (Ok(new_id), Some((acked_by, _))) => Ok(Rotation::Retired { acked_by, new_id }),
            (Ok(new_id), None) => Ok(Rotation::NotRetired { new_id }),
            (Err(e), Some(acked_by)) => {
                tracing::warn!(error = %e, "retirement acknowledged, but the reset failed");
                Err(NodeError::Io(io::Error::other(RetiredNotReset {
                    acked_by,
                })))
            }
            (Err(e), None) => Err(e),
        }
    }

    fn set_aside_and_reset(&mut self) -> Result<DeviceId, NodeError> {
        #[cfg(feature = "test-util")]
        if self.test_hooks.fail_rotation_finish {
            return Err(io::Error::other("test hook: rotation finish failed").into());
        }
        set_aside_retired_log(&self.data_dir)?;
        self.reset_identity()
    }

    /// Test hook (`block_peer`): while `blocked`, every connection with `peer` is
    /// closed at once (none is kept, accepted or established).
    #[cfg(feature = "test-util")]
    pub(super) fn block_peer(&mut self, peer: DeviceId, blocked: bool) {
        if !blocked {
            self.test_hooks.cut.remove(&peer);
            return;
        }
        self.test_hooks.cut.insert(peer);
        for map in [&mut self.pending, &mut self.standby, &mut self.verifying] {
            map.retain(|_, c| {
                if c.peer == peer {
                    c.abort_serves();
                    c.conn.close(0u32.into(), b"cut");
                }
                c.peer != peer
            });
        }
        if let Some(c) = self.peers.remove(&peer) {
            c.abort_serves();
            c.conn.close(0u32.into(), b"cut");
            self.emit(super::NodeEvent::PeerDisconnected(peer));
        }
    }
}

/// Renames `group.pb` (if any) to `group.pb.retired-<unix ms>` (a free name), then
/// removes the older `group.pb.retired-*` files (their failure is only logged).
/// No `group.pb.corrupt-*` file is ever touched.
fn set_aside_retired_log(dir: &Path) -> io::Result<()> {
    let log = dir.join(crate::membership::FILE_NAME);
    match log.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    let ms = now_ms();
    let mut target = None;
    for n in 0u32.. {
        let name = match n {
            0 => format!("{RETIRED_LOG_PREFIX}{ms}"),
            n => format!("{RETIRED_LOG_PREFIX}{ms}-{n}"),
        };
        // Never replaces a file of that name, even one created meanwhile.
        match crate::store::rename_without_replace(&log, &dir.join(&name)) {
            Ok(()) => {
                target = Some(dir.join(name));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let target = target.expect("a free name");
    for entry in std::fs::read_dir(dir)?.flatten() {
        let older = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(RETIRED_LOG_PREFIX));
        if older && entry.path() != target {
            if let Err(e) = std::fs::remove_file(entry.path()) {
                tracing::warn!(kind = ?e.kind(), "cannot remove an older retired group log");
            }
        }
    }
    Ok(())
}
