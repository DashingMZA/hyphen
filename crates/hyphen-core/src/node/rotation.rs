//! Identity rotation (Task 13, A11; plan decision 10): before a new key is made,
//! the old identity signs its own permanent retirement and has another member
//! acknowledge it.
//!
//! Steps, all on the central task ([`State::rotate_identity`]):
//!
//! 1. *Can it be retired here?* Only in a group whose log is not saturated, with at
//!    least one connected active member ([`RotationInfo::reachable`]), and with
//!    this machine not removed elsewhere (local trust rule 12, which `retire`
//!    enforces too). Otherwise nothing is signed (a retirement no member receives
//!    would be lost with the log) and the identity is reset at once:
//!    [`Rotation::NotRetired`]. The window tells the user beforehand that the old
//!    key stays accepted and how to remove it from another machine.
//! 2. An unsaved membership state is saved first (`flush_unsaved`: if it still
//!    cannot be saved, the rotation is refused and nothing changes).
//! 3. `Membership::retire` on a copy (a chain first if needed; `LogFull` and every
//!    other refusal sign nothing → reset at once, `NotRetired`), then the copy is
//!    **saved**. A failed save drops the copy: nothing is sent, the retirement is
//!    never kept pending as an unsaved state (unlike a revocation, it must not be
//!    applied later behind the user's back), and the identity is reset
//!    (`NotRetired`).
//! 4. The saved copy is adopted ([`State::adopt_retirement`], not `adopt`: this
//!    machine is no longer active, but its connections stay open for the
//!    acknowledgement, and no `SelfRevoked` is reported) and the log is sent to
//!    every established connection. While the rotation waits, nothing is shared
//!    with anybody (`sharing_stopped`) and no new connection is accepted or dialed
//!    (this machine is not active).
//! 5. The acknowledgement is the first `MembershipSync` that holds the retirement
//!    and comes from a machine active in our log ([`State::note_retire_ack`], read
//!    before anything else is done with that log). A member stores only valid
//!    entries, revokes the subject of every stored self-revocation, suspended or
//!    not (local trust rule 4, user decision 5), and sends only saved states
//!    (node.rs, "saved before observable"): that member has applied and saved the
//!    retirement, and it spreads from there. No member signs anything for it.
//! 6. On the acknowledgement, or after [`RETIRE_WAIT`] without one, the old group
//!    log is set aside (`group.pb.corrupt-<ms>`, never read again; it keeps the
//!    retirement as evidence) and the identity is reset as `reset_identity` does
//!    (the old key and certificate are set aside, never deleted; restart
//!    required): [`Rotation::Retired`] or [`Rotation::NotRetired`].
//!
//! Interruptions: the old key is in use, and stored, until step 6. A crash or a
//! shutdown during the wait leaves `group.pb` holding the saved retirement and the
//! old identity: at the next start this machine is not active, so a new rotation
//! finds no reachable member and resets at once (`NotRetired`: the user is told
//! to check from another machine). A failed reset (step 6) is returned as an
//! error; the retirement, once acknowledged, stands.

use std::io;
use std::time::Duration;

use hyphen_proto::v1::SignedEntry;
use tokio::sync::oneshot;

use super::{now_ms, IdentityReset, Msg, NodeError, State, CLOSE_REVOKED};
use crate::identity::DeviceId;
use crate::membership::Membership;

/// How long a rotation waits for a member to acknowledge the retirement.
pub const RETIRE_WAIT: Duration = Duration::from_secs(10);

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

/// A rotation waiting for its acknowledgement.
pub(super) struct Retiring {
    entry: SignedEntry,
    reply: oneshot::Sender<Result<Rotation, NodeError>>,
}

impl State {
    pub(super) fn rotation_info(&self) -> RotationInfo {
        let m = &self.membership;
        let reachable = if m.is_active(&self.me) {
            self.peers
                .keys()
                .filter(|id| **id != self.me && m.is_active(id))
                .count()
        } else {
            0
        };
        RotationInfo {
            in_group: m.group_id().is_some(),
            reachable,
            removed_elsewhere: m.removed_elsewhere(),
        }
    }

    /// See [`super::NodeHandle::rotate_identity`] and the module header.
    pub(super) fn rotate_identity(&mut self, reply: oneshot::Sender<Result<Rotation, NodeError>>) {
        if self.retiring.is_some() {
            let _ = reply.send(Err(NodeError::Io(io::Error::other(IdentityReset))));
            return;
        }
        match self.sign_retirement() {
            Err(e) => {
                let _ = reply.send(Err(e));
            }
            Ok(None) => {
                let _ = reply.send(self.finish_rotation(None));
            }
            Ok(Some((retired, entry))) => {
                self.retiring = Some(Retiring { entry, reply });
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
    /// when nothing was signed or saved (reset at once).
    fn sign_retirement(&mut self) -> Result<Option<(Membership, SignedEntry)>, NodeError> {
        let info = self.rotation_info();
        if !info.in_group || info.removed_elsewhere || info.reachable == 0 {
            tracing::info!(
                in_group = info.in_group,
                removed_elsewhere = info.removed_elsewhere,
                "no member can acknowledge a retirement: nothing signed"
            );
            return Ok(None);
        }
        self.flush_unsaved()?;
        // What that save adopted may have removed the members counted above.
        if self.rotation_info().reachable == 0 {
            return Ok(None);
        }
        let mut m = self.membership.clone();
        let entry = match m.retire(&self.identity, now_ms()) {
            Ok(entry) => entry,
            Err(e) => {
                tracing::info!(error = ?e, "retirement refused: nothing signed");
                return Ok(None);
            }
        };
        if let Err(e) = self.save_group(&m) {
            tracing::warn!(kind = ?e.kind(), "retirement not saved: nothing sent");
            return Ok(None);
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
        if let Some(r) = self.retiring.take() {
            let result = self.finish_rotation(acked);
            let _ = r.reply.send(result);
        }
    }

    /// Step 6: sets the group log aside, then resets the identity.
    fn finish_rotation(&mut self, acked: Option<DeviceId>) -> Result<Rotation, NodeError> {
        let log = self.data_dir.join(crate::membership::FILE_NAME);
        match crate::store::quarantine(&log) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(kind = ?e.kind(), "cannot set the old group log aside");
                return Err(e.into());
            }
        }
        let new_id = self.reset_identity()?;
        Ok(match acked {
            Some(acked_by) => Rotation::Retired { acked_by, new_id },
            None => Rotation::NotRetired { new_id },
        })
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
