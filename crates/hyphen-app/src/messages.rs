//! The error texts of the settings window (node errors in the GUI's words: no
//! command names) and the texts of the Windows notifications ([`toast_for`]),
//! in the current language ([`crate::i18n`]; the catalogs hold the words, this
//! module chooses which message applies).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

use hyphen_core::identity::{is_unreadable_identity, DeviceId};
use hyphen_core::membership::{MembershipError, PendingChange, PendingKind};
use hyphen_core::node::{
    GroupStopped, NamedDevice, NodeError, NodeEvent, PeerPaused, PendingNotice, RemovedElsewhereBy,
};
use hyphen_core::pairing::PairError;
use hyphen_core::sync::SkipReason;
use hyphen_core::transfer::FetchFailure;
use hyphen_core::transport::TransportError;

use crate::settings::display_name;
use crate::tr;

/// Functions returning a message without arguments.
macro_rules! texts {
    ($($(#[$doc:meta])* $name:ident => $key:tt;)+) => {$(
        $(#[$doc])*
        pub fn $name() -> String {
            i18n_embed_fl::fl!(crate::i18n::current(), $key)
        }
    )+};
}

texts! {
    /// `open_pairing` / `join` refused: a new device name waits for a restart.
    rename_pending => "rename-pending";
    /// A restart is already under way: later restart-triggering commands are refused.
    restarting => "restarting";
    /// A device id that is not (or no longer) another member of the group.
    unknown_machine => "unknown-machine";
    /// `config.toml` was unreadable at start and is still there: never overwritten.
    config_unreadable => "config-unreadable";
    /// `config.toml` was unreadable at start: the node starts paused (its privacy
    /// settings were lost), until the user repairs or deletes it and resumes from
    /// the tray (the file is read again then).
    config_paused => "config-paused";
    /// Resume refused: `config.toml`, read again, is still unreadable.
    config_still_paused => "config-still-paused";
    /// A save refused because the name changed while in a group.
    rename_in_group => "rename-in-group";
    /// The port changed: the shell restarts the application.
    restart_for_port => "restart-for-port";
    /// The device name changed: the shell restarts the application.
    restart_for_name => "restart-for-name";
    /// The join address could not be read.
    bad_address => "bad-address";
    /// The join address names no reachable host.
    unknown_host => "unknown-host";
    /// The chosen nearby machine is no longer announced.
    nearby_gone => "nearby-gone";
    /// The window sent arguments that could not be read.
    bad_request => "bad-request";
    /// Notification at the first start of 0.2.0 on a machine of a 0.1.x group
    /// (once per run, while that old group is set aside and no new group exists).
    old_group_notice => "old-group-notice";
    /// A Hyphen 0.1.x machine tried to pair while the code was shown.
    outdated_pairing_attempt => "outdated-pairing-attempt";
    /// Joining a machine that runs Hyphen 0.1.x.
    outdated_peer => "outdated-peer";
    /// The per-user Run value could not be reconciled with the setting (the error
    /// itself goes to the logs, by kind only).
    autostart_not_changed => "autostart-not-changed";
    revoked_here => "revoked";
    group_full => "group-full";
    /// An add, a removal, a join or turning « Exiger un appairage direct » on
    /// refused: the log is at its entry cap (or saturated).
    log_full => "log-full";
    /// `RemovedElsewhere` without the names of the machines (the node always gives
    /// them: [`removed_elsewhere_text`]).
    removed_elsewhere_unnamed => "removed-elsewhere-unnamed";
    /// The membership log is saturated: nothing is shared any more.
    group_saturated => "group-saturated";
    /// More than 16 active members: nothing is shared until machines are removed.
    group_overfull => "group-overfull";
    /// `group.pb` cannot be saved: nothing is shared until a save succeeds.
    storage_failed => "storage-failed";
    /// A local change (an approval, a pairing, the creation of the group…) that
    /// could not be saved: it was not made.
    group_not_saved => "group-not-saved";
    /// `group.pb` was damaged and set aside at start.
    group_file_corrupt => "group-file-corrupt";
    /// Confirmation of « Nouvelle identité » outside any group.
    rotation_not_in_group => "rotation-not-in-group";
    /// After « Nouvelle identité » outside any group.
    identity_created => "identity-created";
    /// Confirmation of « Nouvelle identité » when this machine is no longer a
    /// member (removed by another one, or no longer admitted): nothing to retire.
    rotation_not_a_member => "rotation-not-a-member";
    /// Confirmation of « Nouvelle identité » in a saturated group.
    rotation_saturated => "rotation-saturated";
    /// Confirmation of « Nouvelle identité » when the group log is at its cap.
    rotation_log_full => "rotation-log-full";
    /// After « Nouvelle identité » on a machine that was no longer a member.
    rotation_done_pair_again => "rotation-done-pair-again";
    /// After « Nouvelle identité » in a full or saturated group.
    rotation_done_new_group => "rotation-done-new-group";
    /// A retirement confirmed that could not be saved: nothing changed.
    retirement_not_saved => "retirement-not-saved";
    /// « Nouvelle identité »: the retirement's save replaced the group file but
    /// could not be confirmed (it may be recorded); nothing sent, no new identity.
    retirement_maybe_saved => "retirement-maybe-saved";
    /// A change refused while « Nouvelle identité » waits for another machine.
    rotation_in_progress => "rotation-in-progress";
    /// The group changed while « Nouvelle identité » waited: nothing was reset.
    rotation_aborted => "rotation-aborted";
    /// What « Nouvelle identité » can do changed since it was confirmed (the
    /// window asks again with the new text; this is the fallback).
    rotation_changed => "rotation-changed";
    /// Asked before « Exiger un appairage direct » is turned off while changes
    /// wait: they all apply at once.
    strict_off_confirm => "strict-off-confirm";
    /// This machine was revoked from the group (notification and banner).
    self_revoked => "self-revoked";
    /// Any other failure: details only in the logs.
    unexpected => "error-unexpected";
}

/// `yes` or `no`, the selector values of the catalogs.
fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// « Exiger un appairage direct » could not be turned on; `cause`: the text of why
/// (the full-log text for a full log).
pub fn strict_not_applied_text(cause: &str) -> String {
    tr!("strict-not-applied", cause = cause)
}

/// [`strict_not_applied_text`] for the node's cause: the notification, the error
/// and the window's banner say the same.
pub fn strict_not_applied_notice(cause: MembershipError) -> String {
    strict_not_applied_text(&describe_error(&NodeError::Membership(cause)))
}

/// Names as the texts of the group show them, joined by « , » (`{attente}`).
fn names(list: &[String]) -> String {
    list.join(", ")
}

/// Whether two lists show the same set of names: the texts then name who asked
/// for a removal and whom to approve once.
fn same_names(a: &[String], b: &[String]) -> bool {
    let set = |list: &[String]| list.iter().cloned().collect::<BTreeSet<_>>();
    set(a) == set(b)
}

/// This machine is no longer admitted: the machine that added it was removed (it
/// retired, or another member that had not seen the addition removed it) without
/// covering that addition. `introducteur`: its name, already cleaned; `None`
/// when no machine can be named, and then nothing is said about who added it.
pub fn admission_lost_text(introducteur: Option<&str>) -> String {
    match introducteur {
        Some(introducteur) => tr!("admission-lost-by", introducer = introducteur),
        None => tr!("admission-lost"),
    }
}

/// This machine is removed in the global view by removals that wait for approval
/// here (banner, and the error of an add or a removal). `auteurs`: who signed
/// those removals; `attente`: the machines whose approval applies them (each has
/// an « Approuver » button). Names already cleaned. The node always gives both;
/// an empty list is never quoted.
pub fn removed_elsewhere_text(auteurs: &[String], attente: &[String]) -> String {
    // With nobody to name, or the authors themselves: the removal waits « ici ».
    let waits_here = attente.is_empty() || same_names(auteurs, attente);
    tr!(
        "removed-elsewhere",
        has_authors = yes_no(!auteurs.is_empty()),
        authors = names(auteurs),
        waits = if waits_here { "here" } else { "named" },
        has_waiting = yes_no(!attente.is_empty()),
        waiting = names(attente),
    )
}

/// Sharing with a member is paused by a pending removal (next to its switch, and
/// the error of switching sharing on). `named`: a pending removal names that
/// member; otherwise pending removals un-admit it without naming it. `auteurs`:
/// who signed those removals; `attente`: the machines they wait for. Names
/// already cleaned; an empty list is never quoted.
pub fn paused_peer_text(named: bool, auteurs: &[String], attente: &[String]) -> String {
    if attente.is_empty() {
        return match named {
            true => tr!("paused-named"),
            false => tr!("paused-other"),
        };
    }
    let same = same_names(auteurs, attente);
    let (authors, waiting) = (names(auteurs), names(attente));
    match (named, auteurs.is_empty(), same) {
        (true, true, _) => tr!("paused-named-waiting", waiting = waiting),
        (false, true, _) => tr!("paused-other-waiting", waiting = waiting),
        (true, false, true) => tr!("paused-named-same", waiting = waiting),
        (false, false, true) => tr!("paused-other-same", waiting = waiting),
        (true, false, false) => tr!("paused-named-authors", authors = authors, waiting = waiting),
        (false, false, false) => tr!("paused-other-authors", authors = authors, waiting = waiting),
    }
}

/// The confirmation the window asks before approving a machine: its name
/// (already cleaned) followed by its short id `court`, since another machine can
/// choose the same name, or one that looks like it.
pub fn approve_confirm_text(nom: &str, court: &str) -> String {
    tr!("approve-confirm", name = nom, short = court)
}

/// Confirmation of « Nouvelle identité » in a group with `n` connected members:
/// the old identity is retired first if one of them confirms it in time. `nom`:
/// this machine's name, already cleaned.
pub fn rotation_reachable_text(n: usize, nom: &str) -> String {
    tr!("rotation-reachable", count = n, name = nom)
}

/// Confirmation of « Nouvelle identité » in a group with no connected member: the
/// old identity cannot be retired. `nom`: this machine's name, already cleaned.
pub fn rotation_unreachable_text(nom: &str) -> String {
    tr!("rotation-unreachable", name = nom)
}

/// Confirmation of « Nouvelle identité » while this machine is removed elsewhere
/// (it cannot sign its retirement). `auteurs`, `attente`: as for
/// [`removed_elsewhere_text`]; an empty list is never quoted.
pub fn rotation_removed_elsewhere_text(auteurs: &[String], attente: &[String]) -> String {
    let waits_here = attente.is_empty() || auteurs == attente;
    tr!(
        "rotation-removed-elsewhere",
        has_authors = yes_no(!auteurs.is_empty()),
        authors = names(auteurs),
        waits = if waits_here { "here" } else { "named" },
        waiting = names(attente),
    )
}

/// [`rotation_removed_elsewhere_text`] for what the node found.
pub fn rotation_removed_elsewhere_notice(removed: &RemovedElsewhereBy) -> String {
    let shown = |list: &[NamedDevice]| list.iter().map(shown_name).collect::<Vec<_>>();
    rotation_removed_elsewhere_text(&shown(&removed.authors), &shown(&removed.waits_for))
}

/// After a rotation whose retirement `machine` (already cleaned) acknowledged.
pub fn rotation_retired_text(machine: &str) -> String {
    tr!("rotation-retired", machine = machine)
}

/// After a rotation in a group whose retirement nobody acknowledged. `nom`: this
/// machine's name, already cleaned.
pub fn rotation_not_retired_text(nom: &str) -> String {
    tr!("rotation-not-retired", name = nom)
}

/// Confirmation of « Nouvelle identité » when this machine already signed its
/// retirement (an interrupted rotation). `nom`: this machine's name, cleaned.
pub fn rotation_self_retired_text(nom: &str) -> String {
    tr!("rotation-self-retired", name = nom)
}

/// The retirement was confirmed by `machine` (cleaned), but the new identity could
/// not be created.
pub fn rotation_retired_not_reset_text(machine: &str) -> String {
    tr!("rotation-retired-not-reset", machine = machine)
}

/// The kinds of pending change texts.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PendingText {
    Add,
    /// A removal of another machine.
    Revoke,
    /// A removal of this machine.
    RevokeOfMe,
}

/// The text of a change that waits for approval. `signer_waits`: its own signer is
/// among the machines it waits for (not approved here); otherwise it waits for
/// earlier changes of `attente`. Names already cleaned.
pub fn pending_text(
    kind: PendingText,
    signer_waits: bool,
    signataire: &str,
    sujet: &str,
    attente: &[String],
) -> String {
    if !signer_waits && attente.is_empty() {
        return pending_text_unnamed(kind, signataire, sujet);
    }
    let waiting = names(attente);
    match (kind, signer_waits) {
        (PendingText::Add, true) => {
            tr!(
                "pending-add-signer-waits",
                signer = signataire,
                subject = sujet
            )
        }
        (PendingText::Revoke, true) => tr!(
            "pending-revoke-signer-waits",
            signer = signataire,
            subject = sujet
        ),
        (PendingText::RevokeOfMe, true) => {
            tr!("pending-revoke-me-signer-waits", signer = signataire)
        }
        (PendingText::Add, false) => tr!(
            "pending-add-after",
            signer = signataire,
            subject = sujet,
            waiting = waiting
        ),
        (PendingText::Revoke, false) => tr!(
            "pending-revoke-after",
            signer = signataire,
            subject = sujet,
            waiting = waiting
        ),
        // Not in the plan's list: a removal of this machine signed by an approved
        // machine, built on a change waiting for approval (no sharing to suspend).
        (PendingText::RevokeOfMe, false) => tr!(
            "pending-revoke-me-after",
            signer = signataire,
            waiting = waiting
        ),
    }
}

/// A change waiting on earlier ones when no machine can be named (the node always
/// names one): an empty list is never quoted.
fn pending_text_unnamed(kind: PendingText, signataire: &str, sujet: &str) -> String {
    match kind {
        PendingText::Add => tr!("pending-add-unnamed", signer = signataire, subject = sujet),
        PendingText::Revoke => tr!(
            "pending-revoke-unnamed",
            signer = signataire,
            subject = sujet
        ),
        PendingText::RevokeOfMe => tr!("pending-revoke-me-unnamed", signer = signataire),
    }
}

/// The summary notification of the pending changes not notified one by one.
pub fn pending_summary_text(n: usize) -> String {
    tr!("pending-summary", count = n)
}

/// The line of the Machines page about the pending changes it does not list.
pub fn pending_more_text(n: usize) -> String {
    tr!("pending-more", count = n)
}

/// The summary notification of the joins not notified one by one.
pub fn joined_summary_text(n: usize) -> String {
    tr!("joined-summary", count = n)
}

/// The summary notification of the removals not notified one by one.
pub fn removed_summary_text(n: usize) -> String {
    tr!("removed-summary", count = n)
}

/// The text of `change` (`me`: this machine; `name`: a device's name as shown,
/// already cleaned).
pub fn pending_change_text(
    change: &PendingChange,
    me: &DeviceId,
    name: impl Fn(&DeviceId) -> String,
) -> String {
    let (kind, subject) = match change.kind {
        PendingKind::Add { subject } => (PendingText::Add, subject),
        PendingKind::Revoke { subject } if subject == *me => (PendingText::RevokeOfMe, subject),
        PendingKind::Revoke { subject } => (PendingText::Revoke, subject),
    };
    let attente: Vec<String> = change.waits_for.iter().map(&name).collect();
    pending_text(
        kind,
        change.waits_for.contains(&change.signer),
        &name(&change.signer),
        &name(&subject),
        &attente,
    )
}

/// A device named by the node (raw log name) as the window shows it.
pub fn shown_name((id, raw): &NamedDevice) -> String {
    display_name(raw, &id.short())
}

/// The text of a pending change listed by `NodeHandle::group_status`.
pub fn pending_notice_text(notice: &PendingNotice, me: &DeviceId) -> String {
    let names: HashMap<DeviceId, String> = notice
        .waits_for
        .iter()
        .map(|d| (d.0, shown_name(d)))
        .chain([(
            notice.change.signer,
            display_name(&notice.signer_name, &notice.change.signer.short()),
        )])
        .collect();
    let subject = match notice.change.kind {
        PendingKind::Add { subject } | PendingKind::Revoke { subject } => subject,
    };
    pending_change_text(&notice.change, me, |d| {
        if *d == subject {
            display_name(&notice.subject_name, &d.short())
        } else {
            names.get(d).cloned().unwrap_or_else(|| d.short())
        }
    })
}

/// The « removed elsewhere » text of what the node found.
pub fn removed_elsewhere_notice(removed: &RemovedElsewhereBy) -> String {
    let shown = |list: &[NamedDevice]| list.iter().map(shown_name).collect::<Vec<_>>();
    removed_elsewhere_text(&shown(&removed.authors), &shown(&removed.waits_for))
}

/// The text of a paused member (see `NodeHandle::group_status`).
pub fn peer_paused_text(p: &PeerPaused) -> String {
    let shown = |list: &[NamedDevice]| list.iter().map(shown_name).collect::<Vec<_>>();
    paused_peer_text(p.named, &shown(&p.authors), &shown(&p.waits_for))
}

/// A node error as one message for the window (never a Rust `Debug`).
pub fn describe_error(error: &NodeError) -> String {
    match error {
        NodeError::Membership(e) => match e {
            MembershipError::NoGroup => tr!("error-no-group"),
            MembershipError::AlreadyInGroup => tr!("error-already-in-group"),
            MembershipError::NotMember => tr!("error-not-member"),
            MembershipError::SelfRevoke => tr!("error-self-revoke"),
            MembershipError::LastPeer => tr!("error-last-peer"),
            MembershipError::GroupFull => group_full(),
            MembershipError::Revoked => revoked_here(),
            MembershipError::LogFull => log_full(),
            MembershipError::RemovedElsewhere => removed_elsewhere_unnamed(),
        },
        NodeError::Pair(e) => match e {
            PairError::WrongCode => tr!("error-pair-wrong-code"),
            PairError::Expired => tr!("error-pair-expired"),
            PairError::TooManyAttempts => tr!("error-pair-too-many-attempts"),
            PairError::Revoked => revoked_here(),
            PairError::GroupFull => group_full(),
            PairError::Protocol => tr!("error-pair-protocol"),
            PairError::Io => tr!("error-pair-io"),
            PairError::Internal => tr!("error-pair-internal"),
            PairError::OutdatedPeer => outdated_peer(),
        },
        NodeError::Transport(e) => match e {
            TransportError::TimedOut => tr!("error-no-answer"),
            TransportError::Bind(e) => {
                tracing::warn!(kind = ?e.kind(), "UDP port unavailable");
                tr!("error-port-unavailable")
            }
            TransportError::UnexpectedPeer | TransportError::NoPeerCertificate => {
                tr!("error-unexpected-identity")
            }
            TransportError::Connect(_) => {
                tracing::warn!("connection failed");
                tr!("error-connect")
            }
        },
        e if e.peer_paused().is_some() => e.peer_paused().map(peer_paused_text).unwrap_or_default(),
        e if e.removed_elsewhere_by().is_some() => e
            .removed_elsewhere_by()
            .map(removed_elsewhere_notice)
            .unwrap_or_default(),
        e if e.is_group_not_saved() => group_not_saved(),
        e if e.is_rotation_in_progress() => rotation_in_progress(),
        e if e.is_retirement_not_saved() => retirement_not_saved(),
        e if e.is_retirement_maybe_saved() => retirement_maybe_saved(),
        e if e.is_rotation_aborted() => rotation_aborted(),
        e if e.is_rotation_changed() => rotation_changed(),
        e if e.retired_not_reset().is_some() => e
            .retired_not_reset()
            .map(|r| rotation_retired_not_reset_text(&shown_name(&r.acked_by)))
            .unwrap_or_default(),
        e if e.strict_not_applied().is_some() => e
            .strict_not_applied()
            .map(strict_not_applied_notice)
            .unwrap_or_default(),
        e if e.group_stopped() == Some(GroupStopped::StorageFailed) => storage_failed(),
        e if e.group_stopped() == Some(GroupStopped::Overfull) => group_overfull(),
        e if e.is_rename_pending() => rename_pending(),
        e if e.is_config_unreadable() => config_unreadable(),
        e if e.is_config_still_unreadable() => config_still_paused(),
        e if e.is_stopped() => tr!("error-stopping"),
        e if e.is_join_cancelled() => tr!("error-join-cancelled"),
        e if e.is_join_in_progress() => tr!("error-join-in-progress"),
        e if e.is_identity_reset() => tr!("error-identity-reset"),
        NodeError::Io(e) if is_unreadable_identity(e) => tr!("error-unreadable-identity"),
        NodeError::Io(e) => {
            tracing::warn!(kind = ?e.kind(), "unexpected node error");
            unexpected()
        }
    }
}

/// The warning of the two pairing pages while a connected network has the Public
/// profile: `names` are those of [`crate::network_profile::public_lan_names`].
/// `None` when there is none.
pub fn public_network_warning(names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    Some(tr!("network-public", networks = names.join(", ")))
}

/// Whether `message`, a [`describe_error`] text of a refused join, says that the
/// typed code cannot be used again (the window then clears it).
pub fn needs_new_code(message: &str) -> bool {
    [
        PairError::WrongCode,
        PairError::Expired,
        PairError::TooManyAttempts,
        PairError::Internal,
    ]
    .into_iter()
    .any(|e| describe_error(&NodeError::Pair(e)) == message)
}

// ---------------------------------------------------------------------------
// Notifications (spec §6.7): machine names only, never any clipboard content.

/// Title of every notification.
pub const TITLE: &str = "Hyphen";

/// Body of a Windows notification.
#[derive(Debug, PartialEq)]
pub struct Toast {
    pub body: String,
}

/// A machine name as a notification shows it: cleaned and bounded
/// ([`display_name`]); « Machine <short id> » when nothing is left.
fn toast_name(raw: &str, id: &DeviceId) -> String {
    display_name(raw, &tr!("machine-fallback-name", id = id.short()))
}

/// Why a paste of received files or of a large image failed (`differe`).
fn paste_reason(failure: FetchFailure) -> String {
    match failure {
        FetchFailure::Busy => tr!("reason-busy-retry"),
        other => common_reason(other),
    }
}

fn common_reason(failure: FetchFailure) -> String {
    match failure {
        FetchFailure::SourceGone => tr!("reason-source-gone"),
        FetchFailure::Changed => tr!("reason-changed"),
        FetchFailure::Busy => tr!("reason-busy"),
        FetchFailure::Timeout => tr!("reason-timeout"),
        FetchFailure::NoSpace => tr!("reason-no-space"),
        FetchFailure::Corrupt => tr!("reason-corrupt"),
        FetchFailure::Io => tr!("reason-io"),
    }
}

/// Received files (or a large image) not transferred at reception (`immediat`).
fn reception_failed(image: bool, failure: FetchFailure) -> String {
    let reason = match (image, failure) {
        (true, FetchFailure::Changed) => tr!("reason-image-changed"),
        (true, FetchFailure::Io) => tr!("reason-image-io"),
        (_, other) => common_reason(other),
    };
    if image {
        tr!("toast-image-not-received", reason = reason)
    } else {
        tr!("toast-files-not-received", reason = reason)
    }
}

/// §6.7 notifications; `None` for events that only update the tray. `me`: this
/// machine (a member it admitted itself joined « directly »); `name`: a member's
/// raw name (cleaned here; empty when unknown). `Received` and `IncompatiblePeer`
/// are further filtered by the shell (setting, rate limit, once per peer).
pub fn toast_for(
    event: &NodeEvent,
    me: &DeviceId,
    name: impl Fn(&DeviceId) -> String,
) -> Option<Toast> {
    let named = |id: &DeviceId| toast_name(&name(id), id);
    let body = match event {
        NodeEvent::TransferFailed(failure) => {
            tr!("toast-paste-failed", reason = paste_reason(*failure))
        }
        NodeEvent::ReceptionFailed { image, failure } => reception_failed(*image, *failure),
        // Neutral (F9): the receiver raises it too, not only for the 2 MiB budget.
        NodeEvent::Skipped(SkipReason::TooLarge) => tr!("toast-too-large"),
        NodeEvent::Skipped(SkipReason::ImageTooLarge) => tr!("toast-image-too-large"),
        NodeEvent::Skipped(SkipReason::FilesTooLarge) => tr!("toast-files-too-large"),
        NodeEvent::Skipped(SkipReason::FilesUnsupported) => tr!("toast-files-unsupported"),
        NodeEvent::Skipped(SkipReason::TextOnly) => tr!("toast-text-only"),
        NodeEvent::Skipped(SkipReason::OverUserCap) => tr!("toast-over-user-cap"),
        NodeEvent::Skipped(SkipReason::SourceUnresponsive) => tr!("toast-source-unresponsive"),
        NodeEvent::MemberJoined {
            member,
            name: joined,
            via,
            sharing_enabled,
        } => {
            let who = toast_name(joined, member);
            let joined = if via == me {
                tr!("toast-joined", name = who)
            } else {
                tr!("toast-joined-via", name = who, via = named(via))
            };
            if *sharing_enabled {
                joined
            } else {
                tr!("toast-sharing-off", joined = joined)
            }
        }
        NodeEvent::MemberRevoked(id) => tr!("toast-revoked", name = named(id)),
        NodeEvent::SelfRevoked => self_revoked(),
        NodeEvent::IncompatiblePeer(id) => tr!("toast-incompatible", name = named(id)),
        NodeEvent::Received { from } => tr!("toast-received", name = named(from)),
        NodeEvent::OutdatedPairingAttempt => outdated_pairing_attempt(),
        NodeEvent::PendingChange(change) => pending_change_text(change, me, named),
        NodeEvent::GroupSaturated => group_saturated(),
        NodeEvent::GroupOverfull => group_overfull(),
        NodeEvent::StorageFailed => storage_failed(),
        NodeEvent::GroupFileCorrupt => group_file_corrupt(),
        NodeEvent::AdmissionLost { introducer } => {
            admission_lost_text(introducer.as_ref().map(named).as_deref())
        }
        NodeEvent::StrictNotApplied { cause } => strict_not_applied_notice(*cause),
        NodeEvent::PeerConnected(_)
        | NodeEvent::PeerDisconnected(_)
        | NodeEvent::Skipped(SkipReason::RateLimited(_))
        | NodeEvent::Skipped(SkipReason::Malformed(_)) => return None,
    };
    Some(Toast { body })
}

/// Least time between two « Contenu reçu de … » toasts for the same machine.
pub const RECEIVED_MIN_GAP: Duration = Duration::from_secs(10);

/// Rate limit of the `Received` toasts, per machine.
#[derive(Debug, Default)]
pub struct ReceivedLimiter {
    last: HashMap<DeviceId, Instant>,
}

impl ReceivedLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` (and remembered) when the last allowed toast for `from` is at least
    /// [`RECEIVED_MIN_GAP`] old.
    pub fn allow(&mut self, from: DeviceId, now: Instant) -> bool {
        if let Some(last) = self.last.get(&from) {
            if now.saturating_duration_since(*last) < RECEIVED_MIN_GAP {
                return false;
            }
        }
        // Bounded by the group size in practice; never grows without limit.
        if self.last.len() >= 64 {
            self.last
                .retain(|_, t| now.saturating_duration_since(*t) < RECEIVED_MIN_GAP);
        }
        self.last.insert(from, now);
        true
    }
}

/// At most this many toasts of any kind per [`TOAST_WINDOW`]: a flood of events
/// (failed pastes, skipped copies…) never spams the screen.
pub const TOAST_BURST: usize = 5;
pub const TOAST_WINDOW: Duration = Duration::from_secs(30);

/// Sliding-window budget shared by every toast.
#[derive(Debug, Default)]
pub struct ToastBudget {
    shown: VecDeque<Instant>,
}

impl ToastBudget {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow(&mut self, now: Instant) -> bool {
        while self
            .shown
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= TOAST_WINDOW)
        {
            self.shown.pop_front();
        }
        if self.shown.len() >= TOAST_BURST {
            return false;
        }
        self.shown.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn a_public_network_is_named_in_the_warning() {
        assert_eq!(public_network_warning(&[]), None);
        assert_eq!(
            public_network_warning(&["Freebox-21C916".to_string()]).as_deref(),
            Some(
                "Profil réseau Public (Freebox-21C916) : la règle de pare-feu de Hyphen ne s'y \
                 applique pas, les autres machines ne peuvent donc probablement pas joindre ce \
                 PC. Sur un réseau de confiance (domicile, bureau), passez le profil en Privé \
                 dans Paramètres Windows > Réseau et Internet."
            )
        );
        let two = public_network_warning(&["a".to_string(), "b".to_string()]).unwrap();
        assert!(two.starts_with("Profil réseau Public (a, b) :"), "{two}");
    }

    #[test]
    fn gui_wording() {
        assert_eq!(
            describe_error(&NodeError::Pair(PairError::WrongCode)),
            "Appairage refusé : code incorrect."
        );
        assert!(describe_error(&NodeError::Pair(PairError::Expired))
            .starts_with("Aucun code valide n'est ouvert sur l'autre machine"));
        assert!(
            describe_error(&NodeError::Transport(TransportError::TimedOut))
                .contains("pare-feu et le profil réseau Privé")
        );
        // No CLI command name anywhere.
        let all = [
            NodeError::Membership(MembershipError::NoGroup),
            NodeError::Membership(MembershipError::AlreadyInGroup),
            NodeError::Membership(MembershipError::SelfRevoke),
            NodeError::Membership(MembershipError::Revoked),
            NodeError::Pair(PairError::TooManyAttempts),
            NodeError::Pair(PairError::Internal),
        ];
        for e in &all {
            assert!(!describe_error(e).contains('`'), "{e:?}");
        }
    }

    #[test]
    fn texts_of_the_break_with_0_1() {
        assert_eq!(
            old_group_notice(),
            "Hyphen 0.2.0 utilise un nouveau format de groupe, incompatible avec les versions \
             0.1. Votre ancien groupe n'est plus utilisé sur cette machine. Mettez à jour \
             Hyphen sur toutes vos machines, puis créez un nouveau groupe sur l'une d'elles et \
             ajoutez-y les autres (Ajouter une machine)."
        );
        assert_eq!(
            crate::i18n::ui_texts(&crate::i18n::current())["ui-old-group-banner"],
            "Ancien groupe (Hyphen 0.1) fermé : mettez à jour chaque machine, puis créez un \
             nouveau groupe ou rejoignez-en un."
        );
        let attempt = "Une machine utilisant une version antérieure de Hyphen (0.1) a tenté de \
                       rejoindre le groupe. Mettez-la à jour en 0.2.0, puis recommencez \
                       l'appairage.";
        assert_eq!(outdated_pairing_attempt(), attempt);
        assert_eq!(
            body(NodeEvent::OutdatedPairingAttempt).as_deref(),
            Some(attempt)
        );
        let peer = "L'autre machine utilise une version antérieure de Hyphen (0.1). Mettez-la à \
                    jour en 0.2.0, puis recommencez l'appairage.";
        assert_eq!(outdated_peer(), peer);
        assert_eq!(
            describe_error(&NodeError::Pair(PairError::OutdatedPeer)),
            peer
        );
    }

    fn id(n: u8) -> DeviceId {
        DeviceId([n; 32])
    }

    fn body(event: NodeEvent) -> Option<String> {
        let names = |d: &DeviceId| match d {
            d if *d == id(1) => "Moi".to_string(),
            d if *d == id(2) => "a\u{202e}b".to_string(),
            d if *d == id(3) => "Portable".to_string(),
            _ => String::new(),
        };
        toast_for(&event, &id(1), names).map(|t| t.body)
    }

    #[test]
    fn notifications_cover_section_6_7() {
        let some = |s: &str| Some(s.to_string());
        assert_eq!(TITLE, "Hyphen");
        assert_eq!(
            body(NodeEvent::TransferFailed(FetchFailure::SourceGone)),
            some(
                "Collage impossible : la machine source n'est plus disponible ou a copié autre \
                 chose."
            )
        );
        assert_eq!(
            body(NodeEvent::TransferFailed(FetchFailure::Busy)),
            some("Collage impossible : la machine source est occupée, réessayez.")
        );
        for f in [
            FetchFailure::SourceGone,
            FetchFailure::Changed,
            FetchFailure::Busy,
            FetchFailure::Timeout,
            FetchFailure::NoSpace,
            FetchFailure::Corrupt,
            FetchFailure::Io,
        ] {
            assert!(body(NodeEvent::TransferFailed(f))
                .unwrap()
                .starts_with("Collage impossible : "));
            assert!(body(NodeEvent::ReceptionFailed {
                image: true,
                failure: f
            })
            .unwrap()
            .starts_with("Image reçue non transférée : "));
            assert!(body(NodeEvent::ReceptionFailed {
                image: false,
                failure: f
            })
            .unwrap()
            .starts_with("Fichiers reçus non transférés : "));
        }
        // F9: neutral texts (the receiver also raises `TooLarge`).
        assert_eq!(
            body(NodeEvent::Skipped(SkipReason::TooLarge)),
            some("Contenu non partagé : trop volumineux.")
        );
        assert_eq!(
            body(NodeEvent::Skipped(SkipReason::ImageTooLarge)),
            some("Image non partagée : trop volumineuse.")
        );
        assert_eq!(
            body(NodeEvent::Skipped(SkipReason::FilesTooLarge)),
            some(
                "Fichiers non partagés : plus de 10 000 éléments, ou taille maximale dépassée \
                 alors que les gros fichiers sont désactivés."
            )
        );
        assert_eq!(
            body(NodeEvent::Skipped(SkipReason::FilesUnsupported)),
            some(
                "Fichiers non partagés : lien, nom ou chemin non pris en charge, ou fichier \
                 illisible."
            )
        );
        assert_eq!(
            body(NodeEvent::Skipped(SkipReason::TextOnly)),
            some("Contenu non partagé : le mode texte seul est activé.")
        );
        assert_eq!(
            body(NodeEvent::Skipped(SkipReason::OverUserCap)),
            some(
                "Contenu reçu non accepté : taille maximale réglée dépassée, ou envoi de gros \
                 fichiers alors qu'ils sont désactivés ici."
            )
        );
        assert_eq!(
            body(NodeEvent::Skipped(SkipReason::SourceUnresponsive)),
            some(
                "Copie pas encore partagée : un disque ou un partage réseau ne répond pas. Elle \
                 le sera dès qu'il répondra, sauf si le presse-papiers change d'ici là."
            )
        );
        let joined = |via, sharing_enabled| NodeEvent::MemberJoined {
            member: id(4),
            name: "Bureau\u{200f}".to_string(),
            via,
            sharing_enabled,
        };
        assert_eq!(
            body(joined(id(1), true)),
            some("Bureau a rejoint le groupe.")
        );
        assert_eq!(
            body(joined(id(3), true)),
            some("Bureau a rejoint le groupe via Portable.")
        );
        assert_eq!(
            body(joined(id(3), false)),
            some(
                "Bureau a rejoint le groupe via Portable. Partage désactivé : activez-le dans \
                 Machines si vous reconnaissez cette machine."
            )
        );
        assert_eq!(
            body(NodeEvent::MemberRevoked(id(3))),
            some("Portable a été révoquée du groupe.")
        );
        assert_eq!(
            body(NodeEvent::SelfRevoked),
            some(
                "Cette machine a été révoquée du groupe. Machines > Nouvelle identité pour la \
                 rajouter."
            )
        );
        assert_eq!(
            body(NodeEvent::IncompatiblePeer(id(3))),
            some("Portable utilise une version incompatible de Hyphen : mettez-la à jour.")
        );
        assert_eq!(
            body(NodeEvent::Received { from: id(3) }),
            some("Contenu reçu de Portable.")
        );
        // Names are cleaned (bidi override removed); an unknown one falls back to the
        // short id.
        assert_eq!(
            body(NodeEvent::MemberRevoked(id(2))),
            some("ab a été révoquée du groupe.")
        );
        assert_eq!(
            body(NodeEvent::MemberRevoked(id(9))),
            Some(format!(
                "Machine {} a été révoquée du groupe.",
                id(9).short()
            ))
        );
        // Bounded.
        let long = NodeEvent::MemberJoined {
            member: id(4),
            name: "é".repeat(500),
            via: id(1),
            sharing_enabled: true,
        };
        assert!(body(long).unwrap().len() < 100);
        for quiet in [
            NodeEvent::PeerConnected(id(3)),
            NodeEvent::PeerDisconnected(id(3)),
            NodeEvent::Skipped(SkipReason::RateLimited(id(3))),
            NodeEvent::Skipped(SkipReason::Malformed(id(3))),
        ] {
            assert_eq!(body(quiet), None);
        }
    }

    /// Task 10: the texts of the group membership, exact (with the names).
    #[test]
    fn group_membership_texts_are_exact() {
        use std::collections::BTreeSet;
        let some = |s: &str| Some(s.to_string());
        let change = |kind, signer: u8, waits: &[u8]| PendingChange {
            id: [7; 32],
            signer: id(signer),
            kind,
            waits_for: waits.iter().map(|b| id(*b)).collect::<BTreeSet<_>>(),
        };
        // `body` names: 1 = « Moi » (this machine), 2 = « ab », 3 = « Portable »,
        // others unknown (« Machine <short id> »).
        let unknown = format!("Machine {}", id(4).short());
        // PendingChange Add, signer unapproved.
        assert_eq!(
            body(NodeEvent::PendingChange(change(
                PendingKind::Add { subject: id(4) },
                3,
                &[3]
            ))),
            Some(format!(
                "« Portable » (introduite par une autre machine, non approuvée) a ajouté « \
                 {unknown} » au groupe. Sans effet ici tant que vous n'avez pas activé le partage \
                 avec « Portable » (page Machines)."
            ))
        );
        // PendingChange Revoke of another machine, signer unapproved.
        assert_eq!(
            body(NodeEvent::PendingChange(change(
                PendingKind::Revoke { subject: id(2) },
                3,
                &[3]
            ))),
            some(
                "« Portable » (non approuvée) a demandé le retrait de « ab ». Sans effet ici tant \
                 que vous n'avez pas activé le partage avec « Portable » ; par précaution, le \
                 partage avec « ab » est suspendu tant que ce retrait est en attente."
            )
        );
        // PendingChange Revoke of this machine.
        assert_eq!(
            body(NodeEvent::PendingChange(change(
                PendingKind::Revoke { subject: id(1) },
                3,
                &[3]
            ))),
            some(
                "« Portable » (non approuvée) a demandé le retrait de cette machine. Sans effet \
                 tant que vous ne l'approuvez pas."
            )
        );
        // PendingChange Add waiting on others (signer approved).
        assert_eq!(
            body(NodeEvent::PendingChange(change(
                PendingKind::Add { subject: id(2) },
                3,
                &[2, 4]
            ))),
            Some(format!(
                "« Portable » a ajouté « ab » au groupe après une modification faite par « ab, \
                 {unknown} », que vous n'avez pas approuvée. Sans effet ici tant que vous n'avez \
                 pas activé le partage avec « ab, {unknown} »."
            ))
        );
        // PendingChange Revoke waiting on others (signer approved).
        assert_eq!(
            body(NodeEvent::PendingChange(change(
                PendingKind::Revoke { subject: id(2) },
                3,
                &[4]
            ))),
            Some(format!(
                "« Portable » a demandé le retrait de « ab » après une modification faite par « \
                 {unknown} », que vous n'avez pas approuvée. Sans effet ici tant que vous n'avez \
                 pas activé le partage avec « {unknown} » ; par précaution, le partage avec « ab \
                 » est suspendu tant que ce retrait est en attente."
            ))
        );
        // A removal of this machine by an approved machine, waiting on others (no
        // sharing to suspend: not one of the plan's texts).
        assert_eq!(
            body(NodeEvent::PendingChange(change(
                PendingKind::Revoke { subject: id(1) },
                3,
                &[2]
            ))),
            some(
                "« Portable » a demandé le retrait de cette machine après une modification faite \
                 par « ab », que vous n'avez pas approuvée. Sans effet ici tant que vous n'avez \
                 pas activé le partage avec « ab »."
            )
        );
        let saturated = "Le journal du groupe est plein (beaucoup trop d'ajouts et de retraits, \
                         peut-être provoqués par une machine malveillante). Par sécurité, Hyphen \
                         ne partage plus rien avec ce groupe. Quittez le groupe sur chaque \
                         machine, puis créez-en un nouveau et ajoutez-y vos machines.";
        assert_eq!(body(NodeEvent::GroupSaturated), some(saturated));
        let overfull = "Le groupe compte plus de 16 machines (ajouts simultanés, ou machine \
                        malveillante). Par sécurité, Hyphen ne partage plus rien avec ce groupe. \
                        Retirez des machines (page Machines) ou créez un nouveau groupe.";
        assert_eq!(body(NodeEvent::GroupOverfull), some(overfull));
        // Nobody to name (never « this machine added itself »).
        assert_eq!(
            body(NodeEvent::AdmissionLost { introducer: None }),
            some(
                "Cette machine ne fait plus partie du groupe. Hyphen ne partage plus rien avec \
                 ce groupe. Pour revenir : quittez le groupe sur cette machine, puis faites-la \
                 rajouter depuis une autre machine du groupe (Ajouter une machine)."
            )
        );
        assert_eq!(
            body(NodeEvent::AdmissionLost {
                introducer: Some(id(3))
            }),
            some(
                "Cette machine ne fait plus partie du groupe : « Portable », la machine qui \
                 l'avait ajoutée, a été retirée du groupe sans que cet ajout soit pris en compte \
                 (ajout fait pendant une coupure réseau, ou clé volée). Hyphen ne partage plus rien avec \
                 ce groupe. Pour revenir : quittez le groupe sur cette machine, puis faites-la \
                 rajouter depuis une autre machine du groupe (Ajouter une machine)."
            )
        );
        let removed = "Pour les autres machines du groupe, cette machine a été retirée par « \
                       Portable, ab » ; ce retrait attend votre approbation ici. En attendant, \
                       cette machine partage encore avec celles qui la reconnaissent, mais ne \
                       peut ni ajouter ni retirer de machine. Pour régler la situation : \
                       approuvez « Portable, ab » (page Machines, « Approuver ») ; si ce retrait \
                       est une erreur, faites ensuite rajouter cette machine depuis une autre, \
                       ou créez un nouveau groupe.";
        let by = vec![
            (id(3), "Portable".to_string()),
            (id(2), "a\u{202e}b".to_string()),
        ];
        let removed_error =
            NodeError::Io(io::Error::other(hyphen_core::node::RemovedElsewhereBy {
                authors: by.clone(),
                waits_for: by.clone(),
            }));
        assert_eq!(describe_error(&removed_error), removed);
        let paused = "Partage suspendu : « Portable, ab » a demandé le retrait de cette \
                      machine, et ce retrait attend votre approbation. Le partage restera \
                      suspendu tant qu'il est en attente.";
        let paused_error = |named| {
            NodeError::Io(io::Error::other(PeerPaused {
                peer: id(5),
                named,
                authors: by.clone(),
                waits_for: by.clone(),
            }))
        };
        assert_eq!(describe_error(&paused_error(true)), paused);
        assert_eq!(
            describe_error(&paused_error(false)),
            "Partage suspendu : un retrait demandé par « Portable, ab », qui attend votre \
             approbation, concerne aussi cette machine. Le partage restera suspendu tant qu'il \
             est en attente."
        );
        let storage = "Hyphen ne peut pas enregistrer l'état du groupe sur ce disque (disque \
                       plein ou accès refusé). Par sécurité, plus rien n'est partagé tant que \
                       l'enregistrement échoue ; Hyphen réessaie automatiquement.";
        assert_eq!(body(NodeEvent::StorageFailed), some(storage));
        // A local change kept unsaved (a removal, the direct pairing option).
        assert_eq!(
            describe_error(&NodeError::Io(io::Error::other(
                GroupStopped::StorageFailed
            ))),
            storage
        );
        // A local change that was not made.
        assert_eq!(
            describe_error(&NodeError::Io(io::Error::other(
                hyphen_core::node::GroupNotSaved
            ))),
            "Hyphen n'a pas pu enregistrer ce changement (disque plein ou accès refusé) : rien \
             n'a changé. Réessayez."
        );
        let not_applied = "« Exiger un appairage direct » n'a pas pu être activé. Le journal du \
                           groupe est plein : plus aucun ajout ni retrait n'est possible. Créez \
                           un nouveau groupe sur une machine et ajoutez-y les autres.";
        assert_eq!(
            body(NodeEvent::StrictNotApplied {
                cause: MembershipError::LogFull
            }),
            some(not_applied)
        );
        assert_eq!(
            describe_error(&NodeError::Io(io::Error::other(
                hyphen_core::node::StrictNotApplied {
                    cause: MembershipError::LogFull
                }
            ))),
            not_applied
        );
        assert_eq!(
            body(NodeEvent::GroupFileCorrupt),
            some(
                "Le fichier du groupe de cette machine est endommagé : Hyphen l'a mis de côté et \
                 ne l'utilise plus. Pour retrouver le groupe, ajoutez à nouveau cette machine \
                 depuis une autre machine du groupe (Ajouter une machine), ou créez un nouveau \
                 groupe."
            )
        );
        assert_eq!(
            describe_error(&NodeError::Membership(MembershipError::LogFull)),
            "Le journal du groupe est plein : plus aucun ajout ni retrait n'est possible. Créez \
             un nouveau groupe sur une machine et ajoutez-y les autres."
        );
        assert_eq!(
            describe_error(&NodeError::Io(io::Error::other(GroupStopped::Overfull))),
            overfull
        );
    }

    fn names_of(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    /// Task 10b: « removed elsewhere » says whom to approve. The plan's text when
    /// the authors are the machines to approve, the other one when they differ.
    #[test]
    fn removed_elsewhere_asks_for_the_approval_that_helps() {
        assert_eq!(
            removed_elsewhere_text(&names_of(&["A", "B"]), &names_of(&["A", "B"])),
            "Pour les autres machines du groupe, cette machine a été retirée par « A, B » ; ce \
             retrait attend votre approbation ici. En attendant, cette machine partage encore avec \
             celles qui la reconnaissent, mais ne peut ni ajouter ni retirer de machine. Pour \
             régler la situation : approuvez « A, B » (page Machines, « Approuver ») ; si ce \
             retrait est une erreur, faites ensuite rajouter cette machine depuis une autre, ou \
             créez un nouveau groupe."
        );
        let differ = "Pour les autres machines du groupe, cette machine a été retirée par « A » ; \
                      ce retrait attend ici votre approbation de « C ». En attendant, cette \
                      machine partage encore avec celles qui la reconnaissent, mais ne peut ni \
                      ajouter ni retirer de machine. Pour régler la situation : approuvez « C » \
                      (page Machines, « Approuver ») ; si ce retrait est une erreur, faites \
                      ensuite rajouter cette machine depuis une autre, ou créez un nouveau groupe.";
        assert_eq!(
            removed_elsewhere_text(&names_of(&["A"]), &names_of(&["C"])),
            differ
        );
        // The node's error: the same text, from its two lists (cleaned).
        let error = NodeError::Io(io::Error::other(hyphen_core::node::RemovedElsewhereBy {
            authors: vec![(id(1), "A\u{202e}".to_string())],
            waits_for: vec![(id(3), "C".to_string())],
        }));
        assert_eq!(describe_error(&error), differ);
    }

    /// Task 10b: a paused member's text tells who asked for the removal from whom
    /// to approve, when they differ.
    #[test]
    fn a_paused_member_text_asks_for_the_approval_that_helps() {
        let (a, c) = (names_of(&["A"]), names_of(&["C"]));
        let stays = " Le partage restera suspendu tant qu'il est en attente.";
        assert_eq!(
            paused_peer_text(true, &a, &c),
            format!(
                "Partage suspendu : « A » a demandé le retrait de cette machine, et ce retrait \
                 attend ici votre approbation de « C ».{stays}"
            )
        );
        assert_eq!(
            paused_peer_text(false, &a, &c),
            format!(
                "Partage suspendu : un retrait demandé par « A », qui attend ici votre \
                 approbation de « C », concerne aussi cette machine.{stays}"
            )
        );
        // The same machines shown: the plan's two texts.
        assert_eq!(
            paused_peer_text(true, &c, &c),
            format!(
                "Partage suspendu : « C » a demandé le retrait de cette machine, et ce retrait \
                 attend votre approbation.{stays}"
            )
        );
        assert_eq!(
            paused_peer_text(false, &c, &c),
            format!(
                "Partage suspendu : un retrait demandé par « C », qui attend votre approbation, \
                 concerne aussi cette machine.{stays}"
            )
        );
        // Sets of the names as shown: neither order nor two machines of one name
        // make them differ.
        let (ab, ba) = (names_of(&["A", "B"]), names_of(&["B", "A", "A"]));
        assert_eq!(
            paused_peer_text(true, &ab, &ba),
            paused_peer_text(true, &ab, &ab).replace("« A, B »", "« B, A, A »")
        );
        assert!(!removed_elsewhere_text(&ab, &ba).contains("approbation de"));
        // The node's error, from its two lists.
        let error = NodeError::Io(io::Error::other(PeerPaused {
            peer: id(5),
            named: true,
            authors: vec![(id(1), "A".to_string())],
            waits_for: vec![(id(3), "C\u{202e}".to_string())],
        }));
        assert_eq!(describe_error(&error), paused_peer_text(true, &a, &c));
    }

    /// No text ever quotes an empty list of names: each has a sentence of its own.
    #[test]
    fn no_text_quotes_an_empty_list_of_names() {
        let (none, one): (Vec<String>, _) = (Vec::new(), names_of(&["C"]));
        let end = " En attendant, cette machine partage encore avec celles qui la reconnaissent, \
                   mais ne peut ni ajouter ni retirer de machine. Pour régler la situation : ";
        let last = " (page Machines, « Approuver ») ; si ce retrait est une erreur, faites \
                    ensuite rajouter cette machine depuis une autre, ou créez un nouveau groupe.";
        let head = "Pour les autres machines du groupe, cette machine a été retirée";
        let here = " ; ce retrait attend votre approbation ici.";
        let pending = "approuvez les changements en attente";
        assert_eq!(
            removed_elsewhere_text(&none, &none),
            format!("{head}{here}{end}{pending}{last}")
        );
        assert_eq!(
            removed_elsewhere_text(&one, &none),
            format!("{head} par « C »{here}{end}{pending}{last}")
        );
        assert_eq!(
            removed_elsewhere_text(&none, &one),
            format!(
                "{head} ; ce retrait attend ici votre approbation de « C ».{end}approuvez « C \
                 »{last}"
            )
        );
        let stays = " Le partage restera suspendu tant qu'il est en attente.";
        for authors in [&none, &one] {
            assert_eq!(
                paused_peer_text(true, authors, &none),
                format!(
                    "Partage suspendu : le retrait de cette machine a été demandé, et ce retrait \
                     attend votre approbation.{stays}"
                )
            );
            assert_eq!(
                paused_peer_text(false, authors, &none),
                format!(
                    "Partage suspendu : un retrait qui attend votre approbation concerne aussi \
                     cette machine.{stays}"
                )
            );
        }
        // No author to name, but a machine to approve.
        assert_eq!(
            paused_peer_text(true, &none, &one),
            format!(
                "Partage suspendu : le retrait de cette machine attend ici votre approbation de \
                 « C ».{stays}"
            )
        );
        assert_eq!(
            paused_peer_text(false, &none, &one),
            format!(
                "Partage suspendu : un retrait qui attend ici votre approbation de « C » \
                 concerne aussi cette machine.{stays}"
            )
        );
        let after = "après une modification que vous n'avez pas approuvée. Sans effet ici tant \
                     qu'elle n'est pas approuvée";
        let waiting = |kind| pending_text(kind, false, "S", "X", &none);
        assert_eq!(
            waiting(PendingText::Add),
            format!("« S » a ajouté « X » au groupe {after}.")
        );
        assert_eq!(
            waiting(PendingText::Revoke),
            format!(
                "« S » a demandé le retrait de « X » {after} ; par précaution, le partage avec « \
                 X » est suspendu tant que ce retrait est en attente."
            )
        );
        assert_eq!(
            waiting(PendingText::RevokeOfMe),
            format!("« S » a demandé le retrait de cette machine {after}.")
        );
        // With the signer waited for, the list is not quoted.
        for kind in [
            PendingText::Add,
            PendingText::Revoke,
            PendingText::RevokeOfMe,
        ] {
            let text = pending_text(kind, true, "S", "X", &none);
            assert!(
                !text.contains("« »") && !text.contains("«  »"),
                "{kind:?}: {text}"
            );
        }
        // A name the log does not give, or that cleaning empties: the short id.
        let blank = (id(9), "\u{202e}".to_string());
        assert_eq!(shown_name(&blank), id(9).short());
    }

    #[test]
    fn counted_texts_agree_in_number() {
        assert_eq!(
            pending_summary_text(1),
            "1 autre changement attend votre approbation (page Machines)."
        );
        assert_eq!(
            pending_summary_text(297),
            "297 autres changements attendent votre approbation (page Machines)."
        );
        assert_eq!(pending_more_text(1), "Et 1 autre changement en attente.");
        assert_eq!(pending_more_text(2), "Et 2 autres changements en attente.");
        assert_eq!(
            joined_summary_text(1),
            "1 autre machine a rejoint le groupe (page Machines)."
        );
        assert_eq!(
            joined_summary_text(987),
            "987 autres machines ont rejoint le groupe (page Machines)."
        );
        assert_eq!(
            removed_summary_text(1),
            "1 autre machine a été retirée du groupe (page Machines)."
        );
        assert_eq!(
            removed_summary_text(988),
            "988 autres machines ont été retirées du groupe (page Machines)."
        );
    }

    /// Task 10b: the confirmation of an approval, exact: the name and the short
    /// id, which tells apart machines whose names look alike.
    #[test]
    fn the_approval_confirmation_is_exact() {
        assert_eq!(
            approve_confirm_text("Portable", "1a2b3c4d"),
            "Approuver « Portable (1a2b3c4d) » ? Les changements que cette machine a signés dans \
             le groupe, retraits compris, s'appliqueront ici. Cette approbation ne peut pas être \
             annulée tant que vous restez dans ce groupe."
        );
    }

    /// Task 13: the confirmations and banners of « Nouvelle identité », exact.
    #[test]
    fn rotation_texts_are_exact() {
        assert_eq!(
            rotation_reachable_text(2, "Portable"),
            "Créer une nouvelle identité ? Hyphen retirera d'abord l'ancienne identité de cette \
             machine auprès de 2 machine(s) connectée(s) du groupe : si l'une d'elles le confirme \
             (Hyphen attend jusqu'à 10 secondes), chaque machine du groupe qui reçoit ce retrait \
             n'acceptera plus l'ancienne clé comme membre ; sinon, Hyphen vous dira de vérifier \
             depuis une autre machine du groupe que « Portable » n'y figure plus. Une copie de \
             l'ancienne clé pourrait toutefois encore retirer des machines : si elle a été volée, \
             créez un nouveau groupe. Cette machine quittera le groupe ; il faudra l'y rajouter \
             (Ajouter une machine). Hyphen redémarrera."
        );
        assert!(!rotation_reachable_text(1, "x").contains("plus jamais"));
        assert_eq!(
            retirement_not_saved(),
            "Hyphen n'a pas pu enregistrer le retrait de l'ancienne clé (disque plein ou accès \
             refusé) : rien n'a changé. Réessayez."
        );
        let not_saved = NodeError::Io(io::Error::other(hyphen_core::node::RetirementNotSaved));
        assert_eq!(describe_error(&not_saved), retirement_not_saved());
        let maybe = NodeError::Io(io::Error::other(hyphen_core::node::RetirementMaybeSaved));
        assert_eq!(describe_error(&maybe), retirement_maybe_saved());

        assert_eq!(
            rotation_not_a_member(),
            "Cette machine n'est plus membre du groupe : il n'y a rien à retirer. Créer une \
             nouvelle identité ? Il faudra ensuite rajouter cette machine depuis une autre machine \
             du groupe (Ajouter une machine). Hyphen redémarrera."
        );
        assert_eq!(
            rotation_unreachable_text("Portable"),
            "Aucune autre machine du groupe n'est connectée : l'ancienne identité ne peut pas être \
             retirée maintenant et restera acceptée par les autres machines. Après l'opération, \
             retirez « Portable » depuis une autre machine (page Machines, « Révoquer »). Créer \
             quand même une nouvelle identité ?"
        );
        let tail =
            " : l'ancienne identité ne peut pas être retirée par cette machine. Créer quand \
                    même une nouvelle identité ?";
        // The plan's text when nobody can be named.
        assert_eq!(
            rotation_removed_elsewhere_text(&[], &[]),
            format!(
                "Une autre machine a retiré celle-ci du groupe (retrait en attente de votre \
                 approbation ici){tail}"
            )
        );
        assert_eq!(
            rotation_removed_elsewhere_text(&names_of(&["A", "B"]), &names_of(&["A", "B"])),
            format!(
                "Cette machine a été retirée du groupe par « A, B » (retrait en attente de votre \
                 approbation ici){tail}"
            )
        );
        let differ = format!(
            "Cette machine a été retirée du groupe par « A » (retrait qui attend ici votre \
             approbation de « C »){tail}"
        );
        assert_eq!(
            rotation_removed_elsewhere_text(&names_of(&["A"]), &names_of(&["C"])),
            differ
        );
        assert_eq!(
            rotation_removed_elsewhere_text(&[], &names_of(&["C"])),
            format!(
                "Une autre machine a retiré celle-ci du groupe (retrait qui attend ici votre \
                 approbation de « C »){tail}"
            )
        );
        // From the node's lists (names cleaned).
        let removed = hyphen_core::node::RemovedElsewhereBy {
            authors: vec![(id(1), "A\u{202e}".to_string())],
            waits_for: vec![(id(3), "C".to_string())],
        };
        assert_eq!(rotation_removed_elsewhere_notice(&removed), differ);
        assert_eq!(
            rotation_not_in_group(),
            "Créer une nouvelle identité ? Les machines qui connaissaient l'ancienne ne la \
             reconnaîtront plus. Hyphen redémarrera."
        );
        assert_eq!(
            rotation_retired_text("Bureau"),
            "Ancienne identité retirée (confirmé par « Bureau »). Nouvelle identité créée : \
             Hyphen redémarre."
        );
        assert_eq!(
            rotation_not_retired_text("Portable"),
            "Nouvelle identité créée, mais le retrait de l'ancienne n'a pas été confirmé : \
             vérifiez depuis une autre machine du groupe que « Portable » n'y figure plus, sinon \
             retirez-la. Hyphen redémarre."
        );
        assert_eq!(
            identity_created(),
            "Nouvelle identité créée : Hyphen redémarre."
        );
    }

    /// Task 13 review: what « Nouvelle identité » says when this machine cannot
    /// retire anything (M3), while it waits (I1) and after a late failure (M4).
    #[test]
    fn rotation_state_texts_are_exact() {
        assert_eq!(
            rotation_self_retired_text("Portable"),
            "L'ancienne identité de cette machine a déjà signé son retrait du groupe \
             (opération interrompue). Créer la nouvelle identité ? Si ce retrait n'a pas été \
             confirmé, vérifiez depuis une autre machine du groupe que « Portable » n'y figure \
             plus, sinon retirez-la (page Machines, « Révoquer »). Il faudra rajouter cette \
             machine (Ajouter une machine). Hyphen redémarrera."
        );
        for (text, never) in [
            (rotation_not_a_member(), "restera acceptée"),
            (rotation_saturated(), "restera acceptée"),
            (rotation_not_a_member(), "Révoquer"),
            (rotation_saturated(), "Révoquer"),
            (rotation_log_full(), "Révoquer"),
        ] {
            assert!(!text.contains(never), "{text}");
        }
        assert_eq!(
            rotation_in_progress(),
            "La création d'une nouvelle identité est en cours : réessayez dans quelques \
             secondes."
        );
        let in_progress = NodeError::Io(io::Error::other(hyphen_core::node::RotationInProgress));
        assert_eq!(describe_error(&in_progress), rotation_in_progress());
        let late = NodeError::Io(io::Error::other(hyphen_core::node::RetiredNotReset {
            acked_by: (id(4), "Bureau\u{202e}".to_string()),
        }));
        assert_eq!(
            describe_error(&late),
            "Ancienne identité retirée (confirmé par « Bureau »), mais la nouvelle identité n'a \
             pas pu être créée : réessayez (page Machines, « Nouvelle identité »)."
        );
        let unnamed = NodeError::Io(io::Error::other(hyphen_core::node::RetiredNotReset {
            acked_by: (id(4), String::new()),
        }));
        assert!(describe_error(&unnamed).contains(&format!("« {} »", id(4).short())));
        let aborted = NodeError::Io(io::Error::other(hyphen_core::node::RotationAborted));
        assert_eq!(describe_error(&aborted), rotation_aborted());
    }

    #[test]
    fn received_toasts_are_rate_limited() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut l = ReceivedLimiter::new();
        assert!(l.allow(id(1), t0));
        assert!(!l.allow(id(1), t0 + s(9)));
        assert!(l.allow(id(2), t0 + s(1)));
        assert!(l.allow(id(1), t0 + RECEIVED_MIN_GAP));
        let mut l = ReceivedLimiter::new();
        let allowed = (0..1000u64)
            .filter(|i| l.allow(id(1), t0 + Duration::from_millis(i * 9)))
            .count();
        assert_eq!(allowed, 1);
    }

    #[test]
    fn toast_budget_bounds_a_flood() {
        let t0 = Instant::now();
        let mut b = ToastBudget::new();
        let shown = (0..1000u64)
            .filter(|i| b.allow(t0 + Duration::from_millis(*i)))
            .count();
        assert_eq!(shown, TOAST_BURST);
        assert!(b.allow(t0 + TOAST_WINDOW + Duration::from_millis(1)));
    }

    #[test]
    fn typed_node_errors_and_fixed_fallbacks() {
        use hyphen_core::node::{ConfigUnreadable, IdentityReset, NodeStopped};
        let io_of = |e: io::Error| NodeError::Io(e);
        assert_eq!(
            describe_error(&io_of(io::Error::new(
                io::ErrorKind::InvalidData,
                ConfigUnreadable
            ))),
            config_unreadable()
        );
        assert_eq!(
            describe_error(&io_of(io::Error::new(
                io::ErrorKind::InvalidData,
                hyphen_core::node::ConfigStillUnreadable
            ))),
            config_still_paused()
        );
        // The same English text without the marker is not recognized.
        let lookalike = io_of(io::Error::new(
            io::ErrorKind::InvalidData,
            "config.toml was invalid when loaded; not overwritten",
        ));
        assert_eq!(describe_error(&lookalike), unexpected());
        assert_eq!(
            describe_error(&io_of(io::Error::other(NodeStopped))),
            "Hyphen est en cours d'arrêt."
        );
        assert!(describe_error(&io_of(io::Error::other(IdentityReset)))
            .starts_with("Nouvelle identité créée"));
        assert!(
            describe_error(&io_of(io::Error::other(hyphen_core::node::JoinCancelled)))
                .starts_with("Appairage annulé")
        );
        assert_eq!(
            describe_error(&io_of(io::Error::other(hyphen_core::node::JoinInProgress))),
            "Une demande pour rejoindre un groupe est en cours : attendez sa fin."
        );
        // Raw texts never reach the window.
        let secret = "détail-interne";
        for e in [
            io_of(io::Error::other(secret)),
            NodeError::Transport(TransportError::Connect(secret.into())),
            NodeError::Transport(TransportError::Bind(io::Error::other(secret))),
        ] {
            assert!(!describe_error(&e).contains(secret), "{e:?}");
        }
        assert!(rename_pending().contains("Hyphen"));
    }
}
