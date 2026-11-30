//! English user-facing text. Nothing here ever receives clipboard content.

use std::collections::BTreeSet;

use hyphen_core::identity::{is_unreadable_identity, DeviceId};
use hyphen_core::membership::{PendingChange, PendingKind};
use hyphen_core::node::{
    GroupStopped, MemberStatus, NamedDevice, NodeError, NodeEvent, Rotation, RotationBlock,
    RotationInfo,
};
use hyphen_core::pairing::PairError;
use hyphen_core::sync::SkipReason;
use hyphen_core::transfer::FetchFailure;
use hyphen_core::transport::TransportError;

use hyphen_core::membership::MembershipError;

pub const HELP: &str = "\
Commands:
  add                          open a pairing code (valid for 2 minutes) for another machine
  nearby                       list the machines found on the local network
  join <n or ip:port> <code>   join a machine's group (n = number given by `nearby`)
  peers                        list the machines of the group and their state
  connect <ip:port>            add an address to contact
  revoke <id prefix>           revoke a machine from the group
  leave                        leave the group
  reset-identity               new identity for this machine (after being revoked)
  pause / resume               pause / resume syncing
  help                         show this help
  quit                         quit (Ctrl+C works too)";

const REVOKED: &str = "This machine was revoked from this group and cannot come back with its \
     current identity. To add it again, type `reset-identity` (new identity), restart hyphen, \
     then pair it again.";

const GROUP_FULL: &str = "The group is full (10 machines at most).";

const LOG_FULL: &str = "The group log is full: no machine can be added or removed any more. \
     Create a new group on one machine and add the others to it.";

/// `RemovedElsewhere` without the names (the node always gives them:
/// [`removed_elsewhere_text`]).
const REMOVED_ELSEWHERE: &str = "For the other machines of the group, this machine has been \
     removed; that removal is waiting for your approval here. Until then, this machine can \
     neither add nor remove machines.";

// The group texts of the application, same sentences.
//
// Those that say to approve a machine or to switch sharing on ("Approve",
// Machines page) point at the application: this diagnostic CLI has no command for
// either, and asks no confirmation like the window's. The only approvals it
// records are those of its own pairings (`add`, `join`), without asking.

pub const GROUP_SATURATED: &str = "The group log is full (far too many additions and removals, \
     perhaps caused by a malicious machine). For safety, Hyphen shares nothing with this group \
     any more. Leave the group on every machine, then create a new one and add your machines to \
     it.";
pub const GROUP_OVERFULL: &str = "The group has more than 16 machines (simultaneous additions, \
     or a malicious machine). For safety, Hyphen shares nothing with this group any more. Remove \
     machines (Machines page) or create a new group.";
pub const STORAGE_FAILED: &str = "Hyphen cannot save the state of the group on this disk (disk \
     full or access denied). For safety, nothing is shared while saving fails; Hyphen retries \
     automatically.";
pub const GROUP_FILE_CORRUPT: &str = "The group file of this machine is damaged: Hyphen has set \
     it aside and no longer uses it. To get the group back, add this machine again from another \
     machine of the group (Add a machine), or create a new group.";

pub const GROUP_NOT_SAVED: &str = "Hyphen could not save this change (disk full or access \
     denied): nothing changed. Try again.";

pub fn strict_not_applied_text(cause: &str) -> String {
    format!("\"Require direct pairing\" could not be turned on. {cause}")
}

/// `introducer`: who added this machine; `None` when no machine can be named.
pub fn admission_lost_text(introducer: Option<&str>) -> String {
    let why = match introducer {
        Some(introducer) => format!(
            ": \"{introducer}\", the machine that had added it, was removed from the group \
             without that addition being taken into account (an addition made during a network \
             cut, or a stolen key)"
        ),
        None => String::new(),
    };
    format!(
        "This machine is no longer part of the group{why}. Hyphen shares nothing with this group \
         any more. To come back: leave the group on this machine, then have it added again from \
         another machine of the group (Add a machine)."
    )
}

/// `authors`: who signed the pending removals; `waiting`: the machines whose
/// approval applies them. An empty list is never quoted.
pub fn removed_elsewhere_text(authors: &[String], waiting: &[String]) -> String {
    let (same, quoted_authors) = (same_names(authors, waiting), authors.join(", "));
    let quoted_waiting = waiting.join(", ");
    let by = match authors.is_empty() {
        true => String::new(),
        false => format!(" by \"{quoted_authors}\""),
    };
    let waits = match waiting.is_empty() || same {
        true => "that removal is waiting for your approval here".to_string(),
        false => {
            format!("that removal is waiting here for your approval of \"{quoted_waiting}\"")
        }
    };
    let approve = match waiting.is_empty() {
        true => "the pending changes".to_string(),
        false => format!("\"{quoted_waiting}\""),
    };
    format!(
        "For the other machines of the group, this machine has been removed{by}; {waits}. Until \
         then, this machine still shares with those that recognize it, but can neither add nor \
         remove machines. To settle this: approve {approve} (Machines page, \"Approve\"); if the \
         removal is a mistake, then have this machine added again from another one, or create a \
         new group."
    )
}

/// `authors`: who signed the pending removals; `waiting`: the machines they wait
/// for. An empty list is never quoted.
pub fn paused_peer_text(named: bool, authors: &[String], waiting: &[String]) -> String {
    const STAYS: &str = "Sharing stays paused while it is pending.";
    if waiting.is_empty() {
        let cause = match named {
            true => {
                "the removal of this machine was requested, and that removal is waiting for your \
                 approval."
            }
            false => "a removal waiting for your approval also concerns this machine.",
        };
        return format!("Sharing paused: {cause} {STAYS}");
    }
    let same = same_names(authors, waiting);
    let (quoted_authors, waiting) = (authors.join(", "), waiting.join(", "));
    let cause = match (named, authors.is_empty(), same) {
        (true, true, _) => format!(
            "the removal of this machine is waiting here for your approval of \"{waiting}\"."
        ),
        (false, true, _) => format!(
            "a removal waiting here for your approval of \"{waiting}\" also concerns this \
             machine."
        ),
        (true, false, true) => format!(
            "\"{waiting}\" requested the removal of this machine, and that removal is waiting \
             for your approval."
        ),
        (false, false, true) => format!(
            "a removal requested by \"{waiting}\", waiting for your approval, also concerns this \
             machine."
        ),
        (true, false, false) => format!(
            "\"{quoted_authors}\" requested the removal of this machine, and that removal is \
             waiting here for your approval of \"{waiting}\"."
        ),
        (false, false, false) => format!(
            "a removal requested by \"{quoted_authors}\", waiting here for your approval of \
             \"{waiting}\", also concerns this machine."
        ),
    };
    format!("Sharing paused: {cause} {STAYS}")
}

/// Whether two lists show the same set of names.
fn same_names(a: &[String], b: &[String]) -> bool {
    let set = |list: &[String]| list.iter().cloned().collect::<BTreeSet<_>>();
    set(a) == set(b)
}

/// The text of a change waiting for approval (`me`: this machine).
pub fn pending_change_text(
    change: &PendingChange,
    me: &DeviceId,
    name: impl Fn(&DeviceId) -> String,
) -> String {
    let signer = name(&change.signer);
    let waiting = change
        .waits_for
        .iter()
        .map(&name)
        .collect::<Vec<_>>()
        .join(", ");
    let signer_waits = change.waits_for.contains(&change.signer);
    if !signer_waits && change.waits_for.is_empty() {
        // The node always names a machine; an empty list is never quoted.
        let (did, pause) = match change.kind {
            PendingKind::Add { subject } => (
                format!("added \"{}\" to the group", name(&subject)),
                String::new(),
            ),
            PendingKind::Revoke { subject } if subject == *me => (
                "requested the removal of this machine".to_string(),
                String::new(),
            ),
            PendingKind::Revoke { subject } => {
                let subject = name(&subject);
                (
                    format!("requested the removal of \"{subject}\""),
                    format!(
                        "; as a precaution, sharing with \"{subject}\" is paused while this \
                         removal is pending"
                    ),
                )
            }
        };
        return format!(
            "\"{signer}\" {did} after a change you have not approved. No effect here until it is \
             approved{pause}."
        );
    }
    match (change.kind.clone(), signer_waits) {
        (PendingKind::Add { subject }, true) => format!(
            "\"{signer}\" (introduced by another machine, not approved) added \"{}\" to the \
             group. No effect here until you turn on sharing with \"{signer}\" (Machines page).",
            name(&subject)
        ),
        (PendingKind::Revoke { subject }, true) if subject == *me => format!(
            "\"{signer}\" (not approved) requested the removal of this machine. No effect until \
             you approve it."
        ),
        (PendingKind::Revoke { subject }, true) => {
            let subject = name(&subject);
            format!(
                "\"{signer}\" (not approved) requested the removal of \"{subject}\". No effect \
                 here until you turn on sharing with \"{signer}\"; as a precaution, sharing with \
                 \"{subject}\" is paused while this removal is pending."
            )
        }
        (PendingKind::Add { subject }, false) => format!(
            "\"{signer}\" added \"{}\" to the group after a change made by \"{waiting}\", which \
             you have not approved. No effect here until you turn on sharing with \
             \"{waiting}\".",
            name(&subject)
        ),
        (PendingKind::Revoke { subject }, false) if subject == *me => format!(
            "\"{signer}\" requested the removal of this machine after a change made by \
             \"{waiting}\", which you have not approved. No effect here until you turn on \
             sharing with \"{waiting}\"."
        ),
        (PendingKind::Revoke { subject }, false) => {
            let subject = name(&subject);
            format!(
                "\"{signer}\" requested the removal of \"{subject}\" after a change made by \
                 \"{waiting}\", which you have not approved. No effect here until you turn on \
                 sharing with \"{waiting}\"; as a precaution, sharing with \"{subject}\" is \
                 paused while this removal is pending."
            )
        }
    }
}

/// A device named by the node (raw log name) as the terminal shows it.
fn shown(named: &NamedDevice) -> String {
    let name = safe_name(named.1.trim());
    if name.is_empty() {
        named.0.short()
    } else {
        name
    }
}

/// Shown at start-up when another node (the application or another `hyphen`) holds
/// the instance lock of the data folder.
pub const ALREADY_RUNNING: &str = "Hyphen is already running for this data folder (the \
     application or another hyphen). Use --data-dir for a second test instance.";

/// Start-up failed: `port` is taken. The instance lock is per user and per data
/// folder, so another Windows user's Hyphen is only met here.
pub fn port_in_use(port: u16) -> String {
    format!(
        "UDP port {port} is already in use on this machine (Hyphen of another Windows user, or \
         another application). Start again with --port <another port>."
    )
}

/// Shown at start-up when `config.toml` exists but cannot be read.
pub const INVALID_CONFIG: &str = "Warning: config.toml is unreadable or malformed. The file \
     will not be modified and sharing starts paused. Fix or delete it, then type `resume`: the \
     file is then read again and its settings applied.";

/// Shown at start while a Hyphen 0.1.x group is set aside and no group exists.
pub const OLD_GROUP_NOTICE: &str = "Hyphen 0.2.0 uses a new group format, incompatible with \
     versions 0.1. Your old group is no longer used on this machine. Update Hyphen on all your \
     machines, then create a new group on one of them and add the others to it (`add`, then \
     `join` on each one).";

/// A Hyphen 0.1.x machine tried to pair while the code was open.
pub const OUTDATED_PAIRING_ATTEMPT: &str = "A machine running an earlier version of Hyphen \
     (0.1) tried to join the group. Update it to 0.2.0, then pair again.";

/// `join` reached a machine that runs Hyphen 0.1.x.
pub const OUTDATED_PEER: &str = "The other machine runs an earlier version of Hyphen (0.1). \
     Update it to 0.2.0, then pair again.";

/// Text shown by `reset-identity` before asking for confirmation, from what the
/// rotation can do now (`name`: this machine's name, as `display_name` gives it).
pub fn reset_warning(info: &RotationInfo, name: &str) -> String {
    const ASK: &str = "Type `yes` to confirm (any other answer cancels):";
    // Follows "This machine" or "this machine".
    const PAIR: &str = "will then have to be added again (`add` on another machine of the \
                        group, `join` on this one).";
    let what = if !info.in_group {
        "Warning: this machine will get a new identity.\nMachines that knew the old one will no \
         longer recognize it."
            .to_string()
    } else {
        match info.blocked {
            Some(RotationBlock::Retired) => format!(
                "Warning: this machine's old identity has already signed its retirement from the \
                 group (interrupted operation); the new identity will now be created.\nIf this \
                 retirement was not confirmed, check from another machine of the group that \
                 \"{name}\" is no longer listed, otherwise revoke it (`revoke`); this \
                 machine {PAIR}"
            ),
            Some(RotationBlock::Revoked | RotationBlock::NotAdmitted) => format!(
                "Warning: this machine is no longer part of the group, so there is nothing to \
                 retire; it will get a new identity.\nThis machine {PAIR}"
            ),
            Some(RotationBlock::Saturated) => "Warning: the group log is full and this group no \
                 longer shares anything; this machine will get a new identity.\n\
                 You will have to create a new group and add your machines to it."
                .to_string(),
            Some(RotationBlock::LogFull) => "Warning: the group log is full: the old identity \
                 cannot be retired and will still be accepted by this group, from which no \
                 machine can be removed any more.\nCreate a new group and add your machines to \
                 it."
            .to_string(),
            None if info.removed_elsewhere => "Warning: another machine has removed this one \
                 from the group (removal waiting for your approval here): this machine cannot \
                 retire the old identity.\nThis machine will get a new identity anyway."
                .to_string(),
            None if info.reachable == 0 => format!(
                "Warning: no other machine of the group is connected: the old identity cannot be \
                 retired now and will still be accepted by the other machines.\nThen revoke \
                 \"{name}\" from another machine of the group (`revoke`); this machine {PAIR}"
            ),
            None => {
                let (machines, confirming) = match info.reachable {
                    1 => ("1 connected machine".to_string(), "it"),
                    n => (format!("{n} connected machines"), "one of them"),
                };
                format!(
                    "Warning: this machine will leave its group and get a new identity.\nThe \
                     retirement of the old identity will first be sent to {machines} of the \
                     group: if {confirming} confirms it (waiting up to 10 seconds), every machine \
                     of the group that receives this retirement will no longer accept the old key \
                     as a member; otherwise, check afterwards from another machine of the group \
                     that \"{name}\" is no longer listed. A copy of the old key could still \
                     remove machines, though: if it was stolen, create a new group. This \
                     machine {PAIR}"
                )
            }
        }
    };
    format!("{what}\n{ASK}")
}

/// Printed while `reset-identity` waits for another machine to confirm.
pub const RETIRING: &str = "Retiring the old identity with the connected machines (up to 10 s)…";

/// A device name as shown: cleaned (`safe_name`), trimmed, at most 64 bytes, and
/// `fallback` (its short id) when nothing is left. As the window does.
pub fn display_name(raw: &str, fallback: &str) -> String {
    let cleaned = safe_name(raw);
    let trimmed = cleaned.trim();
    let mut end = trimmed.len().min(64);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    match trimmed[..end].trim_end() {
        "" => fallback.to_string(),
        name => name.to_string(),
    }
}

/// What `reset-identity` says after a rotation that retired nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterRotation {
    /// Nothing to check (no group, or this machine was no longer a member).
    Plain,
    /// The old key may still be accepted: check from another machine.
    Check,
    /// The group log is full or saturated: a new group is needed.
    NewGroup,
}

/// What `reset-identity` did (the node retires the old identity first when a
/// connected member can confirm it). `after`: what to say when nothing was retired;
/// `machine`: the name of the machine that confirmed, `name`: this machine's name
/// (both shown as given, cleaned).
pub fn rotation_result(
    rotation: &Rotation,
    after: AfterRotation,
    machine: &str,
    name: &str,
) -> String {
    const NEXT: &str = "Restart hyphen, then pair this machine with `add` or `join`.";
    match rotation {
        Rotation::Retired { new_id, .. } => format!(
            "Old identity retired (confirmed by \"{}\"). New identity created ({}). {NEXT}",
            safe_name(machine),
            new_id.short()
        ),
        Rotation::NotRetired { new_id } if after == AfterRotation::NewGroup => format!(
            "New identity created ({}). Since the group log is full, restart hyphen, then create \
             a new group (`add`) and add your machines to it.",
            new_id.short()
        ),
        Rotation::NotRetired { new_id } if after == AfterRotation::Check => format!(
            "New identity created ({}), but the retirement of the old one was not confirmed: \
             check from another machine of the group that \"{}\" is no longer listed, \
             otherwise remove it. {NEXT}",
            new_id.short(),
            safe_name(name)
        ),
        Rotation::NotRetired { new_id } => {
            format!("New identity created ({}). {NEXT}", new_id.short())
        }
    }
}

/// A device name as shown: without control or bidi format characters (the node
/// already strips them; this is a second line of defense for the terminal).
pub fn safe_name(name: &str) -> String {
    hyphen_core::discovery::clean_name_chars(name)
}

/// `123456` -> `123 456`.
pub fn format_code(code: &str) -> String {
    match code.len() {
        6 if code.is_ascii() => format!("{} {}", &code[..3], &code[3..]),
        _ => code.to_string(),
    }
}

/// Events the terminal does not print (`Received`: the clipboard itself shows it).
pub fn is_silent(event: &NodeEvent) -> bool {
    matches!(event, NodeEvent::Received { .. })
}

/// Said when the printer fell behind and `missed` events were dropped.
pub fn missed_events(missed: u64) -> String {
    match missed {
        1 => "(1 event not shown)".to_string(),
        n => format!("({n} events not shown)"),
    }
}

pub fn describe_event(event: &NodeEvent, name: impl Fn(&DeviceId) -> String) -> String {
    match event {
        NodeEvent::PeerConnected(id) => format!("{} is connected.", name(id)),
        NodeEvent::PeerDisconnected(id) => format!("{} is disconnected.", name(id)),
        NodeEvent::MemberJoined {
            name: n,
            sharing_enabled: false,
            ..
        } => format!(
            "{} joined the group (sharing off: direct pairing required).",
            safe_name(n)
        ),
        NodeEvent::MemberJoined { name: n, .. } => {
            format!("{} joined the group.", safe_name(n))
        }
        // Not printed (see `is_silent`).
        NodeEvent::Received { .. } => String::new(),
        NodeEvent::MemberRevoked(id) => format!("{} was revoked from the group.", name(id)),
        NodeEvent::SelfRevoked => {
            "This machine was revoked from the group by another member.".to_string()
        }
        NodeEvent::Skipped(SkipReason::TooLarge) => "Content not shared: too large.".to_string(),
        NodeEvent::Skipped(SkipReason::ImageTooLarge) => {
            "Image not shared: over the configured size limit.".to_string()
        }
        NodeEvent::Skipped(SkipReason::FilesTooLarge) => {
            "Files not shared: more than 10,000 items, or over the configured size limit while \
             large files are off."
                .to_string()
        }
        NodeEvent::Skipped(SkipReason::TextOnly) => {
            "Content not shared: text-only mode is on.".to_string()
        }
        NodeEvent::Skipped(SkipReason::OverUserCap) => {
            "Received content not accepted: over the configured size limit, or sent as large \
             files while large files are off."
                .to_string()
        }
        NodeEvent::Skipped(SkipReason::FilesUnsupported) => {
            "Files not shared: unsupported link, name or path, or unreadable file.".to_string()
        }
        NodeEvent::Skipped(SkipReason::SourceUnresponsive) => {
            "Copy not shared yet: a disk or network share is not responding. It will be shared as \
             soon as it responds, unless the clipboard changes before then."
                .to_string()
        }
        NodeEvent::Skipped(SkipReason::RateLimited(id)) => format!(
            "Content from {} ignored: too much sent in a short time.",
            name(id)
        ),
        NodeEvent::Skipped(SkipReason::Malformed(id)) => {
            format!("Content from {} ignored: invalid message.", name(id))
        }
        NodeEvent::IncompatiblePeer(id) => {
            format!("{} runs an incompatible version of Hyphen.", name(id))
        }
        NodeEvent::TransferFailed(failure) => {
            format!("Cannot paste: {}", paste_reason(*failure))
        }
        NodeEvent::ReceptionFailed { image, failure } => reception_failed(*image, *failure),
        NodeEvent::OutdatedPairingAttempt => OUTDATED_PAIRING_ATTEMPT.to_string(),
        // Without `me`, never worded as a removal of this machine: see
        // `describe_event_for` (a pending change is never a self-revocation, so
        // its signer is never its subject).
        NodeEvent::PendingChange(change) => pending_change_text(change, &change.signer, name),
        NodeEvent::GroupSaturated => GROUP_SATURATED.to_string(),
        NodeEvent::GroupOverfull => GROUP_OVERFULL.to_string(),
        NodeEvent::StorageFailed => STORAGE_FAILED.to_string(),
        NodeEvent::GroupFileCorrupt => GROUP_FILE_CORRUPT.to_string(),
        NodeEvent::AdmissionLost { introducer } => {
            admission_lost_text(introducer.as_ref().map(&name).as_deref())
        }
        NodeEvent::StrictNotApplied { cause } => {
            strict_not_applied_text(&describe_error(&NodeError::Membership(*cause)))
        }
    }
}

/// [`describe_event`], with a pending removal of `me` (this machine) worded as such.
pub fn describe_event_for(
    event: &NodeEvent,
    me: &DeviceId,
    name: impl Fn(&DeviceId) -> String,
) -> String {
    match event {
        NodeEvent::PendingChange(change) => pending_change_text(change, me, name),
        other => describe_event(other, name),
    }
}

/// Why a paste of received files or of a large image failed (`differe`).
fn paste_reason(failure: FetchFailure) -> &'static str {
    match failure {
        FetchFailure::Busy => "the source machine is busy, try again.",
        other => common_reason(other),
    }
}

fn common_reason(failure: FetchFailure) -> &'static str {
    match failure {
        FetchFailure::SourceGone => {
            "the source machine is no longer available or has copied something else."
        }
        FetchFailure::Changed => "the files changed on the source machine.",
        FetchFailure::Busy => "the source machine is busy.",
        FetchFailure::Timeout => "the transfer timed out.",
        FetchFailure::NoSpace => "not enough disk space.",
        FetchFailure::Corrupt => "the received data is invalid.",
        FetchFailure::Io => "the received files could not be written.",
    }
}

/// Why received files or a received large image were not transferred at reception
/// (`immediat`: nothing was pasted, nothing to retry by pasting).
fn reception_failed(image: bool, failure: FetchFailure) -> String {
    let reason = match (image, failure) {
        (true, FetchFailure::Changed) => "the image changed on the source machine.",
        (true, FetchFailure::Io) => "the received image could not be saved.",
        (_, other) => common_reason(other),
    };
    if image {
        format!("Received image not transferred: {reason}")
    } else {
        format!("Received files not transferred: {reason}")
    }
}

pub fn describe_error(error: &NodeError) -> String {
    match error {
        NodeError::Membership(e) => match e {
            MembershipError::NoGroup => {
                "This machine does not belong to any group (use `add` or `join`).".to_string()
            }
            MembershipError::AlreadyInGroup => {
                "This machine already belongs to a group (use `leave` to leave it).".to_string()
            }
            MembershipError::NotMember => "This machine is not a member of the group.".to_string(),
            MembershipError::SelfRevoke => {
                "A machine cannot revoke itself (use `leave`).".to_string()
            }
            MembershipError::LastPeer => {
                "The last machine of the group cannot be revoked.".to_string()
            }
            MembershipError::GroupFull => GROUP_FULL.to_string(),
            MembershipError::Revoked => REVOKED.to_string(),
            MembershipError::LogFull => LOG_FULL.to_string(),
            MembershipError::RemovedElsewhere => REMOVED_ELSEWHERE.to_string(),
        },
        NodeError::Pair(e) => match e {
            PairError::WrongCode => "Pairing refused: wrong code.".to_string(),
            PairError::Expired => {
                "Pairing refused: the other machine has no valid code open (it may have \
                 expired); on the other machine, type `add` to get a new code."
                    .to_string()
            }
            PairError::Revoked => REVOKED.to_string(),
            PairError::GroupFull => GROUP_FULL.to_string(),
            PairError::TooManyAttempts => {
                "Pairing refused: too many attempts; on the other machine, type `add` to get a \
                 new code."
                    .to_string()
            }
            PairError::Protocol => "Pairing failed: unexpected response.".to_string(),
            PairError::Io => "Pairing failed: the connection could not be made or was interrupted.".to_string(),
            PairError::Internal => {
                "Pairing failed: internal error on the host machine (the code was correct). Check \
                 its logs, then, on the other machine, type `add` to get a new code."
                    .to_string()
            }
            PairError::OutdatedPeer => OUTDATED_PEER.to_string(),
        },
        NodeError::Transport(e) => format!("Network error: {e}"),
        e if e.peer_paused().is_some() => e
            .peer_paused()
            .map(|p| {
                let all = |list: &[NamedDevice]| list.iter().map(shown).collect::<Vec<_>>();
                paused_peer_text(p.named, &all(&p.authors), &all(&p.waits_for))
            })
            .unwrap_or_default(),
        e if e.removed_elsewhere_by().is_some() => e
            .removed_elsewhere_by()
            .map(|r| {
                let all = |list: &[NamedDevice]| list.iter().map(shown).collect::<Vec<_>>();
                removed_elsewhere_text(&all(&r.authors), &all(&r.waits_for))
            })
            .unwrap_or_default(),
        e if e.is_group_not_saved() => GROUP_NOT_SAVED.to_string(),
        // Its text is the message shown.
        NodeError::Io(e) if error.is_rotation_in_progress() => e.to_string(),
        NodeError::Io(e) if error.is_retirement_not_saved() => e.to_string(),
        NodeError::Io(e) if error.is_retirement_maybe_saved() => e.to_string(),
        e if e.is_rotation_aborted() => "The group changed while the new identity was being created: nothing was reset. Try again."
            .to_string(),
        e if e.is_rotation_changed() => {
            "The situation of the group has changed: type `reset-identity` again.".to_string()
        }
        e if e.retired_not_reset().is_some() => e
            .retired_not_reset()
            .map(|r| {
                format!(
                    "Old identity retired (confirmed by \"{}\"), but the new identity could not be created: try `reset-identity` again.",
                    display_name(&r.acked_by.1, &r.acked_by.0.short())
                )
            })
            .unwrap_or_default(),
        e if e.strict_not_applied().is_some() => e
            .strict_not_applied()
            .map(|cause| strict_not_applied_text(&describe_error(&NodeError::Membership(cause))))
            .unwrap_or_default(),
        e if e.group_stopped() == Some(GroupStopped::StorageFailed) => STORAGE_FAILED.to_string(),
        e if e.group_stopped() == Some(GroupStopped::Overfull) => GROUP_OVERFULL.to_string(),
        // Already a complete message.
        NodeError::Io(e) if is_unreadable_identity(e) => e.to_string(),
        e @ NodeError::Io(_) if e.is_rename_pending() => RENAME_PENDING.to_string(),
        e @ NodeError::Io(_) if e.is_config_still_unreadable() => CONFIG_STILL_PAUSED.to_string(),
        // Its text is the complete message.
        NodeError::Io(e) if error.is_join_cancelled() || error.is_join_in_progress() => {
            e.to_string()
        }
        NodeError::Io(e) => format!("Error: {e}"),
    }
}

/// `resume` refused: `config.toml`, read again, is still unreadable.
pub const CONFIG_STILL_PAUSED: &str = "config.toml is still unreadable: sharing stays paused. \
     Fix or delete it, then type `resume`.";

/// `resume` read the repaired (or deleted) `config.toml` again.
pub const CONFIG_RELOADED: &str = "config.toml read again: its settings are applied.";

/// `resume` read a `config.toml` whose port or device name differs from the ones in
/// use: they apply after a restart (pairing waits for it after a rename).
pub const RESTART_FOR_CONFIG: &str = "The name or port in config.toml will be used after hyphen \
     restarts (quit, then start it again).";

/// Same with `--port`: only the name waits for the restart (the node then never
/// asks one for the port, which the same `--port` keeps).
pub const RESTART_FOR_NAME: &str = "The name in config.toml will be used after hyphen restarts \
     (quit, then start it again).";

/// The restart notice of a `resume` that read `config.toml` again.
pub fn restart_for_config(port_overridden: bool) -> &'static str {
    if port_overridden {
        RESTART_FOR_NAME
    } else {
        RESTART_FOR_CONFIG
    }
}

/// `add` / `join` refused: a new device name waits for a restart.
pub const RENAME_PENDING: &str = "Restart Hyphen to apply the new name before pairing.";

/// Answer to `connect <addr>`: the address is always saved, but nothing is dialed
/// before this machine belongs to a group.
pub fn connect_message(addr: std::net::SocketAddr, in_group: bool) -> String {
    if in_group {
        format!("Address {addr} added, connecting.")
    } else {
        format!(
            "Address {addr} saved. No group yet: use `join` or `add` (the connection will be made \
             afterwards)."
        )
    }
}

/// `nearby` found nothing; `mdns` tells whether discovery is running at all.
pub fn nearby_empty_message(mdns: bool) -> &'static str {
    if mdns {
        "No machine found on the local network."
    } else {
        "Automatic discovery is turned off (--no-mdns option): `nearby` finds nothing. Use \
         `join <ip:port> <code>` or `connect <ip:port>`."
    }
}

/// Reading the commands from the console failed: the program stops.
pub fn stdin_error(error: &std::io::Error) -> String {
    format!("Could not read commands ({error}): stopping hyphen.")
}

/// Extra advice after a failed `join`: no answer at all usually means the other
/// PC's firewall drops the traffic.
pub fn join_hint(error: &NodeError) -> Option<&'static str> {
    matches!(error, NodeError::Transport(TransportError::TimedOut)).then_some(
        "No answer from the other machine. On both PCs, check that the \"Hyphen\" firewall rule \
         exists (see the README) and that the network uses the Private profile (Settings > \
         Network & internet > Wi-Fi or Ethernet > Network profile type: Private).",
    )
}

/// One line per member, ourselves first as listed by the node.
pub fn format_peers(members: &[MemberStatus]) -> String {
    if members.iter().all(|m| m.is_self) {
        return "No other machine in the group.".to_string();
    }
    let mut out = String::from("Machines in the group:");
    for m in members {
        let state = if m.is_self {
            "this machine"
        } else if m.connected {
            "connected"
        } else {
            "not connected"
        };
        out.push_str(&format!(
            "\n  {}  {}  ({state})",
            m.info.id.short(),
            safe_name(&m.info.name)
        ));
        if m.info.introducer_revoked {
            out.push_str(" — introduced by a revoked machine");
        }
        if m.unapproved {
            out.push_str(" — sharing off: machine not approved (direct pairing required)");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyphen_core::membership::MemberInfo;

    /// Task 13 review (M6): the warning promises a retirement only when one will be
    /// made, names never come out empty, and every case asks for `yes`.
    #[test]
    fn reset_warnings_say_what_will_happen() {
        let info = |in_group, reachable, removed_elsewhere, blocked| RotationInfo {
            in_group,
            reachable,
            removed_elsewhere,
            blocked,
            group: None,
        };
        let promise = "will no longer accept the old key as a member";
        let forgotten = "will no longer recognize it";
        let retire = reset_warning(&info(true, 2, false, None), "Laptop");
        assert!(
            retire.contains("sent to 2 connected machines of the group: if one of them confirms")
                && retire.contains(promise),
            "{retire}"
        );
        // Never more than the code does: a copy of the key can still remove.
        assert!(!retire.contains("never") && !retire.contains("ever again"));
        let copy = retire
            .find("A copy of the old key could still remove machines, though")
            .expect(&retire);
        // "otherwise" belongs to the confirmation, not to the stolen key.
        let otherwise = retire.find("; otherwise, check").expect(&retire);
        assert!(otherwise < copy, "{retire}");
        assert!(retire[copy..].contains("if it was stolen, create a new group."));
        // Only if a member confirms it (re-review M1).
        assert!(
            retire.contains("if one of them confirms it") && retire.contains("\"Laptop\""),
            "{retire}"
        );
        let single = reset_warning(&info(true, 1, false, None), "Laptop");
        assert!(
            single.contains("sent to 1 connected machine of the group: if it confirms it")
                && single.contains(promise),
            "{single}"
        );
        // A full log: a new group, never "remove it" (re-review M3).
        let full = rotation_result(
            &Rotation::NotRetired {
                new_id: DeviceId([3; 32]),
            },
            AfterRotation::NewGroup,
            "",
            "Laptop",
        );
        assert!(
            full.contains("new group") && !full.contains("remove") && !full.contains("revoke"),
            "{full}"
        );
        let alone = reset_warning(&info(true, 0, false, None), "Laptop");
        assert!(!alone.contains(promise) && !alone.contains(forgotten));
        assert!(alone.contains("will still be accepted") && alone.contains("\"Laptop\""));
        for blocked in [
            RotationBlock::LogFull,
            RotationBlock::Saturated,
            RotationBlock::Retired,
            RotationBlock::Revoked,
            RotationBlock::NotAdmitted,
        ] {
            let text = reset_warning(&info(true, 0, false, Some(blocked)), "Laptop");
            assert!(!text.contains(promise), "{blocked:?}: {text}");
            assert!(!text.contains("  "), "{text}");
            assert!(text.ends_with("Type `yes` to confirm (any other answer cancels):"));
        }
        let elsewhere = reset_warning(&info(true, 1, true, None), "Laptop");
        assert!(!elsewhere.contains(promise));
        let outside = reset_warning(&info(false, 0, false, None), "Laptop");
        assert!(outside.contains(forgotten));
        let id = DeviceId([7; 32]);
        assert_eq!(display_name("\u{202e} ", &id.short()), id.short());
        assert_eq!(display_name(" Desktop ", &id.short()), "Desktop");
        assert!(RETIRING.contains("10 s"));
    }

    /// Task 13: what `reset-identity` says, with the app's sentences.
    #[test]
    fn rotation_results_are_exact() {
        let (old, new) = (DeviceId([1; 32]), DeviceId([2; 32]));
        let next = "Restart hyphen, then pair this machine with `add` or `join`.";
        let retired = Rotation::Retired {
            acked_by: old,
            new_id: new,
        };
        assert_eq!(
            rotation_result(&retired, AfterRotation::Check, "Desktop\u{202e}", "Laptop"),
            format!(
                "Old identity retired (confirmed by \"Desktop\"). New identity created ({}). \
                 {next}",
                new.short()
            )
        );
        let not = Rotation::NotRetired { new_id: new };
        assert_eq!(
            rotation_result(&not, AfterRotation::Check, "", "Laptop"),
            format!(
                "New identity created ({}), but the retirement of the old one was not confirmed: \
                 check from another machine of the group that \"Laptop\" is no longer listed, \
                 otherwise remove it. {next}",
                new.short()
            )
        );
        assert_eq!(
            rotation_result(&not, AfterRotation::Plain, "", "Laptop"),
            format!("New identity created ({}). {next}", new.short())
        );
    }

    #[test]
    fn restart_notice_leaves_out_a_port_given_with_the_option() {
        assert!(restart_for_config(false).contains("The name or port"));
        let notice = restart_for_config(true);
        assert!(notice.starts_with("The name in config.toml") && !notice.contains("port"));
    }

    fn status(byte: u8, name: &str, connected: bool, is_self: bool, revoked: bool) -> MemberStatus {
        MemberStatus {
            info: MemberInfo {
                id: DeviceId([byte; 32]),
                name: name.into(),
                introduced_by: None,
                introducer_revoked: revoked,
            },
            connected,
            is_self,
            paused: false,
            unapproved: false,
        }
    }

    #[test]
    fn an_unapproved_member_is_listed_with_sharing_off() {
        let mut v = status(2, "pc-v", true, false, false);
        v.unapproved = true;
        let text = format_peers(&[status(1, "pc-a", false, true, false), v]);
        assert!(text.contains(
            "pc-v  (connected) — sharing off: machine not approved (direct pairing required)"
        ));
    }

    #[test]
    fn already_running_message_is_exact() {
        assert_eq!(
            ALREADY_RUNNING,
            "Hyphen is already running for this data folder (the application or another \
             hyphen). Use --data-dir for a second test instance."
        );
    }

    #[test]
    fn port_in_use_message_names_the_port_and_the_option() {
        let text = port_in_use(5000);
        assert!(text.contains("5000") && text.contains("--port"), "{text}");
        assert_eq!(
            text,
            "UDP port 5000 is already in use on this machine (Hyphen of another Windows user, or \
             another application). Start again with --port <another port>."
        );
    }

    #[test]
    fn a_cancelled_join_is_shown_as_is() {
        let e = NodeError::Io(std::io::Error::other(hyphen_core::node::JoinCancelled));
        assert!(describe_error(&e).starts_with("join cancelled"));
        let e = NodeError::Io(std::io::Error::other(hyphen_core::node::JoinInProgress));
        assert_eq!(
            describe_error(&e),
            "a join is in progress: wait for it to end"
        );
    }

    #[test]
    fn invalid_config_warning_says_the_file_is_kept() {
        assert!(INVALID_CONFIG.contains("config.toml"));
        assert!(INVALID_CONFIG.contains("will not be modified"));
    }

    #[test]
    fn a_resume_refused_on_a_still_invalid_config_says_so() {
        let e = NodeError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            hyphen_core::node::ConfigStillUnreadable,
        ));
        assert_eq!(describe_error(&e), CONFIG_STILL_PAUSED);
    }

    #[test]
    fn join_timeout_hints_at_firewall_and_private_profile() {
        use hyphen_core::transport::TransportError;
        let hint = join_hint(&NodeError::Transport(TransportError::TimedOut)).unwrap();
        assert!(
            hint.contains("firewall") && hint.contains("Private"),
            "{hint}"
        );
        assert!(join_hint(&NodeError::Pair(PairError::WrongCode)).is_none());
        assert!(join_hint(&NodeError::Transport(TransportError::UnexpectedPeer)).is_none());
    }

    #[test]
    fn pairing_refusals_have_their_own_message() {
        let revoked = describe_error(&NodeError::Membership(MembershipError::Revoked));
        assert!(revoked.contains("reset-identity"), "{revoked}");
        assert_eq!(
            describe_error(&NodeError::Pair(PairError::Revoked)),
            revoked
        );
        let full = describe_error(&NodeError::Membership(MembershipError::GroupFull));
        assert!(full.contains("The group is full"));
        assert_eq!(describe_error(&NodeError::Pair(PairError::GroupFull)), full);
        assert!(describe_error(&NodeError::Pair(PairError::Expired)).contains("`add`"));
        let internal = describe_error(&NodeError::Pair(PairError::Internal));
        assert!(
            internal.contains("internal error on the host machine"),
            "{internal}"
        );
        assert!(describe_error(&NodeError::Pair(PairError::WrongCode)).contains("wrong code"));
        assert!(!internal.contains("wrong code"), "{internal}");
    }

    #[test]
    fn group_texts_are_the_application_sentences() {
        use hyphen_core::membership::{PendingChange, PendingKind};
        let id = |b: u8| DeviceId([b; 32]);
        let name = |d: &DeviceId| match d.0[0] {
            1 => "Me".to_string(),
            3 => "Laptop".to_string(),
            _ => "Desktop".to_string(),
        };
        let pending = |subject: u8, waits: &[u8]| {
            NodeEvent::PendingChange(PendingChange {
                id: [0; 32],
                signer: id(3),
                kind: PendingKind::Revoke {
                    subject: id(subject),
                },
                waits_for: waits.iter().map(|b| id(*b)).collect(),
            })
        };
        assert_eq!(
            describe_event_for(&pending(1, &[3]), &id(1), name),
            "\"Laptop\" (not approved) requested the removal of this machine. No effect until you \
             approve it."
        );
        assert_eq!(
            describe_event_for(&pending(4, &[3]), &id(1), name),
            "\"Laptop\" (not approved) requested the removal of \"Desktop\". No effect here until \
             you turn on sharing with \"Laptop\"; as a precaution, sharing with \"Desktop\" is \
             paused while this removal is pending."
        );
        assert_eq!(
            describe_event(&NodeEvent::GroupSaturated, name),
            "The group log is full (far too many additions and removals, perhaps caused by a \
             malicious machine). For safety, Hyphen shares nothing with this group any more. \
             Leave the group on every machine, then create a new one and add your machines to it."
        );
        let paused = NodeError::Io(std::io::Error::other(hyphen_core::node::PeerPaused {
            peer: id(4),
            named: true,
            authors: vec![(id(3), "Laptop".into())],
            waits_for: vec![(id(3), "Laptop".into())],
        }));
        // Author and machine to approve differ.
        let differ = NodeError::Io(std::io::Error::other(hyphen_core::node::PeerPaused {
            peer: id(4),
            named: false,
            authors: vec![(id(3), "Laptop".into())],
            waits_for: vec![(id(4), "Desktop".into())],
        }));
        assert_eq!(
            describe_error(&differ),
            "Sharing paused: a removal requested by \"Laptop\", waiting here for your approval of \
             \"Desktop\", also concerns this machine. Sharing stays paused while it is pending."
        );
        let (a, c, none) = (vec!["A".to_string()], vec!["C".to_string()], Vec::new());
        assert_eq!(
            paused_peer_text(true, &a, &c),
            "Sharing paused: \"A\" requested the removal of this machine, and that removal is \
             waiting here for your approval of \"C\". Sharing stays paused while it is pending."
        );
        assert_eq!(
            paused_peer_text(true, &none, &c),
            "Sharing paused: the removal of this machine is waiting here for your approval of \
             \"C\". Sharing stays paused while it is pending."
        );
        assert_eq!(
            paused_peer_text(false, &none, &c),
            "Sharing paused: a removal waiting here for your approval of \"C\" also concerns this \
             machine. Sharing stays paused while it is pending."
        );
        // Sets of the names as shown.
        let (ab, ba) = (
            vec!["A".to_string(), "B".to_string()],
            vec!["B".to_string(), "A".to_string(), "A".to_string()],
        );
        assert!(!paused_peer_text(true, &ab, &ba).contains("approval of"));
        assert!(!removed_elsewhere_text(&ab, &ba).contains("approval of"));
        assert_eq!(
            describe_error(&paused),
            "Sharing paused: \"Laptop\" requested the removal of this machine, and that removal is \
             waiting for your approval. Sharing stays paused while it is pending."
        );
        let removed = |authors: u8, waits: u8| {
            describe_error(&NodeError::Io(std::io::Error::other(
                hyphen_core::node::RemovedElsewhereBy {
                    authors: vec![(id(authors), String::new())],
                    waits_for: vec![(id(waits), "Desktop".into())],
                },
            )))
        };
        // A machine without a name: its short id. Authors and waited for differ.
        assert_eq!(
            removed(3, 4),
            format!(
                "For the other machines of the group, this machine has been removed by \"{}\"; \
                 that removal is waiting here for your approval of \"Desktop\". Until then, this \
                 machine still shares with those that recognize it, but can neither add nor remove \
                 machines. To settle this: approve \"Desktop\" (Machines page, \"Approve\"); if \
                 the removal is a mistake, then have this machine added again from another one, or \
                 create a new group.",
                id(3).short()
            )
        );
        assert_eq!(
            removed_elsewhere_text(&["C".to_string()], &["C".to_string()]),
            "For the other machines of the group, this machine has been removed by \"C\"; that \
             removal is waiting for your approval here. Until then, this machine still shares \
             with those that recognize it, but can neither add nor remove machines. To settle \
             this: approve \"C\" (Machines page, \"Approve\"); if the removal is a mistake, then \
             have this machine added again from another one, or create a new group."
        );
        // No list of names is ever quoted empty.
        let none: Vec<String> = Vec::new();
        let waiting = |waits: &[u8], subject: u8| {
            pending_change_text(
                &PendingChange {
                    id: [0; 32],
                    signer: id(3),
                    kind: PendingKind::Revoke {
                        subject: id(subject),
                    },
                    waits_for: waits.iter().map(|b| id(*b)).collect(),
                },
                &id(1),
                name,
            )
        };
        let after = "after a change you have not approved. No effect here until it is approved";
        assert_eq!(
            waiting(&[], 1),
            format!("\"Laptop\" requested the removal of this machine {after}.")
        );
        assert_eq!(
            waiting(&[], 4),
            format!(
                "\"Laptop\" requested the removal of \"Desktop\" {after}; as a precaution, \
                 sharing with \"Desktop\" is paused while this removal is pending."
            )
        );
        let added = PendingChange {
            id: [0; 32],
            signer: id(3),
            kind: PendingKind::Add { subject: id(4) },
            waits_for: Default::default(),
        };
        assert_eq!(
            pending_change_text(&added, &id(1), name),
            format!("\"Laptop\" added \"Desktop\" to the group {after}.")
        );
        for text in [
            removed_elsewhere_text(&none, &none),
            removed_elsewhere_text(&["C".to_string()], &none),
            removed_elsewhere_text(&none, &["C".to_string()]),
            paused_peer_text(true, &["C".to_string()], &none),
            paused_peer_text(false, &none, &none),
        ] {
            assert!(!text.contains("\"\"") && !text.contains("\" \""), "{text}");
        }
        assert_eq!(
            paused_peer_text(true, &["C".to_string()], &none),
            "Sharing paused: the removal of this machine was requested, and that removal is \
             waiting for your approval. Sharing stays paused while it is pending."
        );
        assert_eq!(
            paused_peer_text(false, &none, &none),
            "Sharing paused: a removal waiting for your approval also concerns this machine. \
             Sharing stays paused while it is pending."
        );
        let lost = |introducer| describe_event(&NodeEvent::AdmissionLost { introducer }, name);
        assert_eq!(
            lost(Some(id(3))),
            "This machine is no longer part of the group: \"Laptop\", the machine that had added \
             it, was removed from the group without that addition being taken into account (an \
             addition made during a network cut, or a stolen key). Hyphen shares nothing with \
             this group any more. To come back: leave the group on this machine, then have it \
             added again from another machine of the group (Add a machine)."
        );
        assert_eq!(
            lost(None),
            "This machine is no longer part of the group. Hyphen shares nothing with this group \
             any more. To come back: leave the group on this machine, then have it added again \
             from another machine of the group (Add a machine)."
        );
        assert_eq!(
            describe_event(&NodeEvent::StorageFailed, name),
            STORAGE_FAILED
        );
        assert_eq!(
            describe_error(&NodeError::Io(std::io::Error::other(
                hyphen_core::node::GroupNotSaved
            ))),
            "Hyphen could not save this change (disk full or access denied): nothing changed. Try \
             again."
        );
        assert_eq!(
            describe_event(
                &NodeEvent::StrictNotApplied {
                    cause: hyphen_core::membership::MembershipError::LogFull
                },
                name
            ),
            "\"Require direct pairing\" could not be turned on. The group log is full: no machine \
             can be added or removed any more. Create a new group on one machine and add the \
             others to it."
        );
    }

    #[test]
    fn hyphen_0_1_machines_and_groups_are_named() {
        assert_eq!(
            describe_error(&NodeError::Pair(PairError::OutdatedPeer)),
            "The other machine runs an earlier version of Hyphen (0.1). Update it to 0.2.0, then \
             pair again."
        );
        assert_eq!(
            describe_event(&NodeEvent::OutdatedPairingAttempt, |_| String::new()),
            "A machine running an earlier version of Hyphen (0.1) tried to join the group. Update \
             it to 0.2.0, then pair again."
        );
        assert!(OLD_GROUP_NOTICE.starts_with(
            "Hyphen 0.2.0 uses a new group format, incompatible with versions 0.1. Your old group \
             is no longer used on this machine."
        ));
        assert!(OLD_GROUP_NOTICE.contains("`add`"));
    }

    #[test]
    fn unreadable_identity_is_explained() {
        let e = NodeError::Io(std::io::Error::other(
            hyphen_core::identity::UnreadableIdentity,
        ));
        let text = describe_error(&e);
        assert!(text.starts_with("unreadable identity"), "{text}");
        assert!(text.contains("group.pb"), "{text}");
    }

    #[test]
    fn displayed_names_never_carry_bidi_controls() {
        let text = format_peers(&[
            status(1, "pc-a", false, true, false),
            status(2, "pc\u{202E}b\u{2066}", true, false, false),
        ]);
        assert!(text.contains("pcb  (connected)"), "{text}");
        let id = DeviceId([7; 32]);
        let joined = describe_event(
            &NodeEvent::MemberJoined {
                member: id,
                name: "x\u{200F}y\u{061C}".into(),
                via: id,
                sharing_enabled: true,
            },
            |_| String::new(),
        );
        assert_eq!(joined, "xy joined the group.");
    }

    #[test]
    fn connect_without_group_says_to_join_or_add() {
        let addr = "10.0.0.1:47600".parse().unwrap();
        let alone = connect_message(addr, false);
        assert!(
            alone.contains("No group yet: use `join` or `add`"),
            "{alone}"
        );
        assert!(!alone.contains("connecting"), "{alone}");
        assert!(connect_message(addr, true).contains("connecting"));
    }

    #[test]
    fn nearby_explains_disabled_discovery() {
        assert!(nearby_empty_message(false).contains("Automatic discovery is turned off"));
        assert!(nearby_empty_message(false).contains("--no-mdns"));
        assert_eq!(
            nearby_empty_message(true),
            "No machine found on the local network."
        );
    }

    #[test]
    fn joiner_errors_never_tell_the_joiner_to_run_add_itself() {
        for e in [
            PairError::Expired,
            PairError::TooManyAttempts,
            PairError::Internal,
        ] {
            let text = describe_error(&NodeError::Pair(e));
            assert!(text.contains("on the other machine"), "{text}");
            assert!(!text.contains("ask for a new code with `add`"), "{text}");
        }
    }

    #[test]
    fn stdin_error_names_the_failure() {
        let text = stdin_error(&std::io::Error::other("boom"));
        assert!(text.starts_with("Could not read commands"), "{text}");
        assert!(text.contains("boom"), "{text}");
    }

    #[test]
    fn missed_events_are_counted_with_the_right_plural() {
        assert_eq!(missed_events(0), "(0 events not shown)");
        assert_eq!(missed_events(1), "(1 event not shown)");
        assert_eq!(missed_events(2), "(2 events not shown)");
    }

    #[test]
    fn code_is_grouped_by_three() {
        assert_eq!(format_code("123456"), "123 456");
    }

    #[test]
    fn peers_show_state_and_revoked_introducer() {
        let text = format_peers(&[
            status(1, "pc-a", false, true, false),
            status(2, "pc-b", true, false, false),
            status(3, "pc-c", false, false, true),
        ]);
        assert!(text.contains("pc-a  (this machine)"));
        assert!(text.contains("pc-b  (connected)"));
        assert!(text.contains("pc-c  (not connected) — introduced by a revoked machine"));
        assert_eq!(
            format_peers(&[status(1, "pc-a", false, true, false)]),
            "No other machine in the group."
        );
    }

    #[test]
    fn events_are_short_english_sentences() {
        let id = DeviceId([7; 32]);
        let name = |_: &DeviceId| "pc-b".to_string();
        assert_eq!(
            describe_event(
                &NodeEvent::MemberJoined {
                    member: id,
                    name: "pc-b".into(),
                    via: id,
                    sharing_enabled: true,
                },
                name
            ),
            "pc-b joined the group."
        );
        assert_eq!(
            describe_event(
                &NodeEvent::MemberJoined {
                    member: id,
                    name: "pc-b".into(),
                    via: id,
                    sharing_enabled: false,
                },
                name
            ),
            "pc-b joined the group (sharing off: direct pairing required)."
        );
        assert!(is_silent(&NodeEvent::Received { from: id }));
        let pending = NodeError::Io(std::io::Error::other(hyphen_core::node::RenamePending));
        assert_eq!(
            describe_error(&pending),
            "Restart Hyphen to apply the new name before pairing."
        );
        assert!(!is_silent(&NodeEvent::PeerConnected(id)));
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::TooLarge), name),
            "Content not shared: too large."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::ImageTooLarge), name),
            "Image not shared: over the configured size limit."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::FilesTooLarge), name),
            "Files not shared: more than 10,000 items, or over the configured size limit while \
             large files are off."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::TextOnly), name),
            "Content not shared: text-only mode is on."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::OverUserCap), name),
            "Received content not accepted: over the configured size limit, or sent as large \
             files while large files are off."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::FilesUnsupported), name),
            "Files not shared: unsupported link, name or path, or unreadable file."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::SourceUnresponsive), name),
            "Copy not shared yet: a disk or network share is not responding. It will be shared as \
             soon as it responds, unless the clipboard changes before then."
        );
    }

    #[test]
    fn transfer_failures_have_their_own_message() {
        let name = |_: &DeviceId| "pc-b".to_string();
        for (failure, text) in [
            (
                FetchFailure::SourceGone,
                "Cannot paste: the source machine is no longer available or has copied something else.",
            ),
            (
                FetchFailure::Changed,
                "Cannot paste: the files changed on the source machine.",
            ),
            (
                FetchFailure::Busy,
                "Cannot paste: the source machine is busy, try again.",
            ),
            (
                FetchFailure::Timeout,
                "Cannot paste: the transfer timed out.",
            ),
            (
                FetchFailure::NoSpace,
                "Cannot paste: not enough disk space.",
            ),
            (
                FetchFailure::Corrupt,
                "Cannot paste: the received data is invalid.",
            ),
            (
                FetchFailure::Io,
                "Cannot paste: the received files could not be written.",
            ),
        ] {
            assert_eq!(
                describe_event(&NodeEvent::TransferFailed(failure), name),
                text
            );
        }
    }

    #[test]
    fn reception_failures_use_reception_wording() {
        let name = |_: &DeviceId| "pc-b".to_string();
        let files = |failure| {
            describe_event(
                &NodeEvent::ReceptionFailed {
                    image: false,
                    failure,
                },
                name,
            )
        };
        let image = |failure| {
            describe_event(
                &NodeEvent::ReceptionFailed {
                    image: true,
                    failure,
                },
                name,
            )
        };
        assert_eq!(
            files(FetchFailure::SourceGone),
            "Received files not transferred: the source machine is no longer available or has \
             copied something else."
        );
        assert_eq!(
            files(FetchFailure::Busy),
            "Received files not transferred: the source machine is busy."
        );
        assert_eq!(
            image(FetchFailure::Timeout),
            "Received image not transferred: the transfer timed out."
        );
        assert_eq!(
            image(FetchFailure::Io),
            "Received image not transferred: the received image could not be saved."
        );
        for failure in [
            FetchFailure::SourceGone,
            FetchFailure::Changed,
            FetchFailure::Busy,
            FetchFailure::Timeout,
            FetchFailure::NoSpace,
            FetchFailure::Corrupt,
            FetchFailure::Io,
        ] {
            for text in [files(failure), image(failure)] {
                assert!(!text.to_lowercase().contains("paste"), "{text}");
                assert!(!text.to_lowercase().contains("try again"), "{text}");
            }
        }
    }
}
