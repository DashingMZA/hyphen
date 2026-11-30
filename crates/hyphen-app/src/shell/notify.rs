//! Windows notifications (spec §6.7), sent from Rust only (the window's
//! capability does not include the notification plugin). Bodies hold machine
//! names, never any clipboard content.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use hyphen_core::identity::DeviceId;
use hyphen_core::node::NodeEvent;
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

use crate::app_core::AppCore;
use crate::deskflow;
use crate::messages::{toast_for, ReceivedLimiter, Toast, ToastBudget, OLD_GROUP_NOTICE, TITLE};

/// Bound on the per-run sets and caches below (the group has 10 machines).
const MAX_TRACKED: usize = 256;

/// What decides whether an event becomes a toast: the setting and rate limit of
/// `Received`, once per peer for `IncompatiblePeer`, and a global budget.
#[derive(Debug, Default)]
pub struct Notifier {
    received: ReceivedLimiter,
    incompatible: HashSet<DeviceId>,
    budget: ToastBudget,
}

impl Notifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// The toast to show for `event`, if any. `notify_received`: the
    /// `Config::notify_received` setting.
    pub fn decide(
        &mut self,
        event: &NodeEvent,
        notify_received: bool,
        me: &DeviceId,
        name: impl Fn(&DeviceId) -> String,
        now: Instant,
    ) -> Option<Toast> {
        let held_back = match event {
            NodeEvent::Received { from } => !notify_received || !self.received.allow(*from, now),
            NodeEvent::IncompatiblePeer(id) => {
                self.incompatible.contains(id) || self.incompatible.len() >= MAX_TRACKED
            }
            _ => false,
        };
        if held_back {
            return None;
        }
        let toast = toast_for(event, me, name)?;
        if !is_security(event) && !self.budget.allow(now) {
            tracing::info!(event = kind(event), "notification dropped (too many)");
            return None;
        }
        // Only once actually shown: a dropped one is shown on the next attempt.
        if let NodeEvent::IncompatiblePeer(id) = event {
            self.incompatible.insert(*id);
        }
        Some(toast)
    }
}

/// Membership changes: always shown, never held back by the budget (rare, and
/// the user must see them).
fn is_security(event: &NodeEvent) -> bool {
    matches!(
        event,
        NodeEvent::SelfRevoked
            | NodeEvent::MemberRevoked(_)
            | NodeEvent::MemberJoined { .. }
            | NodeEvent::PendingChange(_)
            | NodeEvent::GroupSaturated
            | NodeEvent::GroupOverfull
            | NodeEvent::StorageFailed
            | NodeEvent::GroupFileCorrupt
            | NodeEvent::AdmissionLost { .. }
            | NodeEvent::StrictNotApplied { .. }
    )
}

/// Events after which an open settings window reads its state again at once: the
/// tray, whose changes also tell it, shows few of them. A state can also end with
/// no event (a save that succeeds again): the window asks again periodically.
pub fn changes_window(event: &NodeEvent) -> bool {
    match event {
        NodeEvent::MemberJoined { .. }
        | NodeEvent::MemberRevoked(_)
        | NodeEvent::SelfRevoked
        | NodeEvent::AdmissionLost { .. }
        | NodeEvent::PendingChange(_)
        | NodeEvent::GroupSaturated
        | NodeEvent::GroupOverfull
        | NodeEvent::StorageFailed
        | NodeEvent::GroupFileCorrupt => true,
        // Connections change the tray; the others change nothing the window shows.
        NodeEvent::PeerConnected(_)
        | NodeEvent::PeerDisconnected(_)
        | NodeEvent::Received { .. }
        | NodeEvent::Skipped(_)
        | NodeEvent::IncompatiblePeer(_)
        | NodeEvent::TransferFailed(_)
        | NodeEvent::ReceptionFailed { .. }
        | NodeEvent::OutdatedPairingAttempt
        | NodeEvent::StrictNotApplied { .. } => false,
    }
}

/// The event's kind for the logs (metadata only).
fn kind(event: &NodeEvent) -> &'static str {
    match event {
        NodeEvent::PeerConnected(_) => "peer_connected",
        NodeEvent::PeerDisconnected(_) => "peer_disconnected",
        NodeEvent::MemberJoined { .. } => "member_joined",
        NodeEvent::Received { .. } => "received",
        NodeEvent::MemberRevoked(_) => "member_revoked",
        NodeEvent::SelfRevoked => "self_revoked",
        NodeEvent::Skipped(_) => "skipped",
        NodeEvent::IncompatiblePeer(_) => "incompatible_peer",
        NodeEvent::TransferFailed(_) => "transfer_failed",
        NodeEvent::ReceptionFailed { .. } => "reception_failed",
        NodeEvent::OutdatedPairingAttempt => "outdated_pairing_attempt",
        NodeEvent::PendingChange(_) => "pending_change",
        NodeEvent::GroupSaturated => "group_saturated",
        NodeEvent::GroupOverfull => "group_overfull",
        NodeEvent::StorageFailed => "storage_failed",
        NodeEvent::GroupFileCorrupt => "group_file_corrupt",
        NodeEvent::AdmissionLost { .. } => "admission_lost",
        NodeEvent::StrictNotApplied { .. } => "strict_not_applied",
    }
}

/// Members' names seen during this run: a revoked member is no longer listed by
/// the node, its toast still names it.
#[derive(Debug, Default)]
pub struct Names(HashMap<DeviceId, String>);

impl Names {
    pub async fn refresh(&mut self, core: &AppCore) {
        for m in core.node().members().await {
            if self.0.len() < MAX_TRACKED || self.0.contains_key(&m.info.id) {
                self.0.insert(m.info.id, m.info.name);
            }
        }
    }

    /// The raw name (cleaned by `toast_for`); empty when unknown.
    pub fn get(&self, id: &DeviceId) -> String {
        self.0.get(id).cloned().unwrap_or_default()
    }
}

/// Events after which the names cache is refreshed (the member list may name
/// someone new, or the toast names a member).
pub fn names_may_change(event: &NodeEvent) -> bool {
    matches!(
        event,
        NodeEvent::MemberJoined { .. }
            | NodeEvent::PeerConnected(_)
            | NodeEvent::MemberRevoked(_)
            | NodeEvent::Received { .. }
    )
}

/// Shows `event`'s toast, if any; a failure is logged.
pub async fn notify(
    app: &AppHandle,
    core: &AppCore,
    notifier: &mut Notifier,
    names: &Names,
    event: &NodeEvent,
) {
    let notify_received = match event {
        NodeEvent::Received { .. } => core.node().config().await.notify_received,
        _ => false,
    };
    let me = core.node().device_id();
    let Some(toast) = notifier.decide(
        event,
        notify_received,
        &me,
        |id| names.get(id),
        Instant::now(),
    ) else {
        return;
    };
    let shown = app
        .notification()
        .builder()
        .title(TITLE)
        .body(&toast.body)
        .show();
    match shown {
        Ok(()) => tracing::info!(event = kind(event), "notification shown"),
        Err(e) => tracing::warn!(event = kind(event), error = %e, "cannot show the notification"),
    }
}

/// Once at start: says why sharing is paused when `config.toml` was unreadable
/// (the tray shows the paused state and « Reprendre »), and that a 0.1.x group
/// was set aside (once per run, while no new group exists). A failure is logged.
pub async fn startup_notice(app: AppHandle, core: AppCore) {
    if let Some(body) = core.startup_notice().await {
        tracing::warn!("config.toml unreadable: sharing paused at start");
        show_start_notice(&app, body);
    }
    if core.old_group_closed().await {
        tracing::info!("0.1.x group set aside: the user is told to create a new group");
        show_start_notice(&app, OLD_GROUP_NOTICE);
    }
}

fn show_start_notice(app: &AppHandle, body: &str) {
    let shown = app.notification().builder().title(TITLE).body(body).show();
    if let Err(e) = shown {
        tracing::warn!(error = %e, "cannot show the start-up notice");
    }
}

/// Delay before the one-time Deskflow check: the start-up is not slowed down and the
/// tray is up when the toast appears.
pub const DESKFLOW_REMINDER_DELAY: Duration = Duration::from_secs(30);

/// Once per run, [`DESKFLOW_REMINDER_DELAY`] after start: looks (read-only, off the
/// async threads) for Deskflow and relatives with clipboard sharing on and, if
/// found and not yet reminded, shows the toast then records it in the configuration
/// (by the node, never by this task). A failure is logged, never fatal.
pub async fn deskflow_reminder(app: AppHandle, core: AppCore) {
    tokio::time::sleep(DESKFLOW_REMINDER_DELAY).await;
    if core.node().config().await.deskflow_reminder_shown {
        return;
    }
    let found =
        match tauri::async_runtime::spawn_blocking(|| deskflow::detect(&deskflow::detect_env()))
            .await
        {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(error = %e, "deskflow detection failed");
                return;
            }
        };
    let Some(tool) = deskflow::reminder_tool(&found, false) else {
        return;
    };
    let shown = app
        .notification()
        .builder()
        .title(TITLE)
        .body(deskflow::reminder_text(tool))
        .show();
    match shown {
        Ok(()) => {
            tracing::info!(tool = tool.folder(), "deskflow reminder shown");
            if let Err(e) = core.node().mark_deskflow_reminder_shown().await {
                tracing::warn!(error = %e, "deskflow reminder flag not saved");
            }
        }
        // Not recorded: the reminder is tried again at the next start.
        Err(e) => tracing::warn!(error = %e, "cannot show the deskflow reminder"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{TOAST_BURST, TOAST_WINDOW};
    use hyphen_core::membership::{PendingChange, PendingKind};
    use hyphen_core::sync::SkipReason;
    use hyphen_core::transfer::FetchFailure;
    use std::time::Duration;

    fn id(n: u8) -> DeviceId {
        DeviceId([n; 32])
    }

    fn name(_: &DeviceId) -> String {
        "Portable".to_string()
    }

    #[test]
    fn received_follows_the_setting_and_the_limit() {
        let t0 = Instant::now();
        let mut n = Notifier::new();
        let ev = NodeEvent::Received { from: id(2) };
        assert_eq!(n.decide(&ev, false, &id(1), name, t0), None);
        assert_eq!(
            n.decide(&ev, true, &id(1), name, t0).unwrap().body,
            "Contenu reçu de Portable."
        );
        assert_eq!(
            n.decide(&ev, true, &id(1), name, t0 + Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn incompatible_peer_once_per_run() {
        let t0 = Instant::now();
        let mut n = Notifier::new();
        let ev = NodeEvent::IncompatiblePeer(id(2));
        assert!(n.decide(&ev, false, &id(1), name, t0).is_some());
        let later = t0 + Duration::from_secs(3600);
        assert!(n.decide(&ev, false, &id(1), name, later).is_none());
        assert!(n
            .decide(
                &NodeEvent::IncompatiblePeer(id(3)),
                false,
                &id(1),
                name,
                later
            )
            .is_some());
    }

    #[test]
    fn a_flood_of_failures_is_bounded() {
        let t0 = Instant::now();
        let mut n = Notifier::new();
        let shown = (0..1000u64)
            .filter(|i| {
                n.decide(
                    &NodeEvent::TransferFailed(FetchFailure::Timeout),
                    false,
                    &id(1),
                    name,
                    t0 + Duration::from_millis(*i),
                )
                .is_some()
            })
            .count();
        assert_eq!(shown, TOAST_BURST);
        // Tray-only events never use the budget.
        let mut n = Notifier::new();
        for _ in 0..100 {
            assert!(n
                .decide(&NodeEvent::PeerConnected(id(2)), false, &id(1), name, t0)
                .is_none());
            assert!(n
                .decide(
                    &NodeEvent::Skipped(SkipReason::RateLimited(id(2))),
                    false,
                    &id(1),
                    name,
                    t0
                )
                .is_none());
        }
        assert!(n
            .decide(&NodeEvent::SelfRevoked, false, &id(1), name, t0)
            .is_some());
    }

    /// Exhausts the budget with failed pastes at `t0`.
    fn exhausted(t0: Instant) -> Notifier {
        let mut n = Notifier::new();
        for _ in 0..TOAST_BURST {
            assert!(n
                .decide(
                    &NodeEvent::TransferFailed(FetchFailure::Timeout),
                    false,
                    &id(1),
                    name,
                    t0
                )
                .is_some());
        }
        assert!(n
            .decide(
                &NodeEvent::TransferFailed(FetchFailure::Timeout),
                false,
                &id(1),
                name,
                t0
            )
            .is_none());
        n
    }

    #[test]
    fn security_toasts_bypass_the_budget() {
        let t0 = Instant::now();
        let mut n = exhausted(t0);
        let security = [
            NodeEvent::SelfRevoked,
            NodeEvent::MemberRevoked(id(2)),
            NodeEvent::MemberJoined {
                member: id(4),
                name: "Bureau".to_string(),
                via: id(3),
                sharing_enabled: false,
            },
            NodeEvent::MemberJoined {
                member: id(5),
                name: "Salon".to_string(),
                via: id(1),
                sharing_enabled: true,
            },
        ];
        for _ in 0..3 {
            for ev in &security {
                assert!(n.decide(ev, false, &id(1), name, t0).is_some(), "{ev:?}");
            }
        }
        // Others still held back.
        assert!(n
            .decide(
                &NodeEvent::Skipped(SkipReason::TooLarge),
                false,
                &id(1),
                name,
                t0
            )
            .is_none());
    }

    #[test]
    fn a_dropped_incompatible_toast_is_shown_later() {
        let t0 = Instant::now();
        let mut n = exhausted(t0);
        let ev = NodeEvent::IncompatiblePeer(id(2));
        assert!(n.decide(&ev, false, &id(1), name, t0).is_none());
        let later = t0 + TOAST_WINDOW + Duration::from_secs(1);
        assert!(n.decide(&ev, false, &id(1), name, later).is_some());
        assert!(n.decide(&ev, false, &id(1), name, later).is_none());
    }

    /// The window is told at once about every event that changes a state it shows
    /// (the tray alone changes for few of them).
    #[test]
    fn group_events_refresh_the_window() {
        for ev in [
            NodeEvent::MemberJoined {
                member: id(4),
                name: "Bureau".to_string(),
                via: id(1),
                sharing_enabled: true,
            },
            NodeEvent::MemberRevoked(id(2)),
            NodeEvent::SelfRevoked,
            NodeEvent::AdmissionLost { introducer: id(2) },
            NodeEvent::PendingChange(PendingChange {
                id: [7; 32],
                signer: id(3),
                kind: PendingKind::Revoke { subject: id(2) },
                waits_for: [id(3)].into_iter().collect(),
            }),
            NodeEvent::GroupSaturated,
            NodeEvent::GroupOverfull,
            NodeEvent::StorageFailed,
            NodeEvent::GroupFileCorrupt,
        ] {
            assert!(changes_window(&ev), "{ev:?}");
        }
        for ev in [
            NodeEvent::Received { from: id(2) },
            NodeEvent::Skipped(SkipReason::TooLarge),
            NodeEvent::TransferFailed(FetchFailure::Timeout),
            NodeEvent::IncompatiblePeer(id(2)),
        ] {
            assert!(!changes_window(&ev), "{ev:?}");
        }
    }

    #[test]
    fn names_are_refreshed_for_named_events() {
        assert!(names_may_change(&NodeEvent::MemberRevoked(id(2))));
        assert!(names_may_change(&NodeEvent::Received { from: id(2) }));
        assert!(!names_may_change(&NodeEvent::SelfRevoked));
    }
}
