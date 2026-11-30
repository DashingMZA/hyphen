//! Windows notifications (spec §6.7), sent from Rust only (the window's
//! capability does not include the notification plugin). Bodies hold machine
//! names, never any clipboard content.
//!
//! The node's events are read from its start ([`subscribe`], [`next_followed`]):
//! those emitted before the shell follows them (a damaged group file, an option
//! not applied, pending changes) are notified like live ones, each once.
//!
//! Another member can sign hundreds of changes that wait for approval, one event
//! each, so those are bounded apart from the other security notifications: in
//! each [`PENDING_WINDOW`] (from its first change), at most
//! [`PENDING_INDIVIDUAL`] are notified one by one, then at most one summary
//! counts the others, [`PENDING_SETTLE`] after the first one held back. Later
//! ones of that window raise nothing (the window lists them); the next summary
//! counts every change still waiting that no notification told about.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use hyphen_core::identity::DeviceId;
use hyphen_core::membership::EntryId;
use hyphen_core::node::NodeEvent;
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;
use tokio::sync::broadcast::{error::RecvError, Receiver};

use crate::app_core::AppCore;
use crate::deskflow;
use crate::messages::{
    pending_summary_text, toast_for, ReceivedLimiter, Toast, ToastBudget, OLD_GROUP_NOTICE, TITLE,
};

/// Bound on the per-run sets and caches below (the group has 10 machines).
const MAX_TRACKED: usize = 256;

/// Pending changes notified one by one in each [`PENDING_WINDOW`].
pub const PENDING_INDIVIDUAL: usize = 3;
/// The period the bounds on pending-change notifications hold for.
pub const PENDING_WINDOW: Duration = Duration::from_secs(10 * 60);
/// From the first change held back to the summary: a burst is counted whole.
pub const PENDING_SETTLE: Duration = Duration::from_secs(2);

/// The bounds on the notifications of pending changes (module header).
#[derive(Debug, Default)]
struct PendingToasts {
    window_start: Option<Instant>,
    /// Notified one by one in the current window.
    individual: usize,
    /// The current window had its summary.
    summarized: bool,
    summary_due: Option<Instant>,
    /// Changes a notification told about, alone or counted in a summary.
    told: HashSet<EntryId>,
}

impl PendingToasts {
    /// A new window once the current one is over.
    fn roll(&mut self, now: Instant) {
        let over = self
            .window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= PENDING_WINDOW);
        if over {
            self.window_start = Some(now);
            self.individual = 0;
            self.summarized = false;
        }
    }

    /// Whether change `id` is notified on its own; if not, a summary may follow.
    fn alone(&mut self, id: EntryId, now: Instant) -> bool {
        self.roll(now);
        if self.individual < PENDING_INDIVIDUAL {
            self.individual += 1;
            self.told.insert(id);
            return true;
        }
        self.summarize_later(now);
        false
    }

    fn summarize_later(&mut self, now: Instant) {
        self.roll(now);
        if !self.summarized && self.summary_due.is_none() {
            self.summary_due = Some(now + PENDING_SETTLE);
        }
    }

    /// Once due: how many of the `waiting` changes no notification told about
    /// (`None` when there is none, and the window's summary is not used up).
    fn summary(&mut self, now: Instant, waiting: &[EntryId]) -> Option<usize> {
        if !self.summary_due.is_some_and(|due| now >= due) {
            return None;
        }
        self.summary_due = None;
        let still: HashSet<&EntryId> = waiting.iter().collect();
        self.told.retain(|id| still.contains(id));
        let others = waiting.iter().filter(|id| self.told.insert(**id)).count();
        self.summarized |= others > 0;
        (others > 0).then_some(others)
    }
}

/// What decides whether an event becomes a toast: the setting and rate limit of
/// `Received`, once per peer for `IncompatiblePeer`, the bounds on pending
/// changes, and a global budget.
#[derive(Debug, Default)]
pub struct Notifier {
    received: ReceivedLimiter,
    incompatible: HashSet<DeviceId>,
    pending: PendingToasts,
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
            NodeEvent::PendingChange(change) => !self.pending.alone(change.id, now),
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

    /// When [`Notifier::summary`] is to be asked.
    pub fn summary_due(&self) -> Option<Instant> {
        self.pending.summary_due
    }

    /// The summary of pending changes, if due; `waiting`: those waiting now
    /// ([`AppCore::pending_ids`]). Like the other security notifications, it
    /// does not use the budget.
    pub fn summary(&mut self, now: Instant, waiting: &[EntryId]) -> Option<Toast> {
        let others = self.pending.summary(now, waiting)?;
        Some(Toast {
            body: pending_summary_text(others),
        })
    }

    /// Events were lost (a reader too slow): changes may be among them.
    pub fn missed(&mut self, now: Instant) {
        self.pending.summarize_later(now);
    }
}

/// The node's events from its start, for the application's one reader
/// (`events_since_start` gives them to its first caller only).
pub fn subscribe(core: &AppCore) -> Receiver<NodeEvent> {
    core.node().events_since_start()
}

/// What the reader of the events does next.
#[derive(Debug)]
pub enum Followed {
    Event(Result<NodeEvent, RecvError>),
    /// [`Notifier::summary_due`] is reached.
    SummaryDue,
}

/// The next event, or the summary once `due` (before the events queued, which
/// could otherwise keep coming ahead of it).
pub async fn next_followed(events: &mut Receiver<NodeEvent>, due: Option<Instant>) -> Followed {
    let Some(due) = due else {
        return Followed::Event(events.recv().await);
    };
    if due <= Instant::now() {
        return Followed::SummaryDue;
    }
    match tokio::time::timeout_at(due.into(), events.recv()).await {
        Ok(event) => Followed::Event(event),
        Err(_) => Followed::SummaryDue,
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
        | NodeEvent::GroupFileCorrupt
        | NodeEvent::StrictNotApplied { .. } => true,
        // Connections change the tray; the others change nothing the window shows.
        NodeEvent::PeerConnected(_)
        | NodeEvent::PeerDisconnected(_)
        | NodeEvent::Received { .. }
        | NodeEvent::Skipped(_)
        | NodeEvent::IncompatiblePeer(_)
        | NodeEvent::TransferFailed(_)
        | NodeEvent::ReceptionFailed { .. }
        | NodeEvent::OutdatedPairingAttempt => false,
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
    show(app, &toast, kind(event));
}

/// Shows the summary of pending changes, if due and some still wait.
pub async fn notify_summary(app: &AppHandle, core: &AppCore, notifier: &mut Notifier) {
    let waiting = core.pending_ids().await;
    if let Some(toast) = notifier.summary(Instant::now(), &waiting) {
        show(app, &toast, "pending_summary");
    }
}

/// `what`: the toast's kind for the logs. A failure is logged.
fn show(app: &AppHandle, toast: &Toast, what: &'static str) {
    let shown = app
        .notification()
        .builder()
        .title(TITLE)
        .body(&toast.body)
        .show();
    match shown {
        Ok(()) => tracing::info!(event = what, "notification shown"),
        Err(e) => tracing::warn!(event = what, error = %e, "cannot show the notification"),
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
    use crate::settings::SettingsForm;
    use hyphen_core::membership::{MembershipError, PendingChange, PendingKind};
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
            NodeEvent::StrictNotApplied {
                cause: MembershipError::LogFull,
            },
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

    /// The `i`-th change of a flood.
    fn change(i: u16) -> [u8; 32] {
        let mut id = [0; 32];
        id[..2].copy_from_slice(&i.to_le_bytes());
        id
    }

    fn pending(i: u16) -> NodeEvent {
        NodeEvent::PendingChange(PendingChange {
            id: change(i),
            signer: id(3),
            kind: PendingKind::Revoke { subject: id(2) },
            waits_for: [id(3)].into_iter().collect(),
        })
    }

    /// The bodies raised by the changes `range`, arriving at `at`.
    fn burst(n: &mut Notifier, range: std::ops::Range<u16>, at: Instant) -> Vec<String> {
        range
            .filter_map(|i| n.decide(&pending(i), false, &id(1), name, at))
            .map(|t| t.body)
            .collect()
    }

    /// A burst of pending changes: three notifications, then one summary of the
    /// others once it settled; nothing more until the window ends.
    #[test]
    fn a_burst_of_pending_changes_is_summarised() {
        let t0 = Instant::now();
        let mut n = Notifier::new();
        assert_eq!(n.summary_due(), None);
        assert_eq!(burst(&mut n, 0..300, t0).len(), PENDING_INDIVIDUAL);
        assert_eq!(PENDING_INDIVIDUAL, 3);
        let due = t0 + PENDING_SETTLE;
        assert_eq!(n.summary_due(), Some(due));
        let all: Vec<[u8; 32]> = (0..300).map(change).collect();
        // Not before it is due.
        assert_eq!(n.summary(t0, &all), None);
        assert_eq!(
            n.summary(due, &all).unwrap().body,
            "297 autres changements attendent votre approbation (page Machines)."
        );
        assert_eq!(n.summary_due(), None);
        // Later bursts in the same window: silent.
        let later = t0 + PENDING_WINDOW - Duration::from_millis(1);
        assert_eq!(burst(&mut n, 300..600, later), Vec::<String>::new());
        assert_eq!(n.summary_due(), None);
        // The next window: three and one summary again, counting only what no
        // notification told about yet.
        let next = t0 + PENDING_WINDOW;
        assert_eq!(burst(&mut n, 600..604, next).len(), 3);
        let all: Vec<[u8; 32]> = (0..604).map(change).collect();
        assert_eq!(
            n.summary(next + PENDING_SETTLE, &all).unwrap().body,
            // 300 silent ones of the first window, and the fourth of this one.
            "301 autres changements attendent votre approbation (page Machines)."
        );
        // Over any length of time: at most 4 per window.
        let mut n = Notifier::new();
        let mut shown = 0;
        for second in 0..3 * PENDING_WINDOW.as_secs() {
            let at = t0 + Duration::from_secs(second);
            let i = second as u16;
            shown += burst(&mut n, i..i + 1, at).len();
            let all: Vec<[u8; 32]> = (0..=i).map(change).collect();
            shown += usize::from(n.summary(at, &all).is_some());
        }
        assert_eq!(shown, 3 * (PENDING_INDIVIDUAL + 1));
    }

    #[test]
    fn a_summary_counts_only_what_still_waits() {
        let t0 = Instant::now();
        let due = t0 + PENDING_SETTLE;
        // Three or fewer: no summary at all.
        let mut n = Notifier::new();
        assert_eq!(burst(&mut n, 0..3, t0).len(), 3);
        assert_eq!(n.summary_due(), None);
        // One more, still waiting: the singular.
        let mut n = Notifier::new();
        burst(&mut n, 0..4, t0);
        let four: Vec<[u8; 32]> = (0..4).map(change).collect();
        assert_eq!(
            n.summary(due, &four).unwrap().body,
            "1 autre changement attend votre approbation (page Machines)."
        );
        // Resolved before the summary: none, and the window's summary is not used.
        let mut n = Notifier::new();
        burst(&mut n, 0..9, t0);
        assert_eq!(n.summary(due, &four[..3]), None);
        assert_eq!(n.summary_due(), None);
        burst(&mut n, 9..10, due);
        assert!(n.summary(due + PENDING_SETTLE, &[change(9)]).is_some());
        // Events missed by a late reader may be changes: the summary checks.
        let mut n = Notifier::new();
        n.missed(t0);
        assert_eq!(n.summary_due(), Some(due));
        assert_eq!(n.summary(due, &[]), None);
    }

    /// The events of the start go through the same reader as live ones, each
    /// once.
    #[tokio::test(flavor = "multi_thread")]
    async fn start_events_are_followed_like_live_ones_once_each() {
        let dir = tempfile::tempdir().unwrap();
        start_core(dir.path()).await.shutdown().await;
        std::fs::write(dir.path().join("group.pb"), b"damaged").unwrap();
        let core = start_core(dir.path()).await;
        // The node has started (and emitted) before anyone follows.
        assert!(core.node().group_status().await.file_corrupt);
        let mut events = subscribe(&core);
        assert_eq!(followed(&mut events).await, NodeEvent::GroupFileCorrupt);
        // A live one: a save that fails.
        core.open_pairing().await.unwrap();
        core.node().fail_next_saves(1).await;
        let mut form = SettingsForm::from(&core.settings(false).await);
        form.require_direct_pairing = true;
        core.save_settings(form).await;
        assert_eq!(followed(&mut events).await, NodeEvent::StorageFailed);
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        core.shutdown().await;
    }

    /// The next event followed (bounded: a missing one fails the test).
    async fn followed(events: &mut Receiver<NodeEvent>) -> NodeEvent {
        let bound = Duration::from_secs(10);
        match tokio::time::timeout(bound, next_followed(events, None)).await {
            Ok(Followed::Event(Ok(event))) => event,
            other => panic!("no event followed: {other:?}"),
        }
    }

    /// A due summary is not starved by events that keep coming.
    #[tokio::test]
    async fn a_due_summary_comes_before_the_queued_events() {
        let (tx, mut events) = tokio::sync::broadcast::channel(8);
        tx.send(NodeEvent::SelfRevoked).unwrap();
        let past = Some(Instant::now());
        assert!(matches!(
            next_followed(&mut events, past).await,
            Followed::SummaryDue
        ));
        assert!(matches!(
            next_followed(&mut events, None).await,
            Followed::Event(Ok(NodeEvent::SelfRevoked))
        ));
        // And it comes with no event at all.
        let soon = Some(Instant::now() + Duration::from_millis(20));
        assert!(matches!(
            next_followed(&mut events, soon).await,
            Followed::SummaryDue
        ));
    }

    async fn start_core(dir: &std::path::Path) -> AppCore {
        AppCore::start(crate::app_core::AppOptions {
            data_dir: dir.to_path_buf(),
            mdns: false,
            protector: std::sync::Arc::new(hyphen_core::store::PlainProtector),
            clipboard: hyphen_core::clipboard::fake::FakeClipboard::new(),
            bind_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port_override: Some(0),
        })
        .await
        .unwrap()
    }

    #[test]
    fn names_are_refreshed_for_named_events() {
        assert!(names_may_change(&NodeEvent::MemberRevoked(id(2))));
        assert!(names_may_change(&NodeEvent::Received { from: id(2) }));
        assert!(!names_may_change(&NodeEvent::SelfRevoked));
    }
}
