//! Windows notifications (spec §6.7), sent from Rust only (the window's
//! capability does not include the notification plugin). Bodies hold machine
//! names, never any clipboard content.
//!
//! The node's events are read from its start ([`subscribe`], [`next_followed`]):
//! those emitted before the shell follows them (a damaged group file, an option
//! not applied, pending changes) are notified like live ones, each once.
//!
//! Another member can cause three kinds of events by the hundred: changes that
//! wait for approval, joins, and removals (one signed removal drops every
//! machine its subject had added without it knowing). Each kind is bounded apart
//! from the other security notifications and from the two others: in each
//! [`GROUPED_WINDOW`] (from its first event), at most [`GROUPED_INDIVIDUAL`]
//! are notified one by one, then at most one summary counts the others,
//! [`GROUPED_SETTLE`] after the first one held back. Later ones of that window
//! raise nothing (the window lists the state); the next summary counts them: for
//! pending changes, every one still waiting that no notification told about;
//! for joins and removals, those held back since the last summary.
//!
//! The states told once per episode (this machine out of the group, a group that
//! cannot be saved, is full, overfull or damaged, the direct pairing option not
//! applied) are never held back, except « overfull »: another member can end
//! that episode and start the next at will (one removal, one addition), so it is
//! shown at most once per [`GROUPED_WINDOW`]; the window's banner holds as long
//! as the state does. A reader too slow for a burst loses its oldest events:
//! once it has read the rest, those of these states that still hold and that no
//! notification told in the last window are notified from [`GroupStatus`]
//! ([`Notifier::untold_states`]), through the same [`Notifier::decide`].

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use hyphen_core::identity::DeviceId;
use hyphen_core::membership::EntryId;
use hyphen_core::node::{Exclusion, GroupStatus, NodeEvent};
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;
use tokio::sync::broadcast::{error::RecvError, Receiver};

use crate::app_core::AppCore;
use crate::deskflow;
use crate::messages::{
    joined_summary_text, old_group_notice, pending_summary_text, removed_summary_text, toast_for,
    ReceivedLimiter, Toast, ToastBudget, TITLE,
};

/// Bound on the per-run sets and caches below (the group has 10 machines).
const MAX_TRACKED: usize = 256;

/// Events of one kind notified one by one in each [`GROUPED_WINDOW`].
pub const GROUPED_INDIVIDUAL: usize = 3;
/// The period the bound on one kind of events holds for.
pub const GROUPED_WINDOW: Duration = Duration::from_secs(10 * 60);
/// From the first event held back to the summary: a burst is counted whole.
pub const GROUPED_SETTLE: Duration = Duration::from_secs(2);

/// The bound on the notifications of one kind of events (module header).
#[derive(Debug, Default)]
struct Window {
    start: Option<Instant>,
    /// Notified one by one in the current window.
    individual: usize,
    /// The current window had its summary.
    summarized: bool,
    summary_due: Option<Instant>,
}

impl Window {
    /// A new window once the current one is over.
    fn roll(&mut self, now: Instant) {
        let over = self
            .start
            .is_none_or(|start| now.saturating_duration_since(start) >= GROUPED_WINDOW);
        if over {
            self.start = Some(now);
            self.individual = 0;
            self.summarized = false;
        }
    }

    /// Whether an event is notified on its own; if not, a summary may follow.
    fn alone(&mut self, now: Instant) -> bool {
        self.roll(now);
        if self.individual < GROUPED_INDIVIDUAL {
            self.individual += 1;
            return true;
        }
        self.summarize_later(now);
        false
    }

    fn summarize_later(&mut self, now: Instant) {
        self.roll(now);
        if !self.summarized && self.summary_due.is_none() {
            self.summary_due = Some(now + GROUPED_SETTLE);
        }
    }

    /// The count `others` finds if the summary is due: none, or zero, and the
    /// window's summary is not used up.
    fn summary(&mut self, now: Instant, others: impl FnOnce() -> usize) -> Option<usize> {
        if !self.summary_due.is_some_and(|due| now >= due) {
            return None;
        }
        self.summary_due = None;
        let others = others();
        self.summarized |= others > 0;
        (others > 0).then_some(others)
    }
}

/// Pending changes: their summary counts those still waiting that no
/// notification told about, from the node's state.
#[derive(Debug, Default)]
struct PendingToasts {
    window: Window,
    /// Changes a notification told about, alone or counted in a summary.
    told: HashSet<EntryId>,
}

impl PendingToasts {
    fn alone(&mut self, id: EntryId, now: Instant) -> bool {
        let alone = self.window.alone(now);
        if alone {
            self.told.insert(id);
        }
        alone
    }

    fn summary(&mut self, now: Instant, waiting: &[EntryId]) -> Option<usize> {
        let told = &mut self.told;
        self.window.summary(now, || {
            let still: HashSet<&EntryId> = waiting.iter().collect();
            told.retain(|id| still.contains(id));
            waiting.iter().filter(|id| told.insert(**id)).count()
        })
    }
}

/// Joins, or removals: their summary counts those held back.
#[derive(Debug, Default)]
struct MemberToasts {
    window: Window,
    /// Held back since the last summary.
    held: usize,
}

impl MemberToasts {
    fn alone(&mut self, now: Instant) -> bool {
        let alone = self.window.alone(now);
        self.held += usize::from(!alone);
        alone
    }

    fn summary(&mut self, now: Instant) -> Option<usize> {
        let held = &mut self.held;
        self.window.summary(now, || std::mem::take(held))
    }
}

/// What decides whether an event becomes a toast: the setting and rate limit of
/// `Received`, once per peer for `IncompatiblePeer`, the bounds on pending
/// changes, joins and removals, and a global budget.
#[derive(Debug, Default)]
pub struct Notifier {
    received: ReceivedLimiter,
    incompatible: HashSet<DeviceId>,
    pending: PendingToasts,
    joined: MemberToasts,
    removed: MemberToasts,
    /// The once-per-episode states a notification told ([`kind`]) and when
    /// ([`Notifier::untold_states`]).
    told_states: HashMap<&'static str, Instant>,
    /// When « overfull » was last shown. Apart from `told_states`, so that
    /// nothing that forgets a told state lifts its hold.
    overfull_shown: Option<Instant>,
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
            NodeEvent::MemberJoined { .. } => !self.joined.alone(now),
            NodeEvent::MemberRevoked(_) => !self.removed.alone(now),
            // Another member can end and restart these episodes at will.
            NodeEvent::GroupOverfull => self
                .overfull_shown
                .is_some_and(|shown| now.saturating_duration_since(shown) < GROUPED_WINDOW),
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
        if is_once_per_episode(event) {
            self.told_states.insert(kind(event), now);
        }
        if *event == NodeEvent::GroupOverfull {
            self.overfull_shown = Some(now);
        }
        Some(toast)
    }

    /// When [`Notifier::summary`] is to be asked (the earliest of the kinds).
    pub fn summary_due(&self) -> Option<Instant> {
        [
            &self.joined.window,
            &self.removed.window,
            &self.pending.window,
        ]
        .into_iter()
        .filter_map(|window| window.summary_due)
        .min()
    }

    /// The summaries due; `waiting`: the changes waiting now
    /// ([`AppCore::pending_ids`]). Like the other security notifications, they
    /// do not use the budget.
    pub fn summary(&mut self, now: Instant, waiting: &[EntryId]) -> Vec<Toast> {
        [
            self.joined.summary(now).map(joined_summary_text),
            self.removed.summary(now).map(removed_summary_text),
            self.pending.summary(now, waiting).map(pending_summary_text),
        ]
        .into_iter()
        .flatten()
        .map(|body| Toast { body })
        .collect()
    }

    /// Events were lost (a reader too slow): pending changes may be among them.
    pub fn missed(&mut self, now: Instant) {
        self.pending.window.summarize_later(now);
    }

    /// After events were lost, once the rest is read: the once-per-episode states
    /// holding in `status` that no notification told, as the events that report
    /// them (for [`Notifier::decide`]). A told state is forgotten, so that it is
    /// told again if lost again, once seen ended here or [`GROUPED_WINDOW`] after
    /// it was shown (an episode can end and the next start unseen).
    pub fn untold_states(&mut self, status: &GroupStatus, now: Instant) -> Vec<NodeEvent> {
        let held = states_held(status);
        self.told_states.retain(|told, shown| {
            now.saturating_duration_since(*shown) < GROUPED_WINDOW
                && held.iter().any(|event| kind(event) == *told)
        });
        held.into_iter()
            .filter(|event| !self.told_states.contains_key(kind(event)))
            .collect()
    }
}

/// The states that are reported once per episode: outside the grouped bounds
/// (« overfull » has its own hold, in [`Notifier::decide`]).
fn is_once_per_episode(event: &NodeEvent) -> bool {
    matches!(
        event,
        NodeEvent::SelfRevoked
            | NodeEvent::AdmissionLost { .. }
            | NodeEvent::StorageFailed
            | NodeEvent::GroupSaturated
            | NodeEvent::GroupOverfull
            | NodeEvent::GroupFileCorrupt
            | NodeEvent::StrictNotApplied { .. }
    )
}

/// The once-per-episode states that hold in `status`, as their events.
fn states_held(status: &GroupStatus) -> Vec<NodeEvent> {
    let excluded = status.excluded.as_ref().map(|excluded| match excluded {
        Exclusion::Revoked => NodeEvent::SelfRevoked,
        Exclusion::AdmissionLost { introducer } => NodeEvent::AdmissionLost {
            introducer: introducer.as_ref().map(|by| by.0),
        },
    });
    [
        status.storage_failed.then_some(NodeEvent::StorageFailed),
        status.saturated.then_some(NodeEvent::GroupSaturated),
        status.overfull.then_some(NodeEvent::GroupOverfull),
        status.file_corrupt.then_some(NodeEvent::GroupFileCorrupt),
        excluded,
        status
            .strict_not_applied
            .map(|cause| NodeEvent::StrictNotApplied { cause }),
    ]
    .into_iter()
    .flatten()
    .collect()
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

    /// A name read elsewhere, for a machine no longer listed.
    fn learn(&mut self, id: DeviceId, name: &str) {
        if !name.is_empty() && self.0.len() < MAX_TRACKED {
            self.0.insert(id, name.to_string());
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

/// Shows the summaries due.
pub async fn notify_summary(app: &AppHandle, core: &AppCore, notifier: &mut Notifier) {
    let waiting = core.pending_ids().await;
    for toast in notifier.summary(Instant::now(), &waiting) {
        show(app, &toast, "summary");
    }
}

/// After lost events, once the rest is read: notifies the once-per-episode
/// states that hold and that no notification told.
pub async fn notify_untold_states(
    app: &AppHandle,
    core: &AppCore,
    notifier: &mut Notifier,
    names: &mut Names,
) {
    let status = core.node().group_status().await;
    if let Some(Exclusion::AdmissionLost {
        introducer: Some((by, name)),
    }) = &status.excluded
    {
        names.learn(*by, name);
    }
    for event in notifier.untold_states(&status, Instant::now()) {
        notify(app, core, notifier, names, &event).await;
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
        show_start_notice(&app, &body);
    }
    if core.old_group_closed().await {
        tracing::info!("0.1.x group set aside: the user is told to create a new group");
        show_start_notice(&app, &old_group_notice());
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
    use hyphen_core::node::{Exclusion, GroupStatus};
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
        // Three rounds: within the own bound of joins and of removals.
        let security = [
            NodeEvent::SelfRevoked,
            NodeEvent::MemberRevoked(id(2)),
            NodeEvent::MemberJoined {
                member: id(4),
                name: "Bureau".to_string(),
                via: id(3),
                sharing_enabled: false,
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
            NodeEvent::AdmissionLost {
                introducer: Some(id(2)),
            },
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
        assert_eq!(burst(&mut n, 0..300, t0).len(), GROUPED_INDIVIDUAL);
        assert_eq!(GROUPED_INDIVIDUAL, 3);
        let due = t0 + GROUPED_SETTLE;
        assert_eq!(n.summary_due(), Some(due));
        let all: Vec<[u8; 32]> = (0..300).map(change).collect();
        // Not before it is due.
        assert_eq!(summaries(&mut n, t0, &all), Vec::<String>::new());
        assert_eq!(
            summaries(&mut n, due, &all),
            ["297 autres changements attendent votre approbation (page Machines)."]
        );
        assert_eq!(n.summary_due(), None);
        // Later bursts in the same window: silent.
        let later = t0 + GROUPED_WINDOW - Duration::from_millis(1);
        assert_eq!(burst(&mut n, 300..600, later), Vec::<String>::new());
        assert_eq!(n.summary_due(), None);
        // The next window: three and one summary again, counting only what no
        // notification told about yet.
        let next = t0 + GROUPED_WINDOW;
        assert_eq!(burst(&mut n, 600..604, next).len(), 3);
        let all: Vec<[u8; 32]> = (0..604).map(change).collect();
        assert_eq!(
            summaries(&mut n, next + GROUPED_SETTLE, &all),
            // 300 silent ones of the first window, and the fourth of this one.
            ["301 autres changements attendent votre approbation (page Machines)."]
        );
        // Over any length of time: at most 4 per window.
        let mut n = Notifier::new();
        let mut shown = 0;
        for second in 0..3 * GROUPED_WINDOW.as_secs() {
            let at = t0 + Duration::from_secs(second);
            let i = second as u16;
            shown += burst(&mut n, i..i + 1, at).len();
            let all: Vec<[u8; 32]> = (0..=i).map(change).collect();
            shown += summaries(&mut n, at, &all).len();
        }
        assert_eq!(shown, 3 * (GROUPED_INDIVIDUAL + 1));
    }

    #[test]
    fn a_summary_counts_only_what_still_waits() {
        let t0 = Instant::now();
        let due = t0 + GROUPED_SETTLE;
        // Three or fewer: no summary at all.
        let mut n = Notifier::new();
        assert_eq!(burst(&mut n, 0..3, t0).len(), 3);
        assert_eq!(n.summary_due(), None);
        // One more, still waiting: the singular.
        let mut n = Notifier::new();
        burst(&mut n, 0..4, t0);
        let four: Vec<[u8; 32]> = (0..4).map(change).collect();
        assert_eq!(
            summaries(&mut n, due, &four),
            ["1 autre changement attend votre approbation (page Machines)."]
        );
        // Resolved before the summary: none, and the window's summary is not used.
        let mut n = Notifier::new();
        burst(&mut n, 0..9, t0);
        assert_eq!(summaries(&mut n, due, &four[..3]), Vec::<String>::new());
        assert_eq!(n.summary_due(), None);
        burst(&mut n, 9..10, due);
        assert_eq!(
            summaries(&mut n, due + GROUPED_SETTLE, &[change(9)]).len(),
            1
        );
        // Events missed by a late reader may be changes: the summary checks.
        let mut n = Notifier::new();
        n.missed(t0);
        assert_eq!(n.summary_due(), Some(due));
        assert_eq!(summaries(&mut n, due, &[]), Vec::<String>::new());
        assert_eq!(n.summary_due(), None);
    }

    fn summaries(n: &mut Notifier, now: Instant, waiting: &[[u8; 32]]) -> Vec<String> {
        n.summary(now, waiting)
            .into_iter()
            .map(|t| t.body)
            .collect()
    }

    fn joined(i: u16) -> NodeEvent {
        NodeEvent::MemberJoined {
            member: DeviceId(change(i)),
            name: "Bureau".to_string(),
            via: id(1),
            sharing_enabled: true,
        }
    }

    fn removed(i: u16) -> NodeEvent {
        NodeEvent::MemberRevoked(DeviceId(change(i)))
    }

    /// How many of `events` raise a notification at `at`.
    fn raised(n: &mut Notifier, events: impl Iterator<Item = NodeEvent>, at: Instant) -> usize {
        events
            .filter(|ev| n.decide(ev, false, &id(1), name, at).is_some())
            .count()
    }

    /// Another member can cause joins and removals by the hundred too: each kind
    /// has the bound of pending changes, on its own, so that a flood of one
    /// silences neither the others nor the once-per-episode states.
    #[test]
    fn floods_of_joins_and_removals_are_summarised_apart() {
        let t0 = Instant::now();
        let mut n = Notifier::new();
        assert_eq!(raised(&mut n, (0..500).map(joined), t0), 3);
        // The other kinds still have their own three.
        assert_eq!(raised(&mut n, (0..1).map(removed), t0), 1);
        assert_eq!(raised(&mut n, (0..1).map(pending), t0), 1);
        assert_eq!(raised(&mut n, (1..4).map(removed), t0), 2);
        let due = t0 + GROUPED_SETTLE;
        assert_eq!(n.summary_due(), Some(due));
        assert_eq!(
            summaries(&mut n, due, &[change(0)]),
            [
                "497 autres machines ont rejoint le groupe (page Machines).",
                "1 autre machine a été retirée du groupe (page Machines).",
            ]
        );
        assert_eq!(n.summary_due(), None);
        // Silent for the rest of the window; the next one counts them.
        let later = t0 + GROUPED_WINDOW / 2;
        assert_eq!(raised(&mut n, (500..600).map(joined), later), 0);
        assert_eq!(n.summary_due(), None);
        let next = t0 + GROUPED_WINDOW;
        assert_eq!(raised(&mut n, (600..604).map(joined), next), 3);
        assert_eq!(
            summaries(&mut n, next + GROUPED_SETTLE, &[]),
            ["101 autres machines ont rejoint le groupe (page Machines)."]
        );
        // Each kind's summary comes at its own time.
        let mut n = Notifier::new();
        raised(&mut n, (0..4).map(removed), t0);
        let second = t0 + Duration::from_secs(1);
        raised(&mut n, (0..4).map(joined), second);
        assert_eq!(n.summary_due(), Some(t0 + GROUPED_SETTLE));
        assert_eq!(summaries(&mut n, t0 + GROUPED_SETTLE, &[]).len(), 1);
        assert_eq!(n.summary_due(), Some(second + GROUPED_SETTLE));
        // The once-per-episode states are not held back by that bound (only
        // « overfull » has a hold of its own, tested below).
        let mut n = Notifier::new();
        raised(&mut n, (0..500).map(joined), t0);
        for round in 0..20 {
            for ev in once_per_episode() {
                let held = round > 0 && ev == NodeEvent::GroupOverfull;
                let shown = n.decide(&ev, false, &id(1), name, t0).is_some();
                assert_eq!(shown, !held, "{ev:?} in round {round}");
            }
        }
    }

    /// A lag check offers states again, through [`Notifier::decide`]: it cannot
    /// lift the hold of « overfull », also after seeing the state ended.
    #[test]
    fn a_lag_does_not_lift_the_overfull_hold() {
        let t0 = Instant::now();
        let mut n = Notifier::new();
        let overfull = GroupStatus {
            overfull: true,
            ..GroupStatus::default()
        };
        let event = NodeEvent::GroupOverfull;
        assert!(n.decide(&event, false, &id(1), name, t0).is_some());
        // Seen ended at a lag check, so the told state is forgotten...
        let later = t0 + Duration::from_secs(1);
        assert_eq!(n.untold_states(&GroupStatus::default(), later), []);
        // ...and overfull again, that event lost: offered, still held.
        for _ in 0..3 {
            assert_eq!(
                n.untold_states(&overfull, later),
                [NodeEvent::GroupOverfull]
            );
            assert!(n.decide(&event, false, &id(1), name, later).is_none());
        }
        let next = t0 + GROUPED_WINDOW;
        assert!(n.decide(&event, false, &id(1), name, next).is_some());
        assert_eq!(n.untold_states(&overfull, next), []);
    }

    /// A state can end and start again with no lag check seeing it end: a told
    /// state is also forgotten after a window, so that a later episode lost to a
    /// lag is told.
    #[test]
    fn a_told_state_is_forgotten_after_a_window() {
        let t0 = Instant::now();
        let mut n = Notifier::new();
        let failed = GroupStatus {
            storage_failed: true,
            ..GroupStatus::default()
        };
        let event = NodeEvent::StorageFailed;
        assert!(n.decide(&event, false, &id(1), name, t0).is_some());
        // Saved again, then failing again, and that second event lost.
        let soon = t0 + GROUPED_WINDOW - Duration::from_millis(1);
        assert_eq!(n.untold_states(&failed, soon), []);
        let next = t0 + GROUPED_WINDOW;
        assert_eq!(n.untold_states(&failed, next), [NodeEvent::StorageFailed]);
    }

    /// Another member can end an overfull episode and start the next at will (one
    /// removal of its own extra key, one addition): the node reports each, one
    /// notification is shown per window (the banner holds meanwhile).
    #[test]
    fn overfull_episodes_are_notified_once_per_window() {
        let t0 = Instant::now();
        let mut n = Notifier::new();
        let overfull = |n: &mut Notifier, at| {
            n.decide(&NodeEvent::GroupOverfull, false, &id(1), name, at)
                .is_some()
        };
        let step = GROUPED_WINDOW / 100;
        let shown = (0..50u32)
            .filter(|i| overfull(&mut n, t0 + step * *i))
            .count();
        assert_eq!(shown, 1);
        // Held back episodes do not extend the hold: it counts from the one shown.
        assert!(!overfull(
            &mut n,
            t0 + GROUPED_WINDOW - Duration::from_millis(1)
        ));
        assert!(overfull(&mut n, t0 + GROUPED_WINDOW));
        assert!(!overfull(&mut n, t0 + GROUPED_WINDOW + step));
    }

    fn once_per_episode() -> [NodeEvent; 7] {
        [
            NodeEvent::StorageFailed,
            NodeEvent::GroupSaturated,
            NodeEvent::GroupOverfull,
            NodeEvent::GroupFileCorrupt,
            NodeEvent::SelfRevoked,
            NodeEvent::AdmissionLost {
                introducer: Some(id(3)),
            },
            NodeEvent::StrictNotApplied {
                cause: MembershipError::LogFull,
            },
        ]
    }

    /// A burst longer than the channel loses its oldest events, the
    /// once-per-episode ones among them: those whose state still holds are told
    /// from the node's state, once.
    #[tokio::test]
    async fn states_lost_by_a_late_reader_are_told_from_the_state() {
        let (tx, mut events) = tokio::sync::broadcast::channel(4);
        let held = GroupStatus {
            storage_failed: true,
            excluded: Some(Exclusion::Revoked),
            ..GroupStatus::default()
        };
        for ev in [NodeEvent::StorageFailed, NodeEvent::SelfRevoked] {
            tx.send(ev).unwrap();
        }
        for i in 0..3 {
            tx.send(joined(i)).unwrap();
        }
        tx.send(NodeEvent::SelfRevoked).unwrap();
        // The first two are gone; the later ones are still read.
        assert!(matches!(
            next_followed(&mut events, None).await,
            Followed::Event(Err(RecvError::Lagged(2)))
        ));
        let mut n = Notifier::new();
        while !events.is_empty() {
            let ev = followed(&mut events).await;
            n.decide(&ev, false, &id(1), name, Instant::now());
        }
        // Once read out: only what no notification told.
        assert_eq!(
            n.untold_states(&held, Instant::now()),
            [NodeEvent::StorageFailed]
        );
        let now = Instant::now();
        assert!(n
            .decide(&NodeEvent::StorageFailed, false, &id(1), name, now)
            .is_some());
        assert_eq!(n.untold_states(&held, Instant::now()), []);
        // An episode seen ended is forgotten: held again, it is told again.
        let saved = GroupStatus {
            storage_failed: false,
            ..held.clone()
        };
        assert_eq!(n.untold_states(&saved, Instant::now()), []);
        assert_eq!(
            n.untold_states(&held, Instant::now()),
            [NodeEvent::StorageFailed]
        );
        // Every once-per-episode state is read back from the status.
        let mut all = held;
        all.saturated = true;
        all.overfull = true;
        all.file_corrupt = true;
        all.strict_not_applied = Some(MembershipError::LogFull);
        let mut told = Notifier::new().untold_states(&all, Instant::now());
        all.excluded = Some(Exclusion::AdmissionLost {
            introducer: Some((id(3), "pc-c".to_string())),
        });
        told.push(Notifier::new().untold_states(&all, Instant::now())[4].clone());
        for ev in once_per_episode() {
            assert!(told.contains(&ev), "{ev:?} in {told:?}");
        }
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
            large_files_blocked: false,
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
