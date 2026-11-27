//! Windows notifications (spec §6.7), sent from Rust only (the window's
//! capability does not include the notification plugin). Bodies hold machine
//! names, never any clipboard content.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use smg_core::identity::DeviceId;
use smg_core::node::NodeEvent;
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

use crate::app_core::AppCore;
use crate::messages::{toast_for, ReceivedLimiter, Toast, ToastBudget, TITLE};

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
        match event {
            NodeEvent::Received { from } => {
                if !notify_received || !self.received.allow(*from, now) {
                    return None;
                }
            }
            NodeEvent::IncompatiblePeer(id) => {
                if self.incompatible.contains(id) || self.incompatible.len() >= MAX_TRACKED {
                    return None;
                }
                self.incompatible.insert(*id);
            }
            _ => {}
        }
        let toast = toast_for(event, me, name)?;
        if !self.budget.allow(now) {
            tracing::info!(event = kind(event), "notification dropped (too many)");
            return None;
        }
        Some(toast)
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

/// Events after which the member list may name someone new.
pub fn names_may_change(event: &NodeEvent) -> bool {
    matches!(
        event,
        NodeEvent::MemberJoined { .. } | NodeEvent::PeerConnected(_)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::TOAST_BURST;
    use smg_core::sync::SkipReason;
    use smg_core::transfer::FetchFailure;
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
}
