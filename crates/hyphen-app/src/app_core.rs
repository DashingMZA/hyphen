//! The node as the application drives it: start-up from the data folder, a status
//! snapshot for the tray, pause toggling, the settings, machines, pairing and group
//! (state banners, pending changes) views and actions of the window, the identity
//! rotation (« Nouvelle identité »: the old identity retired first), and shutdown.
//! Free of any UI library.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use hyphen_core::clipboard::Clipboard;
use hyphen_core::config::Config;
use hyphen_core::identity::DeviceId;
use hyphen_core::membership::{EntryId, GroupId, Membership, MembershipError};
use hyphen_core::node::{
    MemberStatus, Node, NodeError, NodeHandle, NodeOptions, Rotation, RotationBlock,
    RotationExpect, RotationInfo,
};
use hyphen_core::pairing::CODE_TTL;
use hyphen_core::store::Protector;
use tokio::sync::Mutex;

use crate::i18n;
use crate::messages::{
    bad_address, bad_request, config_paused, describe_error, identity_created, nearby_gone,
    rename_in_group, restart_for_name, restart_for_port, rotation_done_new_group,
    rotation_done_pair_again, rotation_log_full, rotation_not_a_member, rotation_not_in_group,
    rotation_not_retired_text, rotation_reachable_text, rotation_removed_elsewhere_notice,
    rotation_removed_elsewhere_text, rotation_retired_text, rotation_saturated,
    rotation_self_retired_text, rotation_unreachable_text, unknown_host, unknown_machine,
};
use crate::settings::{
    apply_form, display_name, group_view, member_views, parse_address, settings_view, spaced_code,
    FieldError, GroupView, JoinTarget, MemberView, NearbyView, PairingView, SaveResult,
    SettingsForm, SettingsView,
};
use crate::tr;

#[derive(Clone)]
pub struct AppOptions {
    pub data_dir: PathBuf,
    pub mdns: bool,
    pub protector: Arc<dyn Protector>,
    pub clipboard: Arc<dyn Clipboard>,
    /// `0.0.0.0` in the application; `127.0.0.1` in tests.
    pub bind_ip: IpAddr,
    /// Tests: `Some(0)` for an ephemeral port; `None` = `config.port`.
    pub port_override: Option<u16>,
    /// The organization's policy switches large files off
    /// ([`crate::update::large_files_blocked`]; tests choose). Read once, before
    /// the start: the node and the settings window get this value for the run.
    pub large_files_blocked: bool,
}

/// What the tray shows.
#[derive(Clone, Debug)]
pub struct Status {
    pub paused: bool,
    /// Other members with an established connection.
    pub connected: usize,
    pub in_group: bool,
    /// Active members, ourselves included.
    pub members: Vec<MemberStatus>,
}

/// Outcome of [`AppCore::toggle_pause`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toggled {
    /// The new paused state.
    pub paused: bool,
    /// The resume read a repaired (or deleted) `config.toml` again and put it in
    /// use: a settings window still shows the defaults and must reload.
    pub settings_reloaded: bool,
    /// That file's port or device name needs a restart (the shell restarts, as
    /// after a settings save): the message to show.
    pub restart: Option<String>,
}

/// A pause or resume [`AppCore::toggle_pause`] could not do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// What to tell the user.
    pub message: String,
    /// The repaired `config.toml` was put in use all the same (its strict pairing
    /// option could not be saved or applied): a settings window must reload.
    pub settings_reloaded: bool,
}

struct Shared {
    node: NodeHandle,
    data_dir: PathBuf,
    /// Held across a pause toggle (read, then set) so two toggles never interleave.
    toggling: Mutex<()>,
    /// `config.port` at start: a different saved port waits for a restart.
    start_port: u16,
    /// See [`AppOptions::large_files_blocked`].
    large_files_blocked: bool,
}

/// A rotation done by [`AppCore::rotate_identity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotated {
    /// What the window shows (French).
    pub banner: String,
    /// The user must read `banner` (what to check or do about the old key) before
    /// the restart closes the window.
    pub unconfirmed: bool,
}

/// What « Nouvelle identité » asks: the confirmation, and whether it announces a
/// retirement (passed back with the user's answer).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationQuestion {
    pub confirm: String,
    pub retire: bool,
    /// The group (hex id) the question is about, `None` outside any group: the
    /// answer holds for it only.
    pub group: Option<String>,
}

/// Outcome of [`AppCore::rotate_identity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationOutcome {
    Done(Rotated),
    /// Nothing was done: the retirement confirmed is no longer possible; ask this.
    AskAgain(RotationQuestion),
}

/// Cheap to clone (one `Arc` inside).
#[derive(Clone)]
pub struct AppCore {
    shared: Arc<Shared>,
}

impl AppCore {
    /// `Config::load(data_dir)`, bind (`bind_ip`, `port_override` or `config.port`),
    /// `Node::start`.
    pub async fn start(opts: AppOptions) -> Result<AppCore, NodeError> {
        let AppOptions {
            data_dir,
            mdns,
            protector,
            clipboard,
            bind_ip,
            port_override,
            large_files_blocked,
        } = opts;
        let config = Config::load(&data_dir);
        let bind = SocketAddr::new(bind_ip, port_override.unwrap_or(config.port));
        let start_port = config.port;
        let node = Node::start(NodeOptions {
            data_dir: data_dir.clone(),
            config,
            bind,
            // `port_override` is a test hook (an ephemeral port): the application
            // itself always binds `config.port`, whose changes need a restart.
            port_overridden: false,
            large_files_blocked,
            mdns,
            protector,
            clipboard,
        })
        .await?;
        tracing::info!(addr = %node.local_addr(), "application core started");
        Ok(AppCore {
            shared: Arc::new(Shared {
                node,
                data_dir,
                toggling: Mutex::new(()),
                start_port,
                large_files_blocked,
            }),
        })
    }

    pub fn node(&self) -> &NodeHandle {
        &self.shared.node
    }

    pub async fn status(&self) -> Status {
        let paused = self.shared.node.is_paused().await;
        let members = self.shared.node.members().await;
        let connected = members.iter().filter(|m| !m.is_self && m.connected).count();
        let in_group = self.in_group_with(&members).await;
        Status {
            paused,
            connected,
            in_group,
            members,
        }
    }

    /// Other active members decide; otherwise a stored log (alone after every other
    /// member was revoked, or a group just created) says so, read off the async
    /// workers.
    async fn in_group_with(&self, members: &[MemberStatus]) -> bool {
        members.len() > 1 || {
            let dir = self.shared.data_dir.clone();
            tokio::task::spawn_blocking(move || Membership::is_stored(&dir))
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "membership check failed");
                    false
                })
        }
    }

    async fn in_group(&self) -> bool {
        let members = self.shared.node.members().await;
        self.in_group_with(&members).await
    }

    /// Returns the new paused state (the node's, never a copy of it), and whether a
    /// resume read a repaired `config.toml` again. A resume the node refuses
    /// (`config.toml` still unreadable, or its strict pairing option not saved or
    /// applied: sharing stays paused) -> `Err`.
    pub async fn toggle_pause(&self) -> Result<Toggled, Refused> {
        let _toggling = self.shared.toggling.lock().await;
        let new = !self.shared.node.is_paused().await;
        let before = self.shared.node.config().await;
        let result = self.shared.node.set_paused(new).await;
        // A repaired config.toml may name another language: used from here on, also
        // when the resume is refused after the file was put in use.
        self.follow_language(&before.language).await;
        let applied = match result {
            Ok(applied) => applied,
            Err(e) => {
                let invalid = self.shared.node.config().await.invalid_on_disk;
                return Err(Refused {
                    message: describe_error(&e),
                    settings_reloaded: before.invalid_on_disk && !invalid,
                });
            }
        };
        let mut restart = None;
        if applied.is_some_and(|a| a.restart_required) {
            let port = self.shared.node.config().await.port;
            restart = Some(if port != self.shared.start_port {
                restart_for_port()
            } else {
                restart_for_name()
            });
        }
        Ok(Toggled {
            paused: new,
            settings_reloaded: applied.is_some(),
            restart,
        })
    }

    /// What to tell the user at start-up: `config.toml` was unreadable, so the node
    /// started paused ([`config_paused`]); `None` otherwise.
    pub async fn startup_notice(&self) -> Option<String> {
        self.shared
            .node
            .config()
            .await
            .invalid_on_disk
            .then(config_paused)
    }

    /// Makes the configured language the current one when the setting differs
    /// from `before`.
    async fn follow_language(&self, before: &str) {
        let now = self.shared.node.config().await.language;
        if now != before {
            i18n::apply(&now);
        }
    }

    /// A Hyphen 0.1.x group was set aside on this machine and no group exists yet:
    /// the start-up notification ([`crate::messages::old_group_notice`]) and the
    /// window's banner are shown while it is true.
    pub async fn old_group_closed(&self) -> bool {
        self.shared.node.old_group_closed().await
    }

    /// Whether the organization's policy, as read at start, switches large files
    /// off: the window's box is then locked, and a save keeps the stored choice.
    pub fn large_files_blocked(&self) -> bool {
        self.shared.large_files_blocked
    }

    pub async fn settings(&self, updates_locked: bool) -> SettingsView {
        let config = self.shared.node.config().await;
        settings_view(
            &config,
            self.in_group().await,
            updates_locked,
            self.large_files_blocked(),
        )
    }

    /// Validates the whole form, then saves and applies it. A port or name change
    /// sets `restart` (the shell then restarts the application).
    pub async fn save_settings(&self, form: SettingsForm) -> SaveResult {
        let current = self.shared.node.config().await;
        let in_group = self.in_group().await;
        let new = match apply_form(&current, form, in_group) {
            Ok(new) => new,
            Err(errors) => {
                return SaveResult {
                    errors,
                    restart: false,
                    message: None,
                }
            }
        };
        let port = new.port;
        match self.shared.node.apply_config(new).await {
            Ok(applied) => {
                // First, so that the answer is already in the new language.
                self.follow_language(&current.language).await;
                let restart = applied.restart_required;
                let message = restart.then(|| {
                    if port != self.shared.start_port {
                        restart_for_port()
                    } else {
                        restart_for_name()
                    }
                    .to_string()
                });
                SaveResult {
                    errors: Vec::new(),
                    restart,
                    message,
                }
            }
            // Joined a group since the form was checked.
            Err(NodeError::Membership(MembershipError::AlreadyInGroup)) => SaveResult {
                errors: vec![FieldError {
                    field: "deviceName",
                    message: rename_in_group(),
                }],
                restart: false,
                message: None,
            },
            Err(e) => {
                tracing::warn!("settings not saved");
                // config.toml is written before the part that failed: a new
                // language may be saved.
                self.follow_language(&current.language).await;
                let message = if e.is_config_unreadable() {
                    describe_error(&e)
                } else {
                    tr!("settings-not-saved", cause = describe_error(&e))
                };
                SaveResult {
                    errors: Vec::new(),
                    restart: false,
                    message: Some(message),
                }
            }
        }
    }

    pub async fn member_views(&self) -> Vec<MemberView> {
        let members = self.shared.node.members().await;
        let config = self.shared.node.config().await;
        let status = self.shared.node.group_status().await;
        member_views(&members, &config, &status)
    }

    /// The ids of the changes that wait for approval now (for the summary
    /// notification).
    pub async fn pending_ids(&self) -> Vec<EntryId> {
        let status = self.shared.node.group_status().await;
        status.pending.iter().map(|p| p.change.id).collect()
    }

    /// The banners of the group's states and the changes that wait for approval.
    pub async fn group_view(&self) -> GroupView {
        let status = self.shared.node.group_status().await;
        let mut view = group_view(&status, &self.shared.node.device_id());
        view.in_group = self.in_group().await;
        view
    }

    /// Approves a device a pending change waits for (`id_hex`, as `group_view`
    /// gives it), member or not.
    ///
    /// An approval is of the device, not of the changes shown: it covers every
    /// change that device signed, those arriving later included, also one that
    /// starts waiting between the window's question and this call. That is the
    /// design, and what the question says; no check is made against what was
    /// shown. The same holds when switching sharing on approves
    /// ([`AppCore::set_sharing`]).
    pub async fn approve_signer(&self, id_hex: &str) -> Result<(), String> {
        let id = member_id(id_hex)?;
        self.shared
            .node
            .approve_signer(id)
            .await
            .map_err(|e| describe_member_error(&e))
    }

    /// `id_hex`: another member's hex id, as `member_views` gives it. Switching
    /// on also approves it (see [`AppCore::approve_signer`] for what that
    /// covers); the window asks first when a pending change waits for it.
    pub async fn set_sharing(&self, id_hex: &str, enabled: bool) -> Result<(), String> {
        let id = member_id(id_hex)?;
        self.shared
            .node
            .set_peer_sharing(id, enabled)
            .await
            .map_err(|e| describe_member_error(&e))
    }

    pub async fn revoke(&self, id_hex: &str) -> Result<(), String> {
        let id = member_id(id_hex)?;
        self.shared
            .node
            .revoke(id)
            .await
            .map_err(|e| describe_member_error(&e))
    }

    /// Opens a fresh pairing window (creating the group if there is none).
    pub async fn open_pairing(&self) -> Result<PairingView, String> {
        let code = self
            .shared
            .node
            .open_pairing()
            .await
            .map_err(|e| describe_error(&e))?;
        Ok(PairingView {
            code: spaced_code(code.as_str()),
            expires_in_secs: CODE_TTL.as_secs(),
        })
    }

    /// The node's `discovered()` list; `index` is the position in it (a machine
    /// without any address is left out).
    pub async fn nearby(&self) -> Vec<NearbyView> {
        self.shared
            .node
            .discovered()
            .await
            .into_iter()
            .enumerate()
            .filter_map(|(index, peer)| {
                let addr = preferred(&peer.addrs)?;
                Some(NearbyView {
                    index,
                    id: peer.id.to_hex(),
                    name: display_name(&peer.name, &peer.id.short()),
                    addr: addr.to_string(),
                })
            })
            .collect()
    }

    /// Joins the group of `target` with `code` (six digits, spaces allowed).
    pub async fn join(&self, target: JoinTarget, code: &str) -> Result<(), String> {
        let addr = match target {
            // The list may have changed since it was shown: the machine at `index`
            // must still be the one chosen.
            JoinTarget::Nearby { index, id } => {
                let peers = self.shared.node.discovered().await;
                peers
                    .get(index)
                    .filter(|p| p.id.to_hex().eq_ignore_ascii_case(id.trim()))
                    .and_then(|p| preferred(&p.addrs))
                    .ok_or_else(nearby_gone)?
            }
            JoinTarget::Address { text } => {
                let (host, port) = parse_address(&text).map_err(|()| bad_address())?;
                let resolved = tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map_err(|e| {
                        tracing::info!(kind = ?e.kind(), "join address not resolved");
                        unknown_host()
                    })?;
                let addrs: Vec<SocketAddr> = resolved.collect();
                preferred(&addrs).ok_or_else(unknown_host)?
            }
        };
        self.shared
            .node
            .join(addr, code)
            .await
            .map_err(|e| describe_error(&e))
    }

    pub async fn leave_group(&self) -> Result<(), String> {
        self.shared
            .node
            .leave_group()
            .await
            .map_err(|e| describe_error(&e))
    }

    /// A new identity on disk without retiring the old one; the shell then
    /// restarts the application. The window uses [`AppCore::rotate_identity`].
    pub async fn reset_identity(&self) -> Result<(), String> {
        self.shared
            .node
            .reset_identity()
            .await
            .map(|_| ())
            .map_err(|e| describe_error(&e))
    }

    /// What « Nouvelle identité » would do now.
    pub async fn rotation_info(&self) -> RotationInfo {
        self.shared.node.rotation_info().await
    }

    /// What « Nouvelle identité » asks now, worded from [`AppCore::rotation_info`].
    pub async fn rotation_question(&self) -> RotationQuestion {
        let info = self.rotation_info().await;
        self.question_for(&info).await
    }

    async fn question_for(&self, info: &RotationInfo) -> RotationQuestion {
        let confirm = if !info.in_group {
            rotation_not_in_group()
        } else {
            match info.blocked {
                Some(RotationBlock::Retired) => rotation_self_retired_text(&self.own_name().await),
                Some(RotationBlock::Revoked | RotationBlock::NotAdmitted) => {
                    rotation_not_a_member()
                }
                Some(RotationBlock::Saturated) => rotation_saturated(),
                Some(RotationBlock::LogFull) => rotation_log_full(),
                None if info.removed_elsewhere => {
                    match self.shared.node.group_status().await.removed_elsewhere {
                        Some(removed) => rotation_removed_elsewhere_notice(&removed),
                        None => rotation_removed_elsewhere_text(&[], &[]),
                    }
                }
                None => match info.reachable {
                    0 => rotation_unreachable_text(&self.own_name().await),
                    n => rotation_reachable_text(n, &self.own_name().await),
                },
            }
        };
        RotationQuestion {
            confirm,
            retire: info.will_retire(),
            group: info.group.map(|g| group_hex(&g)),
        }
    }

    /// A new identity whose old one is retired first when a member can acknowledge
    /// it (`NodeHandle::rotate_identity_expecting`); the shell then restarts the
    /// application. `retire`, `group`: what the user confirmed ([`RotationQuestion`]):
    /// a retirement confirmed that is no longer possible, or another group, does
    /// nothing and asks again. `Ok`: what to tell the user, or what to ask.
    pub async fn rotate_identity(
        &self,
        retire: bool,
        group: Option<&str>,
    ) -> Result<RotationOutcome, String> {
        let group = match group {
            None => None,
            Some(hex) => Some(parse_group_hex(hex).ok_or_else(bad_request)?),
        };
        let info = self.rotation_info().await;
        // Names as the group knew them, before the group is left.
        let members = self.shared.node.members().await;
        let own = self.own_name().await;
        let expect = match retire {
            true => RotationExpect::Retirement,
            false => RotationExpect::NoRetirement,
        };
        let rotation = match self
            .shared
            .node
            .rotate_identity_expecting(expect, group)
            .await
        {
            Ok(rotation) => rotation,
            Err(e) if e.is_rotation_changed() => {
                let now = self.rotation_info().await;
                return Ok(RotationOutcome::AskAgain(self.question_for(&now).await));
            }
            Err(e) => return Err(describe_error(&e)),
        };
        let done = |banner: String, unconfirmed: bool| {
            RotationOutcome::Done(Rotated {
                banner,
                unconfirmed,
            })
        };
        Ok(match rotation {
            Rotation::Retired { acked_by, .. } => {
                let name = members
                    .iter()
                    .find(|m| m.info.id == acked_by)
                    .map_or(String::new(), |m| m.info.name.clone());
                done(
                    rotation_retired_text(&display_name(&name, &acked_by.short())),
                    false,
                )
            }
            Rotation::NotRetired { .. } if !info.in_group => done(identity_created(), false),
            Rotation::NotRetired { .. } => match info.blocked {
                Some(RotationBlock::Revoked | RotationBlock::NotAdmitted) => {
                    done(rotation_done_pair_again(), false)
                }
                Some(RotationBlock::Saturated) => done(rotation_done_new_group(), false),
                // The old key stays accepted by a group that can remove nobody.
                Some(RotationBlock::LogFull) => done(rotation_done_new_group(), true),
                Some(RotationBlock::Retired) | None => done(rotation_not_retired_text(&own), true),
            },
        })
    }

    /// This machine's name as the group shows it (its own entry in the log), else
    /// the configured one.
    async fn own_name(&self) -> String {
        let me = self.shared.node.device_id();
        let members = self.shared.node.members().await;
        let raw = match members.iter().find(|m| m.info.id == me) {
            Some(m) => m.info.name.clone(),
            None => self.shared.node.config().await.device_name,
        };
        display_name(&raw, &me.short())
    }

    /// Stops the node and waits for it (bounded). Other clones then see a stopped
    /// node (empty member list, refused commands).
    pub async fn shutdown(&self) {
        self.shared.node.clone().shutdown().await;
    }
}

/// Another member's id sent by the window, or « Machine inconnue. ».
fn member_id(id_hex: &str) -> Result<DeviceId, String> {
    DeviceId::from_hex(id_hex.trim()).ok_or_else(unknown_machine)
}

/// An action on another member: « not a member » is about that machine.
fn describe_member_error(error: &NodeError) -> String {
    match error {
        NodeError::Membership(MembershipError::NotMember) => unknown_machine(),
        e => describe_error(e),
    }
}

/// The address to dial: the first IPv4 one, else the first one.
fn preferred(addrs: &[SocketAddr]) -> Option<SocketAddr> {
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
}

/// A group id as the window carries it (lower-case hex).
fn group_hex(id: &GroupId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// [`group_hex`] read back; `None` if malformed.
fn parse_group_hex(hex: &str) -> Option<GroupId> {
    let hex = hex.trim();
    let mut id = GroupId::default();
    if hex.len() != 2 * id.len() || !hex.is_ascii() {
        return None;
    }
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_ids_round_trip_and_malformed_ones_are_refused() {
        let id: GroupId = std::array::from_fn(|i| (i * 17) as u8);
        assert_eq!(parse_group_hex(&group_hex(&id)), Some(id));
        for bad in ["", "zz", &group_hex(&id)[1..], "é".repeat(16).as_str()] {
            assert_eq!(parse_group_hex(bad), None, "{bad}");
        }
    }
}
