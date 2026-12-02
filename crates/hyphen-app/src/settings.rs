//! What the settings window shows and sends (camelCase on the wire), the
//! validation of the settings form and of a join address. Free of any UI library.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use hyphen_core::config::{
    Config, FileTransfer, MAX_EXCLUDED_APPS, MAX_EXCLUDED_APP_LEN, MAX_FILE_CAP_MIB,
    MAX_ZOOM_PERCENT, MIN_FILE_CAP_MIB, MIN_ZOOM_PERCENT,
};
use hyphen_core::discovery::clean_name_chars;
use hyphen_core::identity::DeviceId;
use hyphen_core::membership::PendingKind;
use hyphen_core::node::{Exclusion, GroupStatus, MemberStatus, NamedDevice, PendingNotice};
use serde::{Deserialize, Serialize};

use crate::i18n;
use crate::messages::{
    admission_lost_text, approve_confirm_text, group_file_corrupt, group_overfull, group_saturated,
    peer_paused_text, pending_more_text, pending_notice_text, removed_elsewhere_notice,
    rename_in_group, self_revoked, shown_name, storage_failed, strict_not_applied_notice,
    strict_off_confirm,
};
use crate::tr;

/// Longest device name, in bytes (as the node stores it).
pub const MAX_NAME_BYTES: usize = 64;
/// Port used when a join address names none.
pub const DEFAULT_JOIN_PORT: u16 = 47600;
/// Longest host name of a join address.
const MAX_HOST_LEN: usize = 253;
const MIN_EXPIRY_SECS: i64 = 10;
const MAX_EXPIRY_SECS: i64 = 600;

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub device_name: String,
    /// Only outside a group (a member is known by its name to the others).
    pub name_editable: bool,
    pub port: u16,
    pub file_cap_mib: u32,
    pub text_expiry_enabled: bool,
    pub text_expiry_secs: u64,
    pub excluded_apps: Vec<String>,
    pub autostart: bool,
    /// `"differe"` | `"immediat"`.
    pub file_transfer: String,
    pub text_only: bool,
    pub require_direct_pairing: bool,
    pub notify_received: bool,
    /// Always `false` while locked by policy.
    pub updates_enabled: bool,
    pub updates_locked: bool,
    /// Always `false` while locked by policy.
    pub large_files: bool,
    pub large_files_locked: bool,
    pub version: String,
    /// A language tag, or empty to follow the Windows display language.
    pub language: String,
    /// Zoom of the window, in percent.
    pub zoom_percent: u16,
}

/// The form as the window sends it. Numbers are wide (`i64`) so that an out-of-range
/// value is a field error, not an unreadable request.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SettingsForm {
    pub device_name: String,
    pub port: i64,
    pub file_cap_mib: i64,
    pub text_expiry_enabled: bool,
    pub text_expiry_secs: i64,
    pub excluded_apps: Vec<String>,
    pub autostart: bool,
    pub file_transfer: String,
    pub text_only: bool,
    pub require_direct_pairing: bool,
    pub notify_received: bool,
    pub updates_enabled: bool,
    pub large_files: bool,
    /// Empty, or one of the offered language tags.
    pub language: String,
    pub zoom_percent: i64,
}

impl From<&SettingsView> for SettingsForm {
    fn from(v: &SettingsView) -> Self {
        SettingsForm {
            device_name: v.device_name.clone(),
            port: v.port.into(),
            file_cap_mib: v.file_cap_mib.into(),
            text_expiry_enabled: v.text_expiry_enabled,
            text_expiry_secs: v.text_expiry_secs.try_into().unwrap_or(i64::MAX),
            excluded_apps: v.excluded_apps.clone(),
            autostart: v.autostart,
            file_transfer: v.file_transfer.clone(),
            text_only: v.text_only,
            require_direct_pairing: v.require_direct_pairing,
            notify_received: v.notify_received,
            updates_enabled: v.updates_enabled,
            large_files: v.large_files,
            language: v.language.clone(),
            zoom_percent: v.zoom_percent.into(),
        }
    }
}

impl SettingsForm {
    /// Updates locked by policy: the stored choice stays as it is.
    pub fn keep_stored_updates(&mut self, current: &Config) {
        self.updates_enabled = current.updates_enabled;
    }

    /// Large files locked by policy: the stored choice stays as it is.
    pub fn keep_stored_large_files(&mut self, current: &Config) {
        self.large_files = current.large_files;
    }
}

/// One invalid field; `field` is the form's camelCase name (`err-<field>` in the page).
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct FieldError {
    pub field: &'static str,
    pub message: String,
}

fn field_error(field: &'static str, message: impl Into<String>) -> FieldError {
    FieldError {
        field,
        message: message.into(),
    }
}

fn file_transfer_name(f: FileTransfer) -> &'static str {
    match f {
        FileTransfer::Differe => "differe",
        FileTransfer::Immediat => "immediat",
    }
}

pub fn settings_view(
    c: &Config,
    in_group: bool,
    updates_locked: bool,
    large_files_locked: bool,
) -> SettingsView {
    SettingsView {
        device_name: c.device_name.clone(),
        name_editable: !in_group,
        port: c.port,
        file_cap_mib: c.file_cap_mib,
        text_expiry_enabled: c.text_expiry_enabled,
        text_expiry_secs: c.text_expiry_secs,
        excluded_apps: c.excluded_apps.clone(),
        autostart: c.autostart,
        file_transfer: file_transfer_name(c.file_transfer).to_string(),
        text_only: c.text_only,
        require_direct_pairing: c.require_direct_pairing,
        notify_received: c.notify_received,
        updates_enabled: c.updates_enabled && !updates_locked,
        updates_locked,
        large_files: c.large_files_on(large_files_locked),
        large_files_locked,
        version: env!("CARGO_PKG_VERSION").to_string(),
        // A language no longer offered shows as « same as Windows ».
        language: if offers(&c.language) {
            c.language.clone()
        } else {
            String::new()
        },
        zoom_percent: c.zoom_percent,
    }
}

/// The zoom factor to give the WebView so that the window shows at `percent` of the
/// size it was drawn for. `window_scale` is the scale factor the window system
/// reports for the window, `page_scale` the one the page itself measures
/// (`devicePixelRatio` with no zoom applied). They agree on most displays, and then
/// the factor is just `percent / 100`; where they do not (the window is sized and
/// told 1.0 while the page is drawn at 1.5) the ratio takes the extra scale away.
/// A value that is not a usable scale counts as agreeing. The WebView accepts factors
/// from 0.25 to 5 only: with a page scale more than twice the window's (a display at
/// 300 % told 1.0) a percentage under 75 would need less than 0.25, and the window is
/// then shown at the nearest size it can take rather than refused.
pub fn zoom_factor(percent: u16, window_scale: f64, page_scale: f64) -> f64 {
    let usable = |x: f64| x.is_finite() && x > 0.0;
    let ratio = if usable(window_scale) && usable(page_scale) {
        window_scale / page_scale
    } else {
        1.0
    };
    (f64::from(percent) / 100.0 * ratio).clamp(0.25, 5.0)
}

/// Whether `tag` is an offered language.
fn offers(tag: &str) -> bool {
    i18n::offered().iter().any(|l| l.tag == tag)
}

/// A program name such as `KeePass.exe`: no path, ends with `.exe`.
fn valid_app(app: &str) -> bool {
    app.chars().count() <= MAX_EXCLUDED_APP_LEN
        && !app.contains(['\\', '/', ':'])
        && !app.chars().any(char::is_control)
        && app.len() > ".exe".len()
        && app
            .get(app.len() - 4..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe"))
}

/// Every error at once; `Ok` is the new `Config` (the current `manual_peers`,
/// `disabled_peers`, `deskflow_reminder_shown` and `invalid_on_disk` kept). The
/// name is checked only when it changed; a change while in a group is refused.
/// With text expiry off, an out-of-range duration (the field is disabled in the
/// window) keeps the stored one.
pub fn apply_form(
    current: &Config,
    form: SettingsForm,
    in_group: bool,
) -> Result<Config, Vec<FieldError>> {
    let mut errors = Vec::new();
    let mut new = current.clone();

    let name = form.device_name.trim();
    if name != current.device_name {
        if in_group {
            errors.push(field_error("deviceName", rename_in_group()));
        } else if name.is_empty() || name.len() > MAX_NAME_BYTES || clean_name_chars(name) != name {
            errors.push(field_error("deviceName", tr!("bad-name")));
        } else {
            new.device_name = name.to_string();
        }
    }

    match u16::try_from(form.port) {
        Ok(port) if port >= 1 => new.port = port,
        _ => errors.push(field_error("port", tr!("bad-port"))),
    }

    match u32::try_from(form.file_cap_mib) {
        Ok(cap) if (MIN_FILE_CAP_MIB..=MAX_FILE_CAP_MIB).contains(&cap) => new.file_cap_mib = cap,
        _ => errors.push(field_error("fileCapMib", tr!("bad-cap"))),
    }

    match u16::try_from(form.zoom_percent) {
        Ok(zoom) if (MIN_ZOOM_PERCENT..=MAX_ZOOM_PERCENT).contains(&zoom) => {
            new.zoom_percent = zoom
        }
        _ => errors.push(field_error("zoomPercent", tr!("bad-zoom"))),
    }

    new.text_expiry_enabled = form.text_expiry_enabled;
    if (MIN_EXPIRY_SECS..=MAX_EXPIRY_SECS).contains(&form.text_expiry_secs) {
        new.text_expiry_secs = form.text_expiry_secs.unsigned_abs();
    } else if form.text_expiry_enabled {
        errors.push(field_error("textExpirySecs", tr!("bad-expiry")));
    }

    let apps: Vec<String> = form
        .excluded_apps
        .iter()
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    // The cap first: an oversized list is one error, never one per entry.
    if apps.len() > MAX_EXCLUDED_APPS {
        errors.push(field_error("excludedApps", tr!("too-many-apps")));
    } else {
        for (i, app) in apps.iter().enumerate() {
            if !valid_app(app) {
                errors.push(field_error(
                    "excludedApps",
                    tr!("bad-excluded-app", number = (i + 1)),
                ));
            }
        }
    }
    new.excluded_apps = apps;

    match form.file_transfer.as_str() {
        "differe" => new.file_transfer = FileTransfer::Differe,
        "immediat" => new.file_transfer = FileTransfer::Immediat,
        _ => errors.push(field_error("fileTransfer", tr!("bad-file-transfer"))),
    }

    new.autostart = form.autostart;
    new.text_only = form.text_only;
    new.require_direct_pairing = form.require_direct_pairing;
    new.notify_received = form.notify_received;
    new.updates_enabled = form.updates_enabled;
    new.large_files = form.large_files;
    if form.language.is_empty() || offers(&form.language) {
        new.language = form.language;
    } else {
        errors.push(field_error("language", tr!("bad-language")));
    }

    if errors.is_empty() {
        Ok(new.normalized())
    } else {
        Err(errors)
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MemberView {
    /// Lowercase hex device id (what `set_sharing` / `revoke` take).
    pub id: String,
    pub short: String,
    /// Cleaned (no control or bidi characters, at most 64 bytes): plain text, which
    /// the window shows through `textContent` only.
    pub name: String,
    pub connected: bool,
    pub is_self: bool,
    /// Always `true` for ourselves.
    pub sharing: bool,
    /// The introducer's (cleaned) name when it is still a member, else its short id;
    /// `None` for the founder.
    pub introduced_by: Option<String>,
    pub introducer_revoked: bool,
    /// Whether the window offers to revoke it: another machine, in a group of
    /// three or more (the core revokes nobody in a group of two).
    pub revocable: bool,
    /// Sharing suspended by a pending removal (whatever `sharing` says).
    pub paused: bool,
    /// Why, as shown next to the sharing switch; present exactly when `paused`.
    pub paused_text: Option<String>,
    /// The question of « Approuver », present when a pending change waits for
    /// this machine: switching sharing on approves it, so the window asks first.
    pub approve_confirm: Option<String>,
}

/// A peer-chosen name made safe for display: unsafe characters removed, trimmed,
/// at most 64 bytes (cut on a character boundary); `fallback` when nothing is left.
pub fn display_name(raw: &str, fallback: &str) -> String {
    let cleaned = clean_name_chars(raw);
    let trimmed = cleaned.trim();
    let mut end = trimmed.len().min(MAX_NAME_BYTES);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let name = trimmed[..end].trim_end();
    if name.is_empty() {
        fallback.to_string()
    } else {
        name.to_string()
    }
}

/// `status.paused` alone decides what shows as paused, so the flag and its text
/// never disagree (`members` and `status` are two requests to the node).
pub fn member_views(members: &[MemberStatus], c: &Config, status: &GroupStatus) -> Vec<MemberView> {
    members
        .iter()
        .map(|m| {
            let paused_text = status
                .paused
                .iter()
                .find(|p| p.peer == m.info.id)
                .map(peer_paused_text);
            // The name of the « Approuver » button, so both ask the same.
            let approve_confirm = status
                .pending
                .iter()
                .flat_map(|p| &p.waits_for)
                .find(|d| d.0 == m.info.id)
                .map(|d| approve_view(d).confirm);
            let short = m.info.id.short();
            let introduced_by = m.info.introduced_by.map(|by| {
                members
                    .iter()
                    .find(|o| o.info.id == by)
                    .map_or_else(|| by.short(), |o| display_name(&o.info.name, &by.short()))
            });
            MemberView {
                id: m.info.id.to_hex(),
                name: display_name(&m.info.name, &short),
                short,
                connected: m.connected,
                is_self: m.is_self,
                // Off while switched off by the user, or not approved under
                // «Exiger un appairage direct» (stored trust; switching on approves).
                sharing: m.is_self || (!c.sharing_disabled(&m.info.id) && !m.unapproved),
                introduced_by,
                introducer_revoked: m.info.introducer_revoked,
                // `members` are the active ones, which `Membership::revoke` counts.
                revocable: !m.is_self && members.len() > 2,
                paused: paused_text.is_some(),
                paused_text,
                approve_confirm,
            }
        })
        .collect()
}

/// A state of the group, shown on every page exactly while it holds.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BannerView {
    /// `"stockage"` | `"sature"` | `"surnombre"` | `"fichier"` | `"exclue"` |
    /// `"retiree"` | `"direct"`.
    pub kind: &'static str,
    /// Shown as an error (every state in which nothing is shared or the group is
    /// lost).
    pub error: bool,
    pub text: String,
}

/// A device whose approval a pending change waits for, member or not.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ApproveView {
    /// Lowercase hex device id (what `approve_signer` takes).
    pub id: String,
    /// Tells apart machines that chose the same name.
    pub short: String,
    /// Cleaned: plain text.
    pub name: String,
    /// The question to ask before approving it.
    pub confirm: String,
}

/// A change that waits for approval.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PendingView {
    /// The change's entry id, in hex.
    pub id: String,
    pub text: String,
    pub approve: Vec<ApproveView>,
}

/// Most pending changes the Machines page lists: another member can sign
/// hundreds (as many as the log holds).
pub const PENDING_SHOWN: usize = 20;

/// The pending changes beyond [`PENDING_SHOWN`].
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HiddenPendingView {
    /// How many more wait.
    pub text: String,
    /// The devices those wait for that no listed change offers to approve: every
    /// waited-for device has its button.
    pub approve: Vec<ApproveView>,
}

/// The group besides its members.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GroupView {
    /// This machine has a group, even one it is alone in (set by `AppCore`): it
    /// can be left, and no other group can be joined before that.
    pub in_group: bool,
    /// In the order they are shown.
    pub banners: Vec<BannerView>,
    /// At most [`PENDING_SHOWN`], the most urgent first.
    pub pending: Vec<PendingView>,
    pub hidden: Option<HiddenPendingView>,
    /// The question to ask before « Exiger un appairage direct » is turned off,
    /// present while a change waits, also one only in the state not saved yet
    /// (turning it off applies them all).
    pub strict_off_confirm: Option<String>,
}

fn approve_view(device: &NamedDevice) -> ApproveView {
    let name = shown_name(device);
    let short = device.0.short();
    ApproveView {
        id: device.0.to_hex(),
        confirm: approve_confirm_text(&name, &short),
        short,
        name,
    }
}

/// The order of the listed changes (the node's within each rank): a removal of
/// this machine, then the other removals (they pause sharing), then additions.
fn urgency(notice: &PendingNotice) -> u8 {
    match notice.change.kind {
        _ if notice.about_me => 0,
        PendingKind::Revoke { .. } => 1,
        PendingKind::Add { .. } => 2,
    }
}

fn hidden_view(shown: &[&PendingNotice], hidden: &[&PendingNotice]) -> Option<HiddenPendingView> {
    if hidden.is_empty() {
        return None;
    }
    let offered: BTreeSet<DeviceId> = shown
        .iter()
        .flat_map(|p| p.waits_for.iter().map(|d| d.0))
        .collect();
    let others: BTreeMap<DeviceId, &NamedDevice> = hidden
        .iter()
        .flat_map(|p| &p.waits_for)
        .filter(|d| !offered.contains(&d.0))
        .map(|d| (d.0, d))
        .collect();
    Some(HiddenPendingView {
        text: pending_more_text(hidden.len()),
        approve: others.into_values().map(approve_view).collect(),
    })
}

fn pending_view(notice: &PendingNotice, me: &DeviceId) -> PendingView {
    PendingView {
        id: notice
            .change
            .id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        text: pending_notice_text(notice, me),
        approve: notice.waits_for.iter().map(approve_view).collect(),
    }
}

/// What the window shows of `status` (`me`: this machine). The banner of a 0.1.x
/// group set aside is the window's own and comes after these.
pub fn group_view(status: &GroupStatus, me: &DeviceId) -> GroupView {
    let banner = |kind, error, text: String| BannerView { kind, error, text };
    let mut banners = Vec::new();
    if status.storage_failed {
        banners.push(banner("stockage", true, storage_failed()));
    }
    if status.saturated {
        banners.push(banner("sature", true, group_saturated()));
    }
    if status.overfull {
        banners.push(banner("surnombre", true, group_overfull()));
    }
    if status.file_corrupt {
        banners.push(banner("fichier", true, group_file_corrupt()));
    }
    match &status.excluded {
        Some(Exclusion::Revoked) => banners.push(banner("exclue", true, self_revoked())),
        Some(Exclusion::AdmissionLost { introducer }) => {
            let text = admission_lost_text(introducer.as_ref().map(shown_name).as_deref());
            banners.push(banner("exclue", true, text));
        }
        None => {}
    }
    if let Some(removed) = &status.removed_elsewhere {
        banners.push(banner("retiree", false, removed_elsewhere_notice(removed)));
    }
    if let Some(cause) = status.strict_not_applied {
        banners.push(banner("direct", true, strict_not_applied_notice(cause)));
    }
    let mut ordered: Vec<&PendingNotice> = status.pending.iter().collect();
    ordered.sort_by_key(|notice| urgency(notice));
    let (shown, hidden) = ordered.split_at(ordered.len().min(PENDING_SHOWN));
    GroupView {
        // Not part of the status: `AppCore::group_view` sets it.
        in_group: false,
        banners,
        pending: shown
            .iter()
            .map(|notice| pending_view(notice, me))
            .collect(),
        hidden: hidden_view(shown, hidden),
        strict_off_confirm: (!status.pending.is_empty() || status.pending_unsaved)
            .then(strict_off_confirm),
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PairingView {
    /// `"123 456"`.
    pub code: String,
    pub expires_in_secs: u64,
}

/// `"123456"` -> `"123 456"`.
pub fn spaced_code(code: &str) -> String {
    if code.len() == 6 && code.is_ascii() {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_string()
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NearbyView {
    /// Position in the node's `discovered()` list.
    pub index: usize,
    /// Lowercase hex device id it announces (sent back with `index` to join).
    pub id: String,
    pub name: String,
    pub addr: String,
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum JoinTarget {
    /// `id` must still be the machine at `index` in the current list.
    Nearby {
        index: usize,
        id: String,
    },
    Address {
        text: String,
    },
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST_LEN
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

fn parse_port(text: &str) -> Result<u16, ()> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    match text.parse::<u16>() {
        Ok(p) if p >= 1 => Ok(p),
        _ => Err(()),
    }
}

/// "192.168.1.5", "192.168.1.5:47600", "[fe80::1]:47600", "pc-b", "pc-b:5000" -> (host, port);
/// default port 47600; Err for empty, spaces, port 0 or > 65535, more than 253 chars.
#[allow(clippy::result_unit_err)]
pub fn parse_address(text: &str) -> Result<(String, u16), ()> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_HOST_LEN + 8 || text.contains(char::is_whitespace) {
        return Err(());
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or(())?;
        host.parse::<Ipv6Addr>().map_err(|_| ())?;
        let port = match after {
            "" => DEFAULT_JOIN_PORT,
            p => parse_port(p.strip_prefix(':').ok_or(())?)?,
        };
        return Ok((host.to_string(), port));
    }
    match text.matches(':').count() {
        0 => valid_host(text)
            .then(|| (text.to_string(), DEFAULT_JOIN_PORT))
            .ok_or(()),
        1 => {
            let (host, port) = text.split_once(':').ok_or(())?;
            if !valid_host(host) {
                return Err(());
            }
            Ok((host.to_string(), parse_port(port)?))
        }
        // A bare IPv6 address (no port).
        _ => text
            .parse::<Ipv6Addr>()
            .map(|_| (text.to_string(), DEFAULT_JOIN_PORT))
            .map_err(|_| ()),
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SaveResult {
    pub errors: Vec<FieldError>,
    /// The new settings need a restart (port or name changed): the shell restarts.
    pub restart: bool,
    pub message: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{log_full, removed_elsewhere_text, strict_not_applied_text};
    use hyphen_core::membership::{MemberInfo, MembershipError, PendingChange};
    use hyphen_core::node::{PeerPaused, RemovedElsewhereBy};

    fn form(c: &Config) -> SettingsForm {
        SettingsForm::from(&settings_view(c, false, false, false))
    }

    #[test]
    fn form_errors_are_all_reported() {
        let c = Config::default();
        let mut f = form(&c);
        f.port = 0;
        f.file_cap_mib = 51;
        f.text_expiry_secs = 5;
        f.excluded_apps = vec!["C:\\x.exe".into(), "notepad".into()];
        let errors = apply_form(&c, f, false).unwrap_err();
        let fields: Vec<&str> = errors.iter().map(|e| e.field).collect();
        assert_eq!(
            fields,
            [
                "port",
                "fileCapMib",
                "textExpirySecs",
                "excludedApps",
                "excludedApps"
            ]
        );
        assert_eq!(errors[0].message, tr!("bad-port"));
        assert_eq!(errors[1].message, tr!("bad-cap"));
        assert_eq!(errors[2].message, tr!("bad-expiry"));
        assert_eq!(
            errors[3].message,
            "Exclusion n° 1 : nom de programme attendu, par exemple KeePass.exe."
        );
        assert!(errors[4].message.starts_with("Exclusion n° 2 :"));
    }

    #[test]
    fn bounds_match_the_page() {
        let c = Config::default();
        for (port, ok) in [(1, true), (65535, true), (65536, false), (-1, false)] {
            let mut f = form(&c);
            f.port = port;
            assert_eq!(apply_form(&c, f, false).is_ok(), ok, "port {port}");
        }
        for (cap, ok) in [(1, true), (50, true), (0, false)] {
            let mut f = form(&c);
            f.file_cap_mib = cap;
            assert_eq!(apply_form(&c, f, false).is_ok(), ok, "cap {cap}");
        }
        for (secs, ok) in [(10, true), (600, true), (9, false), (601, false)] {
            let mut f = form(&c);
            f.text_expiry_secs = secs;
            assert_eq!(apply_form(&c, f, false).is_ok(), ok, "expiry {secs}");
        }
        // Expiry off: the (disabled) duration field is not an error.
        let mut f = form(&c);
        f.text_expiry_enabled = false;
        f.text_expiry_secs = 0;
        let new = apply_form(&c, f, false).unwrap();
        assert!(!new.text_expiry_enabled);
        assert_eq!(new.text_expiry_secs, c.text_expiry_secs);
        let mut f = form(&c);
        f.file_transfer = "autre".into();
        assert_eq!(
            apply_form(&c, f, false).unwrap_err()[0].field,
            "fileTransfer"
        );
        let mut f = form(&c);
        f.excluded_apps = (0..101).map(|i| format!("p{i}.exe")).collect();
        assert_eq!(apply_form(&c, f, false).unwrap_err().len(), 1);
        let mut f = form(&c);
        f.excluded_apps = vec!["keepass.EXE".into(), " ".into(), ".exe".into()];
        assert_eq!(apply_form(&c, f, false).unwrap_err().len(), 1);
    }

    #[test]
    fn zoom_is_one_field_between_50_and_200() {
        let c = Config::default();
        assert_eq!(c.zoom_percent, 100);
        assert_eq!(settings_view(&c, false, false, false).zoom_percent, 100);
        for good in [50, 100, 125, 200] {
            let mut f = form(&c);
            f.zoom_percent = good;
            assert_eq!(apply_form(&c, f, false).unwrap().zoom_percent, good as u16);
        }
        for bad in [-1, 0, 49, 201, 70_000, i64::MIN, i64::MAX] {
            let mut f = form(&c);
            f.zoom_percent = bad;
            let errors = apply_form(&c, f, false).unwrap_err();
            assert_eq!(errors.len(), 1, "{bad}");
            assert_eq!(errors[0].field, "zoomPercent");
            assert_eq!(errors[0].message, "Zoom : 50 à 200 %.");
        }
    }

    #[test]
    fn zoom_factor_takes_the_extra_scale_away() {
        // The window is told 1.0 while the page is drawn at 1.5: 100 % cancels it.
        assert!((zoom_factor(100, 1.0, 1.5) - 2.0 / 3.0).abs() < 1e-9);
        // Both agree: nothing to take away.
        assert_eq!(zoom_factor(100, 1.5, 1.5), 1.0);
        assert_eq!(zoom_factor(100, 1.0, 1.0), 1.0);
        // The percentage then scales it (150 % brings the page back to what it was).
        assert!((zoom_factor(150, 1.0, 1.5) - 1.0).abs() < 1e-9);
        assert_eq!(zoom_factor(125, 1.0, 1.0), 1.25);
        // A scale that cannot be used counts as agreeing.
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(zoom_factor(100, bad, 1.5), 1.0);
            assert_eq!(zoom_factor(100, 1.0, bad), 1.0);
        }
        // Whatever the inputs, the factor stays in a range the WebView accepts.
        assert_eq!(zoom_factor(200, 1.0, 0.01), 5.0);
        assert_eq!(zoom_factor(50, 0.01, 1.0), 0.25);
    }

    #[test]
    fn valid_form_keeps_node_owned_fields() {
        let c = Config {
            manual_peers: vec!["10.0.0.1:47600".parse().unwrap()],
            disabled_peers: vec![DeviceId([7; 32]).to_hex()],
            deskflow_reminder_shown: true,
            ..Config::default()
        };
        let mut f = form(&c);
        f.text_only = true;
        f.file_transfer = "immediat".into();
        let new = apply_form(&c, f, false).unwrap();
        assert_eq!(new.manual_peers, c.manual_peers);
        assert_eq!(new.disabled_peers, c.disabled_peers);
        assert!(new.deskflow_reminder_shown);
        assert!(new.text_only);
        assert_eq!(new.file_transfer, FileTransfer::Immediat);
    }

    #[test]
    fn rename_only_outside_a_group() {
        let c = Config {
            device_name: "pc-a".into(),
            ..Config::default()
        };
        let mut f = form(&c);
        f.device_name = "pc-z".into();
        assert_eq!(
            apply_form(&c, f.clone(), true).unwrap_err(),
            [FieldError {
                field: "deviceName",
                message: "Quittez le groupe pour renommer cette machine.".into()
            }]
        );
        assert_eq!(apply_form(&c, form(&c), true).unwrap().device_name, "pc-a");
        assert_eq!(apply_form(&c, f, false).unwrap().device_name, "pc-z");
        let accents = "é".repeat(33);
        for bad in ["", "   ", "a\u{202e}b", "x\u{7}", accents.as_str()] {
            let mut f = form(&c);
            f.device_name = bad.to_string();
            assert_eq!(
                apply_form(&c, f, false).unwrap_err()[0].message,
                tr!("bad-name"),
                "{bad:?}"
            );
        }
        let mut f = form(&c);
        f.device_name = "  pc-b  ".into();
        assert_eq!(apply_form(&c, f, false).unwrap().device_name, "pc-b");
    }

    #[test]
    fn locked_updates_keep_the_stored_choice() {
        let c = Config {
            updates_enabled: true,
            ..Config::default()
        };
        let v = settings_view(&c, false, true, false);
        assert!(v.updates_locked && !v.updates_enabled);
        let mut f = SettingsForm::from(&v);
        f.keep_stored_updates(&c);
        assert!(apply_form(&c, f, false).unwrap().updates_enabled);
    }

    #[test]
    fn settings_view_locks_large_files() {
        for stored in [true, false] {
            let c = Config {
                large_files: stored,
                ..Config::default()
            };
            let free = settings_view(&c, false, false, false);
            assert_eq!((free.large_files, free.large_files_locked), (stored, false));
            let locked = settings_view(&c, false, false, true);
            assert_eq!(
                (locked.large_files, locked.large_files_locked),
                (false, true)
            );
            // Its own lock: the updates one is not touched.
            assert!(locked.updates_enabled && !locked.updates_locked);
        }
        let updates_only = settings_view(&Config::default(), false, true, false);
        assert!(updates_only.large_files && !updates_only.large_files_locked);
    }

    #[test]
    fn form_keeps_stored_large_files_when_locked() {
        for stored in [true, false] {
            let c = Config {
                large_files: stored,
                ..Config::default()
            };
            let mut f = SettingsForm::from(&settings_view(&c, false, false, true));
            assert!(!f.large_files);
            f.keep_stored_large_files(&c);
            assert_eq!(apply_form(&c, f, false).unwrap().large_files, stored);
        }
    }

    #[test]
    fn large_files_roundtrip() {
        let mut c = Config::default();
        for wanted in [false, true] {
            let mut f = form(&c);
            f.large_files = wanted;
            c = apply_form(&c, f, false).unwrap();
            assert_eq!(c.large_files, wanted);
            assert_eq!(settings_view(&c, false, false, false).large_files, wanted);
        }
    }

    fn member(b: u8, name: &str, by: Option<u8>, is_self: bool) -> MemberStatus {
        MemberStatus {
            info: MemberInfo {
                id: DeviceId([b; 32]),
                name: name.into(),
                introduced_by: by.map(|x| DeviceId([x; 32])),
                introducer_revoked: false,
            },
            connected: !is_self,
            is_self,
            paused: false,
            unapproved: false,
        }
    }

    /// The core revokes nobody in a group of two (`LastPeer`): the window then
    /// offers no revocation. Never of ourselves.
    #[test]
    fn a_machine_is_revocable_only_in_a_group_of_three_or_more() {
        let revocable = |members: &[MemberStatus]| -> Vec<bool> {
            member_views(members, &Config::default(), &GroupStatus::default())
                .iter()
                .map(|v| v.revocable)
                .collect()
        };
        let me = member(1, "moi", None, true);
        let b = member(2, "b", Some(1), false);
        let c = member(3, "c", Some(1), false);
        assert_eq!(revocable(std::slice::from_ref(&me)), [false]);
        assert_eq!(revocable(&[me.clone(), b.clone()]), [false, false]);
        assert_eq!(revocable(&[me, b, c]), [false, true, true]);
    }

    #[test]
    fn a_member_not_approved_under_strict_mode_shows_sharing_off() {
        let mut unapproved = member(2, "v", Some(1), false);
        unapproved.unapproved = true;
        let members = [
            member(1, "moi", None, true),
            unapproved,
            member(3, "h", None, false),
        ];
        // config.toml does not switch it off (it may lag behind group.pb).
        let v = member_views(&members, &Config::default(), &GroupStatus::default());
        assert!(v[0].sharing && !v[1].sharing && v[2].sharing);
    }

    #[test]
    fn member_names_are_cleaned() {
        let hostile = "<img src=x onerror=alert(1)>\u{202e}gpj.exe";
        let long = "n".repeat(100);
        let members = [
            member(1, "moi", None, true),
            member(2, hostile, Some(1), false),
            member(3, &long, Some(9), false),
            member(4, "\u{202e}\u{7}", Some(2), false),
        ];
        let c = Config {
            disabled_peers: vec![DeviceId([3; 32]).to_hex()],
            ..Config::default()
        };
        let v = member_views(&members, &c, &GroupStatus::default());
        assert_eq!(v[1].name, "<img src=x onerror=alert(1)>gpj.exe");
        assert_eq!(v[2].name.len(), 64);
        assert_eq!(v[3].name, DeviceId([4; 32]).short());
        assert_eq!(v[1].introduced_by.as_deref(), Some("moi"));
        assert_eq!(
            v[2].introduced_by.as_deref(),
            Some(DeviceId([9; 32]).short().as_str())
        );
        assert_eq!(v[3].introduced_by.as_deref(), Some(v[1].name.as_str()));
        assert_eq!(v[0].introduced_by, None);
        assert!(v[0].sharing && v[1].sharing && !v[2].sharing);
        assert_eq!(v[1].id, DeviceId([2; 32]).to_hex());
        // camelCase on the wire.
        let json = serde_json::to_value(&v[0]).unwrap();
        for key in ["isSelf", "introducedBy", "introducerRevoked"] {
            assert!(json.get(key).is_some(), "{key}");
        }
    }

    fn named(b: u8, name: &str) -> NamedDevice {
        (DeviceId([b; 32]), name.to_string())
    }

    /// A removal of `subject` signed by `signer`, waiting for `waits`.
    fn notice(subject: u8, signer: u8, waits: &[(u8, &str)], about_me: bool) -> PendingNotice {
        PendingNotice {
            change: PendingChange {
                id: [subject; 32],
                signer: DeviceId([signer; 32]),
                kind: PendingKind::Revoke {
                    subject: DeviceId([subject; 32]),
                },
                waits_for: waits.iter().map(|(b, _)| DeviceId([*b; 32])).collect(),
            },
            signer_name: format!("pc-{signer}"),
            subject_name: format!("pc-{subject}"),
            waits_for: waits.iter().map(|(b, n)| named(*b, n)).collect(),
            about_me,
        }
    }

    fn banners(status: &GroupStatus) -> Vec<(&'static str, bool, String)> {
        group_view(status, &DeviceId([1; 32]))
            .banners
            .into_iter()
            .map(|b| (b.kind, b.error, b.text))
            .collect()
    }

    /// One banner per state that holds, in a fixed order, with the texts of
    /// `messages.rs`.
    #[test]
    fn group_banners_come_in_order() {
        assert_eq!(banners(&GroupStatus::default()), []);
        let all = GroupStatus {
            saturated: true,
            overfull: true,
            storage_failed: true,
            file_corrupt: true,
            removed_elsewhere: Some(RemovedElsewhereBy {
                authors: vec![named(2, "a\u{202e}b")],
                waits_for: vec![named(3, "")],
            }),
            strict_not_applied: Some(MembershipError::LogFull),
            excluded: Some(Exclusion::Revoked),
            ..GroupStatus::default()
        };
        let removed = removed_elsewhere_text(&["ab".to_string()], &[DeviceId([3; 32]).short()]);
        // The sentence of the notification.
        let direct = strict_not_applied_text(&log_full());
        assert_eq!(
            banners(&all),
            [
                ("stockage", true, storage_failed()),
                ("sature", true, group_saturated()),
                ("surnombre", true, group_overfull()),
                ("fichier", true, group_file_corrupt()),
                ("exclue", true, self_revoked()),
                ("retiree", false, removed),
                ("direct", true, direct),
            ]
        );
        let lost = |introducer| GroupStatus {
            excluded: Some(Exclusion::AdmissionLost { introducer }),
            ..GroupStatus::default()
        };
        assert_eq!(
            banners(&lost(Some(named(2, "pc\u{202e}-z")))),
            [("exclue", true, admission_lost_text(Some("pc-z")))]
        );
        assert_eq!(
            banners(&lost(None)),
            [("exclue", true, admission_lost_text(None))]
        );
    }

    /// Machines whose names look alike are told apart in the question asked.
    #[test]
    fn the_approval_question_tells_twins_apart() {
        // A Latin and a Cyrillic « o », and twice the same name.
        let twins = [(2, "Portable"), (3, "P\u{43e}rtable"), (4, "Portable")];
        let status = GroupStatus {
            pending: vec![notice(9, 2, &twins, false)],
            ..GroupStatus::default()
        };
        let view = group_view(&status, &DeviceId([1; 32]));
        let confirms: std::collections::BTreeSet<&str> = view.pending[0]
            .approve
            .iter()
            .map(|d| d.confirm.as_str())
            .collect();
        assert_eq!(confirms.len(), 3, "{confirms:?}");
        for (b, name) in twins {
            let expected = format!("« {name} ({}) »", DeviceId([b; 32]).short());
            assert!(confirms.iter().any(|c| c.contains(&expected)), "{expected}");
        }
    }

    /// `n` removals, each waiting for the shared device 2 and one of its own; the
    /// first `adds` are additions instead, the one at `mine` removes this machine.
    fn flood(n: u8, adds: u8, mine: Option<u8>) -> GroupStatus {
        let pending = (0..n)
            .map(|i| {
                let mut p = notice(i, 2, &[(2, "pc-2"), (100 + i, "x")], mine == Some(i));
                if i < adds {
                    p.change.kind = PendingKind::Add {
                        subject: DeviceId([i; 32]),
                    };
                }
                p
            })
            .collect();
        GroupStatus {
            pending,
            ..GroupStatus::default()
        }
    }

    /// At most 20 pending changes are listed (this machine's removal, then the
    /// removals, which pause sharing, first), then how many others wait, and an
    /// approval for every waited-for device no listed change offers.
    #[test]
    fn at_most_twenty_pending_changes_are_listed_and_every_approval_stays() {
        let status = flood(25, 4, Some(24));
        let view = group_view(&status, &DeviceId([1; 32]));
        assert_eq!(PENDING_SHOWN, 20);
        assert_eq!(view.pending.len(), 20);
        let ids: Vec<&str> = view.pending.iter().map(|p| &p.id[..2]).collect();
        // This machine's removal (24 = 0x18) first, then the removals 4.. in order.
        assert_eq!(ids[..4], ["18", "04", "05", "06"]);
        assert_eq!(ids[19], "16");
        let hidden = view.hidden.expect("hidden changes");
        // 25 - 20: removal 23 and the four additions.
        assert_eq!(hidden.text, "Et 5 autres changements en attente.");
        let hidden_ids: Vec<String> = hidden.approve.iter().map(|d| d.id.clone()).collect();
        let own = |b: u8| DeviceId([b; 32]).to_hex();
        // Device 2 is offered by the listed changes already.
        assert_eq!(hidden_ids, [100, 101, 102, 103, 123].map(own));
        let offered: std::collections::BTreeSet<String> = view
            .pending
            .iter()
            .flat_map(|p| p.approve.iter().map(|d| d.id.clone()))
            .chain(hidden_ids)
            .collect();
        let waited: std::collections::BTreeSet<String> = status
            .pending
            .iter()
            .flat_map(|p| p.change.waits_for.iter().map(DeviceId::to_hex))
            .collect();
        assert_eq!(offered, waited);
        assert_eq!(
            hidden.approve[0].confirm,
            approve_confirm_text(&hidden.approve[0].name, &hidden.approve[0].short)
        );
    }

    /// Turning « Exiger un appairage direct » off applies every waiting change at
    /// once: the window asks first with this text, only when a change waits.
    #[test]
    fn turning_strict_off_is_confirmed_only_when_changes_wait() {
        let me = DeviceId([1; 32]);
        assert_eq!(
            group_view(&GroupStatus::default(), &me).strict_off_confirm,
            None
        );
        assert_eq!(
            group_view(&flood(1, 0, None), &me)
                .strict_off_confirm
                .as_deref(),
            Some(
                "Désactiver « Exiger un appairage direct » ? Tous les changements en attente \
                 s'appliqueront ici immédiatement, retraits compris."
            )
        );
        // Group not saved: a change waiting only in the unsaved state counts too.
        let unsaved = GroupStatus {
            storage_failed: true,
            pending_unsaved: true,
            ..GroupStatus::default()
        };
        assert_eq!(
            group_view(&unsaved, &me).strict_off_confirm.as_deref(),
            Some(strict_off_confirm().as_str())
        );
    }

    #[test]
    fn hidden_pending_changes_are_counted_in_number_and_bounded() {
        let me = DeviceId([1; 32]);
        assert_eq!(group_view(&flood(20, 0, None), &me).hidden, None);
        let one = group_view(&flood(21, 0, None), &me).hidden.unwrap();
        assert_eq!(one.text, "Et 1 autre changement en attente.");
        // A hundred and fifty changes: the same twenty rows.
        let view = group_view(&flood(150, 0, None), &me);
        assert_eq!(view.pending.len(), 20);
        assert_eq!(view.hidden.unwrap().approve.len(), 130);
    }

    /// Each pending change has its text and one approval per waited-for device
    /// (member or not), with cleaned names and the confirmation naming it.
    #[test]
    fn pending_changes_offer_one_approval_per_waited_device() {
        let hostile = "<img src=x onerror=alert(1)>\u{202e}";
        let status = GroupStatus {
            pending: vec![notice(4, 2, &[(2, hostile), (3, "")], false)],
            ..GroupStatus::default()
        };
        let view = group_view(&status, &DeviceId([1; 32]));
        assert_eq!(view.pending.len(), 1);
        let p = &view.pending[0];
        assert_eq!(p.id, "04".repeat(32));
        assert_eq!(
            p.text,
            pending_notice_text(&status.pending[0], &DeviceId([1; 32]))
        );
        let clean = "<img src=x onerror=alert(1)>";
        let short = DeviceId([3; 32]).short();
        assert_eq!(
            p.approve,
            [
                ApproveView {
                    id: DeviceId([2; 32]).to_hex(),
                    name: clean.to_string(),
                    short: DeviceId([2; 32]).short(),
                    confirm: approve_confirm_text(clean, &DeviceId([2; 32]).short()),
                },
                ApproveView {
                    id: DeviceId([3; 32]).to_hex(),
                    name: short.clone(),
                    short: short.clone(),
                    confirm: approve_confirm_text(&short, &short),
                },
            ]
        );
    }

    /// The node's paused list decides what a member shows as paused, with its text.
    #[test]
    fn paused_members_carry_their_text() {
        let members = [
            member(1, "moi", None, true),
            member(2, "pc-b", Some(1), false),
            member(3, "pc-c", Some(1), false),
        ];
        let paused = [PeerPaused {
            peer: DeviceId([2; 32]),
            named: false,
            authors: vec![named(3, "pc-c")],
            waits_for: vec![named(3, "pc-c")],
        }];
        let status = GroupStatus {
            paused: paused.to_vec(),
            ..GroupStatus::default()
        };
        let v = member_views(&members, &Config::default(), &status);
        assert!(v[1].paused && v[1].sharing);
        assert_eq!(v[1].paused_text, Some(peer_paused_text(&paused[0])));
        assert!(!v[2].paused);
        assert_eq!(v[2].paused_text, None);
        let json = serde_json::to_value(&v[1]).unwrap();
        assert!(json.get("pausedText").is_some());
    }

    /// Switching sharing on approves the machine: it asks first, with the text of
    /// « Approuver », when a pending change waits for it.
    #[test]
    fn a_waited_for_member_carries_the_approval_question() {
        let members = [
            member(1, "moi", None, true),
            member(2, "pc-b", Some(1), false),
            member(3, "renamed", Some(1), false),
        ];
        // The name of the « Approuver » button (the log's), not the member's.
        let status = GroupStatus {
            pending: vec![notice(9, 2, &[(3, "pc-c")], false)],
            ..GroupStatus::default()
        };
        let v = member_views(&members, &Config::default(), &status);
        assert_eq!(v[0].approve_confirm, None);
        // The signer of the change is not waited for: switching it on approves
        // nothing that would count.
        assert_eq!(v[1].approve_confirm, None);
        let short = DeviceId([3; 32]).short();
        assert_eq!(
            v[2].approve_confirm,
            Some(approve_confirm_text("pc-c", &short))
        );
        let json = serde_json::to_value(&v[2]).unwrap();
        assert!(json.get("approveConfirm").is_some());
    }

    #[test]
    fn addresses_parse() {
        let ok = |t: &str, h: &str, p: u16| assert_eq!(parse_address(t), Ok((h.into(), p)), "{t}");
        ok("192.168.1.5", "192.168.1.5", 47600);
        ok("192.168.1.5:47600", "192.168.1.5", 47600);
        ok("[fe80::1]:47600", "fe80::1", 47600);
        ok("[fe80::1]", "fe80::1", 47600);
        ok("fe80::1", "fe80::1", 47600);
        ok("pc-b", "pc-b", 47600);
        ok("pc-b:5000", "pc-b", 5000);
        ok(" pc-b ", "pc-b", 47600);
        let long = "a".repeat(254);
        for bad in [
            "a b",
            ":5",
            "pc:0",
            "pc:70000",
            "",
            "pc:",
            "pc:+5",
            "[fe80::1",
            "[x]:1",
            "a:b:c",
            long.as_str(),
        ] {
            assert_eq!(parse_address(bad), Err(()), "{bad:?}");
        }
        assert!(parse_address(&"a".repeat(253)).is_ok());
    }

    #[test]
    fn wire_shapes() {
        let t: JoinTarget =
            serde_json::from_str(r#"{"kind":"nearby","index":2,"id":"ab"}"#).unwrap();
        assert_eq!(
            t,
            JoinTarget::Nearby {
                index: 2,
                id: "ab".into()
            }
        );
        // The id is required.
        assert!(serde_json::from_str::<JoinTarget>(r#"{"kind":"nearby","index":2}"#).is_err());
        let t: JoinTarget = serde_json::from_str(r#"{"kind":"address","text":"pc"}"#).unwrap();
        assert_eq!(t, JoinTarget::Address { text: "pc".into() });
        let v = settings_view(&Config::default(), true, false, false);
        let json = serde_json::to_value(&v).unwrap();
        for key in [
            "deviceName",
            "nameEditable",
            "fileCapMib",
            "textExpiryEnabled",
            "textExpirySecs",
            "excludedApps",
            "fileTransfer",
            "textOnly",
            "requireDirectPairing",
            "notifyReceived",
            "updatesEnabled",
            "updatesLocked",
            "largeFiles",
            "largeFilesLocked",
            "version",
        ] {
            assert!(json.get(key).is_some(), "{key}");
        }
        assert_eq!(json["fileTransfer"], "differe");
        let back: SettingsForm = serde_json::from_value(json).unwrap();
        assert_eq!(back, SettingsForm::from(&v));
        assert_eq!(spaced_code("123456"), "123 456");
    }
}
