//! What the settings window shows and sends (camelCase on the wire), the
//! validation of the settings form and of a join address. Free of any UI library.

use std::net::Ipv6Addr;

use hyphen_core::config::{
    Config, FileTransfer, MAX_EXCLUDED_APPS, MAX_EXCLUDED_APP_LEN, MAX_FILE_CAP_MIB,
    MIN_FILE_CAP_MIB,
};
use hyphen_core::discovery::clean_name_chars;
use hyphen_core::node::MemberStatus;
use serde::{Deserialize, Serialize};

use crate::messages::RENAME_IN_GROUP;

/// Longest device name, in bytes (as the node stores it).
pub const MAX_NAME_BYTES: usize = 64;
/// Port used when a join address names none.
pub const DEFAULT_JOIN_PORT: u16 = 47600;
/// Longest host name of a join address.
const MAX_HOST_LEN: usize = 253;
const MIN_EXPIRY_SECS: i64 = 10;
const MAX_EXPIRY_SECS: i64 = 600;

const BAD_NAME: &str = "Nom invalide : 1 à 64 caractères, sans caractère de contrôle.";
const BAD_PORT: &str = "Port invalide (1 à 65535).";
const BAD_CAP: &str = "Taille maximale : 1 à 50 Mio.";
const BAD_EXPIRY: &str = "Durée d'expiration : 10 à 600 secondes.";
const TOO_MANY_APPS: &str = "Exclusions : 100 programmes au maximum.";
const BAD_FILE_TRANSFER: &str = "Mode de transfert inconnu.";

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
    pub version: String,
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
        }
    }
}

impl SettingsForm {
    /// Updates locked by policy: the stored choice stays as it is.
    pub fn keep_stored_updates(&mut self, current: &Config) {
        self.updates_enabled = current.updates_enabled;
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

pub fn settings_view(c: &Config, in_group: bool, updates_locked: bool) -> SettingsView {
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
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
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
            errors.push(field_error("deviceName", RENAME_IN_GROUP));
        } else if name.is_empty() || name.len() > MAX_NAME_BYTES || clean_name_chars(name) != name {
            errors.push(field_error("deviceName", BAD_NAME));
        } else {
            new.device_name = name.to_string();
        }
    }

    match u16::try_from(form.port) {
        Ok(port) if port >= 1 => new.port = port,
        _ => errors.push(field_error("port", BAD_PORT)),
    }

    match u32::try_from(form.file_cap_mib) {
        Ok(cap) if (MIN_FILE_CAP_MIB..=MAX_FILE_CAP_MIB).contains(&cap) => new.file_cap_mib = cap,
        _ => errors.push(field_error("fileCapMib", BAD_CAP)),
    }

    new.text_expiry_enabled = form.text_expiry_enabled;
    if (MIN_EXPIRY_SECS..=MAX_EXPIRY_SECS).contains(&form.text_expiry_secs) {
        new.text_expiry_secs = form.text_expiry_secs.unsigned_abs();
    } else if form.text_expiry_enabled {
        errors.push(field_error("textExpirySecs", BAD_EXPIRY));
    }

    let apps: Vec<String> = form
        .excluded_apps
        .iter()
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    // The cap first: an oversized list is one error, never one per entry.
    if apps.len() > MAX_EXCLUDED_APPS {
        errors.push(field_error("excludedApps", TOO_MANY_APPS));
    } else {
        for (i, app) in apps.iter().enumerate() {
            if !valid_app(app) {
                errors.push(field_error(
                    "excludedApps",
                    format!(
                        "Exclusion n° {} : nom de programme attendu, par exemple KeePass.exe.",
                        i + 1
                    ),
                ));
            }
        }
    }
    new.excluded_apps = apps;

    match form.file_transfer.as_str() {
        "differe" => new.file_transfer = FileTransfer::Differe,
        "immediat" => new.file_transfer = FileTransfer::Immediat,
        _ => errors.push(field_error("fileTransfer", BAD_FILE_TRANSFER)),
    }

    new.autostart = form.autostart;
    new.text_only = form.text_only;
    new.require_direct_pairing = form.require_direct_pairing;
    new.notify_received = form.notify_received;
    new.updates_enabled = form.updates_enabled;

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
    /// Sharing suspended by a pending removal (whatever `sharing` says).
    pub paused: bool,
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

pub fn member_views(members: &[MemberStatus], c: &Config) -> Vec<MemberView> {
    members
        .iter()
        .map(|m| {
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
                sharing: m.is_self || !c.sharing_disabled(&m.info.id),
                introduced_by,
                introducer_revoked: m.info.introducer_revoked,
                paused: m.paused,
            }
        })
        .collect()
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
    use hyphen_core::identity::DeviceId;
    use hyphen_core::membership::MemberInfo;

    fn form(c: &Config) -> SettingsForm {
        SettingsForm::from(&settings_view(c, false, false))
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
        assert_eq!(errors[0].message, BAD_PORT);
        assert_eq!(errors[1].message, BAD_CAP);
        assert_eq!(errors[2].message, BAD_EXPIRY);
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
                BAD_NAME,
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
        let v = settings_view(&c, false, true);
        assert!(v.updates_locked && !v.updates_enabled);
        let mut f = SettingsForm::from(&v);
        f.keep_stored_updates(&c);
        assert!(apply_form(&c, f, false).unwrap().updates_enabled);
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
        }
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
        let v = member_views(&members, &c);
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
        let v = settings_view(&Config::default(), true, false);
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
