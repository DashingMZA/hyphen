//! What the tray icon shows (state, tooltip, menu), computed from a [`Status`]
//! without any UI library.

use hyphen_core::discovery::clean_name_chars;

use crate::app_core::Status;
use crate::settings::display_name;
use crate::tr;

/// Longest version text shown in the menu, in characters.
const MAX_LABEL_CHARS: usize = 64;

/// The labels of the menu that do not depend on the status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuLabels {
    pub add: String,
    pub join: String,
    pub settings: String,
    pub machines: String,
    pub quit: String,
}

/// [`MenuLabels`] in the current language.
pub fn menu_labels() -> MenuLabels {
    MenuLabels {
        add: menu_text(&tr!("tray-add")),
        join: menu_text(&tr!("tray-join")),
        settings: menu_text(&tr!("tray-settings")),
        machines: menu_text(&tr!("tray-machines")),
        quit: menu_text(&tr!("tray-quit")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    Actif,
    EnPause,
    AucunPair,
}

/// Pause wins; no connected machine -> `AucunPair`.
pub fn tray_state(paused: bool, connected: usize) -> TrayState {
    if paused {
        TrayState::EnPause
    } else if connected == 0 {
        TrayState::AucunPair
    } else {
        TrayState::Actif
    }
}

pub fn tooltip(state: TrayState, connected: usize) -> String {
    match state {
        TrayState::Actif => tr!("tray-tooltip-active", count = connected),
        TrayState::EnPause => tr!("tray-tooltip-paused"),
        TrayState::AucunPair => tr!("tray-tooltip-none"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineLine {
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuModel {
    pub pause_label: String,
    pub machines: Vec<MachineLine>,
    /// « Installer la mise à jour {version} » when an update is ready.
    pub update: Option<String>,
}

/// A native menu label shows `&` as a mnemonic marker: `&&` shows one `&`.
/// Applied to the whole label, translated words included.
fn menu_text(text: &str) -> String {
    text.replace('&', "&&")
}

/// A peer-supplied name as the menu shows it: the same cleaning, length cap and
/// « Machine <id court> » fallback as the settings window and the toasts. Not yet
/// escaped for the menu: the whole line is.
fn member_label(raw: &str, short_id: &str) -> String {
    display_name(raw, &tr!("machine-fallback-name", id = short_id))
}

/// The update version as shown: no control or bidi characters, at most 64 chars.
fn version_label(raw: &str) -> String {
    clean_name_chars(raw)
        .chars()
        .take(MAX_LABEL_CHARS)
        .collect()
}

pub fn menu_model(status: &Status, update_version: Option<&str>) -> MenuModel {
    let mut machines: Vec<MachineLine> = status
        .members
        .iter()
        .filter(|m| !m.is_self)
        .map(|m| {
            let name = member_label(&m.info.name, &m.info.id.short());
            let line = if m.connected {
                tr!("tray-machine-connected", name = name)
            } else {
                tr!("tray-machine-disconnected", name = name)
            };
            MachineLine {
                label: menu_text(&line),
            }
        })
        .collect();
    if machines.is_empty() {
        machines.push(MachineLine {
            label: menu_text(&tr!("tray-no-other-machine")),
        });
    }
    let pause_label = if status.paused {
        tr!("tray-resume")
    } else {
        tr!("tray-pause")
    };
    MenuModel {
        pause_label: menu_text(&pause_label),
        machines,
        update: update_version
            .map(|v| menu_text(&tr!("tray-install-update", version = version_label(v)))),
    }
}

#[cfg(test)]
mod tests {
    use hyphen_core::identity::DeviceId;
    use hyphen_core::membership::MemberInfo;
    use hyphen_core::node::MemberStatus;

    use super::*;

    fn member(byte: u8, name: &str, connected: bool, is_self: bool) -> MemberStatus {
        MemberStatus {
            info: MemberInfo {
                id: DeviceId([byte; 32]),
                name: name.to_string(),
                introduced_by: None,
                introducer_revoked: false,
            },
            connected,
            is_self,
            paused: false,
            unapproved: false,
        }
    }

    fn status(paused: bool, members: Vec<MemberStatus>) -> Status {
        Status {
            paused,
            connected: members.iter().filter(|m| !m.is_self && m.connected).count(),
            in_group: members.len() > 1,
            members,
        }
    }

    fn labels(model: &MenuModel) -> Vec<&str> {
        model.machines.iter().map(|m| m.label.as_str()).collect()
    }

    #[test]
    fn three_states() {
        assert_eq!(tray_state(true, 3), TrayState::EnPause);
        assert_eq!(tray_state(false, 0), TrayState::AucunPair);
        assert_eq!(tray_state(false, 2), TrayState::Actif);
        assert_eq!(
            tooltip(TrayState::Actif, 1),
            "Hyphen — actif (1 machine connectée)"
        );
        assert_eq!(
            tooltip(TrayState::Actif, 2),
            "Hyphen — actif (2 machines connectées)"
        );
        assert_eq!(tooltip(TrayState::EnPause, 2), "Hyphen — en pause");
        assert_eq!(
            tooltip(TrayState::AucunPair, 0),
            "Hyphen — aucune machine connectée"
        );
    }

    #[test]
    fn menu_lists_other_members_with_clean_names() {
        let s = status(
            false,
            vec![
                member(1, "moi", false, true),
                member(2, "pc\u{202e}b", true, false),
                member(3, "pc-c", false, false),
            ],
        );
        let model = menu_model(&s, None);
        assert_eq!(labels(&model), ["pcb — connectée", "pc-c — non connectée"]);
        assert_eq!(model.pause_label, "Mettre en pause");
        assert_eq!(model.update, None);

        let empty = menu_model(&status(false, vec![]), None);
        assert_eq!(labels(&empty), ["Aucune autre machine"]);
        let alone = menu_model(&status(false, vec![member(1, "moi", false, true)]), None);
        assert_eq!(labels(&alone), ["Aucune autre machine"]);

        let paused = menu_model(&status(true, vec![]), Some("1.2.0"));
        assert_eq!(paused.pause_label, "Reprendre");
        assert_eq!(
            paused.update.as_deref(),
            Some("Installer la mise à jour 1.2.0")
        );
    }

    #[test]
    fn long_names_are_cut_like_everywhere_else() {
        // settings::display_name: at most 64 bytes, on a character boundary.
        let long = "é".repeat(100);
        let model = menu_model(&status(false, vec![member(2, &long, true, false)]), None);
        assert_eq!(
            model.machines[0].label,
            format!("{} — connectée", "é".repeat(32))
        );
    }

    #[test]
    fn ampersands_are_escaped_for_the_native_menu() {
        let model = menu_model(
            &status(false, vec![member(2, "R&D", true, false)]),
            Some("1.2.0&x"),
        );
        assert_eq!(labels(&model), ["R&&D — connectée"]);
        assert_eq!(
            model.update.as_deref(),
            Some("Installer la mise à jour 1.2.0&&x")
        );
    }

    #[test]
    fn an_invisible_name_falls_back_to_the_short_id() {
        let invisible = "\u{200b}\u{202e}\u{feff} \u{2066}";
        let s = status(false, vec![member(0xab, invisible, false, false)]);
        let model = menu_model(&s, None);
        assert_eq!(labels(&model), ["Machine abababab — non connectée"]);
    }
}
