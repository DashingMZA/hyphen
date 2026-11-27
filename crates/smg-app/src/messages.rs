//! French error texts of the settings window (node errors in the GUI's words: no
//! command names). Notification texts live with the notifications.

use std::io;

use smg_core::identity::is_unreadable_identity;
use smg_core::membership::MembershipError;
use smg_core::node::NodeError;
use smg_core::pairing::PairError;
use smg_core::transport::TransportError;

/// `open_pairing` / `join` refused: a new device name waits for a restart.
pub const RENAME_PENDING: &str =
    "Redémarrez share-my-glue pour appliquer le nouveau nom avant d'appairer.";
/// A device id that is not (or no longer) another member of the group.
pub const UNKNOWN_MACHINE: &str = "Machine inconnue.";
/// `config.toml` was unreadable at start and is still there: never overwritten.
pub const CONFIG_UNREADABLE: &str =
    "Réglages non enregistrés : config.toml est illisible. Corrigez-le ou supprimez-le, puis réessayez.";
/// A save refused because the name changed while in a group.
pub const RENAME_IN_GROUP: &str = "Quittez le groupe pour renommer cette machine.";
/// The port changed: the shell restarts the application.
pub const RESTART_FOR_PORT: &str =
    "Le port sera utilisé après le redémarrage de Share My Glue (automatique).";
/// The device name changed: the shell restarts the application.
pub const RESTART_FOR_NAME: &str =
    "Le nouveau nom sera utilisé après le redémarrage de Share My Glue (automatique).";
/// The join address could not be read.
pub const BAD_ADDRESS: &str =
    "Adresse invalide : saisissez par exemple 192.168.1.5 ou pc-bureau:47600.";
/// The join address names no reachable host.
pub const UNKNOWN_HOST: &str =
    "Adresse introuvable : vérifiez le nom de l'autre machine ou saisissez son adresse IP.";
/// The chosen nearby machine is no longer announced.
pub const NEARBY_GONE: &str = "Cette machine n'est plus visible sur le réseau : choisissez-la de \
     nouveau ou saisissez son adresse.";
/// The window sent arguments that could not be read.
pub const BAD_REQUEST: &str = "Demande invalide : rouvrez la fenêtre et réessayez.";

const REVOKED: &str = "Cette machine a été révoquée de ce groupe et ne peut pas y revenir avec \
     son identité actuelle. Pour la rajouter, créez une nouvelle identité (page Machines), \
     puis appairez-la de nouveau.";
const GROUP_FULL: &str = "Le groupe est complet (10 machines au maximum).";
const NEW_CODE: &str = "Sur l'autre machine, cliquez sur « Ajouter une machine » pour obtenir \
     un nouveau code.";

/// The save of `config.toml` was refused because the file was invalid at start.
pub fn is_config_unreadable(error: &NodeError) -> bool {
    matches!(error, NodeError::Io(e) if e.kind() == io::ErrorKind::InvalidData
        && e.to_string().contains("config.toml"))
}

/// `s` with its first character in upper case.
fn sentence(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// A node error as one French message for the window (never a Rust `Debug`).
pub fn describe_error(error: &NodeError) -> String {
    match error {
        NodeError::Membership(e) => match e {
            MembershipError::NoGroup => "Cette machine n'appartient à aucun groupe.".to_string(),
            MembershipError::AlreadyInGroup => "Cette machine appartient déjà à un groupe : \
                 quittez-le d'abord (page Machines)."
                .to_string(),
            MembershipError::NotMember => {
                "Cette machine n'est pas (ou plus) membre du groupe.".to_string()
            }
            MembershipError::SelfRevoke => {
                "Impossible de révoquer cette machine elle-même : utilisez « Quitter le groupe »."
                    .to_string()
            }
            MembershipError::LastPeer => {
                "Impossible de révoquer la dernière machine du groupe.".to_string()
            }
            MembershipError::GroupFull => GROUP_FULL.to_string(),
            MembershipError::Revoked => REVOKED.to_string(),
        },
        NodeError::Pair(e) => match e {
            PairError::WrongCode => "Appairage refusé : code incorrect.".to_string(),
            PairError::Expired => "Aucun code valide n'est ouvert sur l'autre machine : cliquez \
                 sur « Ajouter une machine » sur celle-ci."
                .to_string(),
            PairError::TooManyAttempts => {
                format!("Appairage refusé : trop de tentatives. {NEW_CODE}")
            }
            PairError::Revoked => REVOKED.to_string(),
            PairError::GroupFull => GROUP_FULL.to_string(),
            PairError::Protocol => "Appairage échoué : réponse inattendue.".to_string(),
            PairError::Io => "Appairage échoué : connexion impossible ou interrompue.".to_string(),
            PairError::Internal => format!(
                "Appairage échoué : erreur interne sur l'autre machine (le code était correct). \
                 {NEW_CODE}"
            ),
        },
        NodeError::Transport(e) => match e {
            TransportError::TimedOut => "Aucune réponse de l'autre machine : vérifiez la règle \
                 de pare-feu et le profil réseau Privé (voir la documentation d'installation)."
                .to_string(),
            TransportError::Bind(e) => format!(
                "Le port réseau est indisponible : une autre application l'utilise peut-être \
                 ({e})."
            ),
            TransportError::UnexpectedPeer | TransportError::NoPeerCertificate => {
                "Connexion refusée : l'autre machine n'a pas présenté l'identité attendue."
                    .to_string()
            }
            TransportError::Connect(e) => format!("Connexion impossible ({e})."),
        },
        e @ NodeError::Io(_) if e.is_rename_pending() => RENAME_PENDING.to_string(),
        e if is_config_unreadable(e) => CONFIG_UNREADABLE.to_string(),
        // Already a complete French message.
        NodeError::Io(e) if is_unreadable_identity(e) => sentence(&e.to_string()),
        NodeError::Io(e) => {
            let text = e.to_string();
            if text == "node stopped" {
                "Share My Glue est en cours d'arrêt.".to_string()
            } else if text.starts_with("identité réinitialisée") {
                "Nouvelle identité créée : Share My Glue doit redémarrer avant d'appairer cette \
                 machine."
                    .to_string()
            } else {
                format!("Erreur : {text}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn config_refusal_is_recognized() {
        let e = NodeError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "config.toml was invalid when loaded; not overwritten",
        ));
        assert_eq!(describe_error(&e), CONFIG_UNREADABLE);
        assert!(!is_config_unreadable(&NodeError::Io(io::Error::other("x"))));
    }
}
