//! French user-facing text. Nothing here ever receives clipboard content.

use hyphen_core::identity::{is_unreadable_identity, DeviceId};
use hyphen_core::node::{MemberStatus, NodeError, NodeEvent};
use hyphen_core::pairing::PairError;
use hyphen_core::sync::SkipReason;
use hyphen_core::transfer::FetchFailure;
use hyphen_core::transport::TransportError;

use hyphen_core::membership::MembershipError;

pub const HELP: &str = "\
Commandes :
  add                          ouvre un code d'appairage (valable 2 minutes) pour une autre machine
  nearby                       liste les machines détectées sur le réseau local
  join <n° ou ip:port> <code>  rejoint le groupe d'une machine (n° = numéro donné par `nearby`)
  peers                        liste les machines du groupe et leur état
  connect <ip:port>            ajoute une adresse à contacter
  revoke <début d'identifiant> exclut une machine du groupe
  leave                        quitte le groupe
  reset-identity               nouvelle identité pour cette machine (après une révocation)
  pause / resume               suspend / reprend la synchronisation
  help                         affiche cette aide
  quit                         quitte (Ctrl+C fonctionne aussi)";

const REVOKED: &str = "Cette machine a été révoquée de ce groupe et ne peut pas y revenir avec \
     son identité actuelle. Pour la rajouter, tapez `reset-identity` (nouvelle identité), \
     relancez hyphen, puis appairez-la de nouveau.";

const GROUP_FULL: &str = "Le groupe est complet (10 machines au maximum).";

const LOG_FULL: &str = "Le journal du groupe est plein : plus aucun ajout ni retrait n'est \
     possible. Créez un nouveau groupe sur une machine et ajoutez-y les autres.";

/// Task 9 rule 12 (Task 10 gives the full text, with the names of the signers).
const REMOVED_ELSEWHERE: &str = "Pour les autres machines du groupe, cette machine a été \
     retirée ; ce retrait attend votre approbation ici. En attendant, cette machine ne peut ni \
     ajouter ni retirer de machine.";

/// Shown at start-up when another node (the application or another `hyphen`) holds
/// the instance lock of the data folder.
pub const ALREADY_RUNNING: &str = "Hyphen est déjà lancé pour ce dossier de données \
     (application ou autre hyphen). Utilisez --data-dir pour une seconde instance de test.";

/// Start-up failed: `port` is taken. The instance lock is per user and per data
/// folder, so another Windows user's Hyphen is only met here.
pub fn port_in_use(port: u16) -> String {
    format!(
        "Le port UDP {port} est déjà utilisé sur cette machine (Hyphen d'un autre \
         utilisateur Windows ou autre application). Relancez avec --port <autre port>."
    )
}

/// Shown at start-up when `config.toml` exists but cannot be read.
pub const INVALID_CONFIG: &str = "Attention : config.toml est illisible ou mal formé. Le \
     fichier ne sera pas modifié et le partage démarre en pause. Corrigez-le ou supprimez-le, \
     puis tapez `resume` : le fichier est alors relu et ses réglages appliqués.";

/// Shown at start while a Hyphen 0.1.x group is set aside and no group exists.
pub const OLD_GROUP_NOTICE: &str = "Hyphen 0.2.0 utilise un nouveau format de groupe, \
     incompatible avec les versions 0.1. Votre ancien groupe n'est plus utilisé sur cette \
     machine. Mettez à jour Hyphen sur toutes vos machines, puis créez un nouveau groupe sur \
     l'une d'elles et ajoutez-y les autres (`add`, puis `join` sur chacune).";

/// A Hyphen 0.1.x machine tried to pair while the code was open.
pub const OUTDATED_PAIRING_ATTEMPT: &str = "Une machine utilisant une version antérieure de \
     Hyphen (0.1) a tenté de rejoindre le groupe. Mettez-la à jour en 0.2.0, puis recommencez \
     l'appairage.";

/// `join` reached a machine that runs Hyphen 0.1.x.
pub const OUTDATED_PEER: &str = "L'autre machine utilise une version antérieure de Hyphen \
     (0.1). Mettez-la à jour en 0.2.0, puis recommencez l'appairage.";

/// Text shown by `reset-identity` before asking for confirmation.
pub const RESET_WARNING: &str = "\
Attention : cette machine va quitter son groupe et recevoir une nouvelle identité.
Les autres machines ne la reconnaîtront plus : il faudra l'appairer de nouveau.
Tapez `oui` pour confirmer (toute autre réponse annule) :";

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

pub fn describe_event(event: &NodeEvent, name: impl Fn(&DeviceId) -> String) -> String {
    match event {
        NodeEvent::PeerConnected(id) => format!("{} est connecté.", name(id)),
        NodeEvent::PeerDisconnected(id) => format!("{} est déconnecté.", name(id)),
        NodeEvent::MemberJoined {
            name: n,
            sharing_enabled: false,
            ..
        } => format!(
            "{} a rejoint le groupe (partage désactivé : appairage direct exigé).",
            safe_name(n)
        ),
        NodeEvent::MemberJoined { name: n, .. } => {
            format!("{} a rejoint le groupe.", safe_name(n))
        }
        // Not printed (see `is_silent`).
        NodeEvent::Received { .. } => String::new(),
        NodeEvent::MemberRevoked(id) => format!("{} a été révoqué du groupe.", name(id)),
        NodeEvent::SelfRevoked => {
            "Cette machine a été révoquée du groupe par un autre membre.".to_string()
        }
        NodeEvent::Skipped(SkipReason::TooLarge) => {
            "Contenu non partagé : trop volumineux.".to_string()
        }
        NodeEvent::Skipped(SkipReason::ImageTooLarge) => {
            "Image non partagée : taille maximale réglée dépassée.".to_string()
        }
        NodeEvent::Skipped(SkipReason::FilesTooLarge) => {
            "Fichiers non partagés : taille maximale réglée dépassée ou plus de 10 000 éléments."
                .to_string()
        }
        NodeEvent::Skipped(SkipReason::TextOnly) => {
            "Contenu non partagé : le mode texte seul est activé.".to_string()
        }
        NodeEvent::Skipped(SkipReason::OverUserCap) => {
            "Contenu reçu non accepté : taille maximale réglée dépassée.".to_string()
        }
        NodeEvent::Skipped(SkipReason::FilesUnsupported) => {
            "Fichiers non partagés : lien, nom ou chemin non pris en charge, ou fichier illisible."
                .to_string()
        }
        NodeEvent::Skipped(SkipReason::SourceUnresponsive) => {
            "Copie pas encore partagée : un disque ou un partage réseau ne répond pas. Elle le \
             sera dès qu'il répondra, sauf si le presse-papiers change d'ici là."
                .to_string()
        }
        NodeEvent::Skipped(SkipReason::RateLimited(id)) => format!(
            "Contenu de {} ignoré : trop d'envois en peu de temps.",
            name(id)
        ),
        NodeEvent::Skipped(SkipReason::Malformed(id)) => {
            format!("Contenu de {} ignoré : message invalide.", name(id))
        }
        NodeEvent::IncompatiblePeer(id) => {
            format!("{} utilise une version incompatible de Hyphen.", name(id))
        }
        NodeEvent::TransferFailed(failure) => {
            format!("Collage impossible : {}", paste_reason(*failure))
        }
        NodeEvent::ReceptionFailed { image, failure } => reception_failed(*image, *failure),
        NodeEvent::OutdatedPairingAttempt => OUTDATED_PAIRING_ATTEMPT.to_string(),
    }
}

/// Why a paste of received files or of a large image failed (`differe`).
fn paste_reason(failure: FetchFailure) -> &'static str {
    match failure {
        FetchFailure::Busy => "la machine source est occupée, réessayez.",
        other => common_reason(other),
    }
}

fn common_reason(failure: FetchFailure) -> &'static str {
    match failure {
        FetchFailure::SourceGone => {
            "la machine source n'est plus disponible ou a copié autre chose."
        }
        FetchFailure::Changed => "les fichiers ont changé sur la machine source.",
        FetchFailure::Busy => "la machine source est occupée.",
        FetchFailure::Timeout => "le transfert a dépassé le délai.",
        FetchFailure::NoSpace => "espace disque insuffisant.",
        FetchFailure::Corrupt => "les données reçues sont invalides.",
        FetchFailure::Io => "les fichiers reçus n'ont pas pu être écrits.",
    }
}

/// Why received files or a received large image were not transferred at reception
/// (`immediat`: nothing was pasted, nothing to retry by pasting).
fn reception_failed(image: bool, failure: FetchFailure) -> String {
    let reason = match (image, failure) {
        (true, FetchFailure::Changed) => "l'image a changé sur la machine source.",
        (true, FetchFailure::Io) => "l'image reçue n'a pas pu être enregistrée.",
        (_, other) => common_reason(other),
    };
    if image {
        format!("Image reçue non transférée : {reason}")
    } else {
        format!("Fichiers reçus non transférés : {reason}")
    }
}

pub fn describe_error(error: &NodeError) -> String {
    match error {
        NodeError::Membership(e) => match e {
            MembershipError::NoGroup => {
                "Cette machine n'appartient à aucun groupe (utilisez `add` ou `join`).".to_string()
            }
            MembershipError::AlreadyInGroup => {
                "Cette machine appartient déjà à un groupe (utilisez `leave` pour le quitter)."
                    .to_string()
            }
            MembershipError::NotMember => "Cette machine n'est pas membre du groupe.".to_string(),
            MembershipError::SelfRevoke => {
                "Impossible de se révoquer soi-même (utilisez `leave`).".to_string()
            }
            MembershipError::LastPeer => {
                "Impossible de révoquer la dernière machine du groupe.".to_string()
            }
            MembershipError::GroupFull => GROUP_FULL.to_string(),
            MembershipError::Revoked => REVOKED.to_string(),
            MembershipError::LogFull => LOG_FULL.to_string(),
            MembershipError::RemovedElsewhere => REMOVED_ELSEWHERE.to_string(),
        },
        NodeError::Pair(e) => match e {
            PairError::WrongCode => "Appairage refusé : code incorrect.".to_string(),
            PairError::Expired => {
                "Appairage refusé : l'autre machine n'a aucun code valide ouvert (il a pu \
                 expirer) ; sur l'autre machine, tapez `add` pour obtenir un nouveau code."
                    .to_string()
            }
            PairError::Revoked => REVOKED.to_string(),
            PairError::GroupFull => GROUP_FULL.to_string(),
            PairError::TooManyAttempts => {
                "Appairage refusé : trop de tentatives ; sur l'autre machine, tapez `add` pour \
                 obtenir un nouveau code."
                    .to_string()
            }
            PairError::Protocol => "Appairage échoué : réponse inattendue.".to_string(),
            PairError::Io => "Appairage échoué : connexion impossible ou interrompue.".to_string(),
            PairError::Internal => {
                "Appairage échoué : erreur interne sur la machine hôte (le code était correct). \
                 Consultez ses journaux, puis, sur l'autre machine, tapez `add` pour obtenir \
                 un nouveau code."
                    .to_string()
            }
            PairError::OutdatedPeer => OUTDATED_PEER.to_string(),
        },
        NodeError::Transport(e) => format!("Erreur réseau : {e}"),
        // Already a complete French message.
        NodeError::Io(e) if is_unreadable_identity(e) => e.to_string(),
        e @ NodeError::Io(_) if e.is_rename_pending() => RENAME_PENDING.to_string(),
        e @ NodeError::Io(_) if e.is_config_still_unreadable() => CONFIG_STILL_PAUSED.to_string(),
        // Its text is the complete French message.
        NodeError::Io(e) if error.is_join_cancelled() => e.to_string(),
        NodeError::Io(e) => format!("Erreur : {e}"),
    }
}

/// `resume` refused: `config.toml`, read again, is still unreadable.
pub const CONFIG_STILL_PAUSED: &str = "config.toml est toujours illisible : le partage reste \
     en pause. Corrigez-le ou supprimez-le, puis tapez `resume`.";

/// `resume` read the repaired (or deleted) `config.toml` again.
pub const CONFIG_RELOADED: &str = "config.toml relu : ses réglages sont appliqués.";

/// `resume` read a `config.toml` whose port or device name differs from the ones in
/// use: they apply after a restart (pairing waits for it after a rename).
pub const RESTART_FOR_CONFIG: &str = "Le nom ou le port de config.toml sera utilisé après un \
     redémarrage de hyphen (quittez puis relancez-le).";

/// Same with `--port`: only the name waits for the restart (the node then never
/// asks one for the port, which the same `--port` keeps).
pub const RESTART_FOR_NAME: &str = "Le nom de config.toml sera utilisé après un redémarrage \
     de hyphen (quittez puis relancez-le).";

/// The restart notice of a `resume` that read `config.toml` again.
pub fn restart_for_config(port_overridden: bool) -> &'static str {
    if port_overridden {
        RESTART_FOR_NAME
    } else {
        RESTART_FOR_CONFIG
    }
}

/// `add` / `join` refused: a new device name waits for a restart.
pub const RENAME_PENDING: &str =
    "Redémarrez Hyphen pour appliquer le nouveau nom avant d'appairer.";

/// Answer to `connect <addr>`: the address is always saved, but nothing is dialed
/// before this machine belongs to a group.
pub fn connect_message(addr: std::net::SocketAddr, in_group: bool) -> String {
    if in_group {
        format!("Adresse {addr} ajoutée, connexion en cours.")
    } else {
        format!(
            "Adresse {addr} enregistrée. Pas encore de groupe : utilisez `join` ou `add` \
             (la connexion se fera ensuite)."
        )
    }
}

/// `nearby` found nothing; `mdns` tells whether discovery is running at all.
pub fn nearby_empty_message(mdns: bool) -> &'static str {
    if mdns {
        "Aucune machine détectée sur le réseau local."
    } else {
        "La découverte automatique est désactivée (option --no-mdns) : `nearby` ne trouve \
         rien. Utilisez `join <ip:port> <code>` ou `connect <ip:port>`."
    }
}

/// Reading the commands from the console failed: the program stops.
pub fn stdin_error(error: &std::io::Error) -> String {
    format!("Lecture des commandes impossible ({error}) : arrêt de hyphen.")
}

/// Extra advice after a failed `join`: no answer at all usually means the other
/// PC's firewall drops the traffic.
pub fn join_hint(error: &NodeError) -> Option<&'static str> {
    matches!(error, NodeError::Transport(TransportError::TimedOut)).then_some(
        "Aucune réponse de l'autre machine. Vérifiez sur les deux PC que la règle de pare-feu \
         « Hyphen » est créée (voir le README) et que le réseau est en profil Privé \
         (Paramètres > Réseau et Internet > Wi-Fi ou Ethernet > Type de profil réseau : Privé).",
    )
}

/// One line per member, ourselves first as listed by the node.
pub fn format_peers(members: &[MemberStatus]) -> String {
    if members.iter().all(|m| m.is_self) {
        return "Aucune autre machine dans le groupe.".to_string();
    }
    let mut out = String::from("Machines du groupe :");
    for m in members {
        let state = if m.is_self {
            "cette machine"
        } else if m.connected {
            "connecté"
        } else {
            "non connecté"
        };
        out.push_str(&format!(
            "\n  {}  {}  ({state})",
            m.info.id.short(),
            safe_name(&m.info.name)
        ));
        if m.info.introducer_revoked {
            out.push_str(" — introduit par une machine révoquée");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyphen_core::membership::MemberInfo;

    #[test]
    fn restart_notice_leaves_out_a_port_given_with_the_option() {
        assert!(restart_for_config(false).contains("Le nom ou le port"));
        let notice = restart_for_config(true);
        assert!(notice.starts_with("Le nom de config.toml") && !notice.contains("port"));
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
        }
    }

    #[test]
    fn already_running_message_is_exact() {
        assert_eq!(
            ALREADY_RUNNING,
            "Hyphen est déjà lancé pour ce dossier de données (application ou autre \
             hyphen). Utilisez --data-dir pour une seconde instance de test."
        );
    }

    #[test]
    fn port_in_use_message_names_the_port_and_the_option() {
        let text = port_in_use(5000);
        assert!(text.contains("5000") && text.contains("--port"), "{text}");
        assert_eq!(
            text,
            "Le port UDP 5000 est déjà utilisé sur cette machine (Hyphen d'un autre \
             utilisateur Windows ou autre application). Relancez avec --port <autre port>."
        );
    }

    #[test]
    fn a_cancelled_join_is_shown_as_is() {
        let e = NodeError::Io(std::io::Error::other(hyphen_core::node::JoinCancelled));
        assert!(describe_error(&e).starts_with("Appairage annulé"));
    }

    #[test]
    fn invalid_config_warning_says_the_file_is_kept() {
        assert!(INVALID_CONFIG.contains("config.toml"));
        assert!(INVALID_CONFIG.contains("ne sera pas modifié"));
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
            hint.contains("pare-feu") && hint.contains("Privé"),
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
        assert!(full.contains("complet"));
        assert_eq!(describe_error(&NodeError::Pair(PairError::GroupFull)), full);
        assert!(describe_error(&NodeError::Pair(PairError::Expired)).contains("`add`"));
        let internal = describe_error(&NodeError::Pair(PairError::Internal));
        assert!(
            internal.contains("erreur interne sur la machine hôte"),
            "{internal}"
        );
        assert!(!internal.contains("code incorrect"), "{internal}");
    }

    #[test]
    fn hyphen_0_1_machines_and_groups_are_named() {
        assert_eq!(
            describe_error(&NodeError::Pair(PairError::OutdatedPeer)),
            "L'autre machine utilise une version antérieure de Hyphen (0.1). Mettez-la à jour \
             en 0.2.0, puis recommencez l'appairage."
        );
        assert_eq!(
            describe_event(&NodeEvent::OutdatedPairingAttempt, |_| String::new()),
            "Une machine utilisant une version antérieure de Hyphen (0.1) a tenté de rejoindre \
             le groupe. Mettez-la à jour en 0.2.0, puis recommencez l'appairage."
        );
        assert!(OLD_GROUP_NOTICE.starts_with(
            "Hyphen 0.2.0 utilise un nouveau format de groupe, incompatible avec les versions \
             0.1. Votre ancien groupe n'est plus utilisé sur cette machine."
        ));
        assert!(OLD_GROUP_NOTICE.contains("`add`"));
    }

    #[test]
    fn unreadable_identity_is_explained_in_french() {
        let e = NodeError::Io(std::io::Error::other(
            hyphen_core::identity::UnreadableIdentity,
        ));
        let text = describe_error(&e);
        assert!(text.starts_with("identité illisible"), "{text}");
        assert!(text.contains("group.pb"), "{text}");
    }

    #[test]
    fn displayed_names_never_carry_bidi_controls() {
        let text = format_peers(&[
            status(1, "pc-a", false, true, false),
            status(2, "pc\u{202E}b\u{2066}", true, false, false),
        ]);
        assert!(text.contains("pcb  (connecté)"), "{text}");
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
        assert_eq!(joined, "xy a rejoint le groupe.");
    }

    #[test]
    fn connect_without_group_says_to_join_or_add() {
        let addr = "10.0.0.1:47600".parse().unwrap();
        let alone = connect_message(addr, false);
        assert!(
            alone.contains("Pas encore de groupe : utilisez `join` ou `add`"),
            "{alone}"
        );
        assert!(!alone.contains("connexion en cours"), "{alone}");
        assert!(connect_message(addr, true).contains("connexion en cours"));
    }

    #[test]
    fn nearby_explains_disabled_discovery() {
        assert!(nearby_empty_message(false).contains("découverte automatique est désactivée"));
        assert!(nearby_empty_message(false).contains("--no-mdns"));
        assert_eq!(
            nearby_empty_message(true),
            "Aucune machine détectée sur le réseau local."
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
            assert!(text.contains("sur l'autre machine"), "{text}");
            assert!(
                !text.contains("demandez un nouveau code avec `add`"),
                "{text}"
            );
        }
    }

    #[test]
    fn stdin_error_is_french() {
        let text = stdin_error(&std::io::Error::other("boom"));
        assert!(
            text.starts_with("Lecture des commandes impossible"),
            "{text}"
        );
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
        assert!(text.contains("pc-a  (cette machine)"));
        assert!(text.contains("pc-b  (connecté)"));
        assert!(text.contains("pc-c  (non connecté) — introduit par une machine révoquée"));
        assert_eq!(
            format_peers(&[status(1, "pc-a", false, true, false)]),
            "Aucune autre machine dans le groupe."
        );
    }

    #[test]
    fn events_are_short_french_sentences() {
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
            "pc-b a rejoint le groupe."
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
            "pc-b a rejoint le groupe (partage désactivé : appairage direct exigé)."
        );
        assert!(is_silent(&NodeEvent::Received { from: id }));
        let pending = NodeError::Io(std::io::Error::other(hyphen_core::node::RenamePending));
        assert_eq!(
            describe_error(&pending),
            "Redémarrez Hyphen pour appliquer le nouveau nom avant d'appairer."
        );
        assert!(!is_silent(&NodeEvent::PeerConnected(id)));
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::TooLarge), name),
            "Contenu non partagé : trop volumineux."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::ImageTooLarge), name),
            "Image non partagée : taille maximale réglée dépassée."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::FilesTooLarge), name),
            "Fichiers non partagés : taille maximale réglée dépassée ou plus de 10 000 éléments."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::TextOnly), name),
            "Contenu non partagé : le mode texte seul est activé."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::OverUserCap), name),
            "Contenu reçu non accepté : taille maximale réglée dépassée."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::FilesUnsupported), name),
            "Fichiers non partagés : lien, nom ou chemin non pris en charge, ou fichier illisible."
        );
        assert_eq!(
            describe_event(&NodeEvent::Skipped(SkipReason::SourceUnresponsive), name),
            "Copie pas encore partagée : un disque ou un partage réseau ne répond pas. Elle le \
             sera dès qu'il répondra, sauf si le presse-papiers change d'ici là."
        );
    }

    #[test]
    fn transfer_failures_have_their_own_message() {
        let name = |_: &DeviceId| "pc-b".to_string();
        for (failure, text) in [
            (
                FetchFailure::SourceGone,
                "Collage impossible : la machine source n'est plus disponible ou a copié autre chose.",
            ),
            (
                FetchFailure::Changed,
                "Collage impossible : les fichiers ont changé sur la machine source.",
            ),
            (
                FetchFailure::Busy,
                "Collage impossible : la machine source est occupée, réessayez.",
            ),
            (
                FetchFailure::Timeout,
                "Collage impossible : le transfert a dépassé le délai.",
            ),
            (
                FetchFailure::NoSpace,
                "Collage impossible : espace disque insuffisant.",
            ),
            (
                FetchFailure::Corrupt,
                "Collage impossible : les données reçues sont invalides.",
            ),
            (
                FetchFailure::Io,
                "Collage impossible : les fichiers reçus n'ont pas pu être écrits.",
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
            "Fichiers reçus non transférés : la machine source n'est plus disponible ou a \
             copié autre chose."
        );
        assert_eq!(
            files(FetchFailure::Busy),
            "Fichiers reçus non transférés : la machine source est occupée."
        );
        assert_eq!(
            image(FetchFailure::Timeout),
            "Image reçue non transférée : le transfert a dépassé le délai."
        );
        assert_eq!(
            image(FetchFailure::Io),
            "Image reçue non transférée : l'image reçue n'a pas pu être enregistrée."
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
                assert!(!text.contains("Collage"), "{text}");
                assert!(!text.contains("réessayez"), "{text}");
            }
        }
    }
}
