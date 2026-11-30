//! French user-facing text. Nothing here ever receives clipboard content.

use std::collections::BTreeSet;

use hyphen_core::identity::{is_unreadable_identity, DeviceId};
use hyphen_core::membership::{PendingChange, PendingKind};
use hyphen_core::node::{
    GroupStopped, MemberStatus, NamedDevice, NodeError, NodeEvent, Rotation, RotationBlock,
    RotationInfo,
};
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

/// `RemovedElsewhere` without the names (the node always gives them:
/// [`removed_elsewhere_text`]).
const REMOVED_ELSEWHERE: &str = "Pour les autres machines du groupe, cette machine a été \
     retirée ; ce retrait attend votre approbation ici. En attendant, cette machine ne peut ni \
     ajouter ni retirer de machine.";

// The group texts of the application (`hyphen-app/src/messages.rs`), same sentences.
//
// Those that say to approve a machine or to switch sharing on (« Approuver »,
// page Machines) point at the application: this diagnostic CLI has no command for
// either, and asks no confirmation like the window's. The only approvals it
// records are those of its own pairings (`add`, `join`), without asking.

pub const GROUP_SATURATED: &str = "Le journal du groupe est plein (beaucoup trop d'ajouts et de \
     retraits, peut-être provoqués par une machine malveillante). Par sécurité, Hyphen ne \
     partage plus rien avec ce groupe. Quittez le groupe sur chaque machine, puis créez-en un \
     nouveau et ajoutez-y vos machines.";
pub const GROUP_OVERFULL: &str = "Le groupe compte plus de 16 machines (ajouts simultanés, ou \
     machine malveillante). Par sécurité, Hyphen ne partage plus rien avec ce groupe. Retirez \
     des machines (page Machines) ou créez un nouveau groupe.";
pub const STORAGE_FAILED: &str = "Hyphen ne peut pas enregistrer l'état du groupe sur ce disque \
     (disque plein ou accès refusé). Par sécurité, plus rien n'est partagé tant que \
     l'enregistrement échoue ; Hyphen réessaie automatiquement.";
pub const GROUP_FILE_CORRUPT: &str = "Le fichier du groupe de cette machine est endommagé : \
     Hyphen l'a mis de côté et ne l'utilise plus. Pour retrouver le groupe, ajoutez à nouveau \
     cette machine depuis une autre machine du groupe (Ajouter une machine), ou créez un \
     nouveau groupe.";

pub const GROUP_NOT_SAVED: &str = "Hyphen n'a pas pu enregistrer ce changement (disque plein \
     ou accès refusé) : rien n'a changé. Réessayez.";

pub fn strict_not_applied_text(cause: &str) -> String {
    format!("« Exiger un appairage direct » n'a pas pu être activé. {cause}")
}

/// `introducteur`: who added this machine; `None` when no machine can be named.
pub fn admission_lost_text(introducteur: Option<&str>) -> String {
    let why = match introducteur {
        Some(introducteur) => format!(
            " : « {introducteur} », la machine qui l'avait ajoutée, a été retirée du groupe sans \
             que cet ajout soit pris en compte (ajout fait pendant une coupure réseau, ou clé \
             volée)"
        ),
        None => String::new(),
    };
    format!(
        "Cette machine ne fait plus partie du groupe{why}. Hyphen ne partage plus rien avec ce \
         groupe. Pour revenir : quittez le groupe sur cette machine, puis faites-la rajouter \
         depuis une autre machine du groupe (Ajouter une machine)."
    )
}

/// `auteurs`: who signed the pending removals; `attente`: the machines whose
/// approval applies them. An empty list is never quoted.
pub fn removed_elsewhere_text(auteurs: &[String], attente: &[String]) -> String {
    let (same, auteurs_cites) = (same_names(auteurs, attente), auteurs.join(", "));
    let attente_citee = attente.join(", ");
    let par = match auteurs.is_empty() {
        true => String::new(),
        false => format!(" par « {auteurs_cites} »"),
    };
    let waits = match attente.is_empty() || same {
        true => "ce retrait attend votre approbation ici".to_string(),
        false => format!("ce retrait attend ici votre approbation de « {attente_citee} »"),
    };
    let approve = match attente.is_empty() {
        true => "les changements en attente".to_string(),
        false => format!("« {attente_citee} »"),
    };
    format!(
        "Pour les autres machines du groupe, cette machine a été retirée{par} ; {waits}. En \
         attendant, cette machine partage encore avec celles qui la reconnaissent, mais ne peut \
         ni ajouter ni retirer de machine. Pour régler la situation : approuvez {approve} (page \
         Machines, « Approuver ») ; si ce retrait est une erreur, faites ensuite rajouter cette \
         machine depuis une autre, ou créez un nouveau groupe."
    )
}

/// `auteurs`: who signed the pending removals; `attente`: the machines they wait
/// for. An empty list is never quoted.
pub fn paused_peer_text(named: bool, auteurs: &[String], attente: &[String]) -> String {
    const STAYS: &str = "Le partage restera suspendu tant qu'il est en attente.";
    if attente.is_empty() {
        let cause = match named {
            true => {
                "le retrait de cette machine a été demandé, et ce retrait attend votre \
                 approbation."
            }
            false => "un retrait qui attend votre approbation concerne aussi cette machine.",
        };
        return format!("Partage suspendu : {cause} {STAYS}");
    }
    let same = same_names(auteurs, attente);
    let (auteurs_cites, attente) = (auteurs.join(", "), attente.join(", "));
    let cause = match (named, auteurs.is_empty(), same) {
        (true, true, _) => {
            format!("le retrait de cette machine attend ici votre approbation de « {attente} ».")
        }
        (false, true, _) => format!(
            "un retrait qui attend ici votre approbation de « {attente} » concerne aussi cette \
             machine."
        ),
        (true, false, true) => format!(
            "« {attente} » a demandé le retrait de cette machine, et ce retrait attend votre \
             approbation."
        ),
        (false, false, true) => format!(
            "un retrait demandé par « {attente} », qui attend votre approbation, concerne aussi \
             cette machine."
        ),
        (true, false, false) => format!(
            "« {auteurs_cites} » a demandé le retrait de cette machine, et ce retrait attend \
             ici votre approbation de « {attente} »."
        ),
        (false, false, false) => format!(
            "un retrait demandé par « {auteurs_cites} », qui attend ici votre approbation de « \
             {attente} », concerne aussi cette machine."
        ),
    };
    format!("Partage suspendu : {cause} {STAYS}")
}

/// Whether two lists show the same set of names.
fn same_names(a: &[String], b: &[String]) -> bool {
    let set = |list: &[String]| list.iter().cloned().collect::<BTreeSet<_>>();
    set(a) == set(b)
}

/// The text of a change waiting for approval (`me`: this machine).
pub fn pending_change_text(
    change: &PendingChange,
    me: &DeviceId,
    name: impl Fn(&DeviceId) -> String,
) -> String {
    let signataire = name(&change.signer);
    let attente = change
        .waits_for
        .iter()
        .map(&name)
        .collect::<Vec<_>>()
        .join(", ");
    let signer_waits = change.waits_for.contains(&change.signer);
    if !signer_waits && change.waits_for.is_empty() {
        // The node always names a machine; an empty list is never quoted.
        let (did, pause) = match change.kind {
            PendingKind::Add { subject } => (
                format!("a ajouté « {} » au groupe", name(&subject)),
                String::new(),
            ),
            PendingKind::Revoke { subject } if subject == *me => (
                "a demandé le retrait de cette machine".to_string(),
                String::new(),
            ),
            PendingKind::Revoke { subject } => {
                let sujet = name(&subject);
                (
                    format!("a demandé le retrait de « {sujet} »"),
                    format!(
                        " ; par précaution, le partage avec « {sujet} » est suspendu tant que ce \
                         retrait est en attente"
                    ),
                )
            }
        };
        return format!(
            "« {signataire} » {did} après une modification que vous n'avez pas approuvée. Sans \
             effet ici tant qu'elle n'est pas approuvée{pause}."
        );
    }
    match (change.kind.clone(), signer_waits) {
        (PendingKind::Add { subject }, true) => format!(
            "« {signataire} » (introduite par une autre machine, non approuvée) a ajouté \
             « {} » au groupe. Sans effet ici tant que vous n'avez pas activé le partage avec \
             « {signataire} » (page Machines).",
            name(&subject)
        ),
        (PendingKind::Revoke { subject }, true) if subject == *me => format!(
            "« {signataire} » (non approuvée) a demandé le retrait de cette machine. Sans effet \
             tant que vous ne l'approuvez pas."
        ),
        (PendingKind::Revoke { subject }, true) => {
            let sujet = name(&subject);
            format!(
                "« {signataire} » (non approuvée) a demandé le retrait de « {sujet} ». Sans effet \
                 ici tant que vous n'avez pas activé le partage avec « {signataire} » ; par \
                 précaution, le partage avec « {sujet} » est suspendu tant que ce retrait est en \
                 attente."
            )
        }
        (PendingKind::Add { subject }, false) => format!(
            "« {signataire} » a ajouté « {} » au groupe après une modification faite par \
             « {attente} », que vous n'avez pas approuvée. Sans effet ici tant que vous n'avez \
             pas activé le partage avec « {attente} ».",
            name(&subject)
        ),
        (PendingKind::Revoke { subject }, false) if subject == *me => format!(
            "« {signataire} » a demandé le retrait de cette machine après une modification \
             faite par « {attente} », que vous n'avez pas approuvée. Sans effet ici tant que \
             vous n'avez pas activé le partage avec « {attente} »."
        ),
        (PendingKind::Revoke { subject }, false) => {
            let sujet = name(&subject);
            format!(
                "« {signataire} » a demandé le retrait de « {sujet} » après une modification \
                 faite par « {attente} », que vous n'avez pas approuvée. Sans effet ici tant que \
                 vous n'avez pas activé le partage avec « {attente} » ; par précaution, le \
                 partage avec « {sujet} » est suspendu tant que ce retrait est en attente."
            )
        }
    }
}

/// A device named by the node (raw log name) as the terminal shows it.
fn shown(named: &NamedDevice) -> String {
    let name = safe_name(named.1.trim());
    if name.is_empty() {
        named.0.short()
    } else {
        name
    }
}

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

/// Text shown by `reset-identity` before asking for confirmation, from what the
/// rotation can do now (`nom`: this machine's name, as `display_name` gives it).
pub fn reset_warning(info: &RotationInfo, nom: &str) -> String {
    const ASK: &str = "Tapez `oui` pour confirmer (toute autre réponse annule) :";
    const PAIR: &str = "il faudra ensuite rajouter cette machine (`add` sur une autre machine \
                        du groupe, `join` sur celle-ci).";
    let what = if !info.in_group {
        "Attention : cette machine va recevoir une nouvelle identité.\nLes machines qui \
         connaissaient l'ancienne ne la reconnaîtront plus."
            .to_string()
    } else {
        match info.blocked {
            Some(RotationBlock::Retired) => format!(
                "Attention : l'ancienne identité de cette machine a déjà signé son retrait du \
                 groupe (opération interrompue) ; la nouvelle identité va être créée.\nSi ce \
                 retrait n'a pas été confirmé, vérifiez depuis une autre machine du groupe que \
                 « {nom} » n'y figure plus, sinon révoquez-la (`revoke`) ; {PAIR}"
            ),
            Some(RotationBlock::Revoked | RotationBlock::NotAdmitted) => format!(
                "Attention : cette machine ne fait plus partie du groupe, il n'y a rien à \
                 retirer ; elle va recevoir une nouvelle identité.\nIl {}",
                &PAIR[3..]
            ),
            Some(RotationBlock::Saturated) => "Attention : le journal du groupe est plein et ce \
                 groupe ne partage plus rien ; cette machine va recevoir une nouvelle identité.\n\
                 Il faudra créer un nouveau groupe et y ajouter vos machines."
                .to_string(),
            Some(RotationBlock::LogFull) => "Attention : le journal du groupe est plein : \
                 l'ancienne identité ne peut pas être retirée et restera acceptée par ce groupe, \
                 dont plus aucune machine ne peut être retirée.\nCréez un nouveau groupe et \
                 ajoutez-y vos machines."
                .to_string(),
            None if info.removed_elsewhere => "Attention : une autre machine a retiré celle-ci du \
                 groupe (retrait en attente de votre approbation ici) : l'ancienne identité ne \
                 peut pas être retirée par cette machine.\nCette machine va quand même recevoir \
                 une nouvelle identité."
                .to_string(),
            None if info.reachable == 0 => format!(
                "Attention : aucune autre machine du groupe n'est connectée : l'ancienne \
                 identité ne peut pas être retirée maintenant et restera acceptée par les autres \
                 machines.\nEnsuite, révoquez « {nom} » depuis une autre machine du groupe \
                 (`revoke`) ; {PAIR}"
            ),
            None => format!(
                "Attention : cette machine va quitter son groupe et recevoir une nouvelle \
                 identité.\nL'ancienne identité sera d'abord retirée auprès de {} machine(s) \
                 connectée(s) du groupe : si l'une d'elles le confirme (jusqu'à 10 secondes \
                 d'attente), chaque machine du groupe qui reçoit ce retrait n'acceptera plus \
                 l'ancienne clé comme membre ; sinon, vérifiez ensuite depuis une autre machine \
                 du groupe que « {nom} » n'y figure plus. Une copie de l'ancienne clé pourrait \
                 toutefois encore retirer des machines : si elle a été volée, créez un nouveau \
                 groupe. Puis {}",
                info.reachable,
                &PAIR[3..]
            ),
        }
    };
    format!("{what}\n{ASK}")
}

/// Printed while `reset-identity` waits for another machine to confirm.
pub const RETIRING: &str =
    "Retrait de l'ancienne identité auprès des machines connectées (jusqu'à 10 s)…";

/// A device name as shown: cleaned (`safe_name`), trimmed, at most 64 bytes, and
/// `fallback` (its short id) when nothing is left. As the window does.
pub fn display_name(raw: &str, fallback: &str) -> String {
    let cleaned = safe_name(raw);
    let trimmed = cleaned.trim();
    let mut end = trimmed.len().min(64);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    match trimmed[..end].trim_end() {
        "" => fallback.to_string(),
        name => name.to_string(),
    }
}

/// What `reset-identity` says after a rotation that retired nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterRotation {
    /// Nothing to check (no group, or this machine was no longer a member).
    Plain,
    /// The old key may still be accepted: check from another machine.
    Check,
    /// The group log is full or saturated: a new group is needed.
    NewGroup,
}

/// What `reset-identity` did (the node retires the old identity first when a
/// connected member can confirm it). `after`: what to say when nothing was retired;
/// `machine`: the name of the machine that confirmed, `nom`: this machine's name
/// (both shown as given, cleaned).
pub fn rotation_result(
    rotation: &Rotation,
    after: AfterRotation,
    machine: &str,
    nom: &str,
) -> String {
    const NEXT: &str = "Relancez hyphen, puis appairez cette machine avec `add` ou `join`.";
    match rotation {
        Rotation::Retired { new_id, .. } => format!(
            "Ancienne identité retirée (confirmé par « {} »). Nouvelle identité créée ({}). {NEXT}",
            safe_name(machine),
            new_id.short()
        ),
        Rotation::NotRetired { new_id } if after == AfterRotation::NewGroup => format!(
            "Nouvelle identité créée ({}). Le journal du groupe étant plein, relancez hyphen, \
             puis créez un nouveau groupe (`add`) et ajoutez-y vos machines.",
            new_id.short()
        ),
        Rotation::NotRetired { new_id } if after == AfterRotation::Check => format!(
            "Nouvelle identité créée ({}), mais le retrait de l'ancienne n'a pas été confirmé : \
             vérifiez depuis une autre machine du groupe que « {} » n'y figure plus, sinon \
             retirez-la. {NEXT}",
            new_id.short(),
            safe_name(nom)
        ),
        Rotation::NotRetired { new_id } => {
            format!("Nouvelle identité créée ({}). {NEXT}", new_id.short())
        }
    }
}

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
        // Without `me`, never worded as a removal of this machine: see
        // `describe_event_for` (a pending change is never a self-revocation, so
        // its signer is never its subject).
        NodeEvent::PendingChange(change) => pending_change_text(change, &change.signer, name),
        NodeEvent::GroupSaturated => GROUP_SATURATED.to_string(),
        NodeEvent::GroupOverfull => GROUP_OVERFULL.to_string(),
        NodeEvent::StorageFailed => STORAGE_FAILED.to_string(),
        NodeEvent::GroupFileCorrupt => GROUP_FILE_CORRUPT.to_string(),
        NodeEvent::AdmissionLost { introducer } => {
            admission_lost_text(introducer.as_ref().map(&name).as_deref())
        }
        NodeEvent::StrictNotApplied { cause } => {
            strict_not_applied_text(&describe_error(&NodeError::Membership(*cause)))
        }
    }
}

/// [`describe_event`], with a pending removal of `me` (this machine) worded as such.
pub fn describe_event_for(
    event: &NodeEvent,
    me: &DeviceId,
    name: impl Fn(&DeviceId) -> String,
) -> String {
    match event {
        NodeEvent::PendingChange(change) => pending_change_text(change, me, name),
        other => describe_event(other, name),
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
        e if e.peer_paused().is_some() => e
            .peer_paused()
            .map(|p| {
                let all = |list: &[NamedDevice]| list.iter().map(shown).collect::<Vec<_>>();
                paused_peer_text(p.named, &all(&p.authors), &all(&p.waits_for))
            })
            .unwrap_or_default(),
        e if e.removed_elsewhere_by().is_some() => e
            .removed_elsewhere_by()
            .map(|r| {
                let all = |list: &[NamedDevice]| list.iter().map(shown).collect::<Vec<_>>();
                removed_elsewhere_text(&all(&r.authors), &all(&r.waits_for))
            })
            .unwrap_or_default(),
        e if e.is_group_not_saved() => GROUP_NOT_SAVED.to_string(),
        // Its text is the French message.
        NodeError::Io(e) if error.is_rotation_in_progress() => e.to_string(),
        NodeError::Io(e) if error.is_retirement_not_saved() => e.to_string(),
        NodeError::Io(e) if error.is_retirement_maybe_saved() => e.to_string(),
        e if e.is_rotation_aborted() => "Le groupe a changé pendant la création de la nouvelle identité : rien n'a été réinitialisé. Réessayez."
            .to_string(),
        e if e.is_rotation_changed() => {
            "La situation du groupe a changé : tapez de nouveau `reset-identity`.".to_string()
        }
        e if e.retired_not_reset().is_some() => e
            .retired_not_reset()
            .map(|r| {
                format!(
                    "Ancienne identité retirée (confirmé par « {} »), mais la nouvelle identité n'a pas pu être créée : réessayez `reset-identity`.",
                    display_name(&r.acked_by.1, &r.acked_by.0.short())
                )
            })
            .unwrap_or_default(),
        e if e.strict_not_applied().is_some() => e
            .strict_not_applied()
            .map(|cause| strict_not_applied_text(&describe_error(&NodeError::Membership(cause))))
            .unwrap_or_default(),
        e if e.group_stopped() == Some(GroupStopped::StorageFailed) => STORAGE_FAILED.to_string(),
        e if e.group_stopped() == Some(GroupStopped::Overfull) => GROUP_OVERFULL.to_string(),
        // Already a complete French message.
        NodeError::Io(e) if is_unreadable_identity(e) => e.to_string(),
        e @ NodeError::Io(_) if e.is_rename_pending() => RENAME_PENDING.to_string(),
        e @ NodeError::Io(_) if e.is_config_still_unreadable() => CONFIG_STILL_PAUSED.to_string(),
        // Its text is the complete French message.
        NodeError::Io(e) if error.is_join_cancelled() || error.is_join_in_progress() => {
            e.to_string()
        }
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
        if m.unapproved {
            out.push_str(" — partage désactivé : machine non approuvée (appairage direct exigé)");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyphen_core::membership::MemberInfo;

    /// Task 13 review (M6): the warning promises a retirement only when one will be
    /// made, names never come out empty, and every case asks for `oui`.
    #[test]
    fn reset_warnings_say_what_will_happen() {
        let info = |in_group, reachable, removed_elsewhere, blocked| RotationInfo {
            in_group,
            reachable,
            removed_elsewhere,
            blocked,
            group: None,
        };
        let promise = "n'acceptera plus l'ancienne clé comme membre";
        let retire = reset_warning(&info(true, 2, false, None), "Portable");
        assert!(retire.contains("auprès de 2 machine(s)") && retire.contains(promise));
        // Never more than the code does: a copy of the key can still remove.
        assert!(!retire.contains("plus jamais"));
        let copy = retire
            .find("Une copie de l'ancienne clé pourrait toutefois encore retirer")
            .expect(&retire);
        // « sinon » belongs to the confirmation, not to the stolen key.
        let otherwise = retire.find("; sinon, vérifiez").expect(&retire);
        assert!(otherwise < copy, "{retire}");
        assert!(retire[copy..].contains("si elle a été volée, créez un nouveau groupe."));
        // Only if a member confirms it (re-review M1).
        assert!(retire.contains("si l'une d'elles le confirme") && retire.contains("« Portable »"));
        // A full log: a new group, never « remove it » (re-review M3).
        let full = rotation_result(
            &Rotation::NotRetired {
                new_id: DeviceId([3; 32]),
            },
            AfterRotation::NewGroup,
            "",
            "Portable",
        );
        assert!(
            full.contains("nouveau groupe") && !full.contains("retirez"),
            "{full}"
        );
        let alone = reset_warning(&info(true, 0, false, None), "Portable");
        assert!(!alone.contains(promise) && !alone.contains("ne la reconnaîtront plus"));
        assert!(alone.contains("restera acceptée") && alone.contains("« Portable »"));
        for blocked in [
            RotationBlock::LogFull,
            RotationBlock::Saturated,
            RotationBlock::Retired,
            RotationBlock::Revoked,
            RotationBlock::NotAdmitted,
        ] {
            let text = reset_warning(&info(true, 0, false, Some(blocked)), "Portable");
            assert!(!text.contains(promise), "{blocked:?}: {text}");
            assert!(!text.contains("Il  "), "{text}");
            assert!(text.ends_with("Tapez `oui` pour confirmer (toute autre réponse annule) :"));
        }
        let elsewhere = reset_warning(&info(true, 1, true, None), "Portable");
        assert!(!elsewhere.contains(promise));
        let outside = reset_warning(&info(false, 0, false, None), "Portable");
        assert!(outside.contains("ne la reconnaîtront plus"));
        let id = DeviceId([7; 32]);
        assert_eq!(display_name("\u{202e} ", &id.short()), id.short());
        assert_eq!(display_name(" Bureau ", &id.short()), "Bureau");
        assert!(RETIRING.contains("10 s"));
    }

    /// Task 13: what `reset-identity` says, with the app's sentences.
    #[test]
    fn rotation_results_are_exact() {
        let (old, new) = (DeviceId([1; 32]), DeviceId([2; 32]));
        let next = "Relancez hyphen, puis appairez cette machine avec `add` ou `join`.";
        let retired = Rotation::Retired {
            acked_by: old,
            new_id: new,
        };
        assert_eq!(
            rotation_result(&retired, AfterRotation::Check, "Bureau\u{202e}", "Portable"),
            format!(
                "Ancienne identité retirée (confirmé par « Bureau »). Nouvelle identité créée \
                 ({}). {next}",
                new.short()
            )
        );
        let not = Rotation::NotRetired { new_id: new };
        assert_eq!(
            rotation_result(&not, AfterRotation::Check, "", "Portable"),
            format!(
                "Nouvelle identité créée ({}), mais le retrait de l'ancienne n'a pas été confirmé \
                 : vérifiez depuis une autre machine du groupe que « Portable » n'y figure plus, \
                 sinon retirez-la. {next}",
                new.short()
            )
        );
        assert_eq!(
            rotation_result(&not, AfterRotation::Plain, "", "Portable"),
            format!("Nouvelle identité créée ({}). {next}", new.short())
        );
    }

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
            paused: false,
            unapproved: false,
        }
    }

    #[test]
    fn an_unapproved_member_is_listed_with_sharing_off() {
        let mut v = status(2, "pc-v", true, false, false);
        v.unapproved = true;
        let text = format_peers(&[status(1, "pc-a", false, true, false), v]);
        assert!(text.contains(
            "pc-v  (connecté) — partage désactivé : machine non approuvée (appairage direct exigé)"
        ));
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
        let e = NodeError::Io(std::io::Error::other(hyphen_core::node::JoinInProgress));
        assert_eq!(
            describe_error(&e),
            "Une demande pour rejoindre un groupe est en cours : attendez sa fin."
        );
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
    fn group_texts_are_the_application_sentences() {
        use hyphen_core::membership::{PendingChange, PendingKind};
        let id = |b: u8| DeviceId([b; 32]);
        let name = |d: &DeviceId| match d.0[0] {
            1 => "Moi".to_string(),
            3 => "Portable".to_string(),
            _ => "Bureau".to_string(),
        };
        let pending = |subject: u8, waits: &[u8]| {
            NodeEvent::PendingChange(PendingChange {
                id: [0; 32],
                signer: id(3),
                kind: PendingKind::Revoke {
                    subject: id(subject),
                },
                waits_for: waits.iter().map(|b| id(*b)).collect(),
            })
        };
        assert_eq!(
            describe_event_for(&pending(1, &[3]), &id(1), name),
            "« Portable » (non approuvée) a demandé le retrait de cette machine. Sans effet tant \
             que vous ne l'approuvez pas."
        );
        assert_eq!(
            describe_event_for(&pending(4, &[3]), &id(1), name),
            "« Portable » (non approuvée) a demandé le retrait de « Bureau ». Sans effet ici tant \
             que vous n'avez pas activé le partage avec « Portable » ; par précaution, le partage \
             avec « Bureau » est suspendu tant que ce retrait est en attente."
        );
        assert_eq!(
            describe_event(&NodeEvent::GroupSaturated, name),
            "Le journal du groupe est plein (beaucoup trop d'ajouts et de retraits, peut-être \
             provoqués par une machine malveillante). Par sécurité, Hyphen ne partage plus rien \
             avec ce groupe. Quittez le groupe sur chaque machine, puis créez-en un nouveau et \
             ajoutez-y vos machines."
        );
        let paused = NodeError::Io(std::io::Error::other(hyphen_core::node::PeerPaused {
            peer: id(4),
            named: true,
            authors: vec![(id(3), "Portable".into())],
            waits_for: vec![(id(3), "Portable".into())],
        }));
        // Author and machine to approve differ.
        let differ = NodeError::Io(std::io::Error::other(hyphen_core::node::PeerPaused {
            peer: id(4),
            named: false,
            authors: vec![(id(3), "Portable".into())],
            waits_for: vec![(id(4), "Bureau".into())],
        }));
        assert_eq!(
            describe_error(&differ),
            "Partage suspendu : un retrait demandé par « Portable », qui attend ici votre \
             approbation de « Bureau », concerne aussi cette machine. Le partage restera \
             suspendu tant qu'il est en attente."
        );
        let (a, c, none) = (vec!["A".to_string()], vec!["C".to_string()], Vec::new());
        assert_eq!(
            paused_peer_text(true, &a, &c),
            "Partage suspendu : « A » a demandé le retrait de cette machine, et ce retrait \
             attend ici votre approbation de « C ». Le partage restera suspendu tant qu'il est \
             en attente."
        );
        assert_eq!(
            paused_peer_text(true, &none, &c),
            "Partage suspendu : le retrait de cette machine attend ici votre approbation de \
             « C ». Le partage restera suspendu tant qu'il est en attente."
        );
        assert_eq!(
            paused_peer_text(false, &none, &c),
            "Partage suspendu : un retrait qui attend ici votre approbation de « C » concerne \
             aussi cette machine. Le partage restera suspendu tant qu'il est en attente."
        );
        // Sets of the names as shown.
        let (ab, ba) = (
            vec!["A".to_string(), "B".to_string()],
            vec!["B".to_string(), "A".to_string(), "A".to_string()],
        );
        assert!(!paused_peer_text(true, &ab, &ba).contains("approbation de"));
        assert!(!removed_elsewhere_text(&ab, &ba).contains("approbation de"));
        assert_eq!(
            describe_error(&paused),
            "Partage suspendu : « Portable » a demandé le retrait de cette machine, et ce retrait \
             attend votre approbation. Le partage restera suspendu tant qu'il est en attente."
        );
        let removed = |authors: u8, waits: u8| {
            describe_error(&NodeError::Io(std::io::Error::other(
                hyphen_core::node::RemovedElsewhereBy {
                    authors: vec![(id(authors), String::new())],
                    waits_for: vec![(id(waits), "Bureau".into())],
                },
            )))
        };
        // A machine without a name: its short id. Authors and waited for differ.
        assert_eq!(
            removed(3, 4),
            format!(
                "Pour les autres machines du groupe, cette machine a été retirée par « {} » ; \
                 ce retrait attend ici votre approbation de « Bureau ». En attendant, cette \
                 machine partage encore avec celles qui la reconnaissent, mais ne peut ni \
                 ajouter ni retirer de machine. Pour régler la situation : approuvez « Bureau » \
                 (page Machines, « Approuver ») ; si ce retrait est une erreur, faites ensuite \
                 rajouter cette machine depuis une autre, ou créez un nouveau groupe.",
                id(3).short()
            )
        );
        assert_eq!(
            removed_elsewhere_text(&["C".to_string()], &["C".to_string()]),
            "Pour les autres machines du groupe, cette machine a été retirée par « C » ; ce \
             retrait attend votre approbation ici. En attendant, cette machine partage encore \
             avec celles qui la reconnaissent, mais ne peut ni ajouter ni retirer de machine. \
             Pour régler la situation : approuvez « C » (page Machines, « Approuver ») ; si ce \
             retrait est une erreur, faites ensuite rajouter cette machine depuis une autre, ou \
             créez un nouveau groupe."
        );
        // No list of names is ever quoted empty.
        let none: Vec<String> = Vec::new();
        let waiting = |waits: &[u8], subject: u8| {
            pending_change_text(
                &PendingChange {
                    id: [0; 32],
                    signer: id(3),
                    kind: PendingKind::Revoke {
                        subject: id(subject),
                    },
                    waits_for: waits.iter().map(|b| id(*b)).collect(),
                },
                &id(1),
                name,
            )
        };
        let after = "après une modification que vous n'avez pas approuvée. Sans effet ici tant \
                     qu'elle n'est pas approuvée";
        assert_eq!(
            waiting(&[], 1),
            format!("« Portable » a demandé le retrait de cette machine {after}.")
        );
        assert_eq!(
            waiting(&[], 4),
            format!(
                "« Portable » a demandé le retrait de « Bureau » {after} ; par précaution, le \
                 partage avec « Bureau » est suspendu tant que ce retrait est en attente."
            )
        );
        let added = PendingChange {
            id: [0; 32],
            signer: id(3),
            kind: PendingKind::Add { subject: id(4) },
            waits_for: Default::default(),
        };
        assert_eq!(
            pending_change_text(&added, &id(1), name),
            format!("« Portable » a ajouté « Bureau » au groupe {after}.")
        );
        for text in [
            removed_elsewhere_text(&none, &none),
            removed_elsewhere_text(&["C".to_string()], &none),
            removed_elsewhere_text(&none, &["C".to_string()]),
            paused_peer_text(true, &["C".to_string()], &none),
            paused_peer_text(false, &none, &none),
        ] {
            assert!(!text.contains("« »") && !text.contains("«  »"), "{text}");
        }
        assert_eq!(
            paused_peer_text(true, &["C".to_string()], &none),
            "Partage suspendu : le retrait de cette machine a été demandé, et ce retrait attend \
             votre approbation. Le partage restera suspendu tant qu'il est en attente."
        );
        assert_eq!(
            paused_peer_text(false, &none, &none),
            "Partage suspendu : un retrait qui attend votre approbation concerne aussi cette \
             machine. Le partage restera suspendu tant qu'il est en attente."
        );
        let lost = |introducer| describe_event(&NodeEvent::AdmissionLost { introducer }, name);
        assert_eq!(
            lost(Some(id(3))),
            "Cette machine ne fait plus partie du groupe : « Portable », la machine qui l'avait \
             ajoutée, a été retirée du groupe sans que cet ajout soit pris en compte (ajout fait \
             pendant une coupure réseau, ou clé volée). Hyphen ne partage plus rien avec ce \
             groupe. Pour revenir : quittez le groupe sur cette machine, puis faites-la \
             rajouter depuis une autre machine du groupe (Ajouter une machine)."
        );
        assert_eq!(
            lost(None),
            "Cette machine ne fait plus partie du groupe. Hyphen ne partage plus rien avec ce \
             groupe. Pour revenir : quittez le groupe sur cette machine, puis faites-la \
             rajouter depuis une autre machine du groupe (Ajouter une machine)."
        );
        assert_eq!(
            describe_event(&NodeEvent::StorageFailed, name),
            STORAGE_FAILED
        );
        assert_eq!(
            describe_error(&NodeError::Io(std::io::Error::other(
                hyphen_core::node::GroupNotSaved
            ))),
            "Hyphen n'a pas pu enregistrer ce changement (disque plein ou accès refusé) : rien \
             n'a changé. Réessayez."
        );
        assert_eq!(
            describe_event(
                &NodeEvent::StrictNotApplied {
                    cause: hyphen_core::membership::MembershipError::LogFull
                },
                name
            ),
            "« Exiger un appairage direct » n'a pas pu être activé. Le journal du groupe est \
             plein : plus aucun ajout ni retrait n'est possible. Créez un nouveau groupe sur une \
             machine et ajoutez-y les autres."
        );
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
