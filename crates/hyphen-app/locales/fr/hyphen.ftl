# Hyphen : traduction française. Le fichier de référence est ../en/hyphen.ftl :
# il porte les commentaires destinés aux traducteurs.
# Un message tient sur une seule ligne (un retour à la ligne serait affiché).

language-name = Français

-new-code = Sur l'autre machine, ouvrez « Ajouter une machine » et cliquez sur « Afficher un code » pour obtenir un nouveau code.
-sharing-stays-paused = Le partage restera suspendu tant qu'il est en attente.

## Tray icon

tray-add = Ajouter une machine…
tray-join = Rejoindre un groupe…
tray-settings = Réglages…
tray-machines = Machines connectées
tray-quit = Quitter
tray-pause = Mettre en pause
tray-resume = Reprendre
tray-no-other-machine = Aucune autre machine
tray-machine-connected = { $name } — connectée
tray-machine-disconnected = { $name } — non connectée
tray-install-update = Installer la mise à jour { $version }
tray-tooltip-active = { $count ->
    [1] Hyphen — actif (1 machine connectée)
   *[other] Hyphen — actif ({ $count } machines connectées)
}
tray-tooltip-paused = Hyphen — en pause
tray-tooltip-none = Hyphen — aucune machine connectée
machine-fallback-name = Machine { $id }

## Settings window: error texts

rename-pending = Redémarrez Hyphen pour appliquer le nouveau nom avant d'appairer.
restarting = Hyphen redémarre…
unknown-machine = Machine inconnue.
config-unreadable = Réglages non enregistrés : config.toml est illisible. Corrigez-le ou supprimez-le, puis réessayez.
config-paused = Réglages illisibles : le partage est en pause. Corrigez ou supprimez config.toml, puis reprenez.
config-still-paused = config.toml est toujours illisible : le partage reste en pause. Corrigez-le ou supprimez-le, puis reprenez.
settings-not-saved = Réglages non enregistrés. { $cause }
rename-in-group = Quittez le groupe pour renommer cette machine.
restart-for-port = Le port sera utilisé après le redémarrage de Hyphen (automatique).
restart-for-name = Le nouveau nom sera utilisé après le redémarrage de Hyphen (automatique).
bad-address = Adresse invalide : saisissez par exemple 192.168.1.5 ou pc-bureau:47600.
unknown-host = Adresse introuvable : vérifiez le nom de l'autre machine ou saisissez son adresse IP.
nearby-gone = Cette machine n'est plus visible sur le réseau : choisissez-la de nouveau ou saisissez son adresse.
bad-request = Demande invalide : rouvrez la fenêtre et réessayez.
autostart-not-changed = Démarrage automatique non modifié.
bad-name = Nom invalide : 1 à 64 caractères, sans caractère de contrôle.
bad-port = Port invalide (1 à 65535).
bad-cap = Taille maximale : 1 à 50 Mio.
bad-zoom = Zoom : 50 à 200 %.
bad-expiry = Durée d'expiration : 10 à 600 secondes.
too-many-apps = Exclusions : 100 programmes au maximum.
bad-excluded-app = Exclusion n° { $number } : nom de programme attendu, par exemple KeePass.exe.
bad-file-transfer = Mode de transfert inconnu.
bad-language = Langue inconnue.

## Break with Hyphen 0.1

old-group-notice = Hyphen 0.2.0 utilise un nouveau format de groupe, incompatible avec les versions 0.1. Votre ancien groupe n'est plus utilisé sur cette machine. Mettez à jour Hyphen sur toutes vos machines, puis créez un nouveau groupe sur l'une d'elles et ajoutez-y les autres (Ajouter une machine).
outdated-pairing-attempt = Une machine utilisant une version antérieure de Hyphen (0.1) a tenté de rejoindre le groupe. Mettez-la à jour en 0.2.0, puis recommencez l'appairage.
outdated-peer = L'autre machine utilise une version antérieure de Hyphen (0.1). Mettez-la à jour en 0.2.0, puis recommencez l'appairage.

## States of the group

revoked = Cette machine a été révoquée de ce groupe et ne peut pas y revenir avec son identité actuelle. Pour la rajouter, créez une nouvelle identité (page Machines), puis appairez-la de nouveau.
group-full = Le groupe est complet (10 machines au maximum).
log-full = Le journal du groupe est plein : plus aucun ajout ni retrait n'est possible. Créez un nouveau groupe sur une machine et ajoutez-y les autres.
removed-elsewhere-unnamed = Pour les autres machines du groupe, cette machine a été retirée ; ce retrait attend votre approbation ici. En attendant, cette machine ne peut ni ajouter ni retirer de machine.
group-saturated = Le journal du groupe est plein (beaucoup trop d'ajouts et de retraits, peut-être provoqués par une machine malveillante). Par sécurité, Hyphen ne partage plus rien avec ce groupe. Quittez le groupe sur chaque machine, puis créez-en un nouveau et ajoutez-y vos machines.
group-overfull = Le groupe compte plus de 16 machines (ajouts simultanés, ou machine malveillante). Par sécurité, Hyphen ne partage plus rien avec ce groupe. Retirez des machines (page Machines) ou créez un nouveau groupe.
storage-failed = Hyphen ne peut pas enregistrer l'état du groupe sur ce disque (disque plein ou accès refusé). Par sécurité, plus rien n'est partagé tant que l'enregistrement échoue ; Hyphen réessaie automatiquement.
group-not-saved = Hyphen n'a pas pu enregistrer ce changement (disque plein ou accès refusé) : rien n'a changé. Réessayez.
strict-not-applied = « Exiger un appairage direct » n'a pas pu être activé. { $cause }
group-file-corrupt = Le fichier du groupe de cette machine est endommagé : Hyphen l'a mis de côté et ne l'utilise plus. Pour retrouver le groupe, ajoutez à nouveau cette machine depuis une autre machine du groupe (Ajouter une machine), ou créez un nouveau groupe.
admission-lost-by = Cette machine ne fait plus partie du groupe : « { $introducer } », la machine qui l'avait ajoutée, a été retirée du groupe sans que cet ajout soit pris en compte (ajout fait pendant une coupure réseau, ou clé volée). Hyphen ne partage plus rien avec ce groupe. Pour revenir : quittez le groupe sur cette machine, puis faites-la rajouter depuis une autre machine du groupe (Ajouter une machine).
admission-lost = Cette machine ne fait plus partie du groupe. Hyphen ne partage plus rien avec ce groupe. Pour revenir : quittez le groupe sur cette machine, puis faites-la rajouter depuis une autre machine du groupe (Ajouter une machine).
removed-elsewhere = Pour les autres machines du groupe, cette machine a été retirée{ $has_authors ->
    [yes] { " " }par « { $authors } »
   *[no] { "" }
} ; { $waits ->
    [named] ce retrait attend ici votre approbation de « { $waiting } »
   *[here] ce retrait attend votre approbation ici
}. En attendant, cette machine partage encore avec celles qui la reconnaissent, mais ne peut ni ajouter ni retirer de machine. Pour régler la situation : approuvez { $has_waiting ->
    [yes] « { $waiting } »
   *[no] les changements en attente
} (page Machines, « Approuver ») ; si ce retrait est une erreur, faites ensuite rajouter cette machine depuis une autre, ou créez un nouveau groupe.

paused-named = Partage suspendu : le retrait de cette machine a été demandé, et ce retrait attend votre approbation. { -sharing-stays-paused }
paused-other = Partage suspendu : un retrait qui attend votre approbation concerne aussi cette machine. { -sharing-stays-paused }
paused-named-waiting = Partage suspendu : le retrait de cette machine attend ici votre approbation de « { $waiting } ». { -sharing-stays-paused }
paused-other-waiting = Partage suspendu : un retrait qui attend ici votre approbation de « { $waiting } » concerne aussi cette machine. { -sharing-stays-paused }
paused-named-same = Partage suspendu : « { $waiting } » a demandé le retrait de cette machine, et ce retrait attend votre approbation. { -sharing-stays-paused }
paused-other-same = Partage suspendu : un retrait demandé par « { $waiting } », qui attend votre approbation, concerne aussi cette machine. { -sharing-stays-paused }
paused-named-authors = Partage suspendu : « { $authors } » a demandé le retrait de cette machine, et ce retrait attend ici votre approbation de « { $waiting } ». { -sharing-stays-paused }
paused-other-authors = Partage suspendu : un retrait demandé par « { $authors } », qui attend ici votre approbation de « { $waiting } », concerne aussi cette machine. { -sharing-stays-paused }

approve-confirm = Approuver « { $name } ({ $short }) » ? Les changements que cette machine a signés dans le groupe, retraits compris, s'appliqueront ici. Cette approbation ne peut pas être annulée tant que vous restez dans ce groupe.
strict-off-confirm = Désactiver « Exiger un appairage direct » ? Tous les changements en attente s'appliqueront ici immédiatement, retraits compris.
self-revoked = Cette machine a été révoquée du groupe. Machines > Nouvelle identité pour la rajouter.

## Changes waiting for approval

pending-add-signer-waits = « { $signer } » (introduite par une autre machine, non approuvée) a ajouté « { $subject } » au groupe. Sans effet ici tant que vous n'avez pas activé le partage avec « { $signer } » (page Machines).
pending-revoke-signer-waits = « { $signer } » (non approuvée) a demandé le retrait de « { $subject } ». Sans effet ici tant que vous n'avez pas activé le partage avec « { $signer } » ; par précaution, le partage avec « { $subject } » est suspendu tant que ce retrait est en attente.
pending-revoke-me-signer-waits = « { $signer } » (non approuvée) a demandé le retrait de cette machine. Sans effet tant que vous ne l'approuvez pas.
pending-add-after = « { $signer } » a ajouté « { $subject } » au groupe après une modification faite par « { $waiting } », que vous n'avez pas approuvée. Sans effet ici tant que vous n'avez pas activé le partage avec « { $waiting } ».
pending-revoke-after = « { $signer } » a demandé le retrait de « { $subject } » après une modification faite par « { $waiting } », que vous n'avez pas approuvée. Sans effet ici tant que vous n'avez pas activé le partage avec « { $waiting } » ; par précaution, le partage avec « { $subject } » est suspendu tant que ce retrait est en attente.
pending-revoke-me-after = « { $signer } » a demandé le retrait de cette machine après une modification faite par « { $waiting } », que vous n'avez pas approuvée. Sans effet ici tant que vous n'avez pas activé le partage avec « { $waiting } ».
pending-add-unnamed = « { $signer } » a ajouté « { $subject } » au groupe après une modification que vous n'avez pas approuvée. Sans effet ici tant qu'elle n'est pas approuvée.
pending-revoke-unnamed = « { $signer } » a demandé le retrait de « { $subject } » après une modification que vous n'avez pas approuvée. Sans effet ici tant qu'elle n'est pas approuvée ; par précaution, le partage avec « { $subject } » est suspendu tant que ce retrait est en attente.
pending-revoke-me-unnamed = « { $signer } » a demandé le retrait de cette machine après une modification que vous n'avez pas approuvée. Sans effet ici tant qu'elle n'est pas approuvée.

pending-summary = { $count ->
    [1] 1 autre changement attend
   *[other] { $count } autres changements attendent
} votre approbation (page Machines).
pending-more = Et { $count ->
    [1] 1 autre changement
   *[other] { $count } autres changements
} en attente.
joined-summary = { $count ->
    [1] 1 autre machine a rejoint
   *[other] { $count } autres machines ont rejoint
} le groupe (page Machines).
removed-summary = { $count ->
    [1] 1 autre machine a été retirée
   *[other] { $count } autres machines ont été retirées
} du groupe (page Machines).

## New identity

rotation-not-in-group = Créer une nouvelle identité ? Les machines qui connaissaient l'ancienne ne la reconnaîtront plus. Hyphen redémarrera.
identity-created = Nouvelle identité créée : Hyphen redémarre.
rotation-reachable = Créer une nouvelle identité ? Hyphen retirera d'abord l'ancienne identité de cette machine auprès de { $count } machine(s) connectée(s) du groupe : si l'une d'elles le confirme (Hyphen attend jusqu'à 10 secondes), chaque machine du groupe qui reçoit ce retrait n'acceptera plus l'ancienne clé comme membre ; sinon, Hyphen vous dira de vérifier depuis une autre machine du groupe que « { $name } » n'y figure plus. Une copie de l'ancienne clé pourrait toutefois encore retirer des machines : si elle a été volée, créez un nouveau groupe. Cette machine quittera le groupe ; il faudra l'y rajouter (Ajouter une machine). Hyphen redémarrera.
rotation-unreachable = Aucune autre machine du groupe n'est connectée : l'ancienne identité ne peut pas être retirée maintenant et restera acceptée par les autres machines. Après l'opération, retirez « { $name } » depuis une autre machine (page Machines, « Révoquer »). Créer quand même une nouvelle identité ?
rotation-removed-elsewhere = { $has_authors ->
    [yes] Cette machine a été retirée du groupe par « { $authors } »
   *[no] Une autre machine a retiré celle-ci du groupe
} ({ $waits ->
    [named] retrait qui attend ici votre approbation de « { $waiting } »
   *[here] retrait en attente de votre approbation ici
}) : l'ancienne identité ne peut pas être retirée par cette machine. Créer quand même une nouvelle identité ?
rotation-retired = Ancienne identité retirée (confirmé par « { $machine } »). Nouvelle identité créée : Hyphen redémarre.
rotation-not-retired = Nouvelle identité créée, mais le retrait de l'ancienne n'a pas été confirmé : vérifiez depuis une autre machine du groupe que « { $name } » n'y figure plus, sinon retirez-la. Hyphen redémarre.
rotation-self-retired = L'ancienne identité de cette machine a déjà signé son retrait du groupe (opération interrompue). Créer la nouvelle identité ? Si ce retrait n'a pas été confirmé, vérifiez depuis une autre machine du groupe que « { $name } » n'y figure plus, sinon retirez-la (page Machines, « Révoquer »). Il faudra rajouter cette machine (Ajouter une machine). Hyphen redémarrera.
rotation-not-a-member = Cette machine n'est plus membre du groupe : il n'y a rien à retirer. Créer une nouvelle identité ? Il faudra ensuite rajouter cette machine depuis une autre machine du groupe (Ajouter une machine). Hyphen redémarrera.
rotation-saturated = Le journal du groupe est plein et ce groupe ne partage plus rien : il n'y a rien à retirer. Créer une nouvelle identité ? Il faudra créer un nouveau groupe et y ajouter vos machines. Hyphen redémarrera.
rotation-log-full = Le journal du groupe est plein : l'ancienne identité ne peut pas être retirée, et aucune machine ne peut plus être retirée de ce groupe. Créer quand même une nouvelle identité ? L'ancienne clé restera acceptée par ce groupe : créez un nouveau groupe et ajoutez-y vos machines. Hyphen redémarrera.
rotation-done-pair-again = Nouvelle identité créée : rajoutez cette machine depuis une autre machine du groupe (Ajouter une machine). Hyphen redémarre.
rotation-done-new-group = Nouvelle identité créée : créez un nouveau groupe et ajoutez-y vos machines. Hyphen redémarre.
retirement-not-saved = Hyphen n'a pas pu enregistrer le retrait de l'ancienne clé (disque plein ou accès refusé) : rien n'a changé. Réessayez.
retirement-maybe-saved = Hyphen n'a pas pu confirmer l'enregistrement du retrait de l'ancienne clé : il est peut-être déjà enregistré sur ce disque. Aucune nouvelle identité n'a été créée et plus rien n'est partagé tant que le disque n'accepte pas l'enregistrement ; Hyphen réessaie automatiquement.
rotation-in-progress = La création d'une nouvelle identité est en cours : réessayez dans quelques secondes.
rotation-aborted = Le groupe a changé pendant la création de la nouvelle identité : rien n'a été réinitialisé. Réessayez.
rotation-changed = La situation du groupe a changé : confirmez de nouveau la nouvelle identité.
rotation-retired-not-reset = Ancienne identité retirée (confirmé par « { $machine } »), mais la nouvelle identité n'a pas pu être créée : réessayez (page Machines, « Nouvelle identité »).

## Errors

error-no-group = Cette machine n'appartient à aucun groupe.
error-already-in-group = Cette machine appartient déjà à un groupe : quittez-le d'abord (page Machines).
error-not-member = Cette machine n'est pas (ou plus) membre du groupe.
error-self-revoke = Impossible de révoquer cette machine elle-même : utilisez « Quitter le groupe ».
error-last-peer = Impossible de révoquer la dernière machine du groupe.
error-pair-wrong-code = Appairage refusé : code incorrect.
error-pair-expired = Aucun code valide n'est ouvert sur l'autre machine : sur celle-ci, ouvrez « Ajouter une machine » et cliquez sur « Afficher un code ».
error-pair-too-many-attempts = Appairage refusé : trop de tentatives. { -new-code }
error-pair-protocol = Appairage échoué : réponse inattendue.
error-pair-io = Appairage échoué : connexion impossible ou interrompue.
error-pair-internal = Appairage échoué : erreur interne sur l'autre machine (le code était correct). { -new-code }
error-no-answer = Aucune réponse de l'autre machine : vérifiez la règle de pare-feu et le profil réseau Privé (voir la documentation d'installation).
error-port-unavailable = Le port réseau est indisponible : une autre application l'utilise peut-être.
error-unexpected-identity = Connexion refusée : l'autre machine n'a pas présenté l'identité attendue.
error-connect = Connexion impossible avec l'autre machine.
error-stopping = Hyphen est en cours d'arrêt.
error-join-cancelled = Appairage annulé : cette machine a quitté le groupe ou changé d'identité pendant l'appairage.
error-join-in-progress = Une demande pour rejoindre un groupe est en cours : attendez sa fin.
error-identity-reset = Nouvelle identité créée : Hyphen doit redémarrer avant d'appairer cette machine.
error-unreadable-identity = Identité illisible : la clé de cette machine ne peut pas être lue (autre compte Windows, ou fichiers copiés depuis un autre PC ?). Elle n'a pas été remplacée, car cette machine appartient à un groupe. Pour repartir de zéro, supprimez `group.pb` dans le dossier des données puis relancez hyphen : une nouvelle identité sera créée et la machine devra être appairée de nouveau.
error-unexpected = Une erreur inattendue est survenue (le détail est dans les journaux de Hyphen).

## Network profile warning (pages "Add a machine" and "Join a group")

network-public = Profil réseau Public ({ $networks }) : la règle de pare-feu de Hyphen ne s'y applique pas, les autres machines ne peuvent donc probablement pas joindre ce PC. Si ce réseau est de confiance (domicile, bureau), passez-le en Privé.

## Notifications

toast-paste-failed = Collage impossible : { $reason }
toast-image-not-received = Image reçue non transférée : { $reason }
toast-files-not-received = Fichiers reçus non transférés : { $reason }
reason-source-gone = la machine source n'est plus disponible ou a copié autre chose.
reason-changed = les fichiers ont changé sur la machine source.
reason-busy = la machine source est occupée.
reason-busy-retry = la machine source est occupée, réessayez.
reason-timeout = le transfert a dépassé le délai.
reason-no-space = espace disque insuffisant.
reason-corrupt = les données reçues sont invalides.
reason-io = les fichiers reçus n'ont pas pu être écrits.
reason-image-changed = l'image a changé sur la machine source.
reason-image-io = l'image reçue n'a pas pu être enregistrée.
toast-too-large = Contenu non partagé : trop volumineux.
toast-image-too-large = Image non partagée : trop volumineuse.
toast-files-too-large = Fichiers non partagés : plus de 10 000 éléments, ou taille maximale dépassée alors que les gros fichiers sont désactivés.
toast-files-unsupported = Fichiers non partagés : lien, nom ou chemin non pris en charge, ou fichier illisible.
toast-text-only = Contenu non partagé : le mode texte seul est activé.
toast-over-user-cap = Contenu reçu non accepté : taille maximale réglée dépassée, ou envoi de gros fichiers alors qu'ils sont désactivés ici.
toast-source-unresponsive = Copie pas encore partagée : un disque ou un partage réseau ne répond pas. Elle le sera dès qu'il répondra, sauf si le presse-papiers change d'ici là.
toast-joined = { $name } a rejoint le groupe.
toast-joined-via = { $name } a rejoint le groupe via { $via }.
toast-sharing-off = { $joined } Partage désactivé : activez-le dans Machines si vous reconnaissez cette machine.
toast-revoked = { $name } a été révoquée du groupe.
toast-incompatible = { $name } utilise une version incompatible de Hyphen : mettez-la à jour.
toast-received = Contenu reçu de { $name }.

## Updates

update-blocked-by-policy = Mise à jour bloquée par la stratégie de l'organisation.
update-install-failed = La mise à jour n'a pas pu être installée. Hyphen redémarre dans sa version actuelle.
update-ready = Mise à jour { $version } prête.
update-download-failed = La mise à jour n'a pas pu être téléchargée ou vérifiée. Rien n'a été installé ; nouvel essai lors de la prochaine vérification.
update-status-policy = Mises à jour automatiques désactivées par la stratégie de l'organisation (Intune / GPO).
update-status-setting = Mises à jour automatiques désactivées dans les réglages.
update-status-not-configured = Mises à jour automatiques non configurées pour cette version.
update-status-ready = Mise à jour { $version } prête : menu de l'icône > Installer la mise à jour.
update-status-enabled = Mises à jour automatiques activées.

## Deskflow reminder

deskflow-reminder = { $tool } est installé sur cette machine. Désactivez son partage du presse-papiers ({ $tool } : Réglages du serveur > décocher « Partage du presse-papiers ») pour éviter les conflits avec Hyphen. Voir la documentation Deskflow de Hyphen.

## Start-up message boxes

already-running = Hyphen est déjà lancé pour votre compte Windows : son icône est dans la zone de notification (ou dans une autre de vos sessions Windows).
start-failed-data-dir = Hyphen n'a pas pu démarrer : dossier des données introuvable ({ $error }).
start-failed-lock = Hyphen n'a pas pu démarrer : verrou d'instance indisponible ({ $error }).
start-failed-clipboard = Hyphen n'a pas pu démarrer : presse-papiers Windows inaccessible ({ $error }).
start-failed-icon = Hyphen n'a pas pu démarrer : icône indisponible ({ $error }).
start-failed-other = Hyphen n'a pas pu démarrer : { $error }.
start-failed = Hyphen n'a pas pu démarrer.
port-in-use = Le port UDP { $port } est déjà utilisé sur cette machine, peut-être par Hyphen ouvert par un autre utilisateur Windows, ou par une autre application. Fermez l'autre instance, ou choisissez un autre port : ajoutez ou modifiez la ligne « port = { $other } » dans { $path } (créez le fichier s'il n'existe pas), puis relancez Hyphen.
restart-failed = Hyphen n'a pas pu redémarrer ({ $error }). Relancez-le depuis le menu Démarrer.

## Settings window page (ui-: sent to the window; plain variables only, no selectors)

ui-nav-label = Pages
ui-page-settings = Réglages
ui-page-machines = Machines
ui-page-add = Ajouter une machine
ui-page-join = Rejoindre un groupe
ui-page-about = À propos
ui-old-group-banner = Ancien groupe (Hyphen 0.1) fermé : mettez à jour chaque machine, puis créez un nouveau groupe ou rejoignez-en un.
ui-unexpected-error = Erreur inattendue.

ui-language = Langue
ui-language-system = Comme Windows
ui-device-name = Nom de la machine
ui-device-name-help = Quittez le groupe pour renommer cette machine.
ui-port = Port réseau (UDP)
ui-zoom = Zoom de la fenêtre (%, 50 à 200)
ui-zoom-help = 100 correspond à la taille prévue de la fenêtre. Appliqué à l'enregistrement.
ui-file-cap = Taille maximale des fichiers collés partout et des grandes images (Mio, 1 à 50)
ui-file-cap-help = Contenu joint : 2 Mio au plus ; fichiers : 10 000 éléments au plus.
ui-large-files = Gros fichiers : au-delà de cette taille, les proposer au collage dans l'Explorateur
ui-large-files-locked = Réglage imposé par la stratégie de l'organisation.
ui-text-expiry = Effacer le texte reçu après un délai
ui-text-expiry-secs = Délai d'effacement (secondes, 10 à 600)
ui-excluded-apps = Applications exclues (une par ligne, par exemple KeePass.exe)
ui-file-transfer = Collage des fichiers
ui-file-transfer-deferred = à la demande (recommandé)
ui-file-transfer-immediate = dès la réception (les gros fichiers restent à la demande)
ui-group-machine = Cette machine
ui-group-sharing = Partage
ui-group-security = Sécurité
ui-group-windows = Windows
ui-text-only = Texte seul : ne partager ni fichiers, ni images, ni mise en forme
ui-direct-pairing = Exiger un appairage direct (une machine introduite par une autre reste sans partage jusqu'à votre accord)
ui-notify-received = Prévenir quand un contenu est reçu d'une autre machine
ui-autostart = Lancer Hyphen à l'ouverture de session
ui-updates = Installer les mises à jour automatiquement
ui-updates-locked = Désactivé par la stratégie de l'organisation.
ui-save = Enregistrer
ui-settings-not-loaded = Les réglages n'ont pas pu être lus : rouvrez la fenêtre.
ui-settings-reloaded-check = Réglages relus depuis config.toml : vérifiez-les, puis enregistrez de nouveau.
ui-settings-reloaded = Réglages relus depuis config.toml.
ui-settings-invalid = Réglages non enregistrés : corrigez les champs signalés.
ui-settings-restart = Redémarrez Hyphen pour appliquer les changements.
ui-settings-saved = Réglages enregistrés.

ui-pending-title = Changements en attente de votre approbation
ui-not-in-group = Cette machine n'est dans aucun groupe. Pour en créer un, utilisez « Ajouter une machine » ; pour en rejoindre un, « Rejoindre un groupe ».
ui-alone-in-group = Cette machine est seule dans son groupe. Pour en ajouter une, utilisez « Ajouter une machine ». Pour rejoindre un autre groupe, quittez d'abord celui-ci.
ui-two-machines = Dans un groupe de deux machines, aucune ne peut être révoquée. Pour ne plus partager avec l'autre, utilisez « Quitter le groupe ».
ui-leave-group = Quitter le groupe
ui-new-identity = Nouvelle identité
ui-introducer-revoked = introduite par une machine révoquée : à vérifier
ui-this-machine = cette machine
ui-connected = connectée
ui-disconnected = déconnectée
ui-sharing-paused = { $state }, partage suspendu
ui-share = Partager le presse-papiers
ui-share-with = Partager le presse-papiers avec { $name }
ui-revoke = Révoquer
ui-revoke-name = Révoquer { $name }
ui-approve = Approuver
ui-approve-name = Approuver { $name } { $short }
ui-approved = { $name } a été approuvée.
ui-revoke-confirm = Révoquer { $name } ? Elle ne pourra plus se connecter au groupe.
ui-revoked = { $name } a été révoquée.
ui-leave-confirm = Quitter le groupe ? Cette machine ne partagera plus le presse-papiers avec les autres.
ui-left-group = Cette machine a quitté le groupe.
ui-rotating = Nouvelle identité en cours de création…

ui-code-label = Code d'appairage :
ui-code-countdown = Code valable encore { $minutes } min { $seconds } s.
ui-add-help = Sur l'autre machine : Rejoindre un groupe, puis saisissez ce code.
ui-code-expired = Code expiré
ui-add-intro = Cette page sert sur la machine qui en invite une autre : « Afficher un code » la fait entrer dans le groupe de cette machine (le groupe est créé s'il n'existe pas encore). Sur la machine à ajouter, ouvrez plutôt « Rejoindre un groupe ».
ui-show-code = Afficher un code
ui-member-joined = { $name } a rejoint le groupe.

ui-join-in-group = Cette machine est dans un groupe. Pour en rejoindre un autre, quittez d'abord celui-ci (page Machines, « Quitter le groupe »).
ui-join-machine = Machine du groupe
ui-nearby-searching = Recherche des machines proches…
ui-nearby-none = Aucune machine proche détectée pour l'instant. Vous pouvez saisir son adresse.
ui-join-by-address = Adresse (IP ou nom, port facultatif)
ui-address-label = Adresse de la machine
ui-address-placeholder = 192.168.1.5 ou pc-bureau:47600
ui-join-code = Code à 6 chiffres affiché sur l'autre machine
ui-join = Rejoindre
ui-join-no-target = Choisissez une machine proche ou saisissez une adresse.
ui-join-no-address = Saisissez l'adresse de l'autre machine.
ui-join-bad-code = Le code compte 6 chiffres.
ui-joining = Connexion en cours…
ui-joined = Cette machine a rejoint le groupe.
ui-network-make-private = Passer en Privé
ui-network-open-settings = Ouvrir les paramètres Windows
ui-network-help = L'autre machine reste introuvable ou ne répond pas ? Vérifiez que le réseau est Privé sur les deux PC.
ui-network-private-done = Le réseau est maintenant Privé. Si l'autre machine affiche le même avertissement, faites de même sur celle-ci.
ui-network-private-declined = Rien n'a été modifié : la demande d'autorisation a été refusée.
ui-network-private-failed = Le réseau n'a pas pu être passé en Privé. Vous pouvez le faire dans les paramètres Windows.
ui-network-private-changed = Le réseau a changé pendant la demande : il n'a pas été modifié. Vérifiez l'avertissement, puis recommencez.

ui-version = Version
ui-update-status = Mises à jour
ui-deskflow-title = Deskflow (clavier et souris partagés)
ui-deskflow-intro = Si vous utilisez Deskflow avec Hyphen, vérifiez ces trois points :
ui-deskflow-tls-title = TLS activé
ui-deskflow-tls = , et l'empreinte du certificat comparée sur les deux machines lors du premier appairage ;
ui-deskflow-clipboard-title = partage du presse-papiers désactivé
ui-deskflow-clipboard = { " " }dans Deskflow (Réglages du serveur), sinon les deux outils écrivent le presse-papiers et se renvoient les copies ;
ui-deskflow-lan-title = réseau local seulement
ui-deskflow-lan = { " " }: n'ouvrez jamais le port de Deskflow hors du réseau local (pare-feu, profil Privé).
ui-deskflow-warning = Le serveur Deskflow peut taper au clavier sur les autres machines : protégez-le comme un accès complet. Le guide détaillé est dans la documentation Deskflow de Hyphen.
