# share-my-glue — Spécification v1

Date : 2026-11-26 · Statut : brouillon à valider

## 1. Intention

Copier quelque chose (texte, image, fichier) sur une machine et le coller sur une autre machine du même groupe, avec les raccourcis habituels (Ctrl+C / Ctrl+V), sans passer par un cloud tiers.

Les outils existants ne couvrent pas ce besoin :

- Le presse-papiers cloud Windows ne transfère pas de fichiers et passe par Microsoft.
- Mouse Without Borders gère un seul fichier, uniquement sous Windows.
- Deskflow ne transfère pas de fichiers.
- KDE Connect ne transfère que du texte par le presse-papiers.

Le copier-coller de fichiers est donc la vraie valeur ajoutée.

### Feuille de route

| Version | Contenu |
|---|---|
| **v1** | Presse-papiers partagé Windows ↔ Windows, réseau local, texte, images et fichiers |
| **v1.5** | Clavier et souris partagés, assurés par **Deskflow installé à côté** (pas de développement propre, voir §9) |
| **v2** | Linux ↔ Windows (X11 et Wayland) |
| **Plus tard** | Machines distantes (hors réseau local, à travers NAT) |

## 2. Objectifs, non-objectifs, anti-objectifs

**Objectifs v1**

- Le texte copié sur A est collable sur B en moins de 300 ms sur un réseau local.
- Les images copiées (capture d'écran, image d'un navigateur) sont collables sur B.
- Des fichiers et dossiers copiés dans l'Explorateur sur A sont collables dans l'Explorateur sur B, jusqu'à **50 Mo au total** (décision de l'utilisateur : plafond bas plutôt que fichiers virtuels en v1).
- L'appairage est explicite, le chiffrement est de bout en bout et chaque machine est révocable individuellement.
- Un groupe réunit **les machines d'une seule personne** (décision de l'utilisateur), jusqu'à 10 machines.

**Non-objectifs v1**

- Linux et macOS (prévus en v2).
- Les machines hors du réseau local.
- Les fichiers de plus de 50 Mo : les fichiers virtuels, sans plafond, sont prévus en **v1.1** (voir §6.4).
- Les groupes partagés entre plusieurs personnes.
- L'historique du presse-papiers.
- Le glisser-déposer entre machines.
- Le mobile.

**Anti-objectifs** : l'outil est un échec, même s'il « marche », s'il :

- fait fuiter des mots de passe copiés depuis un gestionnaire de mots de passe ;
- laisse une machine non approuvée lire ou écrire le presse-papiers ;
- fige l'Explorateur ou une application au moment du collage ;
- remplit le disque ou consomme du réseau sans que l'utilisateur ait collé quoi que ce soit ;
- exige des droits administrateur pour fonctionner au quotidien.

## 3. Contraintes et hypothèses

- **Usage personnel** : les machines d'une seule personne, sans distribution commerciale.
- **Un seul réseau local** : toutes les machines sont sur le même sous-réseau (confirmé par l'utilisateur). La découverte mDNS suffit, la saisie manuelle d'adresse IP reste un secours.
- Postes **Windows 11** uniquement (*choix du rédacteur* : le support de Windows 10 a pris fin en octobre 2025), dont des postes Windows 11 Enterprise gérés. Le pare-feu, l'antivirus/EDR et les stratégies de groupe peuvent restreindre l'outil.
- L'outil tourne dans la session de l'utilisateur, sans privilèges élevés.
- **Installation par utilisateur** (*choix du rédacteur*), dans `%LOCALAPPDATA%`, pour que les mises à jour ne demandent pas d'élévation.
- **Règle de pare-feu par programme** et non par port. Elle survit donc à un changement de port. Elle est créée une seule fois avec élévation, ou déployée par l'IT (GPO/Intune), car la fusion des règles locales est souvent désactivée sur les postes gérés.
- **Hors périmètre v1** (*choix du rédacteur*) : les sessions RDP et les machines multi-sessions. Une seule instance par machine.
- La stack doit rester portable vers Linux sans réécriture du cœur.

## 4. Approches envisagées

| Approche | Résumé | Verdict |
|---|---|---|
| A. Forker Deskflow | Ajouter les fichiers au presse-papiers de Deskflow (C++, GPL-2.0) | Écartée : la partie difficile (fichiers à la demande sous Windows) reste entière. Le protocole n'est pas fait pour de gros volumes, le modèle maître/clients ne convient pas, et le fork serait à maintenir sous GPL. |
| B. Tout écrire, clavier/souris compris | Un seul produit intégré | Écartée pour l'instant : le clavier/souris représente plusieurs mois de travail, surtout avec Linux. |
| **C. Outil dédié au presse-papiers, Deskflow à côté pour le clavier/souris** | On ne développe que ce qui manque | **Retenue par l'utilisateur.** |

**Stack retenue par l'utilisateur : Rust.** C# était plus rapide pour la v1 seule, mais faible pour Linux en v2. Go est mal à l'aise avec COM sous Windows.

## 5. Architecture

```
┌──────────────────────── Machine A ─────────────────────────┐
│  Tauri (icône de notification + fenêtre de réglages)       │
│        │                                                    │
│  smg-core (bibliothèque Rust, sans interface)              │
│   ├─ clipboard/  adaptateur par OS (v1 : Windows)          │
│   ├─ protocol/   messages Protobuf versionnés              │
│   ├─ transport/  QUIC (quinn) + TLS 1.3 mutuel (rustls)    │
│   ├─ discovery/  mDNS                                      │
│   ├─ pairing/    PAKE (SPAKE2) + épinglage des certificats │
│   ├─ transfer/   envoi et réception de fichiers            │
│   └─ store/      identité, pairs, réglages (DPAPI)         │
└─────────────────────────────────────────────────────────────┘
          ▲ QUIC/TLS, UDP, port configurable ▼
                      Machine B, C, …
```

- **Un seul processus en v1** : l'application Tauri héberge le cœur. *Choix du rédacteur* : c'est plus simple qu'un service séparé, et le presse-papiers appartient de toute façon à la session de l'utilisateur. Le cœur reste une crate séparée, testable sans interface et réutilisable en v2.
- **Topologie maillée** : chaque machine se connecte directement à chaque pair connu. Il n'y a ni serveur central ni machine maîtresse.
- **Une instance par machine** (verrou nommé global). Les sessions RDP et multi-sessions sont hors périmètre v1.
- **WebView créée à la demande** : l'application tourne normalement en icône de notification, sans WebView. La fenêtre de réglages est créée à l'ouverture et détruite à la fermeture, pour rester sous le budget mémoire.

### Crates pressenties

`windows` (API Win32/COM), `tokio`, `quinn`, `rustls`, `rcgen` (certificats auto-signés), `spake2`, `mdns-sd`, `prost`, `zeroize`, `tracing`, `tauri` 2 (avec ses plugins d'updater et de démarrage automatique). Le constructeur peut substituer une crate équivalente s'il le justifie.

## 6. Comportement

### 6.1 Cycle d'un copier-coller

1. L'utilisateur copie sur A. A reçoit `WM_CLIPBOARDUPDATE` (via `AddClipboardFormatListener`).
2. A lit les formats disponibles et applique les filtres de §6.5.
3. A envoie une **offre** à tous les pairs connectés. Le contenu de l'offre dépend du type :
   - **texte et petites images (≤ 2 Mo)** : le contenu est joint directement à l'offre. *Choix du rédacteur* : le seuil passe de 10 à 2 Mo pour limiter l'envoi à tous les pairs à chaque copie ;
   - **fichiers, dossiers et grosses images** : seules les métadonnées (noms, tailles, empreinte) sont envoyées.
4. B reçoit l'offre et la place dans son presse-papiers local :
   - **contenu joint** : il est posé directement ;
   - **fichiers** : B déclare `CF_HDROP` en **rendu différé** (voir §6.4).
5. Au moment du collage sur B, Windows demande les données. Pour un fichier, B télécharge alors son contenu auprès de A.

**Règle de conflit** : la dernière offre reçue ou la dernière copie locale l'emporte. Il n'y a pas de fusion.

### 6.2 Formats pris en charge en v1

| Format Windows | Transmission |
|---|---|
| `CF_UNICODETEXT` | Joint à l'offre |
| `HTML Format` | Joint à l'offre (accompagne le texte quand il est présent) |
| `Rich Text Format` | Joint à l'offre |
| `CF_DIBV5` / `PNG` | Normalisé en PNG pour le transport, joint à l'offre jusqu'à 2 Mo, sinon à la demande |
| `CF_HDROP` (fichiers et dossiers) | Métadonnées dans l'offre, contenu à la demande |

Les autres formats sont ignorés. Le format pivot est indépendant de Windows (texte UTF-8, HTML, RTF, PNG, liste de fichiers), pour préparer la v2.

Amendement (jalon 2) : Images > 2 Mo : notification au jalon 2, transfert à la demande au jalon 3.

### 6.3 Anti-boucle

Quand B écrit dans son presse-papiers un contenu reçu, il y ajoute un format privé `ShareMyGlue.Origin` (identifiant de l'offre) et mémorise le numéro de séquence (`GetClipboardSequenceNumber`). Une mise à jour qui porte ce marqueur ou ce numéro n'est pas rediffusée.

### 6.4 Fichiers : rendu différé (v1) et fichiers virtuels (plus tard)

- **v1 — `CF_HDROP` en rendu différé.**
  - B appelle `SetClipboardData(CF_HDROP, NULL)`.
  - Au collage, B reçoit `WM_RENDERFORMAT`. Il télécharge alors les fichiers dans un dossier temporaire propre à l'offre, puis fournit les chemins locaux.
  - On ne transfère donc que vers la machine qui colle, et seulement au moment du collage.
  - Le téléchargement bloque l'application qui colle. D'où le **plafond de 50 Mo**, soit environ 0,5 s en gigabit et 4 s en Wi-Fi. Un délai maximal de 10 s s'y ajoute : au-delà, le collage échoue proprement et une notification l'explique.
- **Risque à lever par un spike avant tout développement.** Certaines applications peuvent demander le rendu sans qu'il y ait collage :
  - l'historique Win+V, normalement évité par le marquage `CanIncludeInClipboardHistory = 0` ;
  - les gestionnaires de presse-papiers, normalement évités par `ExcludeClipboardContentFromMonitorProcessing` ;
  - l'Explorateur à l'ouverture d'un menu contextuel.

  Le spike confirme ces suppositions au lieu de partir du pire cas.
  - **Repli si le spike échoue** : transfert immédiat à la réception de l'offre, avec le même plafond de 50 Mo. Au-delà, rien n'est transféré et le collage affiche une notification.
- **Fermeture de l'application** : quand le propriétaire du presse-papiers se ferme (y compris lors d'un redémarrage après mise à jour), Windows envoie `WM_RENDERALLFORMATS`. L'application **ne télécharge rien** dans ce cas : elle vide le presse-papiers des offres distantes non rendues avant de se fermer.
- **v1.1 — fichiers virtuels** (`CFSTR_FILEDESCRIPTORW` / `CFSTR_FILECONTENTS` via `IDataObject` OLE). L'Explorateur télécharge alors sur son propre fil, avec sa barre de progression, ce qui permet l'annulation et lève le plafond. Hors périmètre v1. Le protocole v1 (métadonnées dans l'offre, contenu à la demande par flux) est conçu pour servir tel quel en v1.1.
- **Nettoyage des fichiers reçus** : le dossier temporaire est purgé quand une nouvelle offre remplace la précédente, et au plus tard 24 h après réception.
- **Disponibilité de la source** : si A est éteinte ou a copié autre chose entre-temps, le collage sur B échoue avec une notification. A garde une offre disponible tant qu'elle est le contenu courant de son presse-papiers.

### 6.5 Filtres à la source

A ne diffuse **pas** dans les cas suivants :

- Le contenu porte l'un des marqueurs posés par les gestionnaires de mots de passe (KeePass, 1Password, Bitwarden en application de bureau…) :
  - `ExcludeClipboardContentFromMonitorProcessing` ;
  - `Clipboard Viewer Ignore` ;
  - `CanIncludeInClipboardHistory` à 0 ;
  - `CanUploadToCloudClipboard` à 0.
- L'application d'origine figure dans une liste d'exclusion configurable (par exemple `KeePass.exe`). Ce contrôle est **au mieux** et ne constitue pas une mesure de sécurité : `GetClipboardOwner` renvoie souvent NULL ou une fenêtre intermédiaire.
- Le partage est en pause (bascule dans l'icône de notification).
- Le contenu dépasse les plafonds (fichiers > 50 Mo au total, plus de 10 000 entrées). Une notification informe l'utilisateur sur A.

Les contenus reçus sont posés sur B avec `CanIncludeInClipboardHistory = 0` et `CanUploadToCloudClipboard = 0`. Ils ne se retrouvent donc ni dans l'historique Win+V ni dans le cloud Microsoft.

**Expiration du texte reçu** (décision de l'utilisateur). Les extensions de navigateur des gestionnaires de mots de passe ne posent aucun marqueur ; ces mots de passe passent donc les filtres ci-dessus. En contrepartie :

- Sur les machines **réceptrices**, un texte reçu est retiré du presse-papiers **60 secondes** après réception, s'il est toujours le contenu courant (vérification par numéro de séquence et marqueur `ShareMyGlue.Origin`).
- La machine source n'est pas touchée.
- Réglage activé par défaut, durée configurable de 10 s à 10 min, ou désactivable.
- Les images et les fichiers reçus ne sont pas concernés.
- Si l'utilisateur a recopié ce texte localement sur B, ce n'est plus un contenu reçu et il n'est pas effacé.

### 6.6 Découverte, appairage, groupe

- **Découverte** : mDNS (`_sharemyglue._udp.local`) annonce le nom de la machine, son port et l'empreinte de sa clé publique. La découverte ne donne aucune confiance : un pair découvert mais non appairé est ignoré.
- **Saisie manuelle** : on peut entrer une adresse IP ou un nom d'hôte, car mDNS ne traverse pas les sous-réseaux et les VLAN (par exemple filaire et Wi-Fi séparés).
- **Identité** : chaque machine génère au premier lancement une paire de clés Ed25519 et un certificat auto-signé. La clé privée est stockée chiffrée par DPAPI dans `%LOCALAPPDATA%`, **jamais dans le profil itinérant** : avec FSLogix ou un profil itinérant, deux machines hériteraient sinon de la même identité.
- **Mode appairage distinct** : une machine en cours d'appairage n'est pas encore épinglée. Ce mode utilise donc un ALPN QUIC séparé (`smg-pair/1`), n'est accepté que pendant l'affichage d'un code, et lie la clé SPAKE2 aux empreintes des deux certificats. Comme la crate `spake2` n'a pas été auditée, le constructeur peut lui substituer une implémentation de PAKE auditée s'il en trouve une, par exemple CPace ou OPAQUE.
- **Appairage initial**, entre une nouvelle machine N et un membre M du groupe :
  1. M affiche un code de 6 chiffres valable 2 minutes.
  2. L'utilisateur saisit ce code sur N.
  3. Un échange SPAKE2 dérivé de ce code authentifie l'échange des certificats.
  4. Chaque machine épingle le certificat de l'autre.
  5. Échecs : 3 essais par code. Au-delà, le code est invalidé.
- **Extension au groupe** (*choix du rédacteur, à valider*) :
  1. Une fois N appairée avec M, M envoie aux autres membres une **introduction signée** de N.
  2. Les autres membres l'acceptent automatiquement et affichent une notification (« N a rejoint le groupe via M »).
  3. Cela évite de faire n×(n−1)/2 appairages manuels, en contrepartie d'une confiance transitive (voir §8, menace M4).
- **Révocation** : n'importe quel membre peut retirer une machine. La révocation signée est propagée et persistée par tous. Une machine révoquée est refusée à la connexion.
- **Liste des membres** (*choix du rédacteur*) : c'est un journal signé et versionné d'introductions et de révocations, échangé à chaque connexion. Une machine qui était hors ligne se remet à jour ainsi.
  - En cas de conflit, une révocation l'emporte toujours sur une introduction.
  - Révoquer une machine **n'annule pas** les introductions qu'elle a faites, mais elles sont signalées dans la liste des pairs pour une revue manuelle.
  - Une machine ne peut pas se révoquer elle-même, ni révoquer la dernière autre machine du groupe.
- **Connexions** : QUIC sur un port UDP configurable (défaut 47600), TLS 1.3 mutuel, vérification du certificat contre la liste épinglée. Il n'y a pas d'autorités de certification.

### 6.7 Interface

- **Icône dans la zone de notification**, avec trois états : actif, en pause, aucun pair connecté.
- **Menu de l'icône** :
  - mettre en pause ou reprendre ;
  - voir les machines connectées ;
  - « Ajouter une machine » (affiche le code) ;
  - « Rejoindre un groupe » (saisie du code) ;
  - Réglages ;
  - Quitter.
- **Réglages** :
  - nom de la machine ;
  - port ;
  - plafonds ;
  - exclusions par application ;
  - démarrage automatique ;
  - liste des pairs avec révocation.
- **Notifications Windows** : collage échoué, contenu trop gros, nouvelle machine dans le groupe, machine révoquée.

### 6.8 Erreurs et robustesse

| Situation | Comportement |
|---|---|
| Pair déconnecté | Reconnexion avec attente exponentielle (1 s → 60 s) |
| Changement de réseau ou mise en veille | Redécouverte et reconnexion au réveil |
| Collage d'une offre dont la source a disparu | Échec propre et notification, sans blocage au-delà du délai maximal |
| Presse-papiers verrouillé par une autre application (`OpenClipboard` échoue) | Nouvel essai court et borné |

## 7. Exigences non fonctionnelles

- **Latence texte** : < 300 ms de bout en bout sur réseau local.
- **Débit fichiers** : ≥ 80 % du débit réseau disponible.
- **Consommation au repos** : CPU ≈ 0 % et mémoire < 50 Mo, fenêtre de réglages fermée. La WebView n'existe que lorsque la fenêtre de réglages est ouverte.
- **Taille des messages** : 16 Mo maximum pour un message de contrôle. Les fichiers passent par des flux QUIC dédiés, pour qu'un transfert ne bloque jamais le texte.
- **Compatibilité du protocole** : chaque version du protocole est annoncée à la connexion. Deux versions mineures différentes restent compatibles, une incompatibilité est refusée avec un message clair.
- **Journaux** : métadonnées uniquement (types, tailles, pairs), **jamais de contenu**.
- **Distribution** : installateur signé, installation par utilisateur. Les mises à jour automatiques sont signées (clé de signature Tauri) et vérifiées avant installation. Elles peuvent être désactivées par un réglage ou une clé de registre de stratégie, pour les postes où l'IT déploie elle-même par Intune.
- **Signature de code et serveur de mise à jour** : point ouvert, voir §12.

## 8. Analyse de sécurité

### 8.1 Ce qu'on protège

- Le contenu du presse-papiers : mots de passe, jetons, données clients, documents.
- L'intégrité de ce que l'utilisateur colle.
- Les clés d'identité des machines.
- La disponibilité du poste (disque, Explorateur).

### 8.2 Menaces et mesures

| # | Menace | Mesures |
|---|---|---|
| M1 | **Intrus sur le réseau local** qui écoute ou se fait passer pour un pair (usurpation mDNS, attaque de l'homme du milieu) | TLS 1.3 mutuel avec certificats épinglés. mDNS ne donne aucune confiance. Appairage par PAKE : un attaquant actif ne peut pas deviner le code hors ligne, et il n'a que 3 essais. |
| M2 | **Fuite de secrets** copiés (mots de passe) vers toutes les machines | Respect des formats d'exclusion (§6.5), liste d'exclusion par application, bouton pause. Expiration du texte reçu au bout de 60 s, qui couvre les extensions de navigateur sans marqueur. Aucun historique persistant. Les contenus reçus sont exclus de Win+V et du cloud. Les tampons sensibles sont effacés après usage (`zeroize`). |
| M3 | **Machine du groupe compromise** (malware sur un poste) | Elle peut lire tout ce qui est copié ailleurs et injecter du contenu, par exemple remplacer une commande ou un IBAN au moment du collage (« pastejacking »). Mesures : révocation immédiate, notification optionnelle « contenu reçu de X », partage activable pair par pair. **Risque résiduel accepté** : c'est la nature même d'un presse-papiers partagé. |
| M4 | **Confiance transitive** : un membre compromis introduit une machine malveillante | Risque réduit, car un groupe ne réunit que les machines d'une seule personne. Notification sur toutes les machines à chaque arrivée et révocation possible par tous. Option de réglage « exiger un appairage direct » qui désactive l'introduction. |
| M5 | **Fichier reçu piégé** | Noms de fichiers assainis : refus de `..`, des chemins absolus, des noms réservés (`CON`, `NUL`…), des flux alternatifs (`:`) et des caractères de contrôle. Écriture confinée au dossier temporaire de l'offre. Le **Mark-of-the-Web** (`Zone.Identifier`, zone Internet) est posé sur chaque fichier reçu, pour que SmartScreen et les avertissements d'Office s'appliquent. L'antivirus analyse le fichier normalement. |
| M6 | **Saturation** : disque rempli, offres en rafale, image géante | Plafonds de taille et de nombre d'entrées, vérifiés côté émetteur **et** côté récepteur. Vérification de l'espace disque avant téléchargement. Limite de dimensions pour les images décodées. Limite de débit des offres par pair. |
| M7 | **Données réseau malformées** | Rust (pas d'erreurs mémoire), Protobuf avec taille maximale, décodage d'images par une bibliothèque Rust maintenue. Fuzzing du décodeur de messages dans la CI. |
| M8 | **Vol de la clé privée** d'une machine | DPAPI : la clé n'est lisible que par le même utilisateur Windows. En cas de vol de poste, on révoque la machine depuis une autre. |
| M9 | **Surface réseau exposée** | Écoute uniquement sur les profils réseau « Privé » et « Domaine ». La règle de pare-feu, par programme, est restreinte au sous-réseau local. Aucune donnée de presse-papiers n'est échangée avant l'authentification TLS contre un certificat épinglé. Le seul échange avec une machine non épinglée est le mode appairage (§6.6), ouvert seulement pendant l'affichage d'un code. |
| M10 | **Mise à jour malveillante** | Mises à jour signées, vérifiées avant installation, sur un canal HTTPS. Binaire signé avec un certificat de signature de code. |
| M11 | **Conformité en entreprise** (postes Windows 11 Enterprise gérés) | Sur ces postes, copier des données entre machines peut contourner une politique de prévention des fuites (DLP) ou de classification. **À valider avec l'équipe IT/sécurité avant le déploiement.** Un mode « texte seul » est prévu pour les postes où les fichiers sont interdits. |

### 8.3 Côté Deskflow (v1.5)

- **Le risque change de nature** : Deskflow donne à une machine le pouvoir de **taper au clavier** sur les autres, ce qui équivaut à une prise de contrôle complète. Le serveur Deskflow devient une cible de valeur.
- **Mesures obligatoires** :
  - activer TLS et vérifier l'empreinte du certificat lors du premier appairage ;
  - désactiver le partage de presse-papiers de Deskflow, pour éviter les conflits avec share-my-glue ;
  - ne pas l'exposer hors du réseau local.
- **Mode service** : le faire fonctionner sur l'écran de verrouillage et les fenêtres UAC demande le mode service, avec des privilèges élevés. À activer seulement si nécessaire.

### 8.4 Pour la suite (machines distantes)

- Le passage par Internet ajoute des relais. Avec QUIC/TLS de bout en bout, un relais ne voit que du chiffré, à l'image de `iroh`, à évaluer.
- Il faudra revoir M6 (abus de relais) et M9 (plus de « sous-réseau local » pour se protéger).

## 9. Intégration avec Deskflow (v1.5)

- **Pas de code** en v1.5 : une page de documentation explique comment installer et configurer Deskflow (TLS activé, presse-papiers désactivé, disposition des écrans).
- **Optionnel** : share-my-glue détecte si Deskflow est installé et rappelle de désactiver son partage de presse-papiers.

## 10. Livraison et vérification

1. **Spike (2 à 3 jours, jetable)** :
   - vérifier le rendu différé de `CF_HDROP` avec l'Explorateur, Win+V activé, Office, Outlook, Teams, un navigateur et un gestionnaire de presse-papiers ;
   - mesurer le temps de blocage réel pour 50 Mo ;
   - vérifier qu'un flux QUIC/UDP passe entre deux postes du réseau.

   Le résultat choisit entre le §6.4 nominal et le repli.
2. **Jalon 1** : identité, appairage, transport, découverte, texte. Tests d'intégration avec deux instances sur la même machine (ports différents).
3. **Jalon 2** : HTML, RTF et images.
4. **Jalon 3** : fichiers et dossiers.
5. **Jalon 4** : interface complète, installateur, mise à jour, durcissement (fuzzing, matrice de tests manuels sur deux vrais PC).

**Matrice de tests manuels** : Notepad, Word, Excel, Outlook, Teams, Chrome, Edge, l'Explorateur et l'outil Capture d'écran. Chaque application est testée comme source et comme destination, avec Win+V activé puis désactivé.

## 11. Laissé au constructeur

- L'organisation des crates et des modules au-delà du découpage du §5.
- Le choix précis d'une crate équivalente (par exemple pour mDNS ou le décodage d'images).
- Le format exact des messages Protobuf, dans le respect du §6 et du versionnement.
- Le design visuel de la fenêtre de réglages.
- Le choix entre MSI et NSIS.

## 12. Points ouverts

- **Signature de code** : certificat disponible ? Où héberger le serveur de mise à jour ? Ce point n'est bloquant que pour le jalon 4.
- **UDP/QUIC sur le réseau géré** : à vérifier pendant le spike. S'il est bloqué, ajouter un repli TCP + TLS.
- **Politique DLP** sur les postes gérés (M11) : à valider avec l'IT avant le déploiement.
