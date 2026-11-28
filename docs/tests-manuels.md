# Tests manuels

Ces vérifications ne peuvent pas être automatisées : vrai presse-papiers Windows, vraie zone de notification, deux vrais PC, installeur, registre HKLM, serveur de mise à jour. Tout le reste tourne dans `cargo test --workspace --all-features`.

Elles sont regroupées selon le moment où les faire. Chaque essai donne la manière de le lancer et le résultat attendu. Cocher la colonne « OK / remarque » (ou y noter l'écart).

Conventions :

- **A** est la machine source (où l'on copie), **B** la machine destination (où l'on colle). Les deux sont sous Windows 11, dans le même groupe, sur un réseau en profil Privé, avec la règle de pare-feu de [`installation.md`](installation.md) §3.
- « différé » et « immédiat » sont les deux valeurs du réglage « Collage des fichiers » (`file_transfer = "differe"` ou `"immediat"` dans `config.toml`).
- Le journal de l'application est `%LOCALAPPDATA%\ShareMyGlue\journaux\smg-app.log.<date>`. Pour le journal détaillé (lignes `debug`, dont « render »), lancer l'outil de diagnostic `smg --verbose` à la place de l'application (voir le [README](../README.md)).
- Dans PowerShell, ajouter `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"` si `cargo` n'est pas trouvé.

Ordre conseillé : 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8.

| Étape | Quand | Où |
|---|---|---|
| 1. Spike | avant tout, une seule fois | deux PC |
| 2. Presse-papiers réel | après chaque modification de l'adaptateur Windows | PC de développement |
| 3. Application de développement | après chaque modification de l'interface | PC de développement |
| 4. Installateur | à chaque version | PC de développement, puis chaque PC |
| 5. Application installée, un PC | à chaque version | un PC |
| 6. Deux PC installés (matrice §10) | à chaque version | deux PC (trois pour 6.6) |
| 7. Avant la première publication | une fois, puis à chaque changement de clé ou d'hôte | PC de publication |
| 8. Avant un déploiement sur postes gérés | une fois | avec le service informatique |
| 9. Facultatif | quand on veut | PC avec la chaîne nightly |

---

## 1. Spike (avant tout, deux PC)

Les deux spikes jetables décident du mode de collage des fichiers par défaut et confirment qu'UDP/QUIC passe sur le réseau. La procédure complète, avec les commandes exactes et les tableaux à remplir, est dans [`superpowers/specs/2026-11-26-spike-results.md`](superpowers/specs/2026-11-26-spike-results.md).

| # | Essai | Comment | Résultat attendu | OK / remarque |
|---|---|---|---|---|
| 1.1 | Matrice du rendu différé | Sur un PC : `spikes\delayed-render\target\release\delayed-render.exe --delay-ms <500, 4000, 10000> --file C:\temp\test.txt`, puis chaque ligne de la matrice (aucune action pendant 60 s, Win+V, clic droit dans un dossier sans coller, Ctrl+V dans l'Explorateur, Word, Excel, Outlook, Teams, champs d'envoi de Chrome et d'Edge, Ditto, fermeture avec une offre en attente), avec Win+V activé puis désactivé | Chaque cellule remplie : `WM_RENDERFORMAT` déclenché ou non, et comportement de l'application pendant l'attente | |
| 1.2 | QUIC entre deux PC | PC A : `spikes\quic-echo\target\release\quic-echo.exe server --port 47600` ; PC B : `quic-echo.exe client <ip-de-A>:47600` ; en filaire puis en Wi-Fi | Un débit s'affiche (le noter, il sert de référence en 6.3). « délai dépassé : UDP probablement bloqué » veut dire qu'UDP est bloqué : arrêter et revoir le transport (TCP + TLS) | |
| 1.3 | Remplir `2026-11-26-spike-results.md` | Date, machines, réseau, les trois matrices, les débits, les deux décisions | Décisions « Fichiers » et « Transport » écrites | |
| 1.4 | Choisir le mode par défaut de `file_transfer` | Si un rendu se déclenche **sans collage** (Win+V, clic droit, Ditto) ou si l'Explorateur se fige à 4000 ms : le défaut devient `"immediat"` (modifier `FileTransfer::default` dans `crates/smg-core/src/config.rs` et le README) ; sinon le défaut `"differe"` reste | Décision écrite dans le document du spike ; le code et le README la suivent | |

## 2. Tests du presse-papiers réel (PC de développement)

Ces tests écrasent le presse-papiers du PC. Ils demandent une session de bureau interactive : les lancer depuis un terminal normal, pas depuis un environnement isolé (où `OpenClipboard` est refusé).

```powershell
cargo test -p smg-core --test clipboard_windows -- --ignored --test-threads=1
```

| # | Résultat attendu | OK / remarque |
|---|---|---|
| 2.1 | Tous les tests passent (`test result: ok`, `0 failed`). Ils couvrent le texte (plan 1), HTML, RTF, PNG et DIB (plan 2), CF_HDROP, le rendu différé des fichiers et des grandes images, l'échec de rendu, l'effacement d'une offre non rendue, l'expiration qui garde une image (plan 3) | |

## 3. Application de développement (PC de développement)

Construire puis lancer `target\debug\smg-app.exe` :

```powershell
cargo build -p smg-app
.\target\debug\smg-app.exe --data-dir E:\tmp\smg-essai
```

`--data-dir` évite de toucher `%LOCALAPPDATA%\ShareMyGlue` et n'écrit pas la valeur de démarrage automatique. Pour l'essai 3.15 (démarrage automatique), lancer sans `--data-dir`, puis faire le nettoyage 3.16.

| # | Essai | Résultat attendu | OK / remarque |
|---|---|---|---|
| 3.1 | Lancer | Icône grise dans la zone de notification ; info-bulle « Share My Glue — aucune machine connectée » | |
| 3.2 | Premier lancement hors groupe, sans `--demarrage` | La fenêtre s'ouvre sur « Rejoindre un groupe ». Avec `--demarrage` : aucune fenêtre | |
| 3.3 | Clic droit sur l'icône | Menu : « Mettre en pause », « Machines connectées » ▸ « Aucune autre machine » (grisé), « Ajouter une machine… », « Rejoindre un groupe… », « Réglages… », « Quitter » | |
| 3.4 | Clic gauche ; puis « Réglages… » fenêtre ouverte ; puis fenêtre réduite | La fenêtre s'ouvre (Réglages) ; pas de seconde fenêtre, elle passe au premier plan ; la fenêtre réduite est restaurée | |
| 3.5 | Fermer la fenêtre, la rouvrir | L'icône reste ; la fenêtre se rouvre (WebView neuve) | |
| 3.6 | « Mettre en pause », puis « Reprendre » | Icône ambre avec deux barres de pause, libellé « Reprendre » ; puis retour à l'état précédent | |
| 3.7 | Avec un pair appairé et connecté (`smg --data-dir E:\tmp\pair --port 47601` sur un autre PC, ou l'application sur un second PC) | Icône verte, info-bulle « Share My Glue — actif (1 machine connectée) », la machine listée « nom — connectée » dans « Machines connectées » | |
| 3.8 | « Quitter » | Le processus s'arrête (plus de `smg-app.exe` dans le Gestionnaire des tâches) | |
| 3.9 | Second lancement pendant que l'application tourne | Boîte « Share My Glue est déjà lancé sur cette machine… » ; le second processus s'arrête | |
| 3.10 | Journal | `<dossier de données>\journaux\smg-app.log.<date>` existe ; il ne contient que des métadonnées (types, tailles, identifiants), jamais de contenu copié | |
| 3.11 | Version de publication : `cargo build --release -p smg-app`, lancer `target\release\smg-app.exe` | Aucune fenêtre de console | |
| 3.12 | Premier lancement d'un exe non installé | Une invite du pare-feu Windows peut apparaître (attendu ; l'installation la remplace par la règle de [`installation.md`](installation.md) §3) | |
| 3.13 | Réglages : changer le port, enregistrer | L'application redémarre seule et rouvre les Réglages ; le nouveau port est utilisé | |
| 3.14 | Toasts (exe de développement) : révoquer le pair depuis une autre machine ; puis provoquer un collage impossible (copier un fichier sur le pair, l'éteindre, coller ici) | Un toast Windows apparaît à chaque fois. Ne vérifier **que** son apparition : sur un exe non installé, Windows l'attribue à un autre programme (le nom « Share My Glue » se vérifie en 5.1) | |
| 3.15 | Démarrage automatique (lancement **sans** `--data-dir`) : redémarrer le PC | Après l'ouverture de session, l'icône est dans la zone de notification, sans fenêtre | |
| 3.16 | **Nettoyage obligatoire après 3.15** : décocher « Lancer Share My Glue à l'ouverture de session », enregistrer ; vérifier `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name ShareMyGlue` | La commande répond que la propriété n'existe pas : le chemin `target\debug\smg-app.exe` n'est plus dans la clé Run. À défaut : `Remove-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name ShareMyGlue` | |
| 3.17 | Fenêtre de réglages avec la permission minimale (`core:event:default` seulement, `capabilities/principale.json`) : ouvrir chaque page (Réglages, Machines, Ajouter, Rejoindre, À propos), enregistrer un réglage, puis, fenêtre ouverte sur Machines, connecter ou déconnecter le pair | Les valeurs se chargent et l'enregistrement répond (les commandes passent) ; la page Machines se met à jour seule quand le pair change d'état (les événements `smg://etat` et `smg://page` arrivent) ; aucune erreur « not allowed » dans la console des outils de développement de la WebView (F12, version de débogage) | |

Les essais 3.1 à 3.12 sont la liste de contrôle de l'interface (12 points). Un lancement sans `--data-dir` crée aussi `%LOCALAPPDATA%\ShareMyGlue` (identité de la machine) : le supprimer après les essais si ce PC ne doit pas garder cette identité.

## 4. Installateur (à chaque version)

| # | Essai | Comment | Résultat attendu | OK / remarque |
|---|---|---|---|---|
| 4.1 | Construire l'installeur | `cargo install tauri-cli --locked` (une fois), puis `cd crates\smg-app ; cargo tauri build` | `target\release\bundle\nsis\Share My Glue_<version>_x64-setup.exe` est produit. Le premier passage télécharge NSIS : si le téléchargement est bloqué (proxy), le faire sur un réseau qui l'autorise | |
| 4.2 | Installer | Lancer l'installeur dans une session utilisateur normale | Aucune demande d'élévation (UAC) ; assistant en français, sans choix de langue | |
| 4.3 | Emplacement et nom du programme | `Test-Path "$env:LOCALAPPDATA\Share My Glue\smg-app.exe"` | `True` : le programme s'appelle bien `smg-app.exe` (le nom utilisé par la règle de pare-feu et la clé Run) | |
| 4.4 | Menu Démarrer | Ouvrir le menu Démarrer, chercher « Share My Glue » | Une entrée « Share My Glue » lance l'application | |
| 4.5 | Règle de pare-feu | Installation interactive : accepter l'invite UAC de fin d'installation, puis `Get-NetFirewallRule -DisplayName "ShareMyGlue" \| Get-NetFirewallApplicationFilter` | Le programme affiché est `C:\Users\<utilisateur>\AppData\Local\Share My Glue\smg-app.exe` ; au lancement, aucune invite du pare-feu. Relancer l'installeur : aucune nouvelle invite UAC. Refuser l'invite : l'installation se termine quand même, et la commande manuelle de §3 crée la règle | |
| 4.6 | Profil réseau | Paramètres > Réseau et Internet > réseau connecté ; ou `Get-NetConnectionProfile` | `NetworkCategory : Private` (ou `DomainAuthenticated`). En profil Public, vérifier que les machines ne se trouvent pas, puis repasser en Privé | |
| 4.7 | Désinstaller | Paramètres > Applications > Share My Glue > Désinstaller, **avec** la case « supprimer les données de l'application » cochée | Pas d'UAC ; `%LOCALAPPDATA%\Share My Glue\` disparaît ; la valeur de démarrage automatique est retirée (`Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name ShareMyGlue` répond que la propriété n'existe pas) ; `%LOCALAPPDATA%\ShareMyGlue\` (identité, `config.toml`, journal du groupe) est **intact** ; une réinstallation retrouve le groupe sans nouvel appairage | |

## 5. Application installée, un PC (à chaque version)

| # | Essai | Comment | Résultat attendu | OK / remarque |
|---|---|---|---|---|
| 5.1 | Source des toasts | Provoquer une notification (révocation de cette machine depuis une autre, collage impossible, nouvelle machine dans le groupe) | Le toast est titré « Share My Glue », avec son icône ; il apparaît sous « Share My Glue » dans Paramètres > Système > Notifications | |
| 5.2 | Démarrage automatique | Laisser « Lancer Share My Glue à l'ouverture de session » coché ; redémarrer ; puis `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name ShareMyGlue` | L'icône est dans la zone de notification après l'ouverture de session, sans fenêtre ; la valeur vaut `"C:\Users\<utilisateur>\AppData\Local\Share My Glue\smg-app.exe" --demarrage` (et non plus un chemin `target\debug`) | |
| 5.3 | Désactiver le démarrage automatique | Décocher la case, enregistrer, relancer la commande de 5.2 | La valeur `ShareMyGlue` n'existe plus | |
| 5.4 | Ressources au repos | Fenêtre fermée, laisser l'application 10 min sans copier. Gestionnaire des tâches (onglet Détails, colonnes « Mémoire (jeu de travail privé) » et « Processeur »), ou : `Get-Process smg-app, msedgewebview2 -ErrorAction SilentlyContinue \| Select Name, Id, @{n='Privé (Mo)';e={[math]::Round($_.PrivateMemorySize64/1MB,1)}}, CPU` (lancer deux fois à une minute d'intervalle) | `smg-app` < 50 Mo privés ; la colonne `CPU` (secondes cumulées) ne bouge presque pas entre les deux mesures (processeur ≈ 0 %) | |
| 5.5 | WebView à la demande | Ouvrir les Réglages, puis fermer la fenêtre ; relancer la commande de 5.4 dans les 30 s | Les processus `msedgewebview2` de Share My Glue (ceux dont le dossier de données est `ShareMyGlue\webview`) disparaissent en moins de 30 s | |
| 5.6 | Clé de stratégie HKLM | En administrateur : `reg add HKLM\Software\Policies\ShareMyGlue /v DisableUpdates /t REG_DWORD /d 1 /f` ; relancer l'application ; ouvrir « À propos » et les Réglages. Puis `reg delete HKLM\Software\Policies\ShareMyGlue /v DisableUpdates /f` | « À propos » : « Mises à jour automatiques désactivées par la stratégie de l'organisation (Intune / GPO). » ; la case « Installer les mises à jour automatiquement » est grisée ; le journal indique `update check skipped`. Après suppression et relance : le texte revient à l'état normal | |
| 5.7 | Clé de stratégie HKCU | La clé `HKCU\Software\Policies` n'est pas modifiable par un compte standard (en production, le service informatique la déploie) : dans PowerShell administrateur ouvert **avec le compte de l'utilisateur**, `reg add HKCU\Software\Policies\ShareMyGlue /v DisableUpdates /t REG_DWORD /d 1 /f` ; relancer ; « À propos ». Puis `reg delete HKCU\Software\Policies\ShareMyGlue /v DisableUpdates /f` | Même effet qu'en 5.6 | |
| 5.8 | Valeur de stratégie non prise en compte | Même console qu'en 5.7 : `reg add HKCU\Software\Policies\ShareMyGlue /v DisableUpdates /t REG_SZ /d 1 /f` (texte, pas DWORD), relancer, puis la supprimer | Aucun effet : seule la valeur DWORD `1` désactive | |
| 5.9 | Rappel Deskflow | Avec Deskflow installé et son partage du presse-papiers activé, lancer l'application | Un toast de rappel apparaît **une fois**, environ 30 s après le démarrage ; il ne revient pas au lancement suivant. Après avoir désactivé le partage du presse-papiers dans Deskflow (et remis `deskflow_reminder_shown = false` dans `config.toml`, application arrêtée), il n'apparaît pas. S'il ne se déclenche jamais, noter les noms de clés du fichier INI de la version de Deskflow installée (à reporter dans `ini_hints`, `crates/smg-app/src/deskflow.rs`) | |

## 6. Deux PC installés (à chaque version)

Avant de commencer : les deux PC ont l'application installée (étape 4), la règle de pare-feu, le profil Privé, et sont appairés (A : « Ajouter une machine… » ; B : « Rejoindre un groupe… », choisir A, saisir le code). L'icône est verte des deux côtés.

### 6.1 Matrice §10 : applications en source et en destination

Faire tout le tableau **quatre fois** et cocher la colonne correspondante :

- **V+ D** : historique Win+V activé (Paramètres > Système > Presse-papiers), mode différé ;
- **V+ I** : Win+V activé, mode immédiat ;
- **V− D** : Win+V désactivé, mode différé ;
- **V− I** : Win+V désactivé, mode immédiat.

Le changement de mode se fait dans les Réglages de **B** (« Collage des fichiers »). Il ne concerne que les fichiers et les images de plus de 2 Mio : le texte, la mise en forme et les petites images se comportent de la même façon dans les deux modes. Dans toutes les cellules, en plus du résultat indiqué : le contenu reçu n'apparaît pas dans l'historique Win+V de B, et le texte reçu disparaît du presse-papiers de B 60 s après la réception (l'image et les fichiers restent).

**Comme source (copier sur A, coller sur B dans l'application indiquée)**

| Application source (A) | Contenu | Coller sur B dans | Résultat attendu | V+ D | V+ I | V− D | V− I |
|---|---|---|---|---|---|---|---|
| Notepad | texte avec accents, emoji, plusieurs lignes | Notepad | Texte identique | | | | |
| Word | texte mis en forme (gras, couleur, lien, tableau) | Word | Mise en forme conservée | | | | |
| Word | même sélection | Notepad | Texte brut | | | | |
| Word | image insérée dans le document | Paint | Image collée | | | | |
| Excel | quelques cellules mises en forme | Word | Tableau avec sa mise en forme | | | | |
| Excel | quelques cellules | Excel | Cellules et valeurs | | | | |
| Excel | quelques cellules | Notepad | Valeurs séparées par des tabulations | | | | |
| Outlook | texte mis en forme d'un message | Word | Mise en forme conservée | | | | |
| Outlook | pièce jointe copiée depuis un message | Explorateur | Rien n'est collé et rien ne plante : Outlook copie une pièce jointe comme fichier virtuel, non pris en charge en v1 (prévu en v1.1) | | | | |
| Teams | texte d'un message | Notepad, puis Word | Texte (avec sa mise en forme dans Word) | | | | |
| Teams | image d'une conversation (clic droit > Copier l'image) | Paint | Image collée | | | | |
| Chrome | texte d'une page avec liens | Word | Texte avec liens et mise en forme | | | | |
| Chrome | image (clic droit > Copier l'image) | Paint | Image collée | | | | |
| Edge | texte d'une page avec liens | Word | Texte avec liens et mise en forme | | | | |
| Edge | image (clic droit > Copier l'image) | Paint | Image collée | | | | |
| Explorateur | un fichier | Explorateur | Fichier collé, avec le Mark-of-the-Web (Propriétés > « Débloquer ») | | | | |
| Explorateur | un dossier avec sous-dossiers | Explorateur | Dossier collé à l'identique | | | | |
| Outil Capture d'écran | capture d'une petite zone (< 2 Mio) | Paint | Image collée | | | | |
| Outil Capture d'écran | capture plein écran 4K (PNG > 2 Mio) | Paint | Image collée (transférée au collage en mode différé, à la réception en mode immédiat) | | | | |

**Comme destination (copier sur A depuis l'application indiquée, coller sur B dans l'application de la ligne)**

| Application destination (B) | Contenu (copié sur A depuis) | Résultat attendu | V+ D | V+ I | V− D | V− I |
|---|---|---|---|---|---|---|
| Notepad | texte (Word, Chrome) | Texte brut | | | | |
| Word | texte mis en forme (Chrome, Outlook) | Mise en forme conservée | | | | |
| Word | image (Outil Capture d'écran) | Image insérée | | | | |
| Word | fichier (Explorateur) | Fichier inséré dans le document | | | | |
| Excel | cellules (Excel) | Cellules et valeurs | | | | |
| Excel | texte avec tabulations (Notepad) | Une valeur par cellule | | | | |
| Outlook | texte mis en forme (Word) dans le corps d'un message | Mise en forme conservée | | | | |
| Outlook | image (Outil Capture d'écran) dans le corps d'un message | Image insérée | | | | |
| Outlook | fichier (Explorateur) dans un message | Pièce jointe ajoutée | | | | |
| Teams | texte (Notepad) | Texte collé | | | | |
| Teams | image (Outil Capture d'écran) | Image jointe au message | | | | |
| Teams | fichier (Explorateur) | Fichier joint | | | | |
| Chrome | texte (Notepad) dans un champ de saisie | Texte collé | | | | |
| Chrome | fichier (Explorateur) dans un champ d'envoi de fichier | Fichier sélectionné pour l'envoi | | | | |
| Edge | texte (Notepad) dans un champ de saisie | Texte collé | | | | |
| Edge | fichier (Explorateur) dans un champ d'envoi de fichier | Fichier sélectionné pour l'envoi | | | | |
| Explorateur | fichiers et dossiers (Explorateur) | Collés à l'identique | | | | |
| Outil Capture d'écran | image (Chrome) : Ctrl+V dans l'éditeur, si la version installée accepte le collage | Image affichée ; sinon noter « sans objet » | | | | |

### 6.2 Rendu différé et fichiers (plan 3)

Faire chaque ligne en mode différé **et** en mode immédiat, sauf indication contraire, avec Win+V activé puis désactivé.

| # | Essai | Résultat attendu | OK / remarque |
|---|---|---|---|
| 6.2.1 | Mode différé : copier un fichier sur A ; sur B, ouvrir Win+V, ou faire un clic droit dans un dossier, **sans coller** | Aucun téléchargement : `%LOCALAPPDATA%\ShareMyGlue\recus\` ne contient pas la copie ; avec `smg --verbose` à la place de l'application sur B, aucune ligne « render » | |
| 6.2.2 | Copier un fichier sur A ; quitter l'application sur B sans avoir collé | Le presse-papiers de B est vide (pas de fichier « fantôme ») | |
| 6.2.3 | Copier un fichier sur A ; puis copier autre chose sur A (ou éteindre A) ; coller sur B | Toast « Collage impossible : … » sur B en moins de 10 s | |
| 6.2.4 | Copier un fichier de 50 Mio sur A, le coller sur B en filaire, puis en Wi-Fi | Fichier collé ; noter les deux temps de collage | |
| 6.2.5 | Même transfert de 50 Mio, comparé au débit de `quic-echo` (1.2) entre les mêmes PC | Débit d'au moins 80 % de celui de `quic-echo` | |
| 6.2.6 | Copier plus de 50 Mio, ou plus de 10 000 éléments, sur A | Copie refusée avec un toast sur A ; rien n'arrive sur B | |
| 6.2.7 | Copier un dossier contenant un lien symbolique ou une jonction sur A | Copie refusée avec un toast ; rien n'arrive sur B | |
| 6.2.8 | **OneDrive** : copier sur A un fichier OneDrive présent sur le disque (« Toujours conserver sur cet appareil »), puis un fichier « uniquement en ligne » (icône nuage) | Le premier se colle sur B. Le second est refusé avec un toast sur A, **sans être téléchargé** (son icône reste un nuage) | |
| 6.2.9 | **WOF** : sur A, `compact /c /exe:xpress4k <fichier>` (sans droits sur ses propres fichiers), le copier, le coller sur B ; comparer `certutil -hashfile <fichier> SHA256` des deux côtés. Même essai avec un fichier dédupliqué si un volume avec la déduplication est disponible | Mêmes empreintes : le contenu réel est transféré, pas des zéros | |
| 6.2.10 | **Deux grandes captures d'écran coup sur coup** sur A (deux captures plein écran 4K à moins d'une seconde d'intervalle), coller sur B | La **seconde** capture est collée | |
| 6.2.11 | **Grande plage Excel** (plusieurs milliers de cellules) copiée sur A, collée dans Word sur B ; noter le délai | Le texte et la mise en forme arrivent ; l'image de la plage peut manquer (toast si elle dépasse la taille maximale). Le délai peut atteindre quelques secondes (Office produit ses formats différés au moment de la lecture) ; le noter | |
| 6.2.12 | **Expiration texte + grande image** : Réglages de B, délai d'effacement 10 s ; copier sur A un texte et une capture 4K ensemble (depuis Word) ; attendre 15 s ; coller dans Notepad puis dans Paint sur B. Dans les deux modes (en immédiat, sur un réseau lent si possible, pour que le transfert dure plus que l'expiration) | Le texte n'est plus là ; l'image se colle | |
| 6.2.13 | **Pause pendant un téléchargement**, mode immédiat : copier un fichier de 50 Mio sur A ; pendant le transfert, « Mettre en pause » sur B ; puis « Reprendre » | Rien n'est posé sur B pendant la pause ; aucun toast d'erreur parasite ; une nouvelle copie après la reprise arrive normalement | |
| 6.2.14 | Mode immédiat : copier un fichier de 50 Mio sur A, puis copier du texte sur B pendant le transfert | Le texte copié sur B reste dans son presse-papiers (et arrive sur A) ; les fichiers ne sont pas posés par-dessus | |
| 6.2.15 | **Chemin de 160 unités** : sur un compte au nom long (profil `C:\Users\<nom de 20 caractères ou plus>`), copier sur A un dossier dont le chemin relatif le plus long fait 160 caractères ; le coller sur B dans un dossier lui-même profond | Dossier collé entier depuis `recus` (aucun fichier manquant, pas d'erreur de chemin trop long) | |
| 6.2.16 | Un fichier source modifié ou supprimé sur A entre la copie et le collage | Le collage échoue avec un toast, sans fichier partiel | |

### 6.3 Texte, images, groupe (plans 1 et 2)

| # | Essai | Résultat attendu | OK / remarque |
|---|---|---|---|
| 6.3.1 | Copier du texte dans Notepad sur A, coller sur B ; puis de B vers A | Texte collé, accents compris, dans les deux sens ; latence imperceptible (< 300 ms) | |
| 6.3.2 | Attendre 60 s sur B après une réception de texte | Le presse-papiers de B est vide ; celui de A est intact | |
| 6.3.3 | Sur A, copier du texte puis une image ; sur B, attendre 60 s après chaque réception | Le texte reçu disparaît, l'image reçue reste | |
| 6.3.4 | Copier un mot de passe depuis KeePass (ou KeePassXC, 1Password, Bitwarden) sur A | Rien n'arrive sur B | |
| 6.3.5 | Copier sur A, puis quitter l'application sur B avant 60 s | Le texte reçu disparaît du presse-papiers de B | |
| 6.3.6 | « Mettre en pause » sur B, copier sur A ; puis « Reprendre » | Rien n'arrive sur B pendant la pause ; la copie suivante arrive après la reprise | |
| 6.3.7 | Débrancher le réseau de B 30 s, rebrancher ; mettre B en veille puis le réveiller | La connexion revient seule en moins de 60 s | |
| 6.3.8 | Quitter l'application sur B, la relancer | Reconnexion sans nouvel appairage | |
| 6.3.9 | Rejoindre avec un mauvais code, trois fois | Refus « Appairage refusé : code incorrect. » ; le quatrième essai, même avec le bon code, est refusé (trop de tentatives) | |
| 6.3.10 | Une machine encore en version précédente dans le groupe (si disponible) ; copier du texte mis en forme sur A | Elle reçoit le texte, sans mise en forme | |
| 6.3.11 | Trois PC : B éteint ; C rejoint le groupe par A ; A éteint ; B relancé | B et C se trouvent et se connectent sans nouvel appairage (B apprend l'arrivée de C par C lui-même) ; une copie sur C arrive sur B | |

### 6.4 Interface et notifications

| # | Essai | Résultat attendu | OK / remarque |
|---|---|---|---|
| 6.4.1 | Premier lancement sur un PC hors groupe | La fenêtre s'ouvre sur « Rejoindre un groupe » | |
| 6.4.2 | Les trois états de l'icône : aucune machine connectée, actif, en pause | Icône grise ; verte ; ambre avec deux barres de pause. Info-bulle à chaque fois juste | |
| 6.4.3 | « Mettre en pause » / « Reprendre » | Rien n'est partagé pendant la pause, dans les deux sens | |
| 6.4.4 | Sous-menu « Machines connectées » | Chaque membre est listé « nom — connectée » ou « nom — non connectée », à jour quand B se connecte ou se déconnecte | |
| 6.4.5 | Second lancement | Refusé avec le message « Share My Glue est déjà lancé sur cette machine… » | |
| 6.4.6 | Changer le port dans les Réglages de B, enregistrer | L'application redémarre seule ; les machines se reconnectent | |
| 6.4.7 | Notifications §6.7 : collage échoué (6.2.3) ; contenu trop gros (6.2.6) ; nouvelle machine dans le groupe (C rejoint) ; machine révoquée (révoquer C depuis A, page Machines) | Un toast à chaque fois, sur la ou les machines concernées : « Collage impossible : … », « Fichiers non partagés : … », « C a rejoint le groupe. » (sur toutes les machines), « C a été révoquée du groupe. » | |
| 6.4.8 | Option « Prévenir quand un contenu est reçu d'une autre machine » cochée sur B ; copier sur A | Toast « Contenu reçu de A. » sur B ; option décochée : aucun toast | |
| 6.4.9 | « Texte seul » coché sur B ; copier sur A du texte mis en forme, une image, un fichier | B reçoit le texte brut seulement ; copier une image ou un fichier sur B affiche « Contenu non partagé : le mode texte seul est activé. » | |
| 6.4.10 | Page Machines de B : désactiver le partage avec A ; copier sur A, puis sur B | Rien ne passe entre A et B dans un sens comme dans l'autre ; le réactiver rétablit le partage | |
| 6.4.11 | Trois PC : « Exiger un appairage direct » coché sur B ; A appaire C | Toast « C a rejoint le groupe via A. Partage désactivé : activez-le dans Machines si vous reconnaissez cette machine. » sur B ; C apparaît sur B avec le partage désactivé ; rien ne passe entre B et C tant que le partage n'est pas activé sur B (page Machines) | |
| 6.4.12 | Réglages : taille maximale des fichiers abaissée à 1 Mio sur B ; copier un fichier de 5 Mio sur A | B refuse : « Contenu reçu non accepté : taille maximale réglée dépassée. » | |
| 6.4.13 | Appairage : sur A « Ajouter une machine… » ; sur B « Rejoindre un groupe… », A dans la liste des machines détectées, puis (après « Quitter le groupe » sur B) la même chose en saisissant l'adresse IP de A | A apparaît dans la liste de B ; les deux appairages réussissent ; « B a rejoint le groupe. » sur A ; un code expiré (après 2 min) est refusé | |
| 6.4.14 | « Nouvelle identité » sur B (Machines > Avancé), confirmer | Confirmation demandée ; « Nouvelle identité créée : Share My Glue redémarre. » ; l'application redémarre seule, hors de tout groupe (fenêtre « Rejoindre un groupe ») ; A ne reconnaît plus B (B absent ou non connecté sur A, aucune copie ne passe) ; un nouvel appairage refonctionne. Les anciens fichiers `identity.*.corrupt-…` restent dans `%LOCALAPPDATA%\ShareMyGlue` | |
| 6.4.15 | Renommer une machine hors groupe : sur B hors groupe, Réglages > « Nom de la machine », enregistrer ; puis dans un groupe, essayer de renommer | Hors groupe : « Le nouveau nom sera utilisé après le redémarrage de Share My Glue (automatique). », l'application redémarre seule, et A voit le nouveau nom dans la liste des machines détectées (« Rejoindre un groupe… ») puis, après l'appairage, dans son menu et ses toasts. Dans un groupe : le champ est grisé ou le refus « Quittez le groupe pour renommer cette machine. » s'affiche | |

### 6.5 Deskflow

| # | Essai | Résultat attendu | OK / remarque |
|---|---|---|---|
| 6.5.1 | Dérouler [`deskflow.md`](deskflow.md) sur deux PC : Deskflow installé depuis une source officielle (vérifier l'identifiant `winget` et l'éditeur avant de le recommander), serveur et clients, TLS activé, partage du presse-papiers de Deskflow désactivé | Clavier et souris passent d'un PC à l'autre ; le presse-papiers passe par Share My Glue seulement (une copie n'arrive qu'une fois) ; la liste de trois points de la page « À propos » correspond au guide | |
| 6.5.2 | Le rappel Deskflow : voir 5.9 | Voir 5.9 | |

## 7. Avant la première publication (PC de publication)

Les étapes 1 à 6 de [`publication.md`](publication.md), dans l'ordre.

| # | Étape | Résultat attendu | OK / remarque |
|---|---|---|---|
| 7.1 | Clé de mise à jour (`cargo tauri signer generate`) | Clé privée et mot de passe sauvegardés hors ligne ; seule la clé publique sort du PC de publication ; rien dans le dépôt (`git status` propre) | |
| 7.2 | Hôte HTTPS choisi (§12) | `https://<hôte>/smg/latest.json` répond | |
| 7.3 | Certificat de signature de code (OV/EV ou Azure Trusted Signing) et `release.conf.json` local, non versionné | `git status` ne montre pas `release.conf.json` | |
| 7.4 | Compilation de publication, `signtool verify /pa /v` sur l'installeur, téléversement, puis essai depuis une version précédente installée | Signature Authenticode valide ; 60 s après le démarrage de l'ancienne version : « Mise à jour x.y.z prête. », puis « Installer la mise à jour x.y.z » ; après le clic, l'installeur passif tourne et l'application redémarre dans la nouvelle version (« À propos ») | |
| 7.5 | Stratégie Intune / GPO | Voir 5.6 sur un poste géré | |
| 7.6 | Refus de bout en bout : installeur signé avec une clé jetable ; puis `DisableUpdates` = 1 | Journal : `update download refused` avec `kind="signature"`, rien d'installé ; avec la stratégie : `update check skipped`, aucune requête au serveur | |
| 7.7 | Échec de l'installation d'une mise à jour : sur l'adresse de test, publier un `latest.json` dont l'« installeur » est un fichier qui n'est pas un exécutable valide, signé avec la **vraie** clé de mise à jour (`cargo tauri signer sign`), pour que la vérification passe et que le lancement échoue ; sur une version installée, cliquer « Installer la mise à jour x.y.z » | Boîte « La mise à jour n'a pas pu être installée. Share My Glue redémarre dans sa version actuelle. » ; l'application redémarre dans la même version (« À propos ») ; le journal contient `update install failed`. Remettre ensuite le vrai `latest.json` | |

## 8. Avant un déploiement sur postes gérés (M11)

| # | Essai | Résultat attendu | OK / remarque |
|---|---|---|---|
| 8.1 | Présenter Share My Glue au service informatique et sécurité : copier des données entre machines peut contourner une politique DLP ou de classification. Revoir ensemble le mode « Texte seul », la stratégie `DisableUpdates`, la règle de pare-feu (Privé et Domaine, sous-réseau local) et l'emplacement des données | Accord écrit de l'IT, avec les réglages imposés (par exemple « Texte seul ») ; sans accord, pas de déploiement | |

## 9. Facultatif : fuzzing (nightly)

Les tests de propriétés (`proptest`) tournent déjà dans `cargo test --workspace` ; ils tiennent lieu de « fuzzing dans la CI » de la spécification (M7). Pour des campagnes longues, voir [`../fuzz/README.md`](../fuzz/README.md) :

```powershell
cargo install cargo-fuzz
rustup toolchain install nightly
cargo +nightly fuzz run envelope -- -max_total_time=600
```

| # | Résultat attendu | OK / remarque |
|---|---|---|
| 9.1 | Pour chaque cible (`envelope`, `manifest`, `cf_html`, `png`, `dib`, `membership`) : aucun plantage dans `fuzz/artifacts/<cible>/`. Un plantage devient un test de non-régression (procédure dans `fuzz/README.md`) | |
