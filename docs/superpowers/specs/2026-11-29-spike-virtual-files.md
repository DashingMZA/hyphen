# Spike v1.1 : fichiers virtuels (résultats)

Spike jetable : `spikes/virtual-files/`. Il pose sur le presse-papiers un `IDataObject` OLE qui sert les
fichiers virtuels (`FileGroupDescriptorW` + `FileContents` en `IStream`), `CF_HDROP` (fichiers écrits dans
`%TEMP%\hyphen-spike\` au moment de la demande, comme la v1), `Preferred DropEffect` (copie) et les marqueurs
`CanIncludeInClipboardHistory` / `CanUploadToCloudClipboard` à 0. Le contenu est généré et le débit est bridé
pour simuler le réseau.

Il décide du design v1.1 (approche retenue : OLE uniquement pour les offres avec fichiers, fichiers virtuels
pour l'Explorateur et `CF_HDROP` différé jusqu'à 50 Mo pour les autres applications).

## Comment lancer

```powershell
cd E:\Sources\share-my-glue\spikes\virtual-files ; cargo build --release
$vf = "E:\Sources\share-my-glue\spikes\virtual-files\target\release\virtual-files.exe"

& $vf                                  # défaut : both, virtual-first, sta, 500 Mo à 200 Mb/s
& $vf --order hdrop-first
& $vf --formats virtual
& $vf --formats hdrop
& $vf --folder                         # dossier, sous-dossier, petit fichier et gros fichier
& $vf --async                          # IDataObjectAsyncCapability : GetAsyncMode renvoie TRUE
& $vf --stream mta                     # flux créé sur un fil MTA
& $vf --size-mb 2000 --rate-mbps 900   # gros fichier, gigabit
& $vf verify <fichier collé>           # vérifie le contenu octet par octet
```

Ctrl+C quitte. Si l'offre est encore sur le presse-papiers, celui-ci est vidé (`OleSetClipboard(NULL)`),
sans rien rendre.

La console journalise chaque appel reçu : format, **processus appelant**, fil et appartement COM. Elle
journalise aussi chaque lecture de flux (première lecture puis tous les 10 %), la libération d'un flux
(« complet » ou « ABANDONNÉ »), les `SetData` envoyés par l'appelant, et `!!! STA figé pendant x s` quand
le fil qui possède le presse-papiers n'a pas pompé ses messages pendant plus de 1 s.

## Déjà mesuré (essais automatiques, PC de développement, 29/11/2026)

1. **Les appels OLE n'arrivent pas sur notre STA.** Les objets `#[implement]` de windows-rs sont agiles : les
   appels de l'Explorateur et d'un client .NET (`Clipboard.GetDataObject`) arrivent sur des fils de
   l'appartement neutre (`NA`) de notre processus, en parallèle. Le rendu de `CF_HDROP` (20 Mo, 2,1 s) demandé
   par un client OLE n'a pas figé le STA. Conséquences : l'objet et ses flux doivent être sûrs entre fils (le
   spike utilise `Mutex` et atomiques), et l'option `--stream mta` ne devrait rien changer (à confirmer
   au collage).
2. **Les clients Win32 (`OpenClipboard` + `GetClipboardData`) passent par notre STA.** OLE leur répond depuis
   sa fenêtre cachée, sur notre fil principal : le rendu de `CF_HDROP` a figé le STA pendant 2,2 s. C'est le
   comportement de la v1 avec `WM_RENDERFORMAT`, pas une régression ; le plafond de 50 Mo et le délai de 10 s
   restent nécessaires pour `CF_HDROP`.
3. **Un changement de presse-papiers ne déclenche aucun rendu.** L'Explorateur interroge seulement
   `Preferred DropEffect` et `Shell IDList Array` (refusé), énumère les formats et pose `DropDescription`.
   L'historique Win+V lit seulement `CanIncludeInClipboardHistory`.
4. **Un client .NET choisit `CF_HDROP`** (`GetFileDropList`) ; le contenu rendu est conforme (`verify`).
   `Clipboard.GetFormats()` voit aussi `FileGroupDescriptorW`, `FileContents`, `FileNameW` et `FileName`
   (les deux derniers synthétisés par Windows à partir de `CF_HDROP`).

## À faire à la main (un PC)

Pour chaque ligne : noter ce que le journal montre (`GetData FileContents` = fichiers virtuels,
`GetData CF_HDROP` = rendu complet) et ce que l'application affiche. Après chaque collage d'un fichier :
`& $vf verify <fichier collé>`.

### Choix du format

| Cible du collage | `both` + `virtual-first` | `both` + `hdrop-first` | `virtual` seul | `hdrop` seul |
|---|---|---|---|---|
| Explorateur : Ctrl+V dans un dossier | | | | |
| Explorateur : clic droit > Coller | | | | |
| Explorateur : Bureau | | | | |
| VS Code : Ctrl+V dans l'arborescence | | | | |
| Navigateur (Edge ou Chrome) : Ctrl+V dans une zone d'envoi de fichier (Gmail, Teams web…) | | | | |
| Outlook : Ctrl+V dans un nouveau message (pièce jointe) | | | | |
| Teams (application) : Ctrl+V dans une conversation | | | | |
| Word : Ctrl+V dans un document | | | | |
| Boîte de dialogue « Ouvrir » (Notepad) : Ctrl+V dans la liste des fichiers | | | | |
| Terminal Windows : Ctrl+V | | | | |
| 7-Zip ou autre gestionnaire de fichiers, si installé | | | | |

**Décision attendue :** si l'Explorateur prend `FileContents` quand les deux formats sont proposés, l'approche
hybride tient. S'il prend `CF_HDROP`, repli : `CF_HDROP` seul jusqu'à 50 Mo, fichiers virtuels seuls au-delà.

### Comportement pendant un collage par fichiers virtuels (Explorateur)

| # | Essai | Résultat attendu (à confirmer) | Observé |
|---|---|---|---|
| 1 | Coller le fichier de 500 Mo (200 Mb/s, environ 20 s) | Fenêtre de progression de l'Explorateur ; journal : `Stat`, lectures croissantes, `flux libéré … complet` ; `verify` OK | |
| 2 | Pendant l'essai 1, noter si l'Explorateur reste utilisable (autre fenêtre, navigation) | Collage sur un fil de l'Explorateur, pas de gel | |
| 3 | Annuler dans la fenêtre de progression à mi-parcours | `flux libéré … ABANDONNÉ` ; fichier partiel supprimé par l'Explorateur ? | |
| 4 | Fermer la fenêtre de l'Explorateur pendant le collage | Idem | |
| 5 | Pendant un collage, copier autre chose dans une autre application | Le collage continue-t-il ? | |
| 6 | Pendant un collage, Ctrl+C dans la console du spike | Comportement de l'Explorateur (erreur affichée ?) | |
| 7 | `--folder` : coller dans un dossier | Arborescence recréée (`HyphenSpike\sous-dossier\…`), deux flux, `verify` OK sur les deux fichiers | |
| 8 | `--size-mb 5000 --rate-mbps 900` | Plus de 4 Go : pas de troncature (taille sur 64 bits) | |
| 9 | Coller deux fois de suite dans deux dossiers | Deux séries de flux ; le descripteur est-il redemandé ? | |
| 10 | Coller un fichier qui existe déjà dans le dossier | Boîte « Remplacer ou ignorer » de l'Explorateur | |
| 11 | `--async` : refaire 1 et 3 | `GetAsyncMode`, `StartOperation`, `EndOperation` dans le journal ? Différence visible ? | |
| 12 | `--stream mta` : refaire 1 | Même comportement que `sta` (attendu, voir « Déjà mesuré ») | |
| 13 | Noter les `SetData` reçus en fin de collage (`Performed DropEffect`, `Paste Succeeded`…) | Signal fiable de fin de collage ? | |

### Effets de bord

| # | Essai | Résultat attendu | Observé |
|---|---|---|---|
| 14 | Ouvrir l'historique Win+V (historique activé) | Aucun `GetData FileContents` ni `CF_HDROP` ; l'offre n'apparaît pas dans l'historique | |
| 15 | Clic droit dans un dossier de l'Explorateur, sans coller | Aucun rendu | |
| 16 | Pendant un rendu `CF_HDROP` demandé par une application Win32 (VS Code), coller dans l'Explorateur | Explorateur bloqué jusqu'à la fin du rendu ? (le STA est figé) | |
| 17 | Ctrl+C dans la console sans collage en cours | `presse-papiers vidé (sans rendu)` ; plus rien à coller | |
| 18 | Copier autre chose, puis Ctrl+C dans la console | `l'offre n'était plus sur le presse-papiers` ; le nouveau contenu reste intact | |

## Collages réels dans l'Explorateur (automatisés, 29/11/2026)

Méthode : fenêtre de l'Explorateur ouverte sur un dossier vide de `E:\tmp\vf-test\`, clic dans la liste des
fichiers, Ctrl+V au clavier, puis `verify` sur chaque fichier collé. Annulation : `WM_CLOSE` envoyé au
dialogue de progression. Scripts de pilotage hors dépôt (`vf-run.ps1`, `vf-paste.ps1`).

Note : `Shell.Application` (`Folder.Self.InvokeVerb("paste")`) ne colle pas, il évalue seulement le menu
(lecture de `CF_HDROP` et du descripteur, sans copie).

| Essai | Options | Ce que l'Explorateur a fait | Résultat |
|---|---|---|---|
| Hybride, virtuels d'abord | `both`, `virtual-first` | Au collage : `GetData CF_HDROP` d'abord (**rendu complet, 2,1 s pour 100 Mo**), puis descripteur et `FileContents` : **le fichier est transféré deux fois** | Fichier conforme |
| Hybride, HDROP d'abord | `both`, `hdrop-first` | **Rendu de `CF_HDROP` dès la copie, sans collage**, par les autres processus de l'Explorateur (Bureau, autres fenêtres : `DropEffectFolderList`). Au collage : copie depuis les fichiers temporaires | Fichier conforme, mais chaque copie télécharge |
| Virtuels seuls | `virtual` | `GetData CF_HDROP` refusé trois fois, puis descripteur et `FileContents` (lindex 0), blocs de 256 Kio, `Performed DropEffect = 1` à la fin | Conforme ; aucun rendu à la copie |
| Hybride, HDROP refusé à l'Explorateur | `both`, `--hdrop-not-for-explorer` | Refus côté OLE, puis **l'Explorateur redemande `CF_HDROP` par l'API Win32** (via notre STA, appelant inconnu) : rendu complet, puis `FileContents` | Double transfert : le refus par processus ne tient pas |
| Dossier | `virtual --folder` | Arborescence recréée (dossiers vides compris), un flux par fichier (lindex 1 et 3) | Les deux fichiers conformes |
| Plus de 4 Go | `virtual --size-mb 5000` | Un flux, 5 242 880 000 octets | Conforme (tailles 64 bits correctes) |
| Asynchrone | `virtual --async` | `GetAsyncMode → true`, `StartOperation`, flux, `EndOperation(hr=0, effets=1)` | Conforme ; signal de fin explicite |
| Annulation | `virtual`, 500 Mo, Annuler à 6 s | Flux libéré tout de suite (74 Mo servis sur 500), pas de `Performed DropEffect`, **fichier partiel supprimé** | Propre |
| Source arrêtée en plein transfert | `virtual`, spike tué | L'Explorateur abandonne et supprime le fichier partiel | Propre |

Observations :

- L'Explorateur affiche l'**ancien dialogue de progression** (« Copie… », barre et bouton Annuler), pas le
  dialogue moderne de Windows 11. La fenêtre de l'Explorateur reste utilisable pendant le collage.
- Il revient au début du flux (`Seek(0)`) avant de le libérer ; il lit séquentiellement.
- Tous ses appels arrivent sur des fils NA, jamais sur notre STA ; les lectures d'un même flux peuvent changer
  de fil en cours de route.
- Un collage de 100 Mo par fichiers virtuels seuls ne déclenche **aucun** rendu de `CF_HDROP`.

## Mark-of-the-Web (essais du 29/11/2026, option `--zone`)

L'Explorateur demande `ZoneIdentifier` (HGLOBAL) à chaque collage de fichiers virtuels.

| Contenu servi | Fichier à la racine du collage | Fichier dans un dossier collé |
|---|---|---|
| Format absent (témoin) | pas de marque | pas de marque |
| DWORD `3` (`URLZONE_INTERNET`) | **`[ZoneTransfer]` / `ZoneId=3`** | **pas de marque** |
| Texte `[ZoneTransfer]\r\nZoneId=3\r\n` (ANSI) | pas de marque | pas de marque |

Le format retenu est donc le DWORD de la zone. Mais l'Explorateur ne marque que les fichiers de premier
niveau : un fichier reçu à l'intérieur d'un dossier n'est pas marqué (vérifié avec un dossier seul et avec une
offre mêlant un fichier à la racine et un dossier). La v1, elle, marque tout fichier reçu.

## Conclusions

1. **L'hybride « deux formats dans la même offre » ne tient pas.** Dès que `CF_HDROP` est annoncé,
   l'Explorateur le rend : soit au collage, avant les fichiers virtuels (double transfert et attente
   bloquante), soit dès la copie s'il vient en premier. Le refuser à `explorer.exe` ne suffit pas, car
   l'Explorateur se rabat sur l'API Win32, où l'appelant n'est pas identifiable.
2. **Les fichiers virtuels seuls fonctionnent pleinement dans l'Explorateur** : progression, annulation propre,
   dossiers, plus de 4 Go, fin de collage signalée (`Performed DropEffect`, ou `EndOperation` en mode
   asynchrone), aucun rendu à la copie.
3. **Repli confirmé : séparer par la taille de l'offre.** Jusqu'à 50 Mo, `CF_HDROP` seul (comportement v1,
   toutes les applications). Au-delà, fichiers virtuels seuls (l'Explorateur et les applications qui les
   comprennent ; les autres ne voient pas de fichiers, comme aujourd'hui où rien n'est proposé).
4. L'objet OLE et ses flux doivent supporter des appels concurrents sur des fils quelconques.

Restent à vérifier à la main, sur le design retenu : quelles applications acceptent les fichiers virtuels
(Outlook, Teams, navigateurs, VS Code), le Bureau, l'historique Win+V et le conflit « fichier déjà présent ».
