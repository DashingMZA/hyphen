# Résultats des spikes (Task 0)

Document à compléter par une personne devant deux PC Windows 11. Les spikes sont jetables : ils décident
(1) du mécanisme de collage des fichiers (plan 3) et (2) de la viabilité d'UDP/QUIC sur le réseau (Task 4).

Date des mesures : _à compléter_ — Machines : _à compléter_ — Réseau : _à compléter_

## Comment lancer

Compilation (déjà faite, à refaire si besoin) :

```powershell
cd E:\Sources\share-my-glue\spikes\delayed-render ; cargo build --release
cd E:\Sources\share-my-glue\spikes\quic-echo      ; cargo build --release
```

### Rendu différé (`delayed-render`)

Un seul PC. Choisir un fichier quelconque à offrir (par exemple `C:\temp\test.txt`), puis lancer, pour chaque
délai 500, 4000 et 10000 :

```powershell
E:\Sources\share-my-glue\spikes\delayed-render\target\release\delayed-render.exe --delay-ms 500 --file C:\temp\test.txt
E:\Sources\share-my-glue\spikes\delayed-render\target\release\delayed-render.exe --delay-ms 4000 --file C:\temp\test.txt
E:\Sources\share-my-glue\spikes\delayed-render\target\release\delayed-render.exe --delay-ms 10000 --file C:\temp\test.txt
```

La console journalise chaque `WM_RENDERFORMAT` (heure et processus au premier plan), `WM_RENDERALLFORMATS` et
`WM_DESTROYCLIPBOARD`. Ctrl+C ferme la fenêtre proprement (ligne « Fermer le spike alors que l'offre est en
attente »). Refaire la matrice avec l'historique Win+V activé puis désactivé
(Paramètres > Système > Presse-papiers).

### QUIC (`quic-echo`)

PC A (serveur) puis PC B (client), en filaire puis en Wi-Fi. Autoriser `quic-echo.exe` dans le pare-feu Windows
(UDP entrant) sur le PC A si une invite apparaît.

```powershell
# PC A
E:\Sources\share-my-glue\spikes\quic-echo\target\release\quic-echo.exe server --port 47600

# PC B
E:\Sources\share-my-glue\spikes\quic-echo\target\release\quic-echo.exe client <ip-de-A>:47600
```

Un débit affiché signifie que QUIC passe. « délai dépassé : UDP probablement bloqué » (10 s) signifie qu'UDP est bloqué.

## Matrice de collage

Pour chaque ligne, noter si `WM_RENDERFORMAT` se déclenche et ce que l'application fait pendant l'attente.

### `--delay-ms 500`

| Action | Avec Win+V activé | Avec Win+V désactivé |
|---|---|---|
| Aucune action pendant 60 s | | |
| Ouvrir l'historique Win+V | | |
| Clic droit dans un dossier de l'Explorateur, sans coller | | |
| Ctrl+V dans l'Explorateur | | |
| Ctrl+V dans Word, Excel, Outlook (pièce jointe), Teams | | |
| Ctrl+V dans un champ d'envoi de fichier de Chrome et d'Edge | | |
| Un gestionnaire de presse-papiers installé (Ditto) | | |
| Fermer le spike alors que l'offre est en attente | | |

### `--delay-ms 4000`

| Action | Avec Win+V activé | Avec Win+V désactivé |
|---|---|---|
| Aucune action pendant 60 s | | |
| Ouvrir l'historique Win+V | | |
| Clic droit dans un dossier de l'Explorateur, sans coller | | |
| Ctrl+V dans l'Explorateur | | |
| Ctrl+V dans Word, Excel, Outlook (pièce jointe), Teams | | |
| Ctrl+V dans un champ d'envoi de fichier de Chrome et d'Edge | | |
| Un gestionnaire de presse-papiers installé (Ditto) | | |
| Fermer le spike alors que l'offre est en attente | | |

### `--delay-ms 10000`

| Action | Avec Win+V activé | Avec Win+V désactivé |
|---|---|---|
| Aucune action pendant 60 s | | |
| Ouvrir l'historique Win+V | | |
| Clic droit dans un dossier de l'Explorateur, sans coller | | |
| Ctrl+V dans l'Explorateur | | |
| Ctrl+V dans Word, Excel, Outlook (pièce jointe), Teams | | |
| Ctrl+V dans un champ d'envoi de fichier de Chrome et d'Edge | | |
| Un gestionnaire de presse-papiers installé (Ditto) | | |
| Fermer le spike alors que l'offre est en attente | | |

## Débits mesurés

| Liaison | Débit (Mo/s) | Remarques |
|---|---|---|
| Filaire | | |
| Wi-Fi | | |

Mesure complémentaire du développeur (50 Mio, `127.0.0.1`, serveur et client sur la même machine) :
190 Mo/s (environ 1523 Mbit/s) — **boucle locale, non représentatif** du réseau réel ; elle ne prouve que
le bon fonctionnement du binaire.

## Décisions

- **Fichiers** : À compléter — « rendu différé » (spec §6.4 nominal) ou « repli : transfert à la réception ».
  Le repli s'impose si un rendu se déclenche sans collage, ou si l'Explorateur se fige à 4000 ms.
- **Transport** : À compléter — « QUIC » ou « UDP bloqué ».
  Si « UDP bloqué » : arrêter l'exécution du plan ; la Task 4 doit être réécrite pour TCP + TLS.

## Constat préliminaire (non manuel)

Test automatisé sur une seule machine : `delayed-render --delay-ms 500` pose bien l'offre, et une lecture
`GetFileDropList` déclenche `WM_RENDERFORMAT` (format 15 = CF_HDROP) puis le rendu fourni après 500 ms.
Cela valide le spike, pas la matrice ci-dessus.
