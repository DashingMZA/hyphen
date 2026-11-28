# Installer Share My Glue

Share My Glue s'installe **par utilisateur**, sans droits administrateur. Seule la règle de pare-feu (une fois par PC) demande une élévation.

## 1. Installer

Lancer `Share My Glue_<version>_x64-setup.exe` depuis la session de l'utilisateur qui s'en servira.

- Aucune demande d'élévation (UAC) n'apparaît : l'installeur NSIS travaille en mode « utilisateur courant ».
- L'installeur est en français, sans choix de langue.
- WebView2 est déjà présent sous Windows 11. S'il manquait, l'installeur télécharge et lance l'installeur officiel de Microsoft, en silence.
- Une entrée « Share My Glue » est ajoutée au menu Démarrer.

Pour construire l'installeur soi-même (poste de développement) :

```powershell
cargo install tauri-cli --locked
cd crates\smg-app
cargo tauri build
```

L'installeur est produit dans `target\release\bundle\nsis\Share My Glue_<version>_x64-setup.exe`. Le premier `cargo tauri build` télécharge NSIS et ses extensions. Cet installeur n'est pas signé. La version publiée, signée et avec mises à jour, se construit comme décrit dans [`publication.md`](publication.md).

## 2. Où vont le programme et les données

| Quoi | Où |
|---|---|
| Programme | `%LOCALAPPDATA%\Share My Glue\smg-app.exe`, avec le désinstalleur à côté |
| Données | `%LOCALAPPDATA%\ShareMyGlue\` : identité de la machine (clé privée protégée par DPAPI), journal du groupe, `config.toml`, fichiers reçus (`recus\`), journaux (`journaux\`), profil WebView2 (`webview\`) |

Les deux dossiers sont distincts : **`Share My Glue`** (avec des espaces) contient le programme, **`ShareMyGlue`** (sans espace) contient les données. Rien n'est écrit dans le profil itinérant.

## 3. Règle de pare-feu (une seule fois par PC)

**L'installeur s'en charge.** À la fin de l'installation, s'il ne trouve aucune règle entrante pour ce programme, il demande une seule fois l'autorisation administrateur (UAC) et crée la règle décrite ci-dessous. Les mises à jour ne redemandent rien, car la règle existe déjà. Une installation silencieuse (`/S`, déploiement géré) ne crée pas la règle : l'informatique la déploie par GPO ou Intune. Si l'utilisateur refuse l'invite, ou n'a pas de compte administrateur, la commande manuelle ci-dessous reste valable.

Commande manuelle :
Ouvrir **PowerShell en administrateur depuis la session de l'utilisateur concerné**, pour que `$env:LOCALAPPDATA` désigne son profil, puis lancer :

Ouvrir **PowerShell en administrateur depuis la session de l'utilisateur concerné**, pour que `$env:LOCALAPPDATA` désigne son profil, puis lancer :

```powershell
New-NetFirewallRule -DisplayName "ShareMyGlue" -Direction Inbound -Action Allow -Protocol UDP -Program "$env:LOCALAPPDATA\Share My Glue\smg-app.exe" -Profile Private,Domain -RemoteAddress LocalSubnet
```

- La règle vaut pour ce programme seulement, pour les profils réseau Privé et Domaine seulement, et pour le sous-réseau local seulement.
- Si l'élévation se fait avec **un autre compte** (compte administrateur séparé), `$env:LOCALAPPDATA` désigne le profil de ce compte. Il faut alors écrire le chemin en entier : `-Program "C:\Users\<utilisateur>\AppData\Local\Share My Glue\smg-app.exe"`.
- **Intune / GPO** : la même règle, avec le chemin développé pour chaque utilisateur (`C:\Users\<utilisateur>\AppData\Local\Share My Glue\smg-app.exe`).
- Vérifier :

  ```powershell
  Get-NetFirewallRule -DisplayName "ShareMyGlue" | Get-NetFirewallApplicationFilter
  ```

  Le chemin affiché doit être celui de `smg-app.exe` dans le profil de l'utilisateur.
- Supprimer la règle (en administrateur) : `Remove-NetFirewallRule -DisplayName "ShareMyGlue"`.

Sans cette règle, Windows bloque les connexions entrantes. Il peut aussi afficher une invite du pare-feu au premier lancement, à laquelle un utilisateur sans droits ne peut pas répondre.

## 4. Profil réseau Privé

Sur chaque PC : Paramètres > Réseau et Internet > Wi-Fi (ou Ethernet) > réseau connecté > Type de profil réseau : **Privé**.

La règle ci-dessus ne s'applique pas au profil Public : les machines ne se trouvent pas et l'appairage échoue faute de réponse. Ne choisir Privé que sur un réseau de confiance (maison, bureau), jamais sur un Wi-Fi public. Sur un poste d'entreprise relié au domaine, le profil Domaine convient.

## 5. Premier lancement et appairage

1. Lancer Share My Glue depuis le menu Démarrer. L'icône apparaît dans la zone de notification (grise : aucune machine connectée). Si la machine n'est dans aucun groupe, la fenêtre s'ouvre sur « Rejoindre un groupe ».
2. Sur le premier PC (A) : menu de l'icône > « Ajouter une machine… ». Un code à 6 chiffres s'affiche ; il est valable 2 minutes.
3. Sur le second PC (B) : « Rejoindre un groupe… », choisir A dans la liste des machines détectées (ou saisir son adresse, par exemple `192.168.1.20` ou `pc-bureau:47600`), puis saisir le code.
4. « B a rejoint le groupe. » s'affiche sur A. L'icône devient verte des deux côtés.

Aux lancements suivants, les machines se reconnectent seules.

## 6. Mises à jour et clé de stratégie

La version publiée vérifie les mises à jour 60 s après le démarrage, puis toutes les 24 h. Elle télécharge l'installeur, vérifie sa signature, puis propose « Installer la mise à jour x.y.z » dans le menu de l'icône. Les mises à jour se désactivent :

- par l'utilisateur, avec la case « Installer les mises à jour automatiquement » des réglages ;
- par l'informatique, avec la valeur `DisableUpdates` = 1 (DWORD) sous `HKLM\Software\Policies\ShareMyGlue`. La même valeur sous `HKCU\Software\Policies\ShareMyGlue`, déployée elle aussi par l'informatique (un compte standard ne peut pas écrire sous `Policies`), a le même effet pour un seul utilisateur.

Les commandes, l'effet exact et la publication des versions sont décrits dans [`publication.md`](publication.md) (étapes 5 et 4).

## 7. Démarrage automatique

La case « Lancer Share My Glue à l'ouverture de session » des réglages est cochée par défaut. Elle écrit, pour l'utilisateur seulement, la valeur `ShareMyGlue` sous `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, avec la valeur `"<dossier du programme>\smg-app.exe" --demarrage`. Au démarrage de la session, l'application se place alors dans la zone de notification sans ouvrir de fenêtre.

Vérifier :

```powershell
Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name ShareMyGlue
```

Décocher la case et enregistrer supprime la valeur.

## 8. Désinstaller

1. Quitter Share My Glue (menu de l'icône > « Quitter »).
2. Paramètres > Applications > Applications installées > Share My Glue > Désinstaller (aucun droit administrateur n'est demandé).

Le désinstalleur retire aussi la valeur de démarrage automatique `ShareMyGlue` de `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (crochet NSIS `crates/smg-app/windows/hooks.nsh`) : Windows n'essaie plus de lancer un programme supprimé. Vérifier : `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name ShareMyGlue` répond que la propriété n'existe pas. Si une mise à jour passe par ce même désinstalleur, l'application relancée réécrit la valeur au démarrage, tant que la case « Lancer Share My Glue à l'ouverture de session » est cochée.

La case « supprimer les données de l'application » du désinstalleur ne retire que les dossiers propres à WebView2 et à Tauri (`%LOCALAPPDATA%\fr.sharemyglue.desktop`, `%APPDATA%\fr.sharemyglue.desktop`). Elle **ne touche jamais** `%LOCALAPPDATA%\ShareMyGlue\` : l'identité, le groupe et les réglages restent, et une réinstallation retrouve le groupe.

Pour tout effacer :

1. avant de désinstaller, quitter le groupe (Machines > Avancé > « Quitter le groupe »), ou révoquer la machine depuis une autre ;
2. après la désinstallation, supprimer le dossier `%LOCALAPPDATA%\ShareMyGlue` ;
3. en administrateur, supprimer la règle de pare-feu (`Remove-NetFirewallRule -DisplayName "ShareMyGlue"`).

## 9. `smg`, l'outil de diagnostic

`smg.exe` (ligne de commande, voir le [README](../README.md)) n'est **pas installé** : c'est un outil de diagnostic et de développement, qui se compile avec `cargo build --release -p smg-cli`. Il utilise le même dossier de données que l'application et ne peut pas tourner en même temps qu'elle, sauf avec un autre dossier (`smg --data-dir <dossier> --port <autre port>`). Lancé depuis un autre dossier, il lui faut sa propre règle de pare-feu (voir le README).
