# Publier une version de Hyphen

Ce guide décrit la publication automatique par GitHub Actions (§0), puis les étapes
de la publication faite à la main depuis un PC (spécification §12). Aucune clé, aucun certificat, aucun mot
de passe ne doit jamais être ajouté au dépôt (`.gitignore` exclut `*.key` et
`release.conf.json`).

Principe des mises à jour :

- une version de publication connaît l'adresse de `latest.json` et la clé publique de
  mise à jour **à la compilation** (`HYPHEN_UPDATE_ENDPOINT`, `HYPHEN_UPDATER_PUBKEY`) ;
  une version compilée sans ces variables ne contacte jamais aucun serveur
  (« Mises à jour automatiques non configurées pour cette version. ») ;
- l'application vérifie `latest.json` 60 s après le démarrage puis toutes les 24 h,
  télécharge l'installeur, **vérifie sa signature** avec la clé publique intégrée, puis
  propose « Installer la mise à jour x.y.z » dans le menu de l'icône. L'installeur
  n'est pas gardé en mémoire : au clic, l'application le télécharge de nouveau, le
  **vérifie de nouveau**, puis l'installe (l'installeur NSIS tourne en mode `passive`
  et relance l'application). Rien n'est installé sans ce clic ;
- la signature doit aussi porter la version annoncée (`requireSignedVersion`) : un
  `latest.json` modifié ne peut pas faire réinstaller une ancienne version signée ;
- décocher « Installer les mises à jour automatiquement » retire aussi une mise à jour
  déjà proposée ; la clé de registre `DisableUpdates` (étape 5) coupe tout, y compris
  l'installation d'une mise à jour déjà proposée.

## 0. Publication automatique (GitHub Actions)

Deux workflows sont fournis dans `.github/workflows/` :

- **`ci.yml`** : à chaque push sur `main` ou `dev` et à chaque pull request, sur
  Windows, il vérifie le formatage, lance clippy (`-D warnings`) et `cargo test --workspace`,
  avec NSIS obligatoire pour le test du crochet de pare-feu, puis vérifie qu'aws-lc
  n'est pas dans l'arbre des dépendances.
- **`release.yml`** : au push d'un tag `v<version>` (la version de
  `crates/hyphen-app/Cargo.toml`, sinon le workflow s'arrête), il lance les tests, puis
  construit l'installeur signé pour les mises à jour avec l'adresse
  `https://github.com/<dépôt>/releases/latest/download/latest.json`. Il crée ensuite une
  Release GitHub qui contient l'installeur, son `.sig` et `latest.json`. La Release est
  créée en brouillon puis publiée en dernier, pour que `latest.json` ne change qu'une fois
  tous les fichiers en place. Un tag avec un tiret (`v0.2.0-beta`) donne une pré-version,
  que les applications installées ignorent.

Publier une version :

```powershell
# 1. Monter la version dans crates/hyphen-app/Cargo.toml, commiter, pousser sur main
git tag v0.2.0
git push origin v0.2.0
```

Réglages du dépôt GitHub utilisés :

| Nom | Type | Contenu |
|---|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | secret | contenu de `hyphen-updater.key` |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | secret | son mot de passe |
| `UPDATER_PUBKEY` | variable | contenu de `hyphen-updater.key.pub` |
| `RELEASE_REPO` | variable, facultative | `propriétaire/nom` d'un dépôt **public** qui héberge les Releases |
| `RELEASE_TOKEN` | secret, requis avec `RELEASE_REPO` | jeton autorisé à créer des Releases dans ce dépôt (Contents : lecture et écriture) |

**Le dépôt doit être public** pour que les applications installées téléchargent
`latest.json` et l'installeur sans identifiants. Le workflow refuse de publier depuis un
dépôt privé sans `RELEASE_REPO`. Si le dépôt du code reste privé, créer un dépôt public
**avec au moins un commit** (cocher « Add a README » : un dépôt vide ne peut pas porter
de tag), par exemple `hyphen-releases`, puis définir `RELEASE_REPO` et `RELEASE_TOKEN` :
les Releases y sont publiées et l'adresse compilée le désigne.

Autres règles : le tag doit désigner un commit de `main` ; seule la ligne de versions la
plus récente est publiée, car chaque Release publiée devient « latest » ; une relance
après un échec réutilise la Release existante.
Attention : l'adresse est compilée dans l'application. Changer de dépôt après une
première diffusion oblige à réinstaller à la main les copies déjà installées.

Les Releases produites par la CI ne portent **pas de signature Authenticode** (voir
§3) : SmartScreen affiche « Éditeur inconnu » au premier lancement de l'installeur.

## 1. Clé de mise à jour

Sur le PC de publication uniquement (installer d'abord `tauri-cli` :
`cargo install tauri-cli --locked`) :

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.hyphen"
cargo tauri signer generate -w "$env:USERPROFILE\.hyphen\hyphen-updater.key"
```

(dans `cmd.exe` : `cargo tauri signer generate -w "%USERPROFILE%\.hyphen\hyphen-updater.key"`)

- Choisir un mot de passe fort et le ranger dans un gestionnaire de mots de passe.
- Sauvegarder `hyphen-updater.key` **hors ligne** (clé USB chiffrée au coffre, par
  exemple). Le fichier public `hyphen-updater.key.pub` n'est pas secret.
- Ne jamais copier la clé privée dans le dépôt, un ticket, un courriel ou un service
  en ligne.
- **Perdre la clé privée (ou son mot de passe) veut dire que les copies installées ne
  pourront plus être mises à jour** : il faudra réinstaller manuellement une version
  portant une nouvelle clé publique sur chaque poste.

## 2. Serveur

N'importe quel hébergement **HTTPS statique** que vous contrôlez (le choix reste
ouvert, §12 : site web existant, stockage objet avec un nom de domaine, etc.). Les
adresses en `http://` sont refusées par l'application, pour `latest.json` comme pour
l'installeur.

Les adresses (`HYPHEN_UPDATE_ENDPOINT` et les `url` de `latest.json`) ne doivent porter
**aucun jeton ni secret** (pas de `?token=`, pas d'URL signée à durée limitée, pas
d'identifiant dans l'adresse) : elles sont compilées dans l'application, lisibles par
tout utilisateur et visibles du serveur et des proxys. Le contenu publié est public par
nature ; c'est la signature qui le protège.

Arborescence :

```text
https://<hôte>/hyphen/latest.json
https://<hôte>/hyphen/Hyphen_<version>_x64-setup.exe
https://<hôte>/hyphen/Hyphen_<version>_x64-setup.exe.sig   (copie de référence)
```

`latest.json` (format du module de mise à jour Tauri) :

```json
{
  "version": "0.2.0",
  "notes": "Corrections et améliorations.",
  "pub_date": "2026-12-01T09:00:00Z",
  "platforms": {
    "windows-x86_64": {
      "signature": "<contenu exact du fichier .sig>",
      "url": "https://<hôte>/hyphen/Hyphen_0.2.0_x64-setup.exe"
    }
  }
}
```

`signature` est le **contenu** du fichier `.sig` (une seule ligne base64), pas son
adresse. `version` doit être celle de l'installeur (celle de `Cargo.toml`).

## 3. Signature de code (Authenticode)

Pour que Windows SmartScreen et les antivirus acceptent l'installeur, il doit être
signé avec un certificat de signature de code :

- certificat OV ou EV (sur jeton matériel ou HSM), ou **Azure Trusted Signing** ;
- la configuration se met dans un fichier local **non versionné**
  `crates/hyphen-app/release.conf.json`, fusionné avec `tauri.conf.json` à la
  compilation.

Certificat installé dans le magasin Windows :

```json
{
  "bundle": {
    "active": true,
    "targets": ["nsis"],
    "createUpdaterArtifacts": true,
    "windows": {
      "certificateThumbprint": "<empreinte SHA-1 du certificat>",
      "digestAlgorithm": "sha256",
      "timestampUrl": "http://timestamp.digicert.com"
    }
  },
  "plugins": {
    "updater": {
      "pubkey": "<contenu exact de hyphen-updater.key.pub (une ligne base64)>"
    }
  }
}
```

`plugins.updater.pubkey` : le `tauri.conf.json` du dépôt laisse cette clé **vide**
(aucune clé dans le dépôt) ; `release.conf.json` la renseigne pour la compilation de
publication. Ce fichier reste **local** au PC de publication (il est exclu par
`.gitignore`). Il ne remplace pas `HYPHEN_UPDATER_PUBKEY` (étape 4) : c'est cette variable,
compilée dans l'application, qui fixe la clé vérifiée à l'exécution ; la valeur de
`release.conf.json` sert à la CLI au moment de signer. Les deux doivent être la même
clé publique, celle de la clé privée utilisée pour signer : **la CLI se contente d'un
avertissement** si la clé privée ne correspond pas à `pubkey`, elle ne bloque pas la
compilation. Lire ses messages, et faire l'essai de l'étape 4 (mise à jour depuis une
version installée) avant toute diffusion.

HSM en ligne (Azure Trusted Signing ou autre) : remplacer les trois clés
`certificateThumbprint`, `digestAlgorithm` et `timestampUrl` par une commande de
signature, par exemple :

```json
"windows": {
  "signCommand": "trusted-signing-cli -e https://<région>.codesigning.azure.net -a <compte> -c <profil> %1"
}
```

## 4. Compilation de publication (PowerShell)

Lancer `cargo test --workspace` **avant** de définir ces variables (ou dans une autre
fenêtre) : compilés avec `HYPHEN_UPDATE_ENDPOINT` / `HYPHEN_UPDATER_PUBKEY`, les tests ne
peuvent plus vérifier qu'une version sans source ne contacte rien, et le test
`build_without_env_is_not_configured` l'ignore (message « skipped » dans sa sortie).

Depuis la racine du dépôt, sur le PC de publication :

```powershell
$env:HYPHEN_UPDATER_PUBKEY = Get-Content -Raw "$env:USERPROFILE\.hyphen\hyphen-updater.key.pub"
$env:HYPHEN_UPDATE_ENDPOINT = "https://<hôte>/hyphen/latest.json"
$env:TAURI_SIGNING_PRIVATE_KEY = "$env:USERPROFILE\.hyphen\hyphen-updater.key"   # chemin ou contenu
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = Read-Host "Mot de passe de la clé" -MaskInput   # PowerShell 7

Push-Location crates\hyphen-app
cargo tauri build --config release.conf.json
Pop-Location
```

- `bundle.createUpdaterArtifacts: true` (dans `release.conf.json`) produit le fichier
  `.sig` à côté de l'installeur, avec la version dans la signature.
- L'installeur est dans le dossier `target` de l'espace de travail, à la racine du
  dépôt (chemins ci-dessous relatifs à cette racine) :
  `target\release\bundle\nsis\Hyphen_<version>_x64-setup.exe` (et `….exe.sig`).
- Vérifier la signature Authenticode :

  ```powershell
  signtool verify /pa /v "target\release\bundle\nsis\Hyphen_<version>_x64-setup.exe"
  ```

- Vider les variables ensuite (ou fermer la fenêtre PowerShell) :

  ```powershell
  Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY, Env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
  ```

- Téléverser l'installeur (sous le même nom que dans `latest.json`), le `.sig`,
  puis **en dernier** le nouveau `latest.json`.
- Tester depuis une version précédente installée : 60 s après son démarrage, elle
  doit afficher « Mise à jour x.y.z prête. », puis le menu « Installer la mise à jour
  x.y.z » ; après le clic, l'installeur se déroule et l'application redémarre dans la
  nouvelle version (page « À propos »).

## 5. Postes gérés (Intune / GPO)

Pour interdire les mises à jour automatiques (le service informatique déploie alors
lui-même les nouveaux installeurs) :

```cmd
reg add HKLM\Software\Policies\Hyphen /v DisableUpdates /t REG_DWORD /d 1 /f
```

- Intune : profil **Settings Catalog** (paramètre de registre personnalisé) ou
  profil personnalisé **OMA-URI** de type registre, valeur
  `HKLM\Software\Policies\Hyphen\DisableUpdates` = `1` (DWORD) ; ou un script
  de correction exécutant la commande ci-dessus.
- Alternative par utilisateur : la même valeur sous `HKCU`, **déployée par le
  service informatique** (profil Intune affecté aux utilisateurs, ou GPO
  « Configuration utilisateur > Préférences > Registre »), pas par l'utilisateur
  lui-même : la clé `HKCU\Software\Policies` est réservée aux stratégies et n'est pas
  modifiable par un compte standard. Valeur déployée :

  ```cmd
  reg add HKCU\Software\Policies\Hyphen /v DisableUpdates /t REG_DWORD /d 1 /f
  ```

- Seule la valeur DWORD `1` désactive ; toute autre valeur ou un autre type est ignoré.
- Effet : aucune vérification ni téléchargement ; une mise à jour déjà téléchargée
  n'est plus installable (« Mise à jour bloquée par la stratégie de l'organisation. ») ;
  la case « Installer les mises à jour automatiquement » est grisée dans les réglages
  et la page « À propos » indique « Mises à jour automatiques désactivées par la
  stratégie de l'organisation (Intune / GPO). ».
- Pour lever la stratégie :
  `reg delete HKLM\Software\Policies\Hyphen /v DisableUpdates /f`.

## 6. Vérification du refus (avant la première publication réelle)

Les tests automatiques (`cargo test -p hyphen-app --test updater_signature`) vérifient
déjà, contre un serveur local, qu'un installeur modifié ou signé par une autre clé est
refusé. À refaire une fois de bout en bout avec une vraie version installée :

1. Générer une **clé jetable** hors du dépôt :
   `cargo tauri signer generate -w "$env:TEMP\autre.key"`.
2. Signer l'installeur publié avec cette autre clé :
   `cargo tauri signer sign -f "$env:TEMP\autre.key" --app-version <version> "<installeur>"`.
3. Publier un `latest.json` de test dont `signature` est le contenu de ce nouveau
   `.sig` (sur une adresse de test, ou temporairement à la place du vrai).
4. Démarrer une version installée : après 60 s, le journal
   `%LOCALAPPDATA%\HyphenData\journaux\hyphen-app.log.<date>` contient
   `update download refused` avec `kind="signature"`, aucune notification « prête »
   n'apparaît et rien n'est installé.
5. Remettre le vrai `latest.json` et supprimer `autre.key`.

Faire de même avec `DisableUpdates` = 1 (étape 5) : le journal indique
`update check skipped` et aucune requête n'atteint le serveur.
