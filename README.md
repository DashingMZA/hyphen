# Hyphen

*Stay hyphenated.*

Hyphen partage le presse-papiers entre plusieurs PC Windows d'un même réseau local : on copie sur un PC, on colle sur l'autre. Les échanges sont chiffrés et authentifiés (QUIC avec TLS mutuel) ; les machines se font confiance par appairage avec un code à 6 chiffres.

L'application **Hyphen** (`hyphen-app.exe`, icône dans la zone de notification, fenêtre de réglages) est la manière normale de s'en servir. L'outil en ligne de commande `hyphen` décrit plus bas reste un outil de diagnostic et de développement ; il n'est pas installé.

## Documentation

- [`docs/installation.md`](docs/installation.md) : installer (par utilisateur, sans droits administrateur), règle de pare-feu, profil réseau Privé, démarrage automatique, désinstallation ;
- [`docs/deskflow.md`](docs/deskflow.md) : partager aussi le clavier et la souris avec Deskflow ;
- [`docs/publication.md`](docs/publication.md) : publier une version signée, mises à jour, clé de stratégie pour Intune / GPO ;
- [`docs/tests-manuels.md`](docs/tests-manuels.md) : toutes les vérifications manuelles (deux PC, installeur, presse-papiers réel).

## Limites actuelles

Cette première version est volontairement réduite :

- **texte, HTML, RTF, images, fichiers et dossiers** : le texte et les images jusqu'à 2 Mio partent avec la copie ; les images au-delà de 2 Mio, ainsi que les fichiers et dossiers (jusqu'à **50 Mio** et **10 000 éléments** par copie), sont transférés à la demande (voir « Fichiers et dossiers ») ; au-delà, rien n'est partagé et un message le signale ;
- **Windows 11 uniquement** ;
- **réseau local uniquement** (pas de passage par Internet) ;
- **10 machines au maximum** par groupe ;
- pas de fichiers virtuels (pièces jointes copiées depuis Outlook, par exemple) : prévus pour une version ultérieure.

Le contenu du presse-papiers n'apparaît jamais dans les journaux. Les copies provenant de gestionnaires de mots de passe connus (KeePass, KeePassXC, 1Password, Bitwarden, liste modifiable dans les réglages ou dans `config.toml`) ne sont pas partagées.

## Compilation

Il faut la chaîne Rust stable (cible MSVC) :

```
cargo build --release -p hyphen-app
cargo build --release -p hyphen-cli
```

Les programmes sont produits dans `target\release\hyphen-app.exe` (l'application) et `target\release\hyphen.exe` (l'outil de diagnostic). L'installeur se construit avec `cargo tauri build` (voir [`docs/installation.md`](docs/installation.md)).

## Outil de diagnostic `hyphen`

Les sections suivantes, jusqu'à « Où sont les données », décrivent l'outil en ligne de commande. Avec l'application installée, suivre plutôt [`docs/installation.md`](docs/installation.md) : la règle de pare-feu y vise `hyphen-app.exe`, et l'appairage se fait par le menu de l'icône (« Ajouter une machine… », « Rejoindre un groupe… »). `hyphen` et l'application ne peuvent pas tourner en même temps sur le même dossier de données : lancer `hyphen` avec `--data-dir <autre dossier> --port <autre port>` à côté de l'application.

## Première utilisation (`hyphen`)

Lancer `hyphen.exe` dans un terminal sur chaque PC, avec les mêmes droits qu'un utilisateur normal (aucun droit administrateur n'est nécessaire à l'exécution).

1. **Pare-feu (une seule fois par PC).** Dans un terminal ouvert **en administrateur**, autoriser le programme (remplacer `<chemin>` par le dossier de `hyphen.exe`) :

   ```
   netsh advfirewall firewall add rule name="Hyphen" dir=in action=allow program="<chemin>\hyphen.exe" profile=private,domain remoteip=localsubnet
   ```

2. **Vérifier que le réseau est en profil Privé (sur chaque PC).** Paramètres > Réseau et Internet > Wi-Fi (ou Ethernet) > réseau connecté > Type de profil réseau : **Privé**. La règle de pare-feu ci-dessus ne s'applique qu'aux profils Privé et Domaine : sur un réseau en profil Public, Windows bloque les connexions entrantes et les machines ne se trouvent pas (`join` échoue alors faute de réponse). Ne choisir Privé que sur un réseau de confiance (maison, bureau), jamais sur un Wi-Fi public.
3. **PC A** : lancer `hyphen`, puis taper `add`. Le programme affiche un code, par exemple `Code : 123 456 (valable 2 minutes)`.
4. **PC B** : lancer `hyphen`, taper `nearby` pour lister les machines détectées, puis `join 1 123456` (1 = numéro de PC A dans la liste, suivi du code ; le code peut aussi s'écrire `123 456` ou `123-456`).
5. Sur A s'affiche « *nom-de-B* a rejoint le groupe ». `peers` montre l'autre machine connectée des deux côtés.
6. Copier du texte sur un PC, le coller sur l'autre.

Si la détection automatique ne fonctionne pas (réseau qui filtre le multicast, par exemple), utiliser l'adresse directement : `join 192.168.1.20:47600 123456`.

Aux lancements suivants, les machines se reconnectent seules : l'appairage n'est à faire qu'une fois. Le code est valable 2 minutes et n'accepte que 3 essais.

Si `join` échoue parce que l'autre machine ne répond pas, `hyphen` le rappelle : vérifier la règle de pare-feu (étape 1) et le profil Privé (étape 2) sur les deux PC.

## Commandes

Une commande par ligne, à taper dans la fenêtre de `hyphen` :

| Commande | Effet |
|---|---|
| `add` | ouvre un code d'appairage (valable 2 minutes) pour une autre machine |
| `nearby` | liste numérotée des machines détectées sur le réseau local |
| `join <n° ou ip:port> <code>` | rejoint le groupe d'une machine ; `<n°>` est le numéro donné par le dernier `nearby` |
| `peers` | liste les membres du groupe et leur état de connexion |
| `connect <ip:port>` | ajoute une adresse à contacter (conservée dans `config.toml`) |
| `revoke <début d'identifiant>` | exclut une machine du groupe ; l'identifiant est affiché par `peers` (préfixe ambigu refusé) |
| `leave` | quitte le groupe |
| `reset-identity` | donne une nouvelle identité à cette machine (demande de taper `oui`) ; voir « Machine révoquée » |
| `pause` / `resume` | suspend / reprend la synchronisation |
| `help` | affiche l'aide |
| `quit` | quitte (Ctrl+C et la fin de l'entrée fonctionnent aussi) |

Options de lancement : `hyphen [--data-dir <dossier>] [--port <n>] [--no-mdns] [--verbose]`.

- `--data-dir` : dossier des données (voir ci-dessous) ;
- `--port` : port UDP d'écoute, prioritaire sur `config.toml` (47600 par défaut) ;
- `--no-mdns` : désactive la détection automatique ;
- `--verbose` : journaux détaillés (niveau `debug`).

## Machine révoquée

Une machine exclue par `revoke` ne peut plus jamais revenir dans le groupe avec la même identité : un nouvel appairage est refusé avec le message « Cette machine a été révoquée de ce groupe… ». Pour la rajouter quand même :

1. sur la machine révoquée, taper `reset-identity`, puis `oui` pour confirmer : elle quitte son groupe, son ancienne identité est mise de côté (fichiers `identity.*.corrupt-…` dans le dossier des données) et une nouvelle est créée ;
2. relancer `hyphen` (le programme s'arrête après la réinitialisation) ;
3. l'appairer de nouveau (`add` sur une machine du groupe, `join` sur celle-ci).

## Où sont les données

Tout est stocké en local dans `%LOCALAPPDATA%\HyphenData` (jamais dans le profil itinérant) : identité de la machine (clé privée protégée par Windows DPAPI, liée à votre compte), journal du groupe et `config.toml`.

`config.toml` se modifie par les Réglages de l'application, ou à la main, l'application et `hyphen` arrêtés. Il contient notamment le nom de la machine, le port, la liste des applications exclues et les adresses ajoutées par `connect`.

## Fichiers et dossiers

Des fichiers ou dossiers copiés dans l'Explorateur sur un PC se collent sur un autre : dans l'Explorateur, comme pièce jointe (Outlook, Teams), dans Word ou dans un champ d'envoi de fichier d'un navigateur. Une copie fait au plus **50 Mio** et **10 000 éléments** (dossiers compris) ; au-delà, elle n'est pas partagée et un message le signale. Les images de plus de 2 Mio (une capture d'écran 4K, par exemple) suivent le même chemin : seule leur description part avec la copie, le contenu est envoyé au moment du collage.

**Mode de transfert** (`file_transfer` dans `config.toml`) :

- `"differe"` (par défaut) : rien n'est téléchargé à la copie ; Windows demande le contenu au moment où une application colle (rendu différé), et le collage attend le transfert (10 s au plus, sinon il échoue avec un message). Ouvrir Win+V ou faire un clic droit dans un dossier sans coller ne déclenche aucun téléchargement ;
- `"immediat"` : les fichiers sont téléchargés dès la réception de la copie, puis posés dans le presse-papiers. À choisir si les essais du spike (`docs/superpowers/specs/2026-11-26-spike-results.md`) montrent des rendus sans collage ou un Explorateur figé jusqu'à 4 s pendant le collage. Rien n'est posé avant la fin du transfert (60 s au plus) ; si le transfert échoue, rien n'est posé et un message « Fichiers reçus non transférés : … » (ou « Image reçue non transférée : … ») le signale. Une copie faite entre-temps (sur ce PC ou sur un autre) l'emporte : le transfert en cours est abandonné, sans message. Le délai d'expiration du texte accompagnant une grande image ne part qu'au moment où texte et image sont posés.

**Où vont les fichiers reçus.** Dans `%LOCALAPPDATA%\HyphenData\recus\<identifiant de la copie>\`. Le collage dans l'Explorateur les copie de là vers le dossier choisi. Ce dossier est vidé quand une nouvelle copie remplace la précédente (sur ce PC ou sur un autre), et au plus tard 24 h après la réception. Exception : si vous copiez sur ce PC des fichiers reçus (pris dans `recus`) pour les renvoyer, le dossier dont ils viennent est conservé tant qu'ils sont proposés aux autres machines. Si cette copie mélange des fichiers de plusieurs dossiers reçus, aucun dossier n'est vidé à ce moment-là ; la purge des dossiers de plus de 24 h s'en charge ensuite.

**Sécurité.** Chaque fichier reçu porte le Mark-of-the-Web (zone Internet, comme un téléchargement) : SmartScreen et le mode protégé d'Office s'appliquent. Les noms dangereux (`..`, chemins absolus, noms réservés comme `CON`, flux alternatifs) sont refusés, jamais réécrits.

**Ce qui est partagé ou non à la source :**

- les liens symboliques et les jonctions ne sont pas suivis : une copie qui en contient est refusée (un message le signale) ;
- les fichiers OneDrive présents sur le disque sont partagés ; les fichiers « uniquement en ligne » (non téléchargés) sont refusés, pour ne pas déclencher leur téléchargement ;
- les fichiers compressés par Windows (WOF, « compact ») et les fichiers dédupliqués sont partagés normalement ;
- si le fichier source est modifié ou supprimé entre la copie et le collage, le collage échoue avec un message, sans laisser de fichier partiel.

Si la machine source a copié autre chose ou s'est éteinte, le collage échoue avec une notification (en moins de 10 s). Fermer `hyphen` alors qu'une copie reçue n'a pas encore été collée vide le presse-papiers : il ne reste pas de fichier « fantôme » impossible à coller.

Deux grandes captures d'écran faites coup sur coup : la seconde arrive bien (la copie est relue dès que la première est traitée).

## Expiration du texte reçu

Le texte reçu d'une autre machine est effacé du presse-papiers au bout de **60 secondes** (si le presse-papiers n'a pas changé entre-temps), et il n'est pas placé dans l'historique Windows (Win+V). Il est aussi effacé quand `hyphen` s'arrête, et au lancement suivant s'il était resté dans le presse-papiers (arrêt brutal, plantage). La durée se règle dans `config.toml` (`text_expiry_secs`, entre 10 et 600) et l'expiration se désactive avec `text_expiry_enabled = false`.

La mise en forme reçue (HTML, RTF) expire avec le texte. Une image reçue n'est pas effacée : ni au bout du délai, ni à l'arrêt de `hyphen`, ni au lancement suivant ; elle n'est pas non plus placée dans l'historique Windows. C'est vrai aussi d'une grande image transférée à la demande : quand le texte qui l'accompagne expire, l'image reste disponible au collage. Seule exception : à l'arrêt de `hyphen`, une image ou des fichiers reçus à la demande et pas encore collés sont retirés du presse-papiers, puisqu'ils ne pourraient plus être transférés. Les fichiers reçus n'expirent pas (seule la purge de `recus` les retire).

Une machine encore en version précédente reçoit ce que sa version comprend :

- version sans formats riches (protocole 1.1) : le texte des copies seulement (sans mise en forme ni image) ; une copie d'image seule ne lui est pas envoyée ;
- version avec formats riches mais sans fichiers (protocole 1.2) : texte, HTML, RTF et images jusqu'à 2 Mio ; elle ne reçoit ni fichiers ni dossiers, ni grandes images (une copie de fichiers ne lui est pas envoyée ; d'une copie texte + grande image, elle ne reçoit que le texte).

## Tests

Les tests automatiques se lancent avec :

```
cargo test --workspace --all-features
```

**Écart à la spécification (M7)** : la spécification demande un « fuzzing du décodeur de messages dans la CI ». Le projet n'a pas de CI ; à la place, des tests de propriétés (`proptest`) sur le décodage des messages, des listes de fichiers, des formats du presse-papiers et du journal du groupe tournent à chaque `cargo test --workspace`. Des cibles `cargo-fuzz` facultatives, pour des campagnes longues avec la chaîne nightly, sont décrites dans [`fuzz/README.md`](fuzz/README.md).

## Tests manuels à faire

Les vérifications qui ne peuvent pas être automatisées (spike, presse-papiers réel, matrice sur deux PC, installeur, démarrage automatique, ressources au repos, mises à jour, Deskflow, validation DLP avec l'informatique) sont regroupées, avec leurs commandes et leurs résultats attendus, dans [`docs/tests-manuels.md`](docs/tests-manuels.md).
