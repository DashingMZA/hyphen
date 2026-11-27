# Share My Glue

Share My Glue partage le presse-papiers entre plusieurs PC Windows d'un même réseau local : on copie sur un PC, on colle sur l'autre. Les échanges sont chiffrés et authentifiés (QUIC avec TLS mutuel) ; les machines se font confiance par appairage avec un code à 6 chiffres.

## Limites actuelles

Cette première version est volontairement réduite :

- **texte, HTML, RTF et images jusqu'à 2 Mio** (pas de fichiers) ; une image plus grande n'est pas partagée (un message le signale) ;
- **Windows 11 uniquement** ;
- **réseau local uniquement** (pas de passage par Internet) ;
- **10 machines au maximum** par groupe ;
- interface en ligne de commande (`smg`), pas d'interface graphique ni d'installateur.

Le contenu du presse-papiers n'apparaît jamais dans les journaux. Les copies provenant de gestionnaires de mots de passe connus (KeePass, KeePassXC, 1Password, Bitwarden, liste modifiable dans `config.toml`) ne sont pas partagées.

## Compilation

Il faut la chaîne Rust stable (cible MSVC) :

```
cargo build --release -p smg-cli
```

Le programme est produit dans `target\release\smg.exe`.

## Première utilisation

Lancer `smg.exe` dans un terminal sur chaque PC, avec les mêmes droits qu'un utilisateur normal (aucun droit administrateur n'est nécessaire à l'exécution).

1. **Pare-feu (une seule fois par PC).** Dans un terminal ouvert **en administrateur**, autoriser le programme (remplacer `<chemin>` par le dossier de `smg.exe`) :

   ```
   netsh advfirewall firewall add rule name="ShareMyGlue" dir=in action=allow program="<chemin>\smg.exe" profile=private,domain remoteip=localsubnet
   ```

2. **Vérifier que le réseau est en profil Privé (sur chaque PC).** Paramètres > Réseau et Internet > Wi-Fi (ou Ethernet) > réseau connecté > Type de profil réseau : **Privé**. La règle de pare-feu ci-dessus ne s'applique qu'aux profils Privé et Domaine : sur un réseau en profil Public, Windows bloque les connexions entrantes et les machines ne se trouvent pas (`join` échoue alors faute de réponse). Ne choisir Privé que sur un réseau de confiance (maison, bureau), jamais sur un Wi-Fi public.
3. **PC A** : lancer `smg`, puis taper `add`. Le programme affiche un code, par exemple `Code : 123 456 (valable 2 minutes)`.
4. **PC B** : lancer `smg`, taper `nearby` pour lister les machines détectées, puis `join 1 123456` (1 = numéro de PC A dans la liste, suivi du code ; le code peut aussi s'écrire `123 456` ou `123-456`).
5. Sur A s'affiche « *nom-de-B* a rejoint le groupe ». `peers` montre l'autre machine connectée des deux côtés.
6. Copier du texte sur un PC, le coller sur l'autre.

Si la détection automatique ne fonctionne pas (réseau qui filtre le multicast, par exemple), utiliser l'adresse directement : `join 192.168.1.20:47600 123456`.

Aux lancements suivants, les machines se reconnectent seules : l'appairage n'est à faire qu'une fois. Le code est valable 2 minutes et n'accepte que 3 essais.

Si `join` échoue parce que l'autre machine ne répond pas, `smg` le rappelle : vérifier la règle de pare-feu (étape 1) et le profil Privé (étape 2) sur les deux PC.

## Commandes

Une commande par ligne, à taper dans la fenêtre de `smg` :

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

Options de lancement : `smg [--data-dir <dossier>] [--port <n>] [--no-mdns] [--verbose]`.

- `--data-dir` : dossier des données (voir ci-dessous) ;
- `--port` : port UDP d'écoute, prioritaire sur `config.toml` (47600 par défaut) ;
- `--no-mdns` : désactive la détection automatique ;
- `--verbose` : journaux détaillés (niveau `debug`).

## Machine révoquée

Une machine exclue par `revoke` ne peut plus jamais revenir dans le groupe avec la même identité : un nouvel appairage est refusé avec le message « Cette machine a été révoquée de ce groupe… ». Pour la rajouter quand même :

1. sur la machine révoquée, taper `reset-identity`, puis `oui` pour confirmer : elle quitte son groupe, son ancienne identité est mise de côté (fichiers `identity.*.corrupt-…` dans le dossier des données) et une nouvelle est créée ;
2. relancer `smg` (le programme s'arrête après la réinitialisation) ;
3. l'appairer de nouveau (`add` sur une machine du groupe, `join` sur celle-ci).

## Où sont les données

Tout est stocké en local dans `%LOCALAPPDATA%\ShareMyGlue` (jamais dans le profil itinérant) : identité de la machine (clé privée protégée par Windows DPAPI, liée à votre compte), journal du groupe et `config.toml`.

`config.toml` se modifie à la main, `smg` arrêté. Il contient notamment le nom de la machine, le port, la liste des applications exclues et les adresses ajoutées par `connect`.

## Expiration du texte reçu

Le texte reçu d'une autre machine est effacé du presse-papiers au bout de **60 secondes** (si le presse-papiers n'a pas changé entre-temps), et il n'est pas placé dans l'historique Windows (Win+V). Il est aussi effacé quand `smg` s'arrête, et au lancement suivant s'il était resté dans le presse-papiers (arrêt brutal, plantage). La durée se règle dans `config.toml` (`text_expiry_secs`, entre 10 et 600) et l'expiration se désactive avec `text_expiry_enabled = false`.

La mise en forme reçue (HTML, RTF) expire avec le texte. Une image reçue n'est pas effacée : ni au bout du délai, ni à l'arrêt de `smg`, ni au lancement suivant ; elle n'est pas non plus placée dans l'historique Windows.

Une machine encore en version précédente reçoit toujours le texte des copies (sans mise en forme ni image) ; une copie d'image seule ne lui est pas envoyée.

## Tests manuels à faire

Certaines vérifications ne peuvent pas être automatisées (presse-papiers réel, plusieurs PC).

1. **Matrice du spike** : les essais décrits dans `docs/superpowers/specs/2026-11-26-spike-results.md`.
2. **Tests du presse-papiers Windows**, à lancer depuis un terminal normal (une session de bureau interactive est nécessaire) :

   ```
   cargo test -p smg-core --test clipboard_windows -- --ignored --test-threads=1
   ```

3. **Essai sur deux PC** :

   | Vérification | Résultat attendu |
   |---|---|
   | `add` sur A, `nearby` sur B | A apparaît dans la liste de B |
   | `join 1 <code>` sur B | « pc-b a rejoint le groupe » sur A ; `peers` montre l'autre machine connectée des deux côtés |
   | Copier du texte dans Notepad sur A, coller sur B | Le texte est collé, accents compris |
   | Même essai de B vers A | Idem |
   | Attendre 60 s sur la machine réceptrice | Son presse-papiers est vide ; celui de la source est intact |
   | Capture d'écran (outil Capture d'écran) sur A, coller dans Paint sur B | L'image est collée |
   | Copier des cellules Excel sur A, coller dans Word sur B | Le tableau est collé avec sa mise en forme |
   | Copier une grande plage Excel (plusieurs milliers de cellules) sur A, coller dans Word sur B ; noter le délai | Le texte et la mise en forme arrivent ; l'image de la plage peut manquer (notification si elle dépasse 2 Mo). Le délai peut être de quelques secondes : Office ne produit ses formats différés (PNG, DIB) qu'au moment où on les lit, et Excel reste occupé pendant ce temps |
   | Copier une image dans Edge (clic droit > Copier l'image) sur A, coller dans Paint sur B | L'image est collée |
   | Sur A, copier du texte (Notepad) puis une image ; sur B, attendre 60 s après chaque réception | Le texte reçu disparaît, l'image reçue reste |
   | Une machine encore en version précédente dans le groupe, copier du texte mis en forme sur A | Elle reçoit le texte (sans mise en forme) |
   | Copier un mot de passe depuis KeePass sur A | Rien n'arrive sur B |
   | Ouvrir Win+V sur la machine réceptrice | Le texte reçu n'est pas dans l'historique |
   | `pause` sur B, copier sur A | Rien n'arrive sur B ; `resume` rétablit |
   | Débrancher le réseau de B 30 s, rebrancher | La connexion revient seule en moins de 60 s |
   | Fermer `smg` sur B, relancer | Reconnexion sans nouvel appairage |
   | Copier sur A, puis fermer `smg` sur B avant 60 s | Le texte reçu disparaît du presse-papiers de B |
   | B éteint, C rejoint le groupe via A, A éteint, B relancé, `connect <B>` sur C | B et C se connectent ; une copie sur C arrive sur B |
   | `join` avec un mauvais code, trois fois | Refus ; le quatrième essai, même avec le bon code, est refusé |
