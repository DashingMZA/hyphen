# Deskflow avec Share My Glue

Ce guide explique comment partager le clavier et la souris entre plusieurs PC avec Deskflow, tout en gardant Share My Glue pour le presse-papiers.

## Pourquoi Deskflow

Share My Glue partage le presse-papiers, pas le clavier ni la souris. Pour utiliser un seul clavier et une seule souris sur plusieurs PC, la version 1.5 de Share My Glue s'appuie sur un outil séparé : [Deskflow](https://github.com/deskflow/deskflow). Share My Glue ne contient aucun code de partage du clavier ou de la souris : il ne lance pas Deskflow, ne le configure pas et ne modifie jamais ses réglages. Les deux programmes sont indépendants et se complètent.

Les deux outils peuvent partager le presse-papiers. Il faut n'en garder qu'un seul pour cela : Share My Glue (voir plus bas).

## Installation

Installez Deskflow sur chaque PC concerné, depuis une source officielle :

- le site officiel de Deskflow, ou la page des versions du projet : <https://github.com/deskflow/deskflow/releases> ;
- ou avec `winget search Deskflow`. Vérifiez l'identifiant du paquet et son éditeur dans le résultat avant d'installer (`winget install --id <identifiant>`), et ne l'installez que s'il correspond au projet Deskflow.

Utilisez la même version de Deskflow sur tous les PC.

## Rôles serveur et client

- Le **serveur** est le PC dont le clavier et la souris sont physiquement utilisés. Il tape sur les autres machines.
- Les **clients** sont les autres PC : ils reçoivent le clavier et la souris du serveur.

Choisissez un seul serveur. Lancez Deskflow sur le serveur, choisissez « Serveur », puis lancez Deskflow sur chaque client, choisissez « Client » et indiquez l'adresse du serveur.

## TLS activé

Activez le chiffrement TLS dans les réglages de Deskflow, sur le serveur et sur les clients. Sans TLS, ce que vous tapez au clavier (mots de passe compris) circule en clair sur le réseau.

Au premier appairage, Deskflow affiche l'**empreinte du certificat** du serveur. Comparez cette empreinte sur les deux PC (celle affichée côté client et celle du serveur) : elles doivent être identiques. Si elles diffèrent, refusez la connexion : un autre appareil se fait peut-être passer pour le serveur. Ne validez une empreinte qu'après cette comparaison.

## Partage du presse-papiers désactivé

C'est le réglage le plus important. Si Deskflow et Share My Glue partagent tous les deux le presse-papiers, chacun écrit dans le presse-papiers à la réception d'une copie et ils peuvent se renvoyer les copies sans fin.

Désactivez-le **côté serveur Deskflow** :

- dans l'interface : Réglages du serveur, décochez « Partage du presse-papiers ». C'est la voie fiable : la case correspond à la clé `enableClipboard` du groupe `[server]` du fichier de réglages de Deskflow (`%APPDATA%\Deskflow\Deskflow.conf`, ou `C:\ProgramData\Deskflow\Deskflow.conf`), et le nom exact de cette clé peut changer d'une version à l'autre ;
- ou, pour Synergy, Barrier et Input Leap, si vous utilisez un fichier de configuration du serveur, dans la section d'options :

```text
section: options
    clipboardSharing = false
end
```

L'option `clipboardSharing` d'un fichier de configuration texte vaut pour Synergy, Barrier et Input Leap ; avec Deskflow, passez par la case de l'interface.

Redémarrez le serveur Deskflow après le changement. Share My Glue s'occupe alors seul du presse-papiers.

## Disposition des écrans

Dans les réglages du serveur, placez les icônes des écrans comme le sont vos écrans sur le bureau : le PC serveur au centre, les autres à gauche, à droite, au-dessus ou au-dessous. Le nom de chaque icône doit être exactement le nom d'écran du client (visible dans ses réglages Deskflow). Faites ensuite sortir la souris par le bord de l'écran pour passer d'un PC à l'autre.

## Pare-feu

Deskflow écoute sur le port TCP **24800** par défaut (vérifiez le port dans ses réglages). Autorisez ce port sur le serveur **sur le profil réseau Privé seulement**, jamais sur le profil Public ni vers Internet : le port ne doit être joignable que depuis le réseau local. Si Windows demande l'autorisation au premier lancement, décochez « Réseaux publics ».

Ne redirigez jamais ce port depuis votre box Internet.

## Le risque à connaître

Le serveur Deskflow peut taper au clavier et bouger la souris sur les autres machines : c'est une **prise de contrôle complète** de chaque client. Quiconque prend le contrôle du serveur, ou se fait passer pour lui auprès d'un client, peut agir comme vous sur ces PC. D'où les consignes ci-dessus : TLS activé, empreinte vérifiée, réseau local seulement, et un serveur protégé comme un accès complet (session verrouillée quand vous vous absentez, compte protégé).

## Mode service (seulement si nécessaire)

Par défaut, Deskflow tourne dans votre session et ne peut pas agir sur l'écran de verrouillage ni sur les fenêtres de contrôle de compte d'utilisateur (UAC). Le « mode service » lève cette limite, mais il fait tourner Deskflow avec des privilèges élevés. N'activez pas ce mode s'il ne vous est pas indispensable.

## Le rappel de Share My Glue

Si Share My Glue détecte Deskflow (ou Synergy, Barrier, Input Leap) installé sur la machine, avec le partage du presse-papiers activé ou introuvable, il affiche **une seule fois** une notification qui vous rappelle de désactiver ce partage. Cette détection ne fait que lire les fichiers de réglages de ces outils et la liste des programmes installés sur la machine (registre Windows, dossiers de votre profil, `ProgramData` et Program Files) ; elle ne modifie rien.

Pour revoir le rappel, arrêtez Share My Glue, ouvrez `%LOCALAPPDATA%\ShareMyGlue\config.toml`, mettez `deskflow_reminder_shown = false`, enregistrez, puis relancez Share My Glue : le rappel peut s'afficher de nouveau, une trentaine de secondes après le démarrage, tant que le partage du presse-papiers de l'autre outil n'est pas désactivé.
