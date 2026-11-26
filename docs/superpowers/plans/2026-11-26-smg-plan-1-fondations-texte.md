# share-my-glue — Plan 1 : spike, fondations et texte

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Un binaire `smg` sans interface graphique qui, lancé sur deux PC Windows 11 appairés par code, fait apparaître dans le presse-papiers de l'un le texte copié sur l'autre, de façon chiffrée et authentifiée.

**Architecture:** Un workspace Rust à trois crates : `smg-proto` (messages Protobuf et tramage), `smg-core` (identité, journal des membres, transport QUIC/TLS, appairage, découverte, presse-papiers, moteur de synchronisation, nœud) et `smg-cli` (boucle de commandes sur stdin). Le moteur de synchronisation est une machine à états sans entrées-sorties, testée seule ; le nœud l'assemble avec le réseau et le presse-papiers. L'interface Tauri du plan 4 appellera la même API `NodeHandle` que le CLI.

**Tech Stack:** Rust stable (MSVC), `tokio`, `quinn`, `rustls`, `rcgen`, `ed25519-dalek`, `x509-parser`, `spake2`, `hmac`, `sha2`, `mdns-sd`, `prost` + `protox` (pas besoin de `protoc`), `windows`, `zeroize`, `tracing`, `serde` + `toml`. Versions : la dernière stable au moment du `cargo add`, `Cargo.lock` commité.

**Spec:** `docs/superpowers/specs/2026-11-26-share-my-glue-design.md`

## Découpage en plans

La spec couvre quatre sous-systèmes. Ce plan livre le premier, utilisable seul. Les suivants seront écrits après lui :

| Plan | Contenu | Dépend de |
|---|---|---|
| **1 (ce document)** | Spike, identité, appairage, groupe, transport, découverte, texte, CLI | — |
| 2 | HTML, RTF, images (spec §6.2) | Plan 1 |
| 3 | Fichiers et dossiers (spec §6.4) | Plan 1 **et résultat du spike** |
| 4 | Interface Tauri, installateur, mise à jour, règle de pare-feu, instance unique, option « exiger un appairage direct », fuzzing, page Deskflow (v1.5) | Plans 1 à 3 |

## Global Constraints

- Windows 11 uniquement. Aucun privilège administrateur à l'exécution.
- Toutes les données locales vivent sous `%LOCALAPPDATA%\ShareMyGlue\`, jamais dans le profil itinérant.
- Les journaux (`tracing`) ne contiennent que des métadonnées (types, tailles, identifiants de pairs). **Jamais de contenu de presse-papiers**, y compris via `{:?}`.
- Port UDP par défaut : `47600`. Type de service mDNS : `_sharemyglue._udp.local.`.
- ALPN : `smg/1` (synchronisation), `smg-pair/1` (appairage).
- Message de contrôle : 16 Mio maximum (`16 * 1024 * 1024`), refusé avant toute allocation.
- Contenu joint à une offre : 2 Mio maximum, vérifié côté émetteur **et** côté récepteur.
- Latence texte : moins de 300 ms de bout en bout en local.
- Code d'appairage : 6 chiffres, valable 120 s, 3 essais.
- Expiration du texte reçu : 60 s par défaut, réglable de 10 à 600 s, désactivable.
- Reconnexion : attente exponentielle de 1 s à 60 s.
- Groupe : 10 machines au plus.
- `smg-core` ne dépend d'aucune bibliothèque d'interface.
- Développement piloté par les tests ; un commit par tâche au minimum.

## Décisions du plan (au-delà de la spec)

Ces choix sont ceux du rédacteur du plan. Ils sont à valider par l'utilisateur à la relecture.

1. **Identifiant de machine = clé publique Ed25519** (32 octets). Le certificat TLS auto-signé porte cette clé. Épingler un pair revient à comparer cette clé.
2. **Horloge logique sur les offres.** Chaque offre porte un compteur. Sans lui, deux copies simultanées sur A et B échangeraient les contenus au lieu de converger.
3. **Révocation et introductions.** Une révocation liste les machines introduites par la machine révoquée que le révocateur conserve (`keeps`). Une machine révoquée ne peut donc plus introduire personne. Une identité révoquée l'est définitivement.
4. **Texte de plus de 2 Mio** : non partagé dans ce plan, avec une notification. Le transfert à la demande arrive au plan 3.
5. **Pause** : elle coupe l'envoi **et** la réception.
6. **CLI en boucle de commandes sur stdin**, pour éviter un canal de communication entre processus avant le plan 4.
7. **Autorisation après la poignée de main.** Le vérificateur TLS accepte tout certificat Ed25519 auto-signé dont la possession de clé est prouvée. L'appartenance au groupe est contrôlée juste après, avant de lire le moindre flux.

## Review Focus

Cas que la spec implique sans les détailler, du plus probable au moins probable. Chacun a son test dans la tâche indiquée.

1. **Copies quasi simultanées sur deux machines** : les deux presse-papiers doivent finir avec le même contenu (Task 6, `crossing_offers_converge`).
2. **Presse-papiers verrouillé par une autre application** au moment d'une copie : nouvel essai borné, puis abandon sans plantage (Task 7, `locked_clipboard_is_retried_then_skipped`).
3. **Révocation d'un pair actuellement connecté** : la connexion tombe aussitôt et plus rien ne lui est envoyé (Task 9, `revoking_connected_peer_drops_connection`).
4. **Fichier d'état illisible** (coupure de courant, profil copié d'une autre machine) : démarrage normal, fichier mis de côté, état neuf (Task 2, `unreadable_key_is_quarantined_and_replaced` ; Task 3, `corrupted_log_is_quarantined`).
5. **Deux machines qui se connectent l'une à l'autre en même temps** : une seule connexion survit et chaque offre n'arrive qu'une fois (Task 9, `simultaneous_dials_leave_one_connection`).

---

## Structure des fichiers

```
Cargo.toml                         workspace
rust-toolchain.toml                canal stable
.gitignore                         target/
crates/smg-proto/
  build.rs                         protox + prost-build
  proto/smg.proto                  tous les messages
  src/lib.rs                       types générés, tramage, versions
crates/smg-core/src/
  lib.rs                           modules et ré-exports
  identity.rs                      DeviceId, Identity, signature
  store.rs                         Protector, DPAPI, write_atomic, dossier de données
  config.rs                        Config (config.toml)
  membership.rs                    journal signé du groupe
  tls.rs                           vérificateurs rustls
  transport.rs                     point d'accès QUIC
  pairing.rs                       code, fenêtre d'appairage, échange SPAKE2
  clipboard/mod.rs                 types et trait Clipboard
  clipboard/fake.rs                FakeClipboard (feature test-util)
  clipboard/windows.rs             adaptateur Win32
  sync.rs                          moteur de synchronisation (sans E/S)
  discovery.rs                     mDNS
  node.rs                          assemblage, pairs, reconnexion
crates/smg-core/tests/
  node_e2e.rs                      deux ou trois nœuds dans le même processus
  clipboard_windows.rs             vrai presse-papiers (tests ignorés par défaut)
crates/smg-cli/src/
  main.rs                          lancement et boucle de commandes
  command.rs                       analyse des commandes
spikes/delayed-render/             jetable, hors workspace
spikes/quic-echo/                  jetable, hors workspace
docs/superpowers/specs/2026-11-26-spike-results.md
README.md
```

---

### Task 0: Outillage et spike (jetable)

Le spike n'a pas de tests et ne sera pas conservé. Il décide de deux choses : le mécanisme de collage des fichiers (plan 3) et la viabilité d'UDP/QUIC sur le réseau (Task 4). **Les étapes 4 à 6 demandent une personne devant deux PC.**

**Files:**
- Create: `spikes/delayed-render/Cargo.toml`, `spikes/delayed-render/src/main.rs`
- Create: `spikes/quic-echo/Cargo.toml`, `spikes/quic-echo/src/main.rs`
- Create: `docs/superpowers/specs/2026-11-26-spike-results.md`
- Create: `.gitignore`

- [ ] **Step 1: Installer Rust** (absent de la machine au 2026-11-26 ; Visual Studio est présent)

Run: `winget install Rustlang.Rustup` puis, dans un nouveau terminal, `rustup default stable-x86_64-pc-windows-msvc`
Expected: `cargo --version` affiche une version.

- [ ] **Step 2: Écrire `spikes/delayed-render`**

Binaire autonome (son `Cargo.toml` contient une table `[workspace]` vide). Arguments : `--delay-ms <n>` et `--file <chemin>`. Comportement :
- crée une fenêtre de messages seule (`HWND_MESSAGE`) ;
- ouvre le presse-papiers, le vide, puis appelle `SetClipboardData(CF_HDROP, NULL)` ;
- pose aussi `CanIncludeInClipboardHistory` = 0, `CanUploadToCloudClipboard` = 0 et `ExcludeClipboardContentFromMonitorProcessing` ;
- sur `WM_RENDERFORMAT` : écrit dans la console l'heure et le nom du processus au premier plan, dort `delay-ms`, puis fournit un `DROPFILES` pointant sur `--file` ;
- sur `WM_RENDERALLFORMATS` et `WM_DESTROYCLIPBOARD` : écrit une ligne dans la console.

- [ ] **Step 3: Écrire `spikes/quic-echo`**

Binaire autonome avec deux modes : `server --port 47600` et `client <ip:port>`. Le client envoie 50 Mio sur un flux QUIC (`quinn`, certificat auto-signé accepté sans vérification), le serveur les compte, le client affiche le débit en Mo/s.

- [ ] **Step 4: Dérouler la matrice de collage (manuel)**

Pour `--delay-ms` valant 500, 4000 puis 10000, noter pour chaque ligne si `WM_RENDERFORMAT` se déclenche et ce que l'application fait pendant l'attente :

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

- [ ] **Step 5: Tester QUIC entre deux PC (manuel)**

Run: `quic-echo server --port 47600` sur le PC A, `quic-echo client <ip-de-A>:47600` sur le PC B, en filaire puis en Wi-Fi.
Expected: un débit affiché. Un délai dépassé signifie qu'UDP est bloqué.

- [ ] **Step 6: Rédiger `2026-11-26-spike-results.md`**

Le document contient la matrice remplie, les débits mesurés et deux décisions explicites :
- **Fichiers** : « rendu différé » (spec §6.4 nominal) ou « repli : transfert à la réception ». Le repli s'impose si un rendu se déclenche sans collage, ou si l'Explorateur se fige à 4000 ms.
- **Transport** : « QUIC » ou « UDP bloqué ».

- [ ] **Step 7: Point d'arrêt**

Si le transport est « UDP bloqué », **arrêter l'exécution du plan** et le signaler : la Task 4 doit être réécrite pour TCP + TLS. Sinon, continuer.

- [ ] **Step 8: Commit**

```bash
git add .gitignore spikes docs/superpowers/specs/2026-11-26-spike-results.md
git commit -m "spike: delayed clipboard rendering and QUIC reachability"
```

---

### Task 1: Workspace et protocole (`smg-proto`)

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`
- Create: `crates/smg-proto/Cargo.toml`, `crates/smg-proto/build.rs`, `crates/smg-proto/proto/smg.proto`, `crates/smg-proto/src/lib.rs`

**Interfaces:**
- Produces:

```rust
pub mod v1 { /* types générés : Envelope, envelope::Body, Hello, Offer, SignedEntry, Entry,
               entry::Kind, Genesis, Add, Revoke, MembershipSync,
               PairStart, PairReply, PairConfirm, PairResult */ }
pub const PROTO_MAJOR: u32 = 1;
pub const PROTO_MINOR: u32 = 0;
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
pub enum FrameError { TooLarge(usize), Decode(prost::DecodeError), Io(std::io::Error), Closed }
pub async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, env: &v1::Envelope) -> Result<(), FrameError>;
pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<v1::Envelope, FrameError>;
pub fn versions_compatible(local_major: u32, remote_major: u32) -> bool; // égalité des majeures
```

- [ ] **Step 1: Créer le workspace et `smg.proto`**

`Cargo.toml` racine : `members = ["crates/*"]`, `resolver = "2"`, `exclude = ["spikes"]`. Contenu exact de `proto/smg.proto` :

```proto
syntax = "proto3";
package smg.v1;

message Envelope {
  oneof body {
    Hello hello = 1;
    MembershipSync membership = 2;
    Offer offer = 3;
    PairStart pair_start = 10;
    PairReply pair_reply = 11;
    PairConfirm pair_confirm = 12;
    PairResult pair_result = 13;
  }
}
message Hello { uint32 proto_major = 1; uint32 proto_minor = 2; string device_name = 3; }
message Offer { bytes id = 1; uint64 clock = 2; optional string text = 3; }

message SignedEntry { bytes payload = 1; bytes signer = 2; bytes signature = 3; }
message Entry {
  bytes group_id = 1;
  uint64 created_ms = 2;
  oneof kind { Genesis genesis = 3; Add add = 4; Revoke revoke = 5; }
}
message Genesis { string founder_name = 1; }
message Add { bytes subject = 1; string subject_name = 2; }
message Revoke { bytes subject = 1; repeated bytes keeps = 2; }
message MembershipSync { repeated SignedEntry entries = 1; }

message PairStart { bytes spake = 1; string device_name = 2; }
message PairReply { bytes spake = 1; }
message PairConfirm { bytes confirm = 1; }
message PairResult { bool ok = 1; bytes confirm = 2; repeated SignedEntry entries = 3; }
```

`build.rs` : `protox::compile(["proto/smg.proto"], ["proto"])`, puis `prost_build::Config::new().skip_debug(["smg.v1.Offer"]).compile_fds(..)`.

- [ ] **Step 2: Écrire les tests qui échouent** (dans `src/lib.rs`)

```rust
fn hello() -> Envelope {
    Envelope { body: Some(Body::Hello(Hello { proto_major: 1, proto_minor: 0, device_name: "pc-a".into() })) }
}
#[tokio::test] async fn frame_roundtrip() {
    let (mut a, mut b) = tokio::io::duplex(64 * 1024);
    write_frame(&mut a, &hello()).await.unwrap();
    assert_eq!(read_frame(&mut b).await.unwrap(), hello());
}
#[tokio::test] async fn oversized_frame_is_rejected_before_allocation() {
    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&((MAX_FRAME_LEN as u32 + 1).to_be_bytes())).await.unwrap();
    assert!(matches!(read_frame(&mut b).await, Err(FrameError::TooLarge(n)) if n == MAX_FRAME_LEN + 1));
}
#[tokio::test] async fn eof_before_length_is_closed() {
    let (a, mut b) = tokio::io::duplex(64);
    drop(a);
    assert!(matches!(read_frame(&mut b).await, Err(FrameError::Closed)));
}
#[tokio::test] async fn garbage_payload_is_decode_error() {
    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&[0, 0, 0, 3, 0xff, 0xff, 0xff]).await.unwrap();
    assert!(matches!(read_frame(&mut b).await, Err(FrameError::Decode(_))));
}
#[test] fn offer_debug_redacts_text() {
    let o = Offer { id: vec![1; 16], clock: 7, text: Some("s3cret".into()) };
    let d = format!("{o:?}");
    assert!(!d.contains("s3cret"));
    assert!(d.contains("text_len: 6"));
}
#[test] fn version_rule() {
    assert!(versions_compatible(1, 1));
    assert!(!versions_compatible(1, 2));
}
```

- [ ] **Step 3: Vérifier l'échec**

Run: `cargo test -p smg-proto`
Expected: erreur de compilation, `write_frame` introuvable.

- [ ] **Step 4: Implémenter le tramage, `versions_compatible` et `impl Debug for Offer`**

Trame : longueur `u32` gros-boutiste, puis l'`Envelope` encodée. `Debug` d'`Offer` affiche `id` en hexadécimal, `clock` et `text_len` (un `usize`, 0 si le texte est absent).

- [ ] **Step 5: Vérifier le succès**

Run: `cargo test -p smg-proto`
Expected: 6 tests réussis.

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml Cargo.lock rust-toolchain.toml crates/smg-proto
git commit -m "feat(proto): protobuf messages, framing and version rule"
```

---

### Task 2: Identité, stockage protégé et configuration

**Files:**
- Create: `crates/smg-core/Cargo.toml` (feature `test-util`), `crates/smg-core/src/lib.rs`
- Create: `crates/smg-core/src/identity.rs`, `crates/smg-core/src/store.rs`, `crates/smg-core/src/config.rs`

**Interfaces:**
- Produces:

```rust
// identity.rs
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub [u8; 32]);                    // clé publique Ed25519
impl DeviceId { pub fn to_hex(&self) -> String; pub fn from_hex(s: &str) -> Option<Self>;
                pub fn short(&self) -> String /* 8 premiers caractères hexadécimaux */;
                pub fn from_slice(b: &[u8]) -> Option<Self>; }
pub struct Identity { /* clé de signature, certificat DER */ }
impl Identity {
    pub fn generate(device_name: &str) -> Self;
    pub fn load_or_create(dir: &Path, protector: &dyn Protector, device_name: &str) -> io::Result<Self>;
    pub fn device_id(&self) -> DeviceId;
    pub fn sign(&self, msg: &[u8]) -> [u8; 64];
    pub fn cert_der(&self) -> &[u8];
    pub fn private_key_pkcs8(&self) -> zeroize::Zeroizing<Vec<u8>>;
}
pub fn verify(id: &DeviceId, msg: &[u8], signature: &[u8]) -> bool;
pub fn device_id_from_cert(cert_der: &[u8]) -> Option<DeviceId>;

// store.rs
pub trait Protector: Send + Sync {
    fn protect(&self, plain: &[u8]) -> io::Result<Vec<u8>>;
    fn unprotect(&self, blob: &[u8]) -> io::Result<Vec<u8>>;
}
#[cfg(windows)] pub struct DpapiProtector;             // CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN
#[cfg(feature = "test-util")] pub struct PlainProtector;
pub fn default_data_dir() -> PathBuf;                  // %LOCALAPPDATA%\ShareMyGlue
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()>;   // fichier temporaire puis renommage
pub fn quarantine(path: &Path) -> io::Result<PathBuf>; // renomme en <nom>.corrupt

// config.rs
pub struct Config { pub device_name: String, pub port: u16, pub text_expiry_enabled: bool,
                    pub text_expiry_secs: u64, pub excluded_apps: Vec<String>,
                    pub manual_peers: Vec<SocketAddr> }
impl Default for Config;   // nom = %COMPUTERNAME%, 47600, true, 60,
                           // ["KeePass.exe","KeePassXC.exe","1Password.exe","Bitwarden.exe"], []
impl Config { pub fn load(dir: &Path) -> Self; pub fn save(&self, dir: &Path) -> io::Result<()>;
              pub fn text_expiry(&self) -> Option<Duration>; }
pub const MAX_INLINE_BYTES: usize = 2 * 1024 * 1024;
```

Fichiers sur disque : `identity.key` (graine de 32 octets, protégée), `identity.crt` (DER), `config.toml`.

- [ ] **Step 1: Écrire les tests qui échouent**

```rust
// identity.rs
#[test] fn device_id_matches_certificate() {
    let id = Identity::generate("pc-a");
    assert_eq!(device_id_from_cert(id.cert_der()), Some(id.device_id()));
}
#[test] fn signature_verifies_and_tampering_fails() {
    let id = Identity::generate("pc-a");
    let sig = id.sign(b"hello");
    assert!(verify(&id.device_id(), b"hello", &sig));
    assert!(!verify(&id.device_id(), b"hellO", &sig));
    assert!(!verify(&id.device_id(), b"hello", &sig[..63]));
}
#[test] fn hex_roundtrip() {
    let id = Identity::generate("pc-a").device_id();
    assert_eq!(DeviceId::from_hex(&id.to_hex()), Some(id));
    assert_eq!(id.short().len(), 8);
    assert_eq!(DeviceId::from_hex("zz"), None);
}
#[test] fn load_or_create_is_stable() {
    let dir = tempfile::tempdir().unwrap();
    let a = Identity::load_or_create(dir.path(), &PlainProtector, "pc-a").unwrap().device_id();
    let b = Identity::load_or_create(dir.path(), &PlainProtector, "pc-a").unwrap().device_id();
    assert_eq!(a, b);
}
#[test] fn key_file_goes_through_protector() {   // XorProtector : chaque octet ^ 0x5a
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::load_or_create(dir.path(), &XorProtector, "pc-a").unwrap();
    let raw = std::fs::read(dir.path().join("identity.key")).unwrap();
    let seed: [u8; 32] = XorProtector.unprotect(&raw).unwrap().try_into().unwrap();
    assert_ne!(raw, seed);                                   // le disque ne contient pas la graine en clair
    assert_eq!(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes(), id.device_id().0);
}
#[test] fn unreadable_key_is_quarantined_and_replaced() {   // FailingProtector : unprotect() -> Err
    let dir = tempfile::tempdir().unwrap();
    let old = Identity::load_or_create(dir.path(), &PlainProtector, "pc-a").unwrap().device_id();
    let new = Identity::load_or_create(dir.path(), &FailingProtector, "pc-a").unwrap().device_id();
    assert_ne!(old, new);
    assert!(dir.path().join("identity.key.corrupt").exists());
    assert!(dir.path().join("identity.crt.corrupt").exists());
}
// store.rs
#[cfg(windows)] #[test] fn dpapi_roundtrip() {
    let blob = DpapiProtector.protect(b"seed").unwrap();
    assert_ne!(blob, b"seed");
    assert_eq!(DpapiProtector.unprotect(&blob).unwrap(), b"seed");
}
// config.rs
#[test] fn defaults() {
    let c = Config::default();
    assert_eq!((c.port, c.text_expiry_enabled, c.text_expiry_secs), (47600, true, 60));
    assert_eq!(c.text_expiry(), Some(Duration::from_secs(60)));
}
#[test] fn missing_or_invalid_file_gives_defaults() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Config::load(dir.path()).port, 47600);
    std::fs::write(dir.path().join("config.toml"), "port = \"abc\"").unwrap();
    assert_eq!(Config::load(dir.path()).port, 47600);
}
#[test] fn expiry_is_clamped_to_10_600() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "text_expiry_secs = 5").unwrap();
    assert_eq!(Config::load(dir.path()).text_expiry_secs, 10);
    std::fs::write(dir.path().join("config.toml"), "text_expiry_secs = 9999").unwrap();
    assert_eq!(Config::load(dir.path()).text_expiry_secs, 600);
}
#[test] fn disabled_expiry_is_none() {
    let c = Config { text_expiry_enabled: false, ..Config::default() };
    assert_eq!(c.text_expiry(), None);
}
```

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-core --features test-util`
Expected: erreur de compilation, types introuvables.

- [ ] **Step 3: Implémenter `store.rs`, `identity.rs`, `config.rs`**

Identité : 32 octets de `getrandom` → `ed25519_dalek::SigningKey::from_bytes` → PKCS#8 → `rcgen::KeyPair` → certificat auto-signé valable 100 ans, nom commun = nom de la machine. `device_id_from_cert` lit la clé publique du certificat avec `x509-parser` et renvoie `None` si l'algorithme n'est pas Ed25519. En cas d'échec de `unprotect`, de fichier malformé ou de certificat qui ne correspond pas à la clé : `quarantine` sur les deux fichiers, puis nouvelle identité.

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-core --features test-util`
Expected: tous les tests réussis.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core Cargo.lock
git commit -m "feat(core): device identity, protected storage and config"
```

---

### Task 3: Journal des membres du groupe

**Files:**
- Create: `crates/smg-core/src/membership.rs`

**Interfaces:**
- Consumes: `Identity`, `DeviceId`, `verify`, `write_atomic`, `quarantine`, `smg_proto::v1::{SignedEntry, Entry, entry::Kind, Genesis, Add, Revoke, MembershipSync}`.
- Produces:

```rust
pub type GroupId = [u8; 16];
pub const MAX_MEMBERS: usize = 10;
#[derive(Clone, Debug, PartialEq)]
pub struct MemberInfo { pub id: DeviceId, pub name: String,
                        pub introduced_by: Option<DeviceId>,   // None pour le fondateur
                        pub introducer_revoked: bool }
#[derive(Debug, PartialEq)]
pub enum MembershipError { NoGroup, AlreadyInGroup, NotMember, SelfRevoke, LastPeer, GroupFull }
#[derive(Debug, Default, PartialEq)]
pub struct MergeOutcome { pub joined: Vec<MemberInfo>, pub revoked: Vec<DeviceId> }
pub struct Membership { /* ensemble d'entrées valides */ }
impl Membership {
    pub fn empty() -> Self;
    pub fn create_group(identity: &Identity, founder_name: &str, now_ms: u64) -> Self;
    pub fn from_entries(entries: Vec<SignedEntry>) -> Self;
    pub fn load(dir: &Path) -> Self;                       // membership.pb ; vide si absent
    pub fn save(&self, dir: &Path) -> io::Result<()>;
    pub fn entries(&self) -> Vec<SignedEntry>;
    pub fn merge(&mut self, entries: Vec<SignedEntry>) -> MergeOutcome;
    pub fn group_id(&self) -> Option<GroupId>;
    pub fn active_members(&self) -> Vec<MemberInfo>;       // triés par DeviceId
    pub fn is_active(&self, id: &DeviceId) -> bool;
    pub fn add(&mut self, identity: &Identity, subject: DeviceId, name: &str, now_ms: u64) -> Result<(), MembershipError>;
    pub fn revoke(&mut self, identity: &Identity, subject: DeviceId, now_ms: u64) -> Result<(), MembershipError>;
}
```

**Règles de validité** (l'ensemble d'entrées n'est pas ordonné ; le résultat ne dépend pas de l'ordre de fusion) :

- Une signature porte sur `b"smg-entry/1" || payload`, vérifiée avec `signer`.
- Le groupe est défini par sa première entrée `Genesis` connue ; les entrées d'un autre `group_id` sont ignorées.
- Est **admise** : la machine fondatrice, puis toute machine sujet d'un `Add` valide. Calcul par point fixe.
- Un `Add` est valide si son signataire est admis **et** si l'une des deux conditions tient : le signataire n'est pas révoqué, ou le sujet figure dans le champ `keeps` d'un `Revoke` valide visant ce signataire.
- Un `Revoke` est valide si son signataire est admis.
- Est **active** : une machine admise qui n'est le sujet d'aucun `Revoke` valide.
- `revoke()` remplit `keeps` avec les machines actives introduites par le sujet. Il refuse `SelfRevoke` et `LastPeer` (le sujet est le seul autre membre actif).
- `add()` refuse `GroupFull` au-delà de `MAX_MEMBERS` membres actifs.

- [ ] **Step 1: Écrire les tests qui échouent**

Aide de test : `fn ids() -> (Identity, Identity, Identity, Identity)` crée a, b, c, d.

```rust
#[test] fn founder_is_active() {
    let (a, ..) = ids();
    let m = Membership::create_group(&a, "pc-a", 1);
    assert!(m.is_active(&a.device_id()));
    assert_eq!(m.active_members()[0].introduced_by, None);
}
#[test] fn add_then_roundtrip_through_entries() {
    let (a, b, ..) = ids();
    let mut m = Membership::create_group(&a, "pc-a", 1);
    m.add(&a, b.device_id(), "pc-b", 2).unwrap();
    let m2 = Membership::from_entries(m.entries());
    assert!(m2.is_active(&b.device_id()));
    assert_eq!(m2.group_id(), m.group_id());
}
#[test] fn forged_signature_is_dropped() {
    let (a, b, ..) = ids();
    let mut m = Membership::create_group(&a, "pc-a", 1);
    m.add(&a, b.device_id(), "pc-b", 2).unwrap();
    let mut entries = m.entries();
    for e in &mut entries { e.signature[0] ^= 1; }
    assert_eq!(Membership::from_entries(entries).group_id(), None);
}
#[test] fn outsider_cannot_add() {
    let (a, b, c, _) = ids();
    let mut m = Membership::create_group(&a, "pc-a", 1);
    assert_eq!(m.add(&c, b.device_id(), "pc-b", 2), Err(MembershipError::NotMember));
    assert!(!m.is_active(&b.device_id()));
}
#[test] fn revocation_wins_in_any_merge_order() {
    let (a, b, c, _) = ids();
    let mut base = Membership::create_group(&a, "pc-a", 1);
    base.add(&a, b.device_id(), "pc-b", 2).unwrap();
    base.add(&a, c.device_id(), "pc-c", 3).unwrap();
    let mut with_revoke = Membership::from_entries(base.entries());
    with_revoke.revoke(&a, b.device_id(), 4).unwrap();
    let all = with_revoke.entries();
    let forward = Membership::from_entries(all.clone());
    let backward = Membership::from_entries(all.into_iter().rev().collect());
    assert!(!forward.is_active(&b.device_id()));
    assert_eq!(forward.active_members(), backward.active_members());
}
#[test] fn revoked_introducer_keeps_known_members_only() {
    let (a, b, c, d) = ids();
    let mut m = Membership::create_group(&a, "pc-a", 1);
    m.add(&a, b.device_id(), "pc-b", 2).unwrap();
    m.add(&b, c.device_id(), "pc-c", 3).unwrap();
    let before_revocation = m.entries();
    m.revoke(&a, b.device_id(), 4).unwrap();
    let c_info = m.active_members().into_iter().find(|x| x.id == c.device_id()).unwrap();
    assert!(c_info.introducer_revoked);
    let mut stale = Membership::from_entries(before_revocation);   // la vue de b, qui ignore sa révocation
    stale.add(&b, d.device_id(), "pc-d", 5).unwrap();
    m.merge(stale.entries());
    assert!(!m.is_active(&d.device_id()));
    assert!(m.is_active(&c.device_id()));
}
#[test] fn self_revoke_and_last_peer_are_refused() {
    let (a, b, ..) = ids();
    let mut m = Membership::create_group(&a, "pc-a", 1);
    m.add(&a, b.device_id(), "pc-b", 2).unwrap();
    assert_eq!(m.revoke(&a, a.device_id(), 3), Err(MembershipError::SelfRevoke));
    assert_eq!(m.revoke(&a, b.device_id(), 3), Err(MembershipError::LastPeer));
}
#[test] fn merge_reports_changes_and_ignores_other_groups() {
    let (a, b, c, _) = ids();
    let mut m = Membership::create_group(&a, "pc-a", 1);
    let mut remote = Membership::from_entries(m.entries());
    remote.add(&a, b.device_id(), "pc-b", 2).unwrap();
    let out = m.merge(remote.entries());
    assert_eq!(out.joined.len(), 1);
    assert_eq!(out.joined[0].introduced_by, Some(a.device_id()));
    let other = Membership::create_group(&c, "pc-c", 1);
    assert_eq!(m.merge(other.entries()), MergeOutcome::default());
}
#[test] fn eleventh_member_is_refused() {
    let (a, ..) = ids();
    let mut m = Membership::create_group(&a, "pc-a", 1);
    for i in 0..9 { m.add(&a, Identity::generate("x").device_id(), "x", 2 + i).unwrap(); }
    assert_eq!(m.add(&a, Identity::generate("y").device_id(), "y", 99), Err(MembershipError::GroupFull));
}
#[test] fn corrupted_log_is_quarantined() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("membership.pb"), [0xff; 40]).unwrap();
    assert_eq!(Membership::load(dir.path()).group_id(), None);
    assert!(dir.path().join("membership.pb.corrupt").exists());
}
#[test] fn save_then_load() {
    let (a, ..) = ids();
    let dir = tempfile::tempdir().unwrap();
    let m = Membership::create_group(&a, "pc-a", 1);
    m.save(dir.path()).unwrap();
    assert_eq!(Membership::load(dir.path()).group_id(), m.group_id());
}
```

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-core --features test-util membership::`
Expected: erreur de compilation, `Membership` introuvable.

- [ ] **Step 3: Implémenter `membership.rs`**

Le fichier `membership.pb` contient un `MembershipSync` encodé, écrit avec `write_atomic`.

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-core --features test-util membership::`
Expected: 11 tests réussis.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/membership.rs crates/smg-core/src/lib.rs
git commit -m "feat(core): signed group membership log"
```

---

### Task 4: Transport QUIC et TLS

**Files:**
- Create: `crates/smg-core/src/tls.rs`, `crates/smg-core/src/transport.rs`

**Interfaces:**
- Consumes: `Identity`, `DeviceId`, `device_id_from_cert`.
- Produces:

```rust
pub const ALPN_SYNC: &[u8] = b"smg/1";
pub const ALPN_PAIR: &[u8] = b"smg-pair/1";
#[derive(Clone, Copy, Debug, PartialEq)] pub enum Alpn { Sync, Pair }
pub const CLOSE_NOT_MEMBER: u32 = 1;
pub const CLOSE_INCOMPATIBLE: u32 = 2;
pub const CLOSE_DUPLICATE: u32 = 3;
pub const CLOSE_PAIRING_CLOSED: u32 = 4;
pub const CLOSE_REVOKED: u32 = 5;
pub struct Incoming { pub conn: quinn::Connection, pub peer: DeviceId, pub alpn: Alpn }
#[derive(Debug)] pub enum TransportError { Bind(io::Error), Connect(String), UnexpectedPeer, NoPeerCertificate }
pub struct Transport { /* quinn::Endpoint */ }
impl Transport {
    pub fn bind(identity: &Identity, addr: SocketAddr) -> Result<Self, TransportError>;
    pub fn local_addr(&self) -> SocketAddr;
    pub async fn accept(&self) -> Option<Incoming>;      // poignée de main terminée ; None à la fermeture
    pub async fn connect(&self, addr: SocketAddr, alpn: Alpn, expected: Option<DeviceId>)
        -> Result<(quinn::Connection, DeviceId), TransportError>;
    pub fn close(&self);
}
```

Décisions : TLS 1.3 seulement. Les deux côtés présentent leur certificat. Les vérificateurs de `tls.rs` acceptent un certificat Ed25519 auto-signé quelconque, vérifient la signature de la poignée de main avec `rustls::crypto::verify_tls13_signature`, et, côté client, refusent si la clé ne vaut pas `expected` quand il est fourni. `accept` ne fait **aucune** vérification d'appartenance : c'est le rôle de l'appelant. Entretien de connexion toutes les 5 s, délai d'inactivité de 15 s.

- [ ] **Step 1: Écrire les tests qui échouent**

```rust
async fn pair() -> (Transport, Identity, Transport, Identity) { /* deux transports sur 127.0.0.1:0 */ }

#[tokio::test] async fn both_sides_learn_peer_identity_and_alpn() {
    let (ta, ia, tb, ib) = pair().await;
    let accept = tokio::spawn(async move { tb.accept().await.unwrap() });
    let addr = /* adresse de tb, capturée avant le déplacement */;
    let (_conn, peer) = ta.connect(addr, Alpn::Sync, Some(ib.device_id())).await.unwrap();
    let inc = accept.await.unwrap();
    assert_eq!(peer, ib.device_id());
    assert_eq!(inc.peer, ia.device_id());
    assert_eq!(inc.alpn, Alpn::Sync);
}
#[tokio::test] async fn pair_alpn_is_reported() { /* idem avec Alpn::Pair et expected = None ; inc.alpn == Alpn::Pair */ }
#[tokio::test] async fn wrong_expected_identity_fails_the_handshake() {
    let (ta, _ia, tb, _ib) = pair().await;
    let stranger = Identity::generate("x").device_id();
    let r = ta.connect(tb.local_addr(), Alpn::Sync, Some(stranger)).await;
    assert!(matches!(r, Err(TransportError::UnexpectedPeer)));
}
#[tokio::test] async fn frames_cross_a_bidirectional_stream() {
    /* connect + accept ; le client ouvre open_bi(), écrit un Hello avec write_frame ;
       le serveur accept_bi(), read_frame == le même Hello */
}
#[tokio::test] async fn close_code_reaches_the_peer() {
    /* le serveur ferme avec CLOSE_NOT_MEMBER ; côté client, conn.closed().await est
       ConnectionError::ApplicationClosed avec error_code == 1 */
}
```

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-core --features test-util transport::`
Expected: erreur de compilation, `Transport` introuvable.

- [ ] **Step 3: Implémenter `tls.rs` puis `transport.rs`**

Une seule socket UDP sert de client et de serveur. La configuration serveur annonce les deux ALPN ; `accept` lit l'ALPN négocié dans `handshake_data()` et le certificat dans `peer_identity()`.

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-core --features test-util transport::`
Expected: 5 tests réussis.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/tls.rs crates/smg-core/src/transport.rs crates/smg-core/src/lib.rs Cargo.lock
git commit -m "feat(core): QUIC transport with mutual TLS and device identities"
```

---

### Task 5: Appairage par code

**Files:**
- Create: `crates/smg-core/src/pairing.rs`

**Interfaces:**
- Consumes: `DeviceId`, `smg_proto::{read_frame, write_frame, v1::*}`.
- Produces:

```rust
pub const CODE_TTL: Duration = Duration::from_secs(120);
pub const MAX_ATTEMPTS: u32 = 3;
#[derive(Clone, PartialEq)] pub struct PairingCode(/* 6 chiffres ASCII */);
impl PairingCode { pub fn generate() -> Self; pub fn parse(s: &str) -> Option<Self>;   // ignore espaces et tirets
                   pub fn as_str(&self) -> &str; }
#[derive(Debug, PartialEq)] pub enum PairError { WrongCode, Expired, TooManyAttempts, Protocol, Io }
pub struct PairingWindow { /* code, heure d'ouverture, essais restants */ }
impl PairingWindow {
    pub fn open(now: Instant) -> Self;
    pub fn code(&self) -> &PairingCode;
    pub fn attempts_left(&self) -> u32;
    pub fn check(&self, now: Instant) -> Result<(), PairError>;   // Expired ou TooManyAttempts
}
pub struct JoinRequest { pub device_name: String, /* clé de session */ }
/// Côté membre. Lit PairStart, envoie PairReply, lit PairConfirm et le vérifie.
/// Un PairConfirm faux décompte un essai, envoie PairResult{ok:false} et renvoie WrongCode.
pub async fn host_handshake<R, W>(r: &mut R, w: &mut W, window: &mut PairingWindow, now: Instant,
                                  me: DeviceId, peer: DeviceId) -> Result<JoinRequest, PairError>;
/// Côté membre, après avoir ajouté la machine au journal.
pub async fn host_finish<W>(w: &mut W, req: &JoinRequest, entries: Vec<SignedEntry>) -> Result<(), PairError>;
/// Côté nouvelle machine. Renvoie le journal reçu, après vérification du PairResult.confirm.
pub async fn join_handshake<R, W>(r: &mut R, w: &mut W, code: &PairingCode, me: DeviceId,
                                  device_name: &str, host: DeviceId) -> Result<Vec<SignedEntry>, PairError>;
// R: AsyncRead + Unpin, W: AsyncWrite + Unpin
```

**Protocole** (sur un flux bidirectionnel d'une connexion `smg-pair/1`) :

1. La nouvelle machine N est le côté A de SPAKE2, le membre M le côté B. Mot de passe : les 6 chiffres. Identité A : les 32 octets de l'identifiant de N. Identité B : ceux de M. Ces identifiants viennent des certificats TLS de la connexion, ce qui lie la clé aux deux certificats.
2. N → M : `PairStart { spake, device_name }`.
3. M → N : `PairReply { spake }`.
4. N → M : `PairConfirm { confirm = HMAC-SHA256(K, "smg-pair/1 confirm A") }`.
5. M → N : `PairResult { ok, confirm = HMAC-SHA256(K, "smg-pair/1 confirm B"), entries }`.

Les comparaisons de HMAC sont à temps constant. La clé de session est effacée à la destruction (`zeroize`).

- [ ] **Step 1: Écrire les tests qui échouent**

Aide de test : `duplex_pair()` renvoie deux couples `(lecture, écriture)` croisés bâtis sur `tokio::io::duplex`. `ID_N` et `ID_M` sont deux `DeviceId` fixes.

```rust
#[test] fn code_format() {
    let c = PairingCode::generate();
    assert!(c.as_str().len() == 6 && c.as_str().bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(PairingCode::parse("123 456").unwrap().as_str(), "123456");
    assert_eq!(PairingCode::parse("123-456").unwrap().as_str(), "123456");
    assert!(PairingCode::parse("12345").is_none());
    assert!(PairingCode::parse("12345a").is_none());
}
#[tokio::test] async fn right_code_delivers_the_log() {
    let now = Instant::now();
    let mut win = PairingWindow::open(now);
    let code = win.code().clone();
    let ((mut hr, mut hw), (mut jr, mut jw)) = duplex_pair();
    let host = tokio::spawn(async move {
        let req = host_handshake(&mut hr, &mut hw, &mut win, now, ID_M, ID_N).await.unwrap();
        assert_eq!(req.device_name, "pc-n");
        host_finish(&mut hw, &req, vec![SignedEntry { payload: vec![9], ..Default::default() }]).await.unwrap();
    });
    let entries = join_handshake(&mut jr, &mut jw, &code, ID_N, "pc-n", ID_M).await.unwrap();
    assert_eq!(entries[0].payload, vec![9]);
    host.await.unwrap();
}
#[tokio::test] async fn wrong_code_fails_on_both_sides_and_costs_an_attempt() {
    /* le joueur utilise "000000" si le code diffère, sinon "000001" ;
       host_handshake == Err(WrongCode), join_handshake == Err(WrongCode), win.attempts_left() == 2 */
}
#[tokio::test] async fn window_closes_after_three_failures() {
    /* trois échecs ; win.check(now) == Err(TooManyAttempts) ;
       un 4e host_handshake avec le bon code renvoie Err(TooManyAttempts) */
}
#[tokio::test] async fn window_expires_after_120_seconds() {
    let now = Instant::now();
    let win = PairingWindow::open(now);
    assert_eq!(win.check(now + Duration::from_secs(119)), Ok(()));
    assert_eq!(win.check(now + Duration::from_secs(121)), Err(PairError::Expired));
}
#[tokio::test] async fn mismatched_identities_fail_like_a_wrong_code() {
    /* bon code, mais le joueur croit parler à ID_X au lieu de ID_M :
       les deux côtés renvoient Err(WrongCode) — détection de l'homme du milieu */
}
#[tokio::test] async fn truncated_stream_is_a_protocol_or_io_error() {
    /* le joueur ferme après PairStart ; host_handshake renvoie Err(Io) ou Err(Protocol),
       et attempts_left() reste à 3 */
}
```

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-core --features test-util pairing::`
Expected: erreur de compilation, `PairingCode` introuvable.

- [ ] **Step 3: Implémenter `pairing.rs`**

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-core --features test-util pairing::`
Expected: 7 tests réussis.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/pairing.rs crates/smg-core/src/lib.rs Cargo.lock
git commit -m "feat(core): PAKE pairing with 6-digit code"
```

---

### Task 6: Types de presse-papiers et moteur de synchronisation

**Files:**
- Create: `crates/smg-core/src/clipboard/mod.rs`, `crates/smg-core/src/clipboard/fake.rs`, `crates/smg-core/src/sync.rs`

**Interfaces:**
- Consumes: `DeviceId`, `smg_proto::v1::Offer`, `MAX_INLINE_BYTES`.
- Produces:

```rust
// clipboard/mod.rs
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)] pub struct OfferId(pub [u8; 16]);
#[derive(Clone, PartialEq, Default)]            // Debug manuel : jamais le texte, seulement text_len
pub struct ClipboardContent { pub text: Option<String> }   // effacé à la destruction (zeroize)
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Markers { pub exclude_monitor: bool, pub viewer_ignore: bool,
                     pub history_disabled: bool, pub cloud_disabled: bool }
impl Markers { pub fn any(&self) -> bool; }
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClipboardSnapshot { pub seq: u32, pub content: ClipboardContent, pub markers: Markers,
                               pub origin: Option<OfferId>, pub owner_exe: Option<String> }
pub trait Clipboard: Send + Sync + 'static {
    /// À appeler une seule fois. Un instantané par changement du presse-papiers.
    fn watch(&self) -> tokio::sync::mpsc::UnboundedReceiver<ClipboardSnapshot>;
    /// Écrit un contenu reçu, marqué avec son origine. Renvoie le numéro de séquence obtenu.
    fn write_remote(&self, offer: OfferId, content: &ClipboardContent) -> io::Result<u32>;
    /// Vide le presse-papiers seulement s'il contient encore cette offre.
    fn clear_if_origin(&self, offer: OfferId) -> io::Result<bool>;
}
// clipboard/fake.rs (feature test-util)
pub struct FakeClipboard;
impl FakeClipboard { pub fn new() -> Arc<Self>; pub fn copy_text(&self, text: &str);       // copie locale simulée
                     pub fn copy(&self, snapshot: ClipboardSnapshot);
                     pub fn current_text(&self) -> Option<String>; pub fn remote_writes(&self) -> usize; }

// sync.rs
pub const RATE_LIMIT_OFFERS: usize = 20;
pub const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
pub struct SyncConfig { pub me: DeviceId, pub text_expiry: Option<Duration>, pub excluded_apps: Vec<String> }
pub enum SyncInput { Local(ClipboardSnapshot), Remote { from: DeviceId, offer: Offer },
                     WriteDone { offer: OfferId, seq: u32 }, ExpiryDue(OfferId), SetPaused(bool) }
#[derive(Debug, PartialEq)]
pub enum SyncEffect { Broadcast(Offer), Write { offer: OfferId, content: ClipboardContent },
                      ArmExpiry { offer: OfferId, after: Duration }, Clear { offer: OfferId },
                      Notify(SkipReason) }
#[derive(Clone, Debug, PartialEq)] pub enum SkipReason { TooLarge, RateLimited(DeviceId), Malformed(DeviceId) }
pub struct SyncEngine;
impl SyncEngine { pub fn new(cfg: SyncConfig) -> Self;
                  pub fn handle(&mut self, input: SyncInput, now: Instant) -> Vec<SyncEffect>; }
```

**Règles du moteur :**

- **Copie locale diffusée** seulement si toutes ces conditions tiennent : pas en pause, texte présent et non vide, `markers.any()` faux, `origin` vide, `seq` différent du dernier `WriteDone`, `owner_exe` absent de `excluded_apps` (comparaison insensible à la casse), taille UTF-8 ≤ `MAX_INLINE_BYTES`. Au-delà de la taille : `Notify(TooLarge)`, une seule fois par instantané.
- **Horloge logique** : une copie locale diffusée incrémente `clock` et devient le contenu courant `(clock, me)`. Une offre distante `(c, from)` n'est appliquée que si `(c, from) > courant` (ordre lexicographique, `DeviceId` comparé octet par octet) ; `clock` devient alors `max(clock, c)`.
- **Offre distante appliquée** : `Write`, puis `ArmExpiry` si `text_expiry` est défini.
- **Offre distante refusée** : identifiant de longueur différente de 16 ou texte absent → `Notify(Malformed)` ; texte > `MAX_INLINE_BYTES` → `Notify(TooLarge)` ; plus de `RATE_LIMIT_OFFERS` offres du même pair en `RATE_LIMIT_WINDOW` → `Notify(RateLimited)` une fois par fenêtre ; en pause → rien.
- **`ExpiryDue(o)`** : `Clear { o }` si `o` est encore le contenu courant, sinon rien.
- Une copie locale non diffusée (filtrée) fait quand même cesser d'être courant le contenu distant précédent, donc son expiration ne videra rien.

- [ ] **Step 1: Écrire les tests qui échouent** (dans `sync.rs`)

Aides : `ME`, `PEER_LO` (< `ME`), `PEER_HI` (> `ME`) sont des `DeviceId` fixes ; `engine()` crée un moteur avec expiration de 60 s et `excluded_apps = ["KeePass.exe"]` ; `local(seq, text)` et `remote(clock, text)` fabriquent un instantané et une offre ; `t0` est un `Instant`.

```rust
#[test] fn plain_local_copy_is_broadcast_with_clock_1() {
    let fx = engine().handle(SyncInput::Local(local(1, "hi")), t0);
    assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == 1 && o.text.as_deref() == Some("hi") && o.id.len() == 16));
}
#[test] fn filtered_copies_are_not_broadcast() {
    for snap in [
        ClipboardSnapshot { markers: Markers { exclude_monitor: true, ..Default::default() }, ..local(1, "pw") },
        ClipboardSnapshot { markers: Markers { viewer_ignore: true, ..Default::default() }, ..local(1, "pw") },
        ClipboardSnapshot { markers: Markers { history_disabled: true, ..Default::default() }, ..local(1, "pw") },
        ClipboardSnapshot { markers: Markers { cloud_disabled: true, ..Default::default() }, ..local(1, "pw") },
        ClipboardSnapshot { owner_exe: Some("keepass.EXE".into()), ..local(1, "pw") },
        ClipboardSnapshot { origin: Some(OfferId([7; 16])), ..local(1, "echo") },
        local(1, ""),
    ] { assert_eq!(engine().handle(SyncInput::Local(snap), t0), vec![]); }
}
#[test] fn oversized_local_text_notifies_instead_of_broadcasting() {
    let big = "a".repeat(MAX_INLINE_BYTES + 1);
    assert_eq!(engine().handle(SyncInput::Local(local(1, &big)), t0), vec![SyncEffect::Notify(SkipReason::TooLarge)]);
    let ok = "a".repeat(MAX_INLINE_BYTES);
    assert!(matches!(&engine().handle(SyncInput::Local(local(1, &ok)), t0)[..], [SyncEffect::Broadcast(_)]));
}
#[test] fn remote_offer_is_written_and_armed_for_expiry() {
    let fx = engine().handle(SyncInput::Remote { from: PEER_LO, offer: remote(1, "yo") }, t0);
    assert!(matches!(&fx[..], [SyncEffect::Write { content, .. }, SyncEffect::ArmExpiry { after, .. }]
        if content.text.as_deref() == Some("yo") && *after == Duration::from_secs(60)));
}
#[test] fn echo_of_our_own_write_is_ignored_by_sequence_number() {
    let mut e = engine();
    let fx = e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(1, "yo") }, t0);
    let SyncEffect::Write { offer, .. } = &fx[0] else { panic!() };
    e.handle(SyncInput::WriteDone { offer: *offer, seq: 42 }, t0);
    assert_eq!(e.handle(SyncInput::Local(local(42, "yo")), t0), vec![]);
}
#[test] fn crossing_offers_converge() {            // Review Focus 1
    // ME et PEER_HI copient en même temps : les deux offres ont clock == 1.
    let mut me = engine();
    me.handle(SyncInput::Local(local(1, "mine")), t0);
    let fx = me.handle(SyncInput::Remote { from: PEER_HI, offer: remote(1, "theirs") }, t0);
    assert!(matches!(&fx[..], [SyncEffect::Write { .. }, ..]));       // l'identifiant le plus grand gagne
    let mut me2 = engine();
    me2.handle(SyncInput::Local(local(1, "mine")), t0);
    assert_eq!(me2.handle(SyncInput::Remote { from: PEER_LO, offer: remote(1, "theirs") }, t0), vec![]);
}
#[test] fn stale_remote_offer_is_ignored_and_next_local_copy_wins() {
    let mut e = engine();
    e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(5, "new") }, t0);
    assert_eq!(e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(3, "old") }, t0), vec![]);
    let fx = e.handle(SyncInput::Local(local(9, "mine")), t0);
    assert!(matches!(&fx[..], [SyncEffect::Broadcast(o)] if o.clock == 6));
}
#[test] fn expiry_clears_the_current_remote_content() {
    let mut e = engine();
    let fx = e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(1, "yo") }, t0);
    let SyncEffect::Write { offer, .. } = &fx[0] else { panic!() };
    let offer = *offer;
    assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0), vec![SyncEffect::Clear { offer }]);
}
#[test] fn expiry_does_nothing_after_a_local_copy() {
    let mut e = engine();
    let fx = e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(1, "yo") }, t0);
    let SyncEffect::Write { offer, .. } = &fx[0] else { panic!() };
    let offer = *offer;
    e.handle(SyncInput::Local(local(2, "recopied")), t0);
    assert_eq!(e.handle(SyncInput::ExpiryDue(offer), t0), vec![]);
}
#[test] fn disabled_expiry_arms_nothing() { /* text_expiry: None → seul effet : Write */ }
#[test] fn pause_blocks_both_directions() {
    let mut e = engine();
    e.handle(SyncInput::SetPaused(true), t0);
    assert_eq!(e.handle(SyncInput::Local(local(1, "x")), t0), vec![]);
    assert_eq!(e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(1, "y") }, t0), vec![]);
    e.handle(SyncInput::SetPaused(false), t0);
    assert!(!e.handle(SyncInput::Local(local(2, "x")), t0).is_empty());
}
#[test] fn malformed_and_oversized_remote_offers_are_refused() {
    let bad_id = Offer { id: vec![1; 3], clock: 1, text: Some("x".into()) };
    assert_eq!(engine().handle(SyncInput::Remote { from: PEER_LO, offer: bad_id }, t0), vec![SyncEffect::Notify(SkipReason::Malformed(PEER_LO))]);
    let big = remote(1, &"a".repeat(MAX_INLINE_BYTES + 1));
    assert_eq!(engine().handle(SyncInput::Remote { from: PEER_LO, offer: big }, t0), vec![SyncEffect::Notify(SkipReason::TooLarge)]);
}
#[test] fn twenty_first_offer_in_ten_seconds_is_rate_limited_once() {
    let mut e = engine();
    for c in 1..=20 { assert!(!e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(c, "x") }, t0).is_empty()); }
    assert_eq!(e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(21, "x") }, t0), vec![SyncEffect::Notify(SkipReason::RateLimited(PEER_LO))]);
    assert_eq!(e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(22, "x") }, t0), vec![]);
    assert!(!e.handle(SyncInput::Remote { from: PEER_LO, offer: remote(23, "x") }, t0 + Duration::from_secs(11)).is_empty());
}
// clipboard/mod.rs
#[test] fn content_debug_never_prints_text() {
    let d = format!("{:?}", ClipboardContent { text: Some("s3cret".into()) });
    assert!(!d.contains("s3cret") && d.contains("6"));
}
```

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-core --features test-util sync:: clipboard::`
Expected: erreur de compilation, `SyncEngine` introuvable.

- [ ] **Step 3: Implémenter `clipboard/mod.rs`, `clipboard/fake.rs`, `sync.rs`**

`FakeClipboard` tient un compteur de séquence, respecte `clear_if_origin` et émet un instantané (avec `origin` rempli) après chaque `write_remote`, comme le fera Windows.

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-core --features test-util sync:: clipboard::`
Expected: 14 tests réussis.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/clipboard crates/smg-core/src/sync.rs crates/smg-core/src/lib.rs
git commit -m "feat(core): clipboard model and sans-IO sync engine"
```

---

### Task 7: Adaptateur presse-papiers Windows

**Files:**
- Create: `crates/smg-core/src/clipboard/windows.rs`
- Test: `crates/smg-core/tests/clipboard_windows.rs`

**Interfaces:**
- Consumes: le trait `Clipboard`, `ClipboardSnapshot`, `Markers`, `OfferId`, `ClipboardContent`.
- Produces:

```rust
#[cfg(windows)] pub struct WindowsClipboard;
#[cfg(windows)] impl WindowsClipboard { pub fn start() -> io::Result<Arc<Self>>; }
#[cfg(windows)] impl Clipboard for WindowsClipboard { /* ... */ }
pub const ORIGIN_FORMAT: &str = "ShareMyGlue.Origin";
pub const OPEN_RETRIES: u32 = 5;
pub const OPEN_RETRY_DELAY: Duration = Duration::from_millis(20);
```

Décisions :

- Un thread dédié possède une fenêtre de messages seule (`HWND_MESSAGE`) inscrite avec `AddClipboardFormatListener`. **Toutes** les lectures et écritures passent par ce thread : il sera le propriétaire du presse-papiers pour le rendu différé du plan 3.
- Sur `WM_CLIPBOARDUPDATE` : `OpenClipboard` avec au plus `OPEN_RETRIES` essais espacés de `OPEN_RETRY_DELAY`. En cas d'échec : une ligne de journal de niveau `warn`, aucun instantané.
- Lecture : `CF_UNICODETEXT` converti avec perte tolérée (`String::from_utf16_lossy`), coupé au premier NUL. `seq` vient de `GetClipboardSequenceNumber`.
- Marqueurs, par nom de format enregistré : `ExcludeClipboardContentFromMonitorProcessing` (présence), `Clipboard Viewer Ignore` (présence), `CanIncludeInClipboardHistory` (valeur `DWORD` 0), `CanUploadToCloudClipboard` (valeur `DWORD` 0).
- `owner_exe` : `GetClipboardOwner` → identifiant de processus → nom du fichier exécutable. `None` au moindre échec.
- `write_remote` : vide le presse-papiers, pose `CF_UNICODETEXT`, `ORIGIN_FORMAT` (les 16 octets de l'offre), `CanIncludeInClipboardHistory` = 0 et `CanUploadToCloudClipboard` = 0.
- `clear_if_origin` : ne vide que si `ORIGIN_FORMAT` contient exactement cette offre.

- [ ] **Step 1: Écrire les tests qui échouent** (`tests/clipboard_windows.rs`, tous `#[ignore]` et `#![cfg(windows)]` : ils écrasent le vrai presse-papiers)

Aides : `set_text_raw(text, extra_formats)` écrit par l'API Win32 directement depuis le test ; `next(rx)` attend un instantané au plus 2 s.

```rust
#[tokio::test] #[ignore] async fn local_copy_produces_a_snapshot() {
    let cb = WindowsClipboard::start().unwrap(); let mut rx = cb.watch();
    set_text_raw("héllo €", &[]);
    let s = next(&mut rx).await;
    assert_eq!(s.content.text.as_deref(), Some("héllo €"));
    assert_eq!(s.origin, None);
    assert!(!s.markers.any());
}
#[tokio::test] #[ignore] async fn password_manager_markers_are_detected() {
    /* un instantané par marqueur : chacun des 4 formats, posé seul, met le champ correspondant à true */
}
#[tokio::test] #[ignore] async fn remote_write_is_tagged_and_excluded_from_history() {
    let cb = WindowsClipboard::start().unwrap(); let mut rx = cb.watch();
    let seq = cb.write_remote(OfferId([3; 16]), &ClipboardContent { text: Some("from-b".into()) }).unwrap();
    let s = next(&mut rx).await;
    assert_eq!((s.seq, s.origin), (seq, Some(OfferId([3; 16]))));
    assert!(s.markers.history_disabled && s.markers.cloud_disabled);
}
#[tokio::test] #[ignore] async fn clear_if_origin_respects_newer_content() {
    let cb = WindowsClipboard::start().unwrap();
    cb.write_remote(OfferId([3; 16]), &ClipboardContent { text: Some("a".into()) }).unwrap();
    assert_eq!(cb.clear_if_origin(OfferId([4; 16])).unwrap(), false);
    assert_eq!(cb.clear_if_origin(OfferId([3; 16])).unwrap(), true);
    set_text_raw("mine", &[]);
    assert_eq!(cb.clear_if_origin(OfferId([3; 16])).unwrap(), false);
}
#[tokio::test] #[ignore] async fn locked_clipboard_is_retried_then_skipped() {     // Review Focus 2
    let cb = WindowsClipboard::start().unwrap(); let mut rx = cb.watch();
    /* le test garde OpenClipboard ouvert 50 ms pendant set_text_raw : un instantané arrive quand même ;
       puis il le garde 500 ms : aucun instantané en 300 ms, et le suivant arrive normalement après */
}
#[tokio::test] #[ignore] async fn embedded_nul_and_lone_surrogate_do_not_panic() {
    /* écrit en UTF-16 brut "ab\0cd" puis [0xD800, 0x0041] ; les instantanés valent "ab" et "\u{FFFD}A" */
}
```

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-core --test clipboard_windows -- --ignored --test-threads=1`
Expected: erreur de compilation, `WindowsClipboard` introuvable.

- [ ] **Step 3: Implémenter `clipboard/windows.rs`**

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-core --test clipboard_windows -- --ignored --test-threads=1`
Expected: 6 tests réussis.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/clipboard/windows.rs crates/smg-core/tests/clipboard_windows.rs crates/smg-core/Cargo.toml Cargo.lock
git commit -m "feat(core): Windows clipboard adapter"
```

---

### Task 8: Découverte mDNS

**Files:**
- Create: `crates/smg-core/src/discovery.rs`

**Interfaces:**
- Consumes: `DeviceId`.
- Produces:

```rust
pub const SERVICE_TYPE: &str = "_sharemyglue._udp.local.";
#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveredPeer { pub id: DeviceId, pub name: String, pub addrs: Vec<SocketAddr> }
pub struct Discovery;
impl Discovery {
    pub fn start(me: DeviceId, device_name: &str, port: u16) -> io::Result<Self>;
    pub fn peers(&self) -> Vec<DiscoveredPeer>;                               // sans soi-même
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<DiscoveredPeer>;
    pub fn shutdown(self);
}
pub fn instance_name(device_name: &str, id: &DeviceId) -> String;   // "<nom> (<id court>)", 63 octets au plus
pub fn txt_properties(id: &DeviceId) -> Vec<(&'static str, String)>;        // [("id", hex), ("v", "1")]
pub fn peer_from_txt(name: &str, id_hex: Option<&str>, addrs: Vec<SocketAddr>) -> Option<DiscoveredPeer>;
```

- [ ] **Step 1: Écrire les tests qui échouent**

```rust
#[test] fn instance_name_fits_a_dns_label_without_splitting_utf8() {
    let id = DeviceId([0xab; 32]);
    assert_eq!(instance_name("pc-a", &id), "pc-a (abababab)");
    let long = "é".repeat(100);
    let n = instance_name(&long, &id);
    assert!(n.len() <= 63 && n.ends_with(" (abababab)") && n.is_char_boundary(n.len() - 11));
}
#[test] fn txt_roundtrip_and_rejects_bad_ids() {
    let id = DeviceId([1; 32]);
    let props = txt_properties(&id);
    assert_eq!(peer_from_txt("pc", Some(&props[0].1), vec![]).unwrap().id, id);
    assert_eq!(peer_from_txt("pc", Some("nothex"), vec![]), None);
    assert_eq!(peer_from_txt("pc", None, vec![]), None);
}
#[tokio::test] #[ignore] async fn two_instances_see_each_other_within_5s() {
    /* deux Discovery avec des identifiants différents ; chacune voit l'autre dans peers() en moins de 5 s
       et ne se voit jamais elle-même. Ignoré par défaut : dépend du réseau de la machine. */
}
```

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-core --features test-util discovery::`
Expected: erreur de compilation, `instance_name` introuvable.

- [ ] **Step 3: Implémenter `discovery.rs`** avec `mdns_sd::ServiceDaemon` (annonce et écoute sur le même démon).

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-core --features test-util discovery::` puis `cargo test -p smg-core --features test-util discovery:: -- --ignored`
Expected: 2 tests réussis, puis 1 test réussi.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/discovery.rs crates/smg-core/src/lib.rs Cargo.lock
git commit -m "feat(core): mDNS discovery"
```

---

### Task 9: Nœud — assemblage, pairs et reconnexion

**Files:**
- Create: `crates/smg-core/src/node.rs`
- Test: `crates/smg-core/tests/node_e2e.rs`

**Interfaces:**
- Consumes: tout ce que produisent les Tasks 1 à 8.
- Produces:

```rust
pub struct NodeOptions { pub data_dir: PathBuf, pub config: Config, pub bind: SocketAddr, pub mdns: bool,
                         pub protector: Arc<dyn Protector>, pub clipboard: Arc<dyn Clipboard> }
#[derive(Clone, Debug, PartialEq)]
pub enum NodeEvent { PeerConnected(DeviceId), PeerDisconnected(DeviceId),
                     MemberJoined { member: DeviceId, name: String, via: DeviceId },
                     MemberRevoked(DeviceId), SelfRevoked,
                     Skipped(SkipReason), IncompatiblePeer(DeviceId) }
#[derive(Clone, Debug)] pub struct MemberStatus { pub info: MemberInfo, pub connected: bool, pub is_self: bool }
#[derive(Debug)] pub enum NodeError { Membership(MembershipError), Pair(PairError), Transport(TransportError), Io(io::Error) }
pub struct Node;
impl Node { pub async fn start(opts: NodeOptions) -> Result<NodeHandle, NodeError>; }
#[derive(Clone)] pub struct NodeHandle;
impl NodeHandle {
    pub fn device_id(&self) -> DeviceId;
    pub fn local_addr(&self) -> SocketAddr;
    pub fn events(&self) -> tokio::sync::broadcast::Receiver<NodeEvent>;
    pub async fn open_pairing(&self) -> Result<PairingCode, NodeError>;   // crée le groupe s'il n'existe pas
    pub async fn join(&self, addr: SocketAddr, code: &str) -> Result<(), NodeError>;   // AlreadyInGroup si déjà membre
    pub async fn members(&self) -> Vec<MemberStatus>;
    pub async fn discovered(&self) -> Vec<DiscoveredPeer>;
    pub async fn add_manual_peer(&self, addr: SocketAddr);
    pub async fn revoke(&self, id: DeviceId) -> Result<(), NodeError>;
    pub async fn leave_group(&self) -> Result<(), NodeError>;             // efface le journal local, garde l'identité
    pub async fn set_paused(&self, paused: bool);
    pub async fn shutdown(self);
}
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);
```

**Comportement :**

- **Connexion entrante `smg/1`** : si le pair n'est pas un membre actif, fermer avec `CLOSE_NOT_MEMBER` avant de lire un flux.
- **Connexion entrante `smg-pair/1`** : si aucune fenêtre d'appairage n'est ouverte et valide, fermer avec `CLOSE_PAIRING_CLOSED`. Sinon : `host_handshake`, `Membership::add`, sauvegarde, `host_finish`, puis diffusion d'un `MembershipSync` aux pairs connectés. La fenêtre se ferme après un appairage réussi.
- **`join`** : connexion `smg-pair/1` sans identité attendue, `join_handshake`, `Membership::from_entries`. Refuser si le journal reçu ne rend pas active notre propre identité. Sauvegarder, puis enregistrer l'adresse utilisée comme adresse manuelle.
- **`add_manual_peer`** : ajoute l'adresse à `Config.manual_peers` et sauvegarde `config.toml`.
- **Flux de contrôle** : celui qui a initié la connexion ouvre un flux bidirectionnel. Chaque côté envoie `Hello`, puis `MembershipSync` avec son journal complet. Majeure différente : fermer avec `CLOSE_INCOMPATIBLE` et émettre `IncompatiblePeer`.
- **`MembershipSync` reçu** : `merge`, sauvegarde, événements `MemberJoined` et `MemberRevoked`, rediffusion aux autres pairs si quelque chose a changé. Fermer avec `CLOSE_REVOKED` toute connexion vers un pair devenu inactif. Si l'on est soi-même révoqué : émettre `SelfRevoked` et fermer toutes les connexions.
- **Connexions en double** : garder celle qu'a initiée la machine au plus petit `DeviceId`, fermer l'autre avec `CLOSE_DUPLICATE`.
- **Composition des pairs à joindre** : pour chaque membre actif non connecté, essayer les adresses découvertes pour son identifiant, puis les adresses manuelles (sans identité attendue ; l'appartenance est vérifiée après la poignée de main). Attente entre deux essais : `BACKOFF_MIN`, doublée jusqu'à `BACKOFF_MAX`, remise à zéro après une connexion réussie.
- **Moteur** : chaque instantané du presse-papiers et chaque `Offer` reçue passent par `SyncEngine::handle`. Effets : `Broadcast` → envoi à tous les pairs connectés ; `Write` → `Clipboard::write_remote` puis `WriteDone` ; `ArmExpiry` → minuterie puis `ExpiryDue` ; `Clear` → `clear_if_origin` ; `Notify` → `NodeEvent::Skipped`.
- Les appels au presse-papiers se font hors du fil d'exécution asynchrone (`spawn_blocking`).

- [ ] **Step 1: Écrire les tests qui échouent** (`tests/node_e2e.rs`)

Aides : `spawn(name)` démarre un nœud sur `127.0.0.1:0` avec `FakeClipboard`, `PlainProtector`, un dossier temporaire, mDNS coupé, et renvoie `(NodeHandle, Arc<FakeClipboard>, TempDir)` ; `pair(a, b)` fait `a.open_pairing()` puis `b.join(a.local_addr(), code)` ; `eventually(d, cond)` réessaie une condition jusqu'à `d`.

```rust
#[tokio::test] async fn pair_then_text_flows_under_300ms() {
    let (a, ca, _da) = spawn("a").await; let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || async { b.members().await.iter().any(|m| m.connected) }).await;
    let t = Instant::now();
    ca.copy_text("hello");
    eventually(Duration::from_millis(300), || async { cb.current_text().as_deref() == Some("hello") }).await;
    assert!(t.elapsed() < Duration::from_millis(300));
    assert_eq!(cb.remote_writes(), 1);
    assert_eq!(ca.remote_writes(), 0);                       // pas d'écho
}
#[tokio::test] async fn wrong_code_does_not_join() {
    /* b.join(a.local_addr(), "000000") == Err(NodeError::Pair(PairError::WrongCode)) (code différent garanti) ;
       b.members().await est vide */
}
#[tokio::test] async fn third_machine_joins_by_introduction() {
    /* a–b appairés ; c rejoint par a ; c.add_manual_peer(b.local_addr()) ;
       b reçoit NodeEvent::MemberJoined { member: c, via: a, .. } ;
       un texte copié sur c arrive sur a et sur b en moins de 5 s (c peut devoir réessayer b une fois) */
}
#[tokio::test] async fn stranger_is_rejected_before_any_data() {
    /* un Transport brut avec une identité neuve se connecte en Alpn::Sync à a :
       conn.closed().await porte le code CLOSE_NOT_MEMBER ; le FakeClipboard de a n'a reçu aucune écriture */
}
#[tokio::test] async fn pair_alpn_is_refused_when_no_code_is_shown() {
    /* Transport brut, Alpn::Pair, sans open_pairing : fermeture avec CLOSE_PAIRING_CLOSED */
}
#[tokio::test] async fn incompatible_major_version_is_refused() {
    /* a–b appairés ; b.shutdown() ; un Transport brut réutilise le dossier de b (même identité),
       se connecte à a et envoie Hello { proto_major: 2, .. } : fermeture avec CLOSE_INCOMPATIBLE
       et événement IncompatiblePeer(b) sur a */
}
#[tokio::test] async fn revoking_connected_peer_drops_connection() {        // Review Focus 3
    /* a, b, c dans le groupe, tous connectés ; a.revoke(c) ;
       c reçoit SelfRevoked ; en moins de 2 s, c n'apparaît plus dans a.members() ni dans b.members() ;
       un texte copié sur a arrive sur b et pas sur c */
}
#[tokio::test] async fn simultaneous_dials_leave_one_connection() {         // Review Focus 5
    /* a–b appairés ; a.add_manual_peer(b.addr) et b.add_manual_peer(a.addr) en même temps ;
       après 2 s, ca.copy_text("once") : cb.remote_writes() == 1 exactement */
}
#[tokio::test] async fn reconnects_after_peer_restart() {
    /* a–b appairés ; b.shutdown() ; b redémarre sur le même dossier et le même port ;
       a.add_manual_peer(b.addr) ; un texte copié sur a arrive sur b en moins de 5 s */
}
#[tokio::test] async fn received_text_expires_only_on_receiver() {
    /* nœud b configuré avec une expiration de 200 ms (NodeOptions.config construit à la main) ;
       après copie sur a : cb vaut "x", puis cb.current_text() == None en moins de 1 s ;
       ca.current_text() == Some("x") */
}
#[tokio::test] async fn paused_node_neither_sends_nor_receives() { /* set_paused(true) sur b */ }
#[tokio::test] async fn membership_survives_restart() {
    /* a–b appairés ; a.shutdown() puis redémarrage sur le même dossier : a.members() contient toujours b */
}
```

Pour le test d'expiration, `Config` expose une méthode `#[cfg(feature = "test-util")] pub fn with_text_expiry(self, d: Duration) -> Self`. Elle remplit un champ non sérialisé que `text_expiry()` renvoie en priorité, ce qui contourne la borne de 10 s.

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-core --features test-util --test node_e2e`
Expected: erreur de compilation, `Node` introuvable.

- [ ] **Step 3: Implémenter `node.rs`**

Une tâche centrale possède l'état (journal, moteur, table des connexions, fenêtre d'appairage) et reçoit des commandes par canal ; `NodeHandle` envoie des commandes et attend les réponses.

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-core --features test-util --test node_e2e`
Expected: 12 tests réussis.

- [ ] **Step 5: Lancer toute la suite**

Run: `cargo test --workspace --features smg-core/test-util` puis `cargo clippy --workspace --all-targets -- -D warnings`
Expected: tous les tests réussis, aucun avertissement.

- [ ] **Step 6: Commit**

```bash
git add crates/smg-core/src/node.rs crates/smg-core/tests/node_e2e.rs crates/smg-core/src/lib.rs
git commit -m "feat(core): node runtime with peer management and reconnection"
```

---

### Task 10: CLI `smg` et essai sur deux PC

**Files:**
- Create: `crates/smg-cli/Cargo.toml`, `crates/smg-cli/src/main.rs`, `crates/smg-cli/src/command.rs`
- Create: `README.md`

**Interfaces:**
- Consumes: `Node`, `NodeHandle`, `NodeOptions`, `NodeEvent`, `Config`, `DpapiProtector`, `WindowsClipboard`, `default_data_dir`.
- Produces: le binaire `smg`.

```rust
// command.rs
#[derive(Debug, PartialEq)]
pub enum Command { Add, Join { target: String, code: String }, Nearby, Peers, Connect(SocketAddr),
                   Revoke(String), Leave, Pause, Resume, Help, Quit }
pub fn parse_command(line: &str) -> Result<Command, String>;
```

Arguments du binaire : `smg [--data-dir <dossier>] [--port <n>] [--no-mdns] [--verbose]`. Sans `--data-dir` : `default_data_dir()`. Le port de `--port` l'emporte sur `config.toml`.

Commandes de la boucle (une par ligne sur stdin) :

| Commande | Effet |
|---|---|
| `add` | `open_pairing()` et affiche `Code : 123 456 (valable 2 minutes)` |
| `nearby` | liste numérotée de `discovered()` |
| `join <n° ou ip:port> <code>` | `join()` ; le code peut contenir des espaces |
| `peers` | membres, état de connexion, mention « introduit par une machine révoquée » le cas échéant |
| `connect <ip:port>` | `add_manual_peer()` |
| `revoke <début d'identifiant>` | `revoke()` ; refuse un préfixe ambigu |
| `leave` | `leave_group()` |
| `pause` / `resume` | `set_paused()` |
| `help`, `quit` | |

Les événements `NodeEvent` s'affichent au fil de l'eau, en français, sans jamais afficher de contenu.

- [ ] **Step 1: Écrire les tests qui échouent** (`command.rs`)

```rust
#[test] fn parses_commands() {
    assert_eq!(parse_command("add"), Ok(Command::Add));
    assert_eq!(parse_command("  PEERS "), Ok(Command::Peers));
    assert_eq!(parse_command("join 2 123 456"), Ok(Command::Join { target: "2".into(), code: "123456".into() }));
    assert_eq!(parse_command("join 192.168.1.20:47600 123456"),
               Ok(Command::Join { target: "192.168.1.20:47600".into(), code: "123456".into() }));
    assert_eq!(parse_command("connect 192.168.1.20:47600"), Ok(Command::Connect("192.168.1.20:47600".parse().unwrap())));
    assert_eq!(parse_command("revoke ab12"), Ok(Command::Revoke("ab12".into())));
}
#[test] fn rejects_bad_input_with_a_message() {
    assert!(parse_command("join 2").is_err());
    assert!(parse_command("join 2 12345").is_err());
    assert!(parse_command("connect nope").is_err());
    assert!(parse_command("frobnicate").is_err());
    assert!(parse_command("").is_err());
}
```

- [ ] **Step 2: Vérifier l'échec**

Run: `cargo test -p smg-cli`
Expected: erreur de compilation, `parse_command` introuvable.

- [ ] **Step 3: Implémenter `command.rs` et `main.rs`**

`main.rs` démarre le nœud avec `WindowsClipboard` et `DpapiProtector`, puis lit stdin ligne par ligne. `--verbose` passe `tracing` au niveau `debug` ; le niveau par défaut est `info`.

- [ ] **Step 4: Vérifier le succès**

Run: `cargo test -p smg-cli` puis `cargo build --release -p smg-cli`
Expected: 2 tests réussis ; `target/release/smg.exe` existe.

- [ ] **Step 5: Écrire `README.md`** (en français)

Contenu : ce que fait l'outil et ses limites actuelles (texte seul, Windows 11, réseau local) ; compilation ; première utilisation pas à pas (`add` sur un PC, `nearby` puis `join` sur l'autre) ; la commande de pare-feu à lancer une fois en administrateur :

```
netsh advfirewall firewall add rule name="ShareMyGlue" dir=in action=allow program="<chemin>\smg.exe" profile=private,domain remoteip=localsubnet
```

et la liste des commandes.

- [ ] **Step 6: Essai manuel sur deux PC**

| Vérification | Résultat attendu |
|---|---|
| `add` sur A, `nearby` sur B | A apparaît dans la liste de B |
| `join 1 <code>` sur B | « pc-b a rejoint le groupe » sur A ; `peers` montre l'autre machine connectée des deux côtés |
| Copier du texte dans Notepad sur A, coller sur B | Le texte est collé, accents compris |
| Même essai de B vers A | Idem |
| Attendre 60 s sur la machine réceptrice | Son presse-papiers est vide ; celui de la source est intact |
| Copier un mot de passe depuis KeePass sur A | Rien n'arrive sur B |
| Ouvrir Win+V sur la machine réceptrice | Le texte reçu n'est pas dans l'historique |
| `pause` sur B, copier sur A | Rien n'arrive sur B ; `resume` rétablit |
| Débrancher le réseau de B 30 s, rebrancher | La connexion revient seule en moins de 60 s |
| Fermer `smg` sur B, relancer | Reconnexion sans nouvel appairage |
| `join` avec un mauvais code, trois fois | Refus ; le quatrième essai, même avec le bon code, est refusé |

- [ ] **Step 7: Commit**

```bash
git add crates/smg-cli README.md Cargo.lock
git commit -m "feat(cli): interactive smg binary and usage guide"
```

---

## Couverture de la spec par ce plan

| Spec | Tâche |
|---|---|
| §5 Architecture (cœur séparé, maillage) | 1, 9 |
| §6.1 Cycle, règle de conflit | 6, 9 |
| §6.2 `CF_UNICODETEXT` | 7 |
| §6.3 Anti-boucle | 6, 7 |
| §6.5 Filtres, expiration du texte | 6, 7, 9 |
| §6.6 Découverte, identité, appairage, introduction, révocation, journal | 2, 3, 5, 8, 9 |
| §6.8 Reconnexion, presse-papiers verrouillé | 7, 9 |
| §7 Latence, taille des messages, versions, journaux | 1, 6, 9 |
| §8 M1, M2, M3 (révocation), M4 (notification), M6 (plafonds, débit), M7 (tailles), M8 | 1 à 9 |
| §10 Spike, jalon 1 | 0, 1 à 10 |

**Reporté aux plans suivants** : HTML, RTF, images (§6.2) ; fichiers (§6.4), assainissement des noms et Mark-of-the-Web (M5) ; interface (§6.7), installateur, mise à jour signée (M10), règle de pare-feu et profils réseau (M9), instance unique, option « exiger un appairage direct » (M4), fuzzing (M7), mode « texte seul » (M11), page Deskflow (§9).
