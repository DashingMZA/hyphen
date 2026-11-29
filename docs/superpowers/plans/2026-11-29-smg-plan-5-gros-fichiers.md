# Hyphen v1.1 — gros fichiers par fichiers virtuels : plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** au-delà du plafond de fichiers, diffuser l'offre sans empreintes et la poser chez le récepteur en fichiers virtuels OLE (`FileGroupDescriptorW` + `FileContents`), que l'Explorateur télécharge fichier par fichier ; v1 inchangée jusqu'au plafond.

**Architecture:** le manifeste accepte des fichiers sans empreinte (« gros envoi », sans limite de taille) ; le moteur sans E/S classe chaque offre (v1 ou virtuelle) ; côté récepteur, un nouveau `OnDemand::Virtual` porte le manifeste et un `OpenFile` fourni par le nœud, qui ouvre un flux QUIC `file_index` par fichier et le relaie à l'`IStream` OLE par un canal borné, dernier bloc retenu jusqu'à validation ; côté source, un envoi de gros fichier a un délai d'inactivité au lieu d'une durée totale, et une offre remplacée reste servie au pair qui la tire (30 s de grâce).

**Tech Stack:** Rust 2024, tokio, quinn, prost, `windows` 0.62.2 + `windows-core` 0.62.2 (`#[implement]`), Tauri 2 (application), HTML/JS statique (réglages).

**Spec:** `docs/superpowers/specs/2026-11-29-hyphen-v1.1-gros-fichiers-design.md` (décisions), `docs/superpowers/specs/2026-11-29-spike-virtual-files.md` (comportement mesuré de l'Explorateur), spike `spikes/virtual-files/src/main.rs` (code OLE de référence).

## Global Constraints

- Jusqu'au plafond (`file_cap_mib`, 1..=50 Mio), le comportement v1 ne change pas (empreintes, `CF_HDROP`, `recus`, `IMMEDIATE_DEADLINE`, `DOWNLOAD_DEADLINE`, mode `immediat`).
- Aucun champ de protocole nouveau : `FileEntry.blake3` vide = pas d'empreinte ; le téléchargement d'un fichier utilise `FetchRequest.file_index`.
- Une offre de fichiers virtuels n'annonce **jamais** `CF_HDROP`.
- Limite des gros envois : `MAX_ENTRIES` (10 000) seulement ; tailles additionnées avec `checked_add` (débordement = refus).
- Délai d'inactivité des gros envois : 30 s des deux côtés (`LARGE_IDLE_TIMEOUT`) ; grâce d'une offre remplacée : 30 s (`PULL_GRACE`).
- Journaux : jamais de nom de fichier, de chemin ni de contenu (métadonnées seulement), comme tout le dépôt.
- Textes d'interface en français, dans le style existant (`messages.rs`, `ui/index.html`).
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` et `cargo test --workspace` passent à chaque commit (Windows ; la CI exige NSIS).
- Commits : messages en anglais, style conventionnel du dépôt, terminés par `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Ajouter un champ à `NodeOptions` oblige à mettre à jour **tous** ses littéraux : `hyphen-app/src/app_core.rs`, `hyphen-cli/src/app.rs`, `hyphen-core/tests/idle_cpu.rs`, `hyphen-core/tests/node_e2e.rs` (plusieurs).
- Aucun `panic` ne doit traverser une méthode COM (`extern "system"`) : corps enveloppés dans `std::panic::catch_unwind`, erreur `E_UNEXPECTED`.

## Review Focus

1. **Fichier source modifié ou tronqué pendant l'envoi** : A interrompt le flux, B fait échouer la lecture du dernier bloc, l'Explorateur supprime le fichier partiel (tests Task 4 et Task 5).
2. **Réseau coupé ou A en veille en plein collage** : pas de blocage infini ; échec après 30 s sans octet, des deux côtés (tests Task 4 et Task 5).
3. **Copie faite pendant le collage d'un dossier** (sur A, sur B, sur un tiers) : le collage va au bout ; un autre pair ne profite pas de la grâce (tests Task 9).
4. **Fichier vide (0 octet) dans un gros envoi, et `Seek(0)` en cours de fichier** : un fichier vide se colle vide ; un retour au début relance le téléchargement sans corrompre (tests Task 5 et Task 10).
5. **Plafonds différents entre A et B** : offre hachée au-delà du plafond de B → virtuelle avec vérification d'empreinte ; offre non hachée sous le plafond de B → virtuelle (tests Task 6).

---

### Task 1: Porte d'entrée — Mark-of-the-Web par `ZoneIdentifier`

Le design (§8) exige de savoir si l'Explorateur pose la marque « Internet » sur des fichiers virtuels. Si c'est impossible, **arrêter et le signaler à l'utilisateur** avant toute autre tâche.

**Files:**
- Modify: `spikes/virtual-files/src/main.rs` (option `--zone <n>`)
- Modify: `docs/superpowers/specs/2026-11-29-spike-virtual-files.md` (section « Mark-of-the-Web »)

**Interfaces:**
- Produces: le contenu exact du format `ZoneIdentifier` à servir (Task 10 le reprend), consigné dans la fiche du spike.

- [x] **Step 1: Ajouter `--zone dword|text|utf16:<n>` au spike** (fait) et `--mixed` (un fichier à la racine, un dossier contenant un fichier).
- [x] **Step 2: Coller dans l'Explorateur et lire la marque** (`--formats virtual --zone dword:3`, puis `text:3`, sans `--zone` en témoin ; `Get-Content -Stream Zone.Identifier`). Résultat : le DWORD `3` marque les fichiers **à la racine** du collage, jamais ceux d'un dossier collé ; le texte ne marque rien.
- [x] **Step 3: Consigner le résultat** dans la fiche du spike (fait).
- [x] **Step 4: Décision de l'utilisateur** : option A, marquage partiel accepté et documenté (design §5.3 ; Task 12 le reporte dans `installation.md` et `publication.md` §5).
- [ ] **Step 5: Commit**

```bash
git add spikes/virtual-files/src/main.rs docs/superpowers/specs/2026-11-29-spike-virtual-files.md
git commit -m "docs(spike): ZoneIdentifier makes Explorer mark virtual files"
```

---

### Task 2: Manifestes sans empreintes (gros envois)

**Files:**
- Modify: `crates/hyphen-core/src/transfer/manifest.rs`
- Modify: `crates/hyphen-core/src/transfer/mod.rs` (constantes)

**Interfaces:**
- Produces:
  - `EntryKind::File { size: u64, hash: Option<[u8; HASH_LEN]> }` (était `hash: [u8; HASH_LEN]`).
  - `FileManifest::is_large(&self) -> bool` : vrai si aucun fichier n'a d'empreinte (un manifeste sans fichier, dossiers seuls, est « haché »).
  - `FileManifest::files()` renvoie `(&[String], u64, Option<&[u8; HASH_LEN]>)`.
  - Règles : soit **tous** les fichiers ont une empreinte et le total est `<= MAX_TRANSFER_BYTES` (sinon `TooLarge`), soit **aucun** n'en a et le total tient dans un `u64` (sinon `TooLarge`) ; mélange = `Invalid`. `from_proto` : fichier avec `blake3` de longueur 0 ou `HASH_LEN`, sinon `Invalid`.
  - `transfer/mod.rs` : `pub const LARGE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);` et `pub const PULL_GRACE: Duration = Duration::from_secs(30);`

- [ ] **Step 1: Écrire les tests** (module `tests` de `manifest.rs`)

```rust
#[test]
fn large_manifest_has_no_hash_and_no_size_cap() {
    let m = FileManifest::new(vec![dir(&["d"]), large_file(&["d", "a"], 6 << 30), large_file(&["b"], 0)]).unwrap();
    assert!(m.is_large());
    assert_eq!(m.total_bytes(), 6 << 30);
    assert_eq!(FileManifest::from_proto(&m.to_proto()), Ok(m));
}
#[test]
fn hashed_and_unhashed_files_cannot_mix() {
    assert_eq!(FileManifest::new(vec![file(&["a"], 1), large_file(&["b"], 1)]), Err(ManifestError::Invalid));
}
#[test]
fn large_total_overflow_is_too_large() {
    assert_eq!(FileManifest::new(vec![large_file(&["a"], u64::MAX), large_file(&["b"], 1)]), Err(ManifestError::TooLarge));
}
#[test]
fn hashed_manifest_keeps_the_v1_cap() {
    assert_eq!(FileManifest::new(vec![file(&["a"], MAX_TRANSFER_BYTES + 1)]), Err(ManifestError::TooLarge));
    assert!(!FileManifest::new(vec![file(&["a"], 1)]).unwrap().is_large());
}
#[test]
fn wire_hash_must_be_empty_or_full() { /* blake3 de 5 octets -> Invalid ; vide -> Ok(large) */ }
```

(`large_file(p, size)` = `EntryKind::File { size, hash: None }` ; adapter `file()` à `Some([1; 32])`.)

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core manifest` — Expected: échec de compilation (champ `hash` non optionnel).
- [ ] **Step 3: Implémenter** dans `manifest.rs` (types et règles ci-dessus, `Debug` inchangé : jamais l'empreinte) ; mettre à jour les appelants qui déstructurent `EntryKind::File` (`source.rs`, `receive.rs`, `fetch.rs`, `sync.rs` : le chemin v1 exige `Some`, voir Task 6 pour le classement ; dans `receive.rs` / `fetch.rs`, un `None` sur le chemin v1 est `FetchFailure::Corrupt`).
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS (anciens tests compris).
- [ ] **Step 5: Commit** `feat(core): manifests without hashes for large offers`

---

### Task 3: Analyse locale selon le plafond (empreintes seulement sous le plafond)

**Files:**
- Modify: `crates/hyphen-core/src/transfer/source.rs`
- Modify: `crates/hyphen-core/src/clipboard/mod.rs` (`scan_files_with`, `prepare`)
- Modify: `crates/hyphen-core/src/node.rs` (appel de `scan_files_with`)

**Interfaces:**
- Consumes: Task 2 (`EntryKind::File { hash: Option<_> }`).
- Produces:
  - `pub struct ScanLimits { pub hash_up_to: u64, pub large_allowed: bool }` dans `source.rs`.
  - `scan(paths, limits: ScanLimits)` et `scan_cancellable(paths, limits, cancel)` : le parcours ne compte plus les tailles contre `MAX_TRANSFER_BYTES` mais seulement `MAX_ENTRIES` (et le débordement `u64`) ; ensuite total `<= hash_up_to` → empreintes (v1) ; sinon `large_allowed` → aucun fichier lu, `hash: None` (taille, date, identité relevées comme en v1) ; sinon `TooLarge`.
  - `ClipboardSnapshot::scan_files_with(&mut self, cancel: &AtomicBool, limits: ScanLimits)` ; `prepare()` utilise `ScanLimits::V1` = `{ hash_up_to: MAX_TRANSFER_BYTES, large_allowed: false }`.
  - L'analyse ne tourne pas dans la tâche centrale mais dans `forward_clipboard` (`node.rs`, lancée une fois au démarrage) : elle reçoit un nouveau paramètre `limits: tokio::sync::watch::Receiver<ScanLimits>` et lit `*limits.borrow()` à chaque copie ; `State.scan_limits: watch::Sender<ScanLimits>` est créé au démarrage avec `{ hash_up_to: config.file_cap_bytes(), large_allowed: false }` et mis à jour dans `use_config` (Task 6 y met le réglage effectif). Mettre à jour les appels de test de `forward_clipboard`.

- [ ] **Step 1: Écrire les tests** (`source.rs`)

```rust
#[test]
fn under_the_cap_files_are_hashed() { /* 2 fichiers, hash_up_to = total -> tous Some(blake3 correct) */ }
#[test]
fn over_the_cap_large_files_are_listed_without_reading() {
    // fichier de 3 Mio, hash_up_to = 1 Mio, large_allowed -> is_large(), taille 3 Mio,
    // et le fichier n'est pas lu : un verrou de plage exclusif (LockFileEx) le couvre pendant
    // le scan, qui réussit quand même (toute lecture échouerait)
}
#[test]
fn over_the_cap_without_large_is_too_large() { /* Err(FilesRefusal::TooLarge) */ }
#[test]
fn large_scan_still_caps_entries() { /* MAX_ENTRIES + 1 fichiers vides, large_allowed -> TooLarge */ }
```

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core source` — Expected: échec (signature).
- [ ] **Step 3: Implémenter** : `Walk::admit` sans plafond d'octets ; après le parcours, choisir le mode ; en mode gros envoi, `open_plain` relève taille, date et identité sans lire (`hash_file` non appelé) ; `open_unchanged` inchangé. Adapter les appelants et les tests existants (`scan(&paths, ScanLimits::V1)` avec `pub const V1: ScanLimits`).
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): scan hashes only under the cap, lists large copies`

---

### Task 4: Envoi d'un gros fichier — délai d'inactivité et contrôle après envoi

**Files:**
- Modify: `crates/hyphen-core/src/transfer/fetch.rs`
- Modify: `crates/hyphen-core/src/node.rs` (`serve_fetch`)
- Modify: `crates/hyphen-core/Cargo.toml` (dev-dependency tokio : ajouter la feature `test-util`, nécessaire à `start_paused`)

**Interfaces:**
- Consumes: Task 2 (`LARGE_IDLE_TIMEOUT`).
- Produces:
  - `pub enum ServeLimit { Total(Duration), Idle(Duration) }`.
  - `serve(send, job, idle: Option<Duration>)` : avec `Some(d)`, chaque étape qui peut attendre échoue en `TimedOut` si elle ne se termine pas en `d` : la vérification préalable et l'ouverture (`spawn_blocking(open_unchanged)`), chaque lecture disque, chaque écriture (`write_all` d'un bloc) et le `shutdown` (un partage réseau bloqué ne garde pas une place de `MAX_SERVES`).
  - `serve_stream(send, job, limit: ServeLimit)` : `Total` = comportement actuel ; `Idle(d)` = pas de durée totale, `serve(.., Some(d))`.
  - Pour **tout** fichier servi (v1 compris), après avoir envoyé ses `size` octets : `metadata()` du handle ouvert doit encore donner la même taille et la même date, sinon `Err` (le flux est réinitialisé, jamais terminé proprement).
  - Le nœud choisit `ServeLimit::Idle(LARGE_IDLE_TIMEOUT)` quand l'offre servie est un gros envoi, sinon `ServeLimit::Total(IMMEDIATE_DEADLINE)`. Dans cette tâche le critère est `files.manifest.is_large()` ; Task 6 le remplace par `Served.large` (même signal que Task 9).

- [ ] **Step 1: Écrire les tests** (`fetch.rs`, `tokio::test(start_paused = true)` pour le temps)

```rust
#[tokio::test(start_paused = true)]
async fn idle_serve_fails_when_the_reader_stops() {
    // ServeJob::File d'un fichier de 4 Mio sur un duplex de 64 Kio que personne ne lit :
    // serve(.., Some(30 s)) -> Err(TimedOut) après 30 s de temps simulé, pas avant.
}
#[tokio::test]
async fn idle_serve_has_no_total_deadline() { /* lecteur lent mais régulier : Ok */ }
#[tokio::test(start_paused = true)]
async fn idle_serve_fails_on_a_stalled_disk_read() { /* hook de test qui bloque la lecture disque : TimedOut */ }
#[tokio::test]
async fn a_file_changed_during_the_serve_is_not_finished() {
    // hook de test : après l'envoi des octets, modifier la date du fichier (set_modified) ;
    // serve -> Err, et le client ne voit pas de fin propre
}
```

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core fetch` — Expected: échec (signatures).
- [ ] **Step 3: Implémenter** (`tokio::time::timeout` autour de chaque écriture ; contrôle par `file.metadata()` du handle déjà ouvert, sur le pool bloquant) ; adapter `serve_fetch` et les tests existants (`serve(.., None)`).
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): idle-bounded serves for large files, re-check after each file`

---

### Task 5: Réception d'un fichier en flux (validation, dernier bloc retenu)

**Files:**
- Create: `crates/hyphen-core/src/transfer/stream.rs`
- Modify: `crates/hyphen-core/src/transfer/mod.rs` (`pub mod stream;`)

**Interfaces:**
- Consumes: Task 2 (`LARGE_IDLE_TIMEOUT`, `HASH_LEN`), `fetch::start` (rendre `pub(crate)`).
- Produces:
  - `pub const STREAM_QUEUE: usize = 8;` (blocs de `CHUNK` en attente au plus, soit 2 Mio par flux).
  - `pub struct FileStreamReader` (bloquant, `Send`) : `pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure>` ; `Ok(0)` seulement après validation ; jamais plus de `size` octets ; après une erreur, toute lecture renvoie la même erreur ; un canal fermé sans validation est une erreur (`Corrupt`), jamais `Ok(0)`. `Drop` abandonne le téléchargement (la tâche s'arrête et réinitialise le flux QUIC).
  - Canal : `tokio::sync::mpsc::channel(STREAM_QUEUE)`, `send().await` dans la tâche, `blocking_recv()` dans le lecteur (jamais un `std::sync::mpsc::SyncSender` : un `send` bloquant figerait un fil du runtime quand l'Explorateur lit lentement). Le délai d'inactivité est **dans la tâche**, autour de chaque lecture QUIC (`tokio::time::timeout(idle, recv.read(..))`) : expiré → la tâche envoie `Err(Timeout)`.
  - `pub fn spawn_file_stream<W, R>(rt: &tokio::runtime::Handle, send: W, recv: R, offer: OfferId, index: usize, size: u64, hash: Option<[u8; HASH_LEN]>) -> FileStreamReader` (W/R : `AsyncWrite`/`AsyncRead` + `Send + Unpin + 'static`) : la tâche envoie `FetchRequest { offer_id, file_index }`, lit le statut (`start`), puis relaie les blocs ; elle **retient le dernier bloc reçu** et ne le transmet qu'après : fin de flux propre, nombre d'octets exactement `size`, empreinte égale si `hash` est `Some`. Sinon `Corrupt` (octet en trop, flux trop court, réinitialisation, empreinte fausse).
  - `pub async fn open_file_stream(conn: &quinn::Connection, ...) -> Result<(SendStream, RecvStream), FetchFailure>` (réutilise `open`).

- [ ] **Step 1: Écrire les tests** (`stream.rs`, avec le `pipe()` et `noise()` des tests de `fetch.rs` déplacés dans un module de test partagé ou dupliqués)

```rust
#[test] fn whole_file_is_read_then_end() { /* 1 Mio + 17 octets, empreinte Some : bytes == source, puis Ok(0) */ }
#[test] fn unhashed_file_checks_the_size_only() {}
#[test] fn empty_file_reads_end_at_once() { /* size 0 : Ok(0) */ }
#[test] fn last_chunk_is_held_until_the_end_is_checked() {
    // source qui envoie `size` octets puis reste ouverte : le lecteur obtient tout sauf le
    // dernier bloc et attend ; après un octet en trop -> Err(Corrupt), le dernier bloc n'est jamais rendu
}
#[test] fn short_stream_is_corrupt() {}
#[test] fn wrong_hash_is_corrupt_before_the_last_chunk() {}
#[test] fn reset_stream_is_corrupt() {}
#[test] fn refused_status_maps_to_the_failure() { /* Gone -> SourceGone, Changed -> Changed, Busy -> Busy */ }
#[test] fn silence_times_out() { /* source muette : Err(Timeout) ; test avec un délai injecté court */ }
#[test] fn dropping_the_reader_stops_the_download() { /* la source voit son flux fermé */ }
```

Pour le délai : `spawn_file_stream_with_idle(.., idle: Duration)` en `pub(crate)` pour les tests ; la version publique passe `LARGE_IDLE_TIMEOUT`.

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core stream` — Expected: échec (module absent).
- [ ] **Step 3: Implémenter** (canal et délai comme ci-dessus ; BLAKE3 incrémental dans la tâche ; un `AbortHandle` dans le lecteur pour `Drop`).
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): validated file streams for virtual-file pastes`

---

### Task 6: Réglage, stratégie et classement des offres dans le moteur

**Files:**
- Modify: `crates/hyphen-core/src/config.rs`
- Modify: `crates/hyphen-core/src/sync.rs`
- Modify: `crates/hyphen-core/src/node.rs` (`NodeOptions`, `SyncConfig::from_config`, effets)

**Interfaces:**
- Consumes: Task 2 (`is_large`), Task 3 (`ScanLimits`).
- Produces:
  - `Config.large_files: bool` (défaut `true` ; absent du fichier = `true`).
  - `NodeOptions.large_files_blocked: bool` (stratégie `DisableLargeFiles`, lue par l'application) ; `State.large_files_blocked`.
  - `SyncConfig.large_files: bool` = `config.large_files && !blocked` ; `SyncConfig::from_config(me, c, large_files_blocked: bool)`.
  - `Served.large: bool` ; `RemoteParts.large: bool` (fichiers à poser en virtuel).
  - `SyncEffect::StopServing { retire: bool }` : `retire = true` quand l'offre servie est remplacée (copie locale, offre reçue) ; `false` pour la pause et `reconfigure`.
  - Classement à la réception (`validate_remote`, après les contrôles `Malformed`) : fichiers hachés et total `<= cap` → `large: false` (v1) ; sinon `large_files` → `large: true` ; sinon `OverUserCap`.
  - Source (`share_local`) : manifeste haché et total `<= cap` → v1 ; total `> cap` et `large_files` → diffusé comme gros envoi, `Served.large = true` (un manifeste haché analysé sous un ancien plafond plus haut est diffusé tel quel, empreintes comprises) ; sinon `FilesTooLarge`.
  - `Current.large: bool` (offre reçue posée en virtuel) ; `reconfigure` émet `WithdrawRemote` pour une offre reçue vivante et `large` si `large_files` devient faux, et arrête de servir un gros envoi dans ce cas (et le reste comme avant) ; `serving_bytes` ne sert plus que pour les offres v1.
  - Le nœud : `State.large_files_blocked`, `SyncConfig::from_config(.., blocked)` aux deux endroits, `scan_limits` (Task 3) mis à jour avec `large_allowed` effectif ; le choix `ServeLimit` (Task 4) passe à `Served.large`.
  - Tous les littéraux de `NodeOptions` (voir Global Constraints) reçoivent `large_files_blocked: false` ; Task 11 branche la vraie stratégie dans l'application et le CLI.

- [ ] **Step 1: Écrire les tests** (`sync.rs`)

```rust
#[test] fn hashed_offer_within_cap_is_classic() {}
#[test] fn hashed_offer_over_receiver_cap_is_virtual() { /* cap B = 1 Mio, offre hachée 2 Mio -> RemoteParts.large */ }
#[test] fn unhashed_offer_under_receiver_cap_is_virtual() {}
#[test] fn large_offer_refused_when_large_files_off() { /* Notify(OverUserCap) */ }
#[test] fn local_large_copy_is_broadcast_and_served_large() { /* Broadcast sans empreintes, Serve{large: true} */ }
#[test] fn local_large_copy_refused_when_off() { /* Notify(FilesTooLarge) */ }
#[test] fn replaced_offer_stops_serving_with_retire() { /* copie locale puis offre reçue : StopServing{retire: true} */ }
#[test] fn pause_stops_serving_without_retire() {}
#[test] fn switching_large_files_off_stops_serving_a_large_offer() {}
#[test] fn switching_large_files_off_withdraws_a_received_large_offer() { /* WithdrawRemote */ }
#[test] fn hashed_copy_over_a_lowered_cap_is_broadcast_large() {}
```

et dans `config.rs` : `large_files_defaults_to_true_and_loads_false`.

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core sync config` — Expected: échec.
- [ ] **Step 3: Implémenter** ; mettre à jour `apply` du nœud pour `StopServing { retire }` (pour l'instant identique à avant : `served = None` ; Task 9 utilise `retire`).
- [ ] **Step 4: Lancer** `cargo test --workspace --features hyphen-core/test-util` — Expected: PASS (le CLI et l'application compilent).
- [ ] **Step 5: Commit** `feat(core): large-files setting and classification of file offers`

---

### Task 7: API presse-papiers — `OnDemand::Virtual` et adaptateur factice

**Files:**
- Modify: `crates/hyphen-core/src/clipboard/mod.rs`
- Modify: `crates/hyphen-core/src/clipboard/fake.rs`

**Interfaces:**
- Consumes: Task 2 (`FileManifest`), Task 5 (`FileStreamReader` : seul le trait est exposé ici).
- Produces:

```rust
/// One file of a virtual-file offer, read on a paste (blocking).
pub trait FileStream: Send {
    /// Next bytes; `Ok(0)` only once the whole file was received and checked.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure>;
}
/// Opens the files of a virtual-file offer (supplied by the node). Blocking, bounded.
pub trait OpenFile: Send + Sync + 'static {
    /// `index` counts files only, in manifest order (`FileManifest::files`).
    fn open(&self, offer: OfferId, index: usize) -> Result<Box<dyn FileStream>, FetchFailure>;
}
pub enum OnDemand { Files(..), Deferred { .. }, Virtual { manifest: FileManifest, open: Arc<dyn OpenFile> } }
```

  - `impl FileStream for FileStreamReader` (dans `stream.rs` ou `mod.rs`).
  - Contrat de `write_remote_on_demand` avec `Virtual` : `content` doit être vide (une offre de fichiers ne porte rien d'autre) ; `clear_unrendered*` traite une offre virtuelle comme non rendue ; `current_origin` la voit.
  - Factice : `on_demand_kind()` renvoie `Some("virtual")` ; `FakeClipboard::hold_virtual(&self) -> Option<FakeVirtual>` joue l'Explorateur qui détient l'objet : `FakeVirtual { offer, manifest, open }` avec `FakeVirtual::read(&self, index: usize) -> Result<Vec<u8>, FetchFailure>` (lit tout le flux), **utilisable après que le contenu du presse-papiers a changé** ; `FakeClipboard::paste_virtual(index)` = `hold_virtual()` puis `read` (sinon `SourceGone`). Ces lectures bloquent : les tests du nœud les lancent par `spawn_blocking`, comme l'aide `paste` existante de `node_e2e.rs`.

- [ ] **Step 1: Écrire les tests** (`fake.rs`) : `virtual_offer_is_read_through_open_file`, `held_virtual_offer_survives_a_new_copy`, `virtual_offer_is_cleared_as_unrendered`, `virtual_offer_with_content_is_refused` (`InvalidData`).
- [ ] **Step 2: Lancer** `cargo test -p hyphen-core fake` — Expected: échec.
- [ ] **Step 3: Implémenter** (dans `windows.rs`, `on_demand_parts` renvoie pour l'instant `Unsupported` sur `Virtual` : Task 10 le remplace).
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): virtual-file on-demand parts in the clipboard API`

---

### Task 8: Nœud, côté récepteur — poser et lire une offre virtuelle

**Files:**
- Modify: `crates/hyphen-core/src/node.rs`
- Test: `crates/hyphen-core/tests/node_e2e.rs`

**Interfaces:**
- Consumes: Task 5 (`spawn_file_stream`, `open_file_stream`), Task 6 (`RemoteParts.large`), Task 7 (`OnDemand::Virtual`, `OpenFile`).
- Produces:
  - `struct NodeOpenFile { tx: mpsc::UnboundedSender<Msg>, stopping: Arc<AtomicBool>, rt: tokio::runtime::Handle, from: DeviceId, manifest: FileManifest }` implémente `OpenFile` :
    1. `stopping` vrai → `SourceGone` **avant** de toucher `rt` (un runtime qui s'arrête fait paniquer les minuteries) ;
    2. demande la connexion de `from` au nœud : `Msg::VirtualConn { offer, from, reply: std::sync::mpsc::Sender<Result<quinn::Connection, FetchFailure>> }`, attendue au plus `REQUEST_TIMEOUT` en regardant `stopping` toutes les `RENDER_POLL`, comme `NodeRender` ;
    3. ouvre le flux par `rt.block_on(tokio::time::timeout(REQUEST_TIMEOUT, open_file_stream(..)))` ;
    4. `spawn_file_stream` sur `rt` avec la taille et l'empreinte du fichier `index` ; index hors bornes → `SourceGone` ;
    5. renvoie un `ReportingStream { inner: FileStreamReader, tx, reported: bool }` qui, au premier `Err` de `read`, envoie une fois `Msg::StreamFailed(FetchFailure)` ; le nœud émet `NodeEvent::TransferFailed`. Un abandon par l'appelant (drop) n'est pas un échec.
  - Le nœud refuse `VirtualConn` (`SourceGone`) si : arrêt en cours, auteur non connecté, non membre actif, désactivé, mode texte seul, `large_files` effectif faux.
  - `place_on_demand` : `parts.large` → `set_remote(None)`, `self.placing(offer, Some(from))`, puis `ClipOp::WriteOnDemand(offer, content, OnDemand::Virtual { .. })` avec le repli `WriteFailed` si `clip_tx` échoue (comme la branche différée), même en mode `immediat`.

- [ ] **Step 1: Écrire les tests** (`node_e2e.rs`, avec `Config { file_cap_mib: 1, .. }`)

```rust
#[tokio::test] async fn large_file_is_pasted_as_a_virtual_file() {
    // A copie un fichier de 3 Mio ; B : on_demand_kind() == Some("virtual") ;
    // cb.paste_virtual(0) == contenu ; aucun dossier sous `recus`
}
#[tokio::test] async fn large_folder_is_read_file_by_file() { /* dossier, sous-dossier, fichier vide */ }
#[tokio::test] async fn large_offer_is_virtual_even_in_immediate_mode() {}
#[tokio::test] async fn large_files_off_on_the_receiver_skips_the_offer() { /* Skipped(OverUserCap) */ }
#[tokio::test] async fn source_change_fails_the_paste() { /* fichier modifié sur A avant paste -> Err(Changed) + TransferFailed */ }
#[tokio::test] async fn small_files_keep_the_v1_path() { /* 100 Kio -> Some("deferred") */ }
```

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core --features test-util --test node_e2e large` — Expected: échec.
- [ ] **Step 3: Implémenter**.
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core --features test-util` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): place and read virtual-file offers on the receiver`

---

### Task 9: Nœud, côté source — collage protégé, pause, révocation

**Files:**
- Modify: `crates/hyphen-core/src/node.rs`
- Test: `crates/hyphen-core/tests/node_e2e.rs`

**Interfaces:**
- Consumes: Task 4 (`ServeLimit`), Task 6 (`StopServing { retire }`, `Served.large`).
- Produces:
  - `const MAX_RETIRED_OFFERS: usize = 8;`
  - `State.retired: Vec<Arc<Served>>` (gros envois remplacés, encore tirés) et `State.pulls: HashMap<(OfferId, DeviceId), Pull>` avec `struct Pull { active: usize, last_end: Option<Instant> }`. Un pull est **vivant** si `active > 0` ou `last_end` date de moins de `PULL_GRACE` (constante modifiable en test : `NodeHandle::set_pull_grace(Duration)`, `test-util`).
  - Chaque envoi accordé d'un gros envoi crée/incrémente le pull de `(offer, peer)` ; `ServeGuard` porte `offer: Option<OfferId>` et `Msg::ServeDone { peer, offer }` met `last_end` et décrémente `active` (`saturating_sub`) **seulement si le pull existe encore** (jamais `entry().or_default()` : un `ServeDone` arrivé après une pause ou une fermeture ne doit pas recréer de protection).
  - `StopServing { retire: true }` d'un gros envoi avec au moins un pull vivant → `retired` (le plus ancien sort au-delà de `MAX_RETIRED_OFFERS`) ; sinon abandon comme avant.
  - `decide_fetch` reçoit aussi l'offre retirée trouvée et le fait que `(offer, peer)` a un pull vivant : une offre retirée n'est servie qu'à un pair au pull vivant, sinon `Gone`. Nettoyage paresseux à chaque demande et à chaque `ServeDone`.
  - Coupure : le nœud la fait **lui-même**, quels que soient les effets renvoyés par le moteur (qui n'émet `StopServing` que s'il sert quelque chose) — dans `set_paused(true)`, et dans `use_config` quand le `large_files` effectif devient faux ou `text_only` vrai : `retired` et `pulls` vidés, et `State.large_cut: tokio::sync::watch::Sender<u64>` incrémenté. Chaque envoi de gros fichier reçoit son `watch::Receiver` **au moment où il est accordé** (stocké dans `ServeGuard`), puis fait un `select!` sur `changed()` et réinitialise son flux. Révocation, connexion fermée : pulls du pair retirés (les envois sont déjà coupés par `abort_serves`).

- [ ] **Step 1: Écrire les tests** (`node_e2e.rs`, trois nœuds, `set_pull_grace` court quand utile, `hold_serves` pour tenir un envoi)

```rust
#[tokio::test] async fn copy_on_the_source_during_a_paste_lets_it_finish() {
    // dossier de 2 fichiers ; B lit le fichier 0 ; A copie du texte ; B lit le fichier 1 : Ok
}
#[tokio::test] async fn copy_on_the_receiver_or_a_third_peer_lets_the_paste_finish() {}
#[tokio::test] async fn another_peer_cannot_use_a_retired_offer() { /* C demande le fichier 1 -> Gone */ }
#[tokio::test] async fn a_retired_offer_expires_after_the_grace() { /* grâce 200 ms ; après 400 ms : Gone */ }
#[tokio::test] async fn pause_cuts_a_running_large_serve() { /* B obtient une erreur, A ne sert plus rien */ }
#[tokio::test] async fn pause_cuts_a_retired_offer_while_text_is_current() {
    // A : gros envoi tiré par B, puis A copie du texte (offre retirée), puis pause : B -> erreur
}
#[tokio::test] async fn small_offers_are_not_protected() { /* v1 : Gone après une copie */ }
```

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core --features test-util --test node_e2e paste` — Expected: échec.
- [ ] **Step 3: Implémenter**.
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core --features test-util` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): protect a paste in progress from a newer copy`

---

### Task 10: Adaptateur Windows — objet OLE de fichiers virtuels

**Files:**
- Create: `crates/hyphen-core/src/clipboard/virtual_files.rs` (`#[cfg(windows)]`)
- Modify: `crates/hyphen-core/src/clipboard/windows.rs` (fil du presse-papiers)
- Modify: `crates/hyphen-core/src/clipboard/mod.rs` (`mod virtual_files;`)
- Modify: `crates/hyphen-core/Cargo.toml` (features `Win32_System_Com`, `Win32_System_Com_StructuredStorage`, `Win32_UI_Shell` ; dépendance `windows-core = "0.62.2"`)
- Test: `crates/hyphen-core/tests/clipboard_windows.rs`

**Interfaces:**
- Consumes: Task 1 (format `ZoneIdentifier`), Task 7 (`OnDemand::Virtual`, `OpenFile`, `FileStream`).
- Produces:
  - `pub(crate) fn data_object(offer: OfferId, manifest: &FileManifest, open: Arc<dyn OpenFile>, formats: &VirtualFormats) -> IDataObject`, appelée **sur le fil du presse-papiers** à partir des parties Rust de la requête (`IDataObject` n'est pas `Send`) : objet `#[implement(IDataObject, IDataObjectAsyncCapability)]`. Ses formats sont des **données immuables calculées une fois** (descripteur, DWORD, origine) : aucun verrou partagé avec la lecture d'un flux, car `GetData` tourne aussi sur notre STA (`on_update`, `current_origin`, clients Win32) et ne doit jamais attendre le réseau. Seuls l'état asynchrone et le journal de fin sont mutables (atomiques). Il sert exactement : `FileGroupDescriptorW` (une entrée par élément du manifeste, chemin joint par `\`, drapeaux `FD_ATTRIBUTES | FD_FILESIZE | FD_WRITESTIME | FD_PROGRESSUI | FD_UNICODE`, date = heure de pose) ; `FileContents` **uniquement** si `tymed & TYMED_ISTREAM` (sinon `DV_E_TYMED` : un flux rendu par le chemin Win32 d'OLE serait lu en entier sur le STA, donc téléchargé sans collage) et `lindex >= 0` (index d'élément, converti en index de fichier ; dossier ou hors bornes → `DV_E_LINDEX`), énuméré avec `lindex = -1` ; `Preferred DropEffect` = `DROPEFFECT_COPY` ; `ZoneIdentifier` = DWORD 3 (Task 1) ; `Hyphen.Origin` ; `CanIncludeInClipboardHistory` = 0 ; `CanUploadToCloudClipboard` = 0. Tout le reste `DV_E_FORMATETC`, jamais `CF_HDROP`. `GetAsyncMode` = vrai ; `SetData`/`EndOperation` acceptés, journalisés sans nom.
  - Flux `#[implement(IStream)]` (état derrière son propre `Mutex`, jamais celui de l'objet) : `open` au **premier `Read`** ; `Read` **remplit le tampon** en appelant `FileStream::read` en boucle jusqu'à `cb` octets, `Ok(0)` ou une erreur (un `cbRead < cb` peut être pris pour la fin du fichier) ; `Err` → `E_FAIL` ; `Seek` : courant, ou vers 0 (si des octets ont été lus et que le fichier n'est pas fini, le flux est rouvert au prochain `Read`) ; `Stat` : taille et nom (`CoTaskMemAlloc`) ; le reste `E_NOTIMPL` / `STG_E_INVALIDFUNCTION` ; `Drop` libère le `FileStream`.
  - Fil du presse-papiers : `OleInitialize` au démarrage (échec = erreur de `start`), `OleUninitialize` à la fin ; une écriture `Virtual` fait `OleSetClipboard(&obj)` (pas d'`OpenClipboard`, **aucun verrou tenu pendant l'appel** : il rappelle la procédure de fenêtre, comme la règle existante du verrou `deferred`), retient l'objet courant, renvoie `GetClipboardSequenceNumber()` ; `clear_unrendered*` et l'arrêt : si `OleIsCurrentClipboard(obj) == S_OK` (appel brut : la crate confond `S_FALSE` et `S_OK`), `OleSetClipboard(None)` — jamais `OleFlushClipboard` ; une écriture Win32 suivante remplace naturellement l'objet (OLE le libère).

- [ ] **Step 1: Écrire les tests** (`tests/clipboard_windows.rs`, fil STA de test avec `OleGetClipboard`, `OpenFile` factice qui sert le motif du spike)

```rust
#[test] fn virtual_offer_serves_descriptor_and_contents() {
    // dossier + 2 fichiers (dont un vide) : descripteur (noms, tailles, drapeau dossier),
    // FileContents(lindex) octet pour octet, Origin lisible par current_origin()
}
#[test] fn virtual_offer_never_offers_hdrop() { /* QueryGetData(CF_HDROP) != S_OK, EnumFormatEtc sans CF_HDROP */ }
#[test] fn stream_opens_on_first_read_and_reopens_after_seek_to_zero() { /* compteur d'open du factice */ }
#[test] fn failed_stream_makes_read_fail() { /* FileStream -> Err(Corrupt) : Read renvoie une erreur */ }
#[test] fn read_fills_the_buffer_from_tiny_pieces() { /* factice qui rend 7 octets par appel : cbRead == cb sauf à la fin */ }
#[test] fn contents_refuse_hglobal_and_negative_lindex() { /* DV_E_TYMED, DV_E_LINDEX */ }
#[test] fn clear_unrendered_empties_a_virtual_offer() {}
#[test] fn a_later_write_replaces_the_virtual_offer() {}
```

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core --test clipboard_windows virtual` — Expected: échec.
- [ ] **Step 3: Implémenter** (s'appuyer sur `spikes/virtual-files/src/main.rs` : descripteur `packed(1)`, `STGMEDIUM`, `SHCreateStdEnumFmtEtc`).
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS.
- [ ] **Step 5: Vérifier dans l'Explorateur** : nœud A et nœud B sur le PC de développement (deux répertoires de données, deux ports : `hyphen-cli`) si le verrou d'instance le permet, sinon reporter à la validation manuelle ; coller un fichier de 200 Mio et un dossier dans l'Explorateur avec les scripts de pilotage du spike ; `Get-Content -Stream Zone.Identifier` sur un fichier collé → `ZoneId=3`.
- [ ] **Step 6: Commit** `feat(core): OLE virtual files on the Windows clipboard`

---

### Task 11: Application — case « gros fichiers », stratégie, messages

**Files:**
- Modify: `crates/hyphen-app/src/update.rs` (lecture des stratégies : extraire `read_policy_dword` en helper partagé si besoin)
- Modify: `crates/hyphen-app/src/app_core.rs` (`NodeOptions.large_files_blocked` ; appel de `settings_view`, dont la signature change)
- Modify: `crates/hyphen-app/src/shell/commands.rs` (`keep_stored_large_files` à côté de `keep_stored_updates`)
- Modify: `crates/hyphen-cli/src/app.rs` (`NodeOptions.large_files_blocked` lu de la même stratégie ; le CLI dépend déjà de quoi lire le registre, sinon passer `false` et le noter)
- Modify: `crates/hyphen-app/src/settings.rs`, `crates/hyphen-app/ui/index.html`, `crates/hyphen-app/ui/app.js`
- Modify: `crates/hyphen-app/src/messages.rs`
- Test: `crates/hyphen-app/src/settings.rs` (tests), `crates/hyphen-app/tests/ui_static.rs`

**Interfaces:**
- Consumes: Task 6 (`Config.large_files`, `NodeOptions.large_files_blocked`).
- Produces:
  - `pub const LARGE_FILES_POLICY_VALUE: &str = "DisableLargeFiles";` sous `POLICY_SUBKEY` ; `pub fn large_files_blocked() -> bool` (HKLM ou HKCU = 1), lue au démarrage du nœud.
  - `SettingsView.large_files: bool` (faux si verrouillé), `SettingsView.large_files_locked: bool` ; `SettingsForm.large_files: bool` ; `SettingsForm::keep_stored_large_files(&mut self, current: &Config)` quand verrouillé.
  - Page : case `id="largeFiles"` « Gros fichiers : au-delà de cette taille, les proposer au collage dans l'Explorateur », placée sous le plafond ; paragraphe `id="large-files-verrou"` « Réglage imposé par la stratégie de l'organisation. » ; libellé du plafond : « Taille maximale des fichiers collés partout et des grandes images (Mio, 1 à 50) ».
  - `messages.rs` : le texte de `FilesTooLarge` mentionne la case quand elle est décochée seulement si le message existant parle du plafond (ajuster la formulation, pas de nouveau message).

- [ ] **Step 1: Écrire les tests** : `settings_view_locks_large_files`, `form_keeps_stored_large_files_when_locked`, `large_files_roundtrip` (settings) ; `ui_has_the_large_files_field` (ui_static : `largeFiles`, `large-files-verrou`) ; `large_files_policy_is_read_from_hkcu` (sur le modèle de `policy_dword_is_read_from_hkcu`).
- [ ] **Step 2: Lancer** `cargo test -p hyphen-app` — Expected: échec.
- [ ] **Step 3: Implémenter**.
- [ ] **Step 4: Lancer** `cargo test -p hyphen-app` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): large-files setting and DisableLargeFiles policy`

---

### Task 12: Documentation, version, validation complète

**Files:**
- Modify: `docs/tests-manuels.md` (nouvelle section « 6.6 Gros fichiers », reprise du §7 du design avec résultats attendus)
- Modify: `docs/publication.md` (§5 : `DisableLargeFiles`), `docs/installation.md`, `README.md` (une phrase sur les gros fichiers)

La version de l'application n'est pas changée ici (elle l'est au moment de publier).

- [ ] **Step 1: Rédiger** les sections (style des documents existants).
- [ ] **Step 2: Lancer la validation complète**

Run: `cargo fmt --all -- --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace --features hyphen-core/test-util`
Expected: tout passe, aucun avertissement.

- [ ] **Step 3: Commit** `docs: large files (v1.1), managed-device policy, manual tests`

---

## Couverture du design

| Design | Tâche |
|---|---|
| §5.1 réglage, stratégie, `immediat` sans effet sur les gros envois | 6, 8, 11 |
| §5.2 classement source et réception, protocole inchangé | 2, 3, 6 |
| §5.3 objet OLE, formats, `ZoneIdentifier`, remplacement, fermeture | 1, 10 |
| §5.4 lecture d'un flux : ouverture paresseuse, canal borné, 30 s, dernier bloc, `Seek`, annulation, notifications | 5, 8, 10 |
| §5.5 service : contrôles avant/après, inactivité, collage protégé, pause | 4, 9 |
| §5.6 notifications et journaux | 8, 11 |
| §7 validation | 10 (Explorateur), 12 |
