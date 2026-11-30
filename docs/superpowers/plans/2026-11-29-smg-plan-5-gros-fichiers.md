# Hyphen v1.1 — gros fichiers par fichiers virtuels : plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** au-delà du plafond de fichiers, diffuser l'offre sans empreintes et la poser chez le récepteur en fichiers virtuels OLE (`FileGroupDescriptorW` + `FileContents`), que l'Explorateur télécharge fichier par fichier ; v1 inchangée jusqu'au plafond.

**Architecture:** le manifeste accepte des fichiers sans empreinte (« gros envoi », sans limite de taille) ; le moteur sans E/S classe chaque offre (v1 ou virtuelle) ; côté récepteur, un nouveau `OnDemand::Virtual` porte le manifeste et un `OpenFile` fourni par le nœud, qui ouvre un flux QUIC `file_index` par fichier et le relaie à l'`IStream` OLE par un canal borné, dernier bloc retenu jusqu'à validation ; côté source, un envoi de gros fichier a un délai d'inactivité au lieu d'une durée totale, et une offre remplacée reste servie au pair qui la tire (30 s de grâce).

**Tech Stack:** Rust 2024, tokio, quinn, prost, `windows` 0.62.2 + `windows-core` 0.62.2 (`#[implement]`), Tauri 2 (application), HTML/JS statique (réglages).

**Spec:** `docs/superpowers/specs/2026-11-29-hyphen-v1.1-gros-fichiers-design.md` (décisions), `docs/superpowers/specs/2026-11-29-spike-virtual-files.md` (comportement mesuré de l'Explorateur), spike `spikes/virtual-files/src/main.rs` (code OLE de référence).

> **Revalidation du 30/11/2026.** La branche a été rebasée sur `feat/v0.1.2` (86 commits : rotation d'identité,
> confiance locale, budgets d'entrée, places d'envoi, internationalisation). Les tâches ci-dessous ont été
> corrigées en conséquence ; elles priment sur la version initiale. Lire le `//!` des modules touchés avant de
> les modifier, et le mettre à jour quand le comportement change (`CLAUDE.md`). Les numéros de ligne cités
> sont indicatifs.

## Global Constraints

- Jusqu'au plafond (`file_cap_mib`, 1..=50 Mio), le comportement v1 ne change pas (empreintes, `CF_HDROP`, `recus`, `IMMEDIATE_DEADLINE`, `DOWNLOAD_DEADLINE`, mode `immediat`).
- Aucun champ de protocole nouveau : `FileEntry.blake3` vide = pas d'empreinte ; le téléchargement d'un fichier utilise `FetchRequest.file_index`.
- Une offre de fichiers virtuels n'annonce **jamais** `CF_HDROP`.
- Limite des gros envois : `MAX_ENTRIES` (10 000) seulement ; tailles additionnées avec `checked_add` (débordement = refus).
- Délai d'inactivité des gros envois : 30 s des deux côtés (`LARGE_IDLE_TIMEOUT`) ; grâce d'une offre remplacée : 30 s (`PULL_GRACE`).
- Journaux : jamais de nom de fichier, de chemin ni de contenu (métadonnées seulement), comme tout le dépôt.
- Textes de l'application : messages Fluent dans **les deux** catalogues `crates/hyphen-app/locales/en/hyphen.ftl` (référence) et `locales/fr/hyphen.ftl`, un message par ligne ; en Rust `tr!("clé")` ; dans la page, identifiants `ui-…` (variables simples, aucun sélecteur) via `data-i18n` ou `t("ui-…")`, jamais de texte écrit dans `ui/`. Le CLI `hyphen` est en anglais, en dur (`display.rs`). La documentation est en anglais et cite les libellés anglais.
- Code, commentaires, commits et documentation en anglais.
- Le chemin v1 ne régresse pas : ses quotas (`MAX_SERVES` = 4, `MAX_SERVES_PER_PEER` = 2) ne comptent jamais un gros envoi.
- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` et `cargo test --workspace --no-fail-fast` passent à chaque commit (Windows). Exception connue, antérieure à la v1.1 : `node_e2e::an_offer_being_written_stops_when_its_peer_is_paused` est instable sur la base ; ne pas le modifier.
- Commits : style conventionnel du dépôt, terminés par `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Ajouter un champ à `NodeOptions` oblige à mettre à jour **tous** ses littéraux : `hyphen-app/src/app_core.rs`, `hyphen-cli/src/app.rs`, `hyphen-core/src/node.rs` (aide `lone_node` des tests du module, et la déstructuration de `Node::start`), `hyphen-core/tests/idle_cpu.rs`, `hyphen-core/tests/node_e2e.rs` (quatre).
- Aucun `panic` ne doit traverser une méthode COM (`extern "system"`) : corps enveloppés dans `std::panic::catch_unwind`, erreur `E_UNEXPECTED`.

## Review Focus

1. **Fichier source modifié ou tronqué pendant l'envoi** : A interrompt le flux, B fait échouer la lecture du dernier bloc, l'Explorateur supprime le fichier partiel (tests Task 4 et Task 5).
2. **Réseau coupé ou A en veille en plein collage** : pas de blocage infini ; échec après 30 s sans octet, des deux côtés (tests Task 4 et Task 5).
0. **Récepteur en pause, source désactivée ou révoquée alors que l'Explorateur tient l'objet** : plus aucun octet n'est tiré et les flux en cours sont coupés (tests Task 8).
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
- [x] **Step 4: Décision de l'utilisateur** : option A, marquage partiel accepté et documenté (design §5.3 ; Task 12 le reporte dans `installation.md` et `releasing.md` §5).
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
- [ ] **Step 3: Implémenter** dans `manifest.rs` (types et règles ci-dessus, `Debug` inchangé : jamais l'empreinte) ; mettre à jour les appelants qui déstructurent `EntryKind::File` (`source.rs`, `receive.rs`, `fetch.rs`, `sync.rs`, `tests/robustness.rs` : le chemin v1 exige `Some`, voir Task 6 pour le classement ; dans `receive.rs` / `fetch.rs`, un `None` sur le chemin v1 est `FetchFailure::Corrupt`). `fuzz/fuzz_targets/manifest.rs` (hors espace de travail, non compilé par la CI) affirme `total_bytes() <= MAX_TRANSFER_BYTES` : ne l'affirmer que si `!m.is_large()`.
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
  - L'analyse ne tourne pas dans la tâche centrale mais dans `forward_clipboard` (`node.rs`, signature actuelle `(rx, tx, gate, delivering, notice_delay)`, lancée une fois, **avant** la construction de `State` : créer le canal `watch` avant ce lancement). Elle reçoit un paramètre `limits: tokio::sync::watch::Receiver<ScanLimits>` et lit `*limits.borrow()` juste avant le `spawn_blocking` qui analyse (une copie retenue par `MAX_PREPARATIONS` prend les réglages en vigueur quand son travail commence) ; la branche qui appelle `prepare()` garde `ScanLimits::V1`. `State.scan_limits: watch::Sender<ScanLimits>` démarre avec `{ hash_up_to: config.file_cap_bytes(), large_allowed: false }` et est mis à jour dans `use_config`, **avant** `refresh_blocked(true)` (Task 6 y met le réglage effectif). Mettre à jour les 13 appels de test de `forward_clipboard`.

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

### Task 4: Envoi d'un gros fichier — délai d'inactivité, contrôle après envoi, quota séparé

**Files:**
- Modify: `crates/hyphen-core/src/transfer/fetch.rs`
- Modify: `crates/hyphen-core/src/transfer/mod.rs` (quotas)
- Modify: `crates/hyphen-core/src/node.rs` (`Msg::FetchRequest`, `on_fetch_request`, `decide_fetch`, `serve_fetch`, `accept_fetches`)
- Modify: `crates/hyphen-core/Cargo.toml` (dev-dependency tokio : feature `test-util` si les tests à temps simulé sont retenus)

**Interfaces:**
- Consumes: Task 2 (`LARGE_IDLE_TIMEOUT`, `is_large`).
- Existant (v0.1.2, à conserver) : `serve(send, job, slot: &ServeSlot)` et `serve_stream(send, job, deadline: Duration, slot: ServeSlot)` ; tout travail disque bloquant passe par l'aide `blocking(slot, ..)` et garde une copie de la place (`ServeSlot`) jusqu'à son retour ; chaque fichier est fermé par `SourceFile::close` et attendu. **Un envoi annulé garde sa place tant que son travail disque n'est pas fini** (lire le `//!` de `fetch.rs`).
- Produces:
  - `pub enum ServeLimit { Total(Duration), Idle(Duration) }`.
  - `serve(send, job, slot, idle: Option<Duration>)` : avec `Some(d)`, chaque étape qui peut attendre échoue en `TimedOut` si elle ne se termine pas en `d` : vérification préalable, ouverture, chaque lecture disque, fermeture, chaque `write_all` d'un bloc et le `shutdown`. L'expiration met fin à l'envoi (flux réinitialisé) mais **ne libère pas la place** d'un travail disque bloqué : le délai entoure l'appel à `blocking`, il ne le contourne pas.
  - `serve_stream(send, job, limit: ServeLimit, slot: ServeSlot)` : `Total(d)` = comportement actuel ; `Idle(d)` = pas de durée totale, `serve(.., Some(d))`.
  - Pour **tout** fichier servi (v1 compris), après avoir envoyé ses `size` octets et avant de le fermer : les métadonnées du handle ouvert (lues par `blocking(slot, ..)`) donnent encore la même taille et la même date, sinon `Err` (le flux est réinitialisé, jamais terminé proprement).
  - Le choix se fait dans la tâche centrale (`serve_fetch` est une fonction libre) : la réponse de `Msg::FetchRequest` devient `Result<Grant, FetchStatus>` avec `struct Grant { job: ServeJob, limit: ServeLimit, guard: ServeGuard }`. `serve_fetch` déstructure l'accord avant `ServeSlot::new(guard)`.
  - `limit` = `Idle(LARGE_IDLE_TIMEOUT)` pour un `ServeJob::File` d'un gros envoi ; `Total(IMMEDIATE_DEADLINE)` pour tout le reste (images, `AllFiles`, offres v1). Dans cette tâche le critère « gros envoi » est `files.manifest.is_large()` ; Task 6 le remplace par `Served.large`.
  - `decide_fetch` répond `BadRequest` à `AllFiles` sur un manifeste sans empreintes (aucun client honnête ne le demande, et ce serait un envoi sans borne). `AllFiles` sur un manifeste haché reste servi, même si l'offre est classée grosse (un pair au plafond plus haut la prend par le chemin v1).
  - **Quota séparé** (`transfer/mod.rs`) : `pub const MAX_LARGE_SERVES: usize = 4;` et `pub const MAX_LARGE_SERVES_PER_PEER: usize = 2;`. Les envois `Idle` ne comptent que contre ces deux bornes ; `MAX_SERVES` et `MAX_SERVES_PER_PEER` ne comptent que les envois `Total`. Les compteurs gardent la règle actuelle (une place est prise jusqu'au dernier travail disque). `MAX_FETCH_STREAMS_PER_CONN` devient `MAX_SERVES_PER_PEER + MAX_LARGE_SERVES_PER_PEER + 2`.

- [ ] **Step 1: Écrire les tests**
  - `fetch.rs` : `idle_serve_fails_when_the_reader_stops` (duplex que personne ne lit : `Err(TimedOut)` après le délai, pas avant) ; `idle_serve_has_no_total_deadline` (lecteur lent mais régulier, durée totale supérieure au délai : `Ok`) ; `an_idle_serve_stuck_on_its_disk_ends_but_keeps_its_slot` (avec `IoStall` + `ServeSlot::with_stall`, hooks existants : l'envoi échoue en `TimedOut`, la place n'est libérée qu'à la levée du blocage) ; `a_file_changed_during_the_serve_is_not_finished` (taille ou date changée après l'envoi des octets : `Err`, pas de fin propre côté client). Les délais des tests sont courts et injectés ; n'utiliser `start_paused` que si un essai montre qu'il est fiable avec les travaux `spawn_blocking`.
  - `node.rs` (tests de `decide_fetch`) : `large_serves_have_their_own_quota` (4 gros envois en cours : un `Total` est encore accordé ; 2 `Total` du même pair : un gros est encore accordé ; le troisième gros du même pair → `Busy`) ; `all_files_of_an_unhashed_manifest_is_refused`.
- [ ] **Step 2: Lancer** `cargo test -p hyphen-core fetch` — Expected: échec (signatures).
- [ ] **Step 3: Implémenter** ; adapter les appelants et les tests existants.
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): idle-bounded serves with their own quota, re-check after each file`

---

### Task 5: Réception d'un fichier en flux (validation, dernier bloc retenu)

**Files:**
- Create: `crates/hyphen-core/src/transfer/stream.rs`
- Modify: `crates/hyphen-core/src/transfer/mod.rs` (`pub mod stream;`)
- Modify: `crates/hyphen-core/src/transfer/fetch.rs` (rendre `pub(crate)` ce qui est repris : `start`, `open`, `Tracked`)

**Interfaces:**
- Consumes: Task 2 (`LARGE_IDLE_TIMEOUT`, `HASH_LEN`).
- Produces:
  - `pub const STREAM_QUEUE: usize = 8;` (blocs de `CHUNK` en attente au plus, soit 2 Mio par flux).
  - `pub struct FileStreamReader` (bloquant, `Send`) : `pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure>` ; `Ok(0)` seulement après validation ; jamais plus de `size` octets ; après une erreur, toute lecture renvoie la même erreur ; jamais `Ok(0)` sans validation. `Drop` abandonne le téléchargement (la tâche s'arrête et le flux QUIC est abandonné).
  - `#[derive(Clone)] pub struct StreamAbort` : `pub fn abort(&self, failure: FetchFailure)` (la première cause l'emporte ; la lecture suivante, y compris une lecture déjà bloquée, la renvoie ; les blocs encore en attente ne sont plus rendus ; la tâche lâche le flux QUIC) ; `pub fn is_finished(&self) -> bool` (plus aucun travail réseau : fichier validé, échec, abandon ou lecteur lâché ; passe à vrai **avant** que le dernier bloc soit rendu disponible au lecteur).
  - `pub fn file_stream<C, W, R>(connect: C, offer: OfferId, index: usize, size: u64, hash: Option<[u8; HASH_LEN]>) -> (FileStreamReader, StreamAbort, impl Future<Output = ()> + Send + 'static)` avec `C: Future<Output = Result<(W, R), FetchFailure>> + Send + 'static` et `W`/`R` : `AsyncWrite`/`AsyncRead` + `Send + Unpin + 'static`. L'appelant lance la tâche rendue où il veut (le nœud : dans ses tâches). La tâche attend `connect` au plus `REQUEST_TIMEOUT`, envoie `FetchRequest { offer_id, file_index }`, lit le statut, puis relaie les blocs ; elle **retient le dernier bloc** et ne le transmet qu'après : fin de flux propre, exactement `size` octets, empreinte égale si `hash` est `Some`.
  - `pub(crate) fn file_stream_with_idle(.., idle: Duration)` pour les tests ; la version publique passe `LARGE_IDLE_TIMEOUT`. Le délai d'inactivité est **dans la tâche**, autour de l'attente du statut et de chaque lecture QUIC : expiré → `Timeout`.
  - Causes : statut `Gone`/`Changed`/`Busy` → comme `start` aujourd'hui ; **erreur du transport** (flux réinitialisé, connexion perdue) ou tâche arrêtée sans validation → `SourceGone` ; **fin propre** avec trop peu d'octets, octet en trop ou empreinte fausse → `Corrupt`. (Le chemin v1 dit `Corrupt` pour un flux réinitialisé et le garde ; ici un envoi coupé par une pause ou une révocation ne doit pas annoncer des données invalides.)
  - Canal : `tokio::sync::mpsc::channel(STREAM_QUEUE)`, `send().await` dans la tâche, `blocking_recv()` dans le lecteur (jamais un envoi bloquant sur un fil du runtime).
  - `pub async fn open_file_stream(conn: &quinn::Connection) -> Result<(quinn::SendStream, quinn::RecvStream), FetchFailure>` (réutilise `open`, priorité des téléchargements comprise).

- [ ] **Step 1: Écrire les tests** (`stream.rs`) : `whole_file_is_read_then_end` (1 Mio + 17 octets avec empreinte : octets identiques puis `Ok(0)`) ; `unhashed_file_checks_the_size_only` ; `empty_file_reads_end_at_once` ; `last_chunk_is_held_until_the_end_is_checked` (la source envoie `size` octets puis reste ouverte : le dernier bloc n'est pas rendu ; après un octet en trop → `Corrupt`, jamais le dernier bloc) ; `short_stream_is_corrupt` ; `wrong_hash_is_corrupt_before_the_last_chunk` ; `a_reset_stream_is_source_gone` ; `refused_status_maps_to_the_failure` (`Gone` → `SourceGone`, `Changed` → `Changed`, `Busy` → `Busy`) ; `silence_times_out` (délai injecté court) ; `a_connect_failure_is_the_first_read_error` ; `abort_wakes_a_blocked_read_with_its_cause` ; `abort_drops_the_queued_blocks` ; `finished_before_the_last_block_is_readable` ; `dropping_the_reader_stops_the_download` (la source voit son flux fermé, `is_finished()` devient vrai).
- [ ] **Step 2: Lancer** `cargo test -p hyphen-core stream` — Expected: échec (module absent).
- [ ] **Step 3: Implémenter** (BLAKE3 incrémental dans la tâche ; en-tête `//!` décrivant le protocole et les causes).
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
  - Le nœud : `State.large_files_blocked` et `fn large_files(&self) -> bool` (`config.large_files && !large_files_blocked`) ; `SyncConfig::from_config(.., blocked)` au démarrage et dans `sync_config()` (qui garde `c.disabled_peers = self.blocked.clone()`) ; `scan_limits` (Task 3) mis à jour avec `large_allowed` effectif, valeur initiale comprise ; `use_config` le fait **avant** `refresh_blocked(true)` ; le choix `ServeLimit` (Task 4) passe à `Served.large`.
  - Autres littéraux et appelants à adapter : `Served` dans les tests de `node.rs`, le littéral `SyncConfig` de l'aide `config_with` de `sync.rs`, les appels de `from_config` dans les tests de `sync.rs` et dans `tests/robustness.rs`.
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
- Consumes: Task 5 (`file_stream`, `StreamAbort`, `open_file_stream`), Task 6 (`RemoteParts.large`, `large_files()`), Task 7 (`OnDemand::Virtual`, `OpenFile`, `FileStream`).
- **Règle du nœud à respecter** (lire son `//!`) : un seul prédicat, `shares_with(peer)` (membre actif, non bloqué — désactivé, révocation en attente, non approuvé en mode strict, non-membre — et partage non arrêté : pause de l'utilisateur, `StorageFailed`, groupe saturé ou trop grand, rotation en attente), décide de chaque chemin, et `cut_off_unshareable` l'applique à ce qui est en cours. L'ouverture et les flux virtuels n'y échappent pas. La tâche centrale reste seule à voir les connexions : **aucune `quinn::Connection` n'est rendue à un fil de l'Explorateur.**
- Produces:
  - `struct NodeOpenFile { tx, stopping: Arc<AtomicBool>, from: DeviceId, group_gen: u64, manifest: FileManifest }` implémente `OpenFile` : `stopping` vrai → `SourceGone` ; index hors bornes → `SourceGone` ; envoie `Msg::OpenVirtual { offer, from, group_gen, index, size, hash, reply: std::sync::mpsc::Sender<Result<FileStreamReader, FetchFailure>> }` et attend au plus `REQUEST_TIMEOUT` en regardant `stopping` tous les `RENDER_POLL`, comme `NodeRender`. Aucun appel au runtime depuis ce fil. Le lecteur rendu est enveloppé dans un `ReportingStream { inner, tx, reported: bool }` qui, au premier `Err` de `read`, envoie une fois `Msg::StreamFailed(FetchFailure)` ; le nœud émet `NodeEvent::TransferFailed`. Lâcher le flux n'est pas un échec.
  - La tâche centrale répond `SourceGone` à `OpenVirtual` sauf si : pas d'arrêt en cours, `group_gen == self.group_gen`, `self.shares_with(from)`, `self.large_files()`, `!self.config.text_only`, une connexion de `from` est en service. Au plus `MAX_LARGE_SERVES_PER_PEER` flux virtuels non finis (`!is_finished()`) par source, sinon `Busy` (le dire ici évite que la source réinitialise le flux). Elle crée alors le flux par `file_stream(open_file_stream sur cette connexion, ..)`, lance sa tâche **dans les tâches du nœud**, inscrit `(from, StreamAbort)` dans `State.virtual_streams` (les entrées finies sont retirées au passage) et répond le lecteur.
  - L'ouverture ne dépend **pas** de l'offre actuellement posée : un objet remplacé que l'Explorateur détient continue d'ouvrir ses fichiers (design §5.3).
  - Coupures, toutes avec `abort(SourceGone)` : `cut_off_unshareable` pour chaque flux dont la source n'est plus `shares_with` ; `use_config` pour tous quand `large_files()` devient faux ou `text_only` vrai ; l'arrêt du nœud pour tous.
  - `State.virtual_placed: Option<(OfferId, DeviceId)>` : posé par la branche virtuelle, effacé par tout autre placement, une diffusion locale, un retrait de cette offre ou un changement de groupe. Son auteur est ajouté à `connected_sources()` : avec `set_remote(None)`, un auteur révoqué et déconnecté resterait sinon invisible et son offre ne serait jamais retirée du presse-papiers.
  - `place_on_demand` : la branche `parts.large` vient **après** l'assertion d'époque et le refus `shares_with(from)` (`WriteFailed`). Elle prend les dossiers du lot comme les autres branches (`std::mem::replace(&mut self.next_folders, folder_names())`), fait `set_remote(None)`, renseigne `virtual_placed`, puis appelle `placing(offer, Some(from), folders, |write| ClipOp::WriteOnDemand(offer, write, content, OnDemand::Virtual { .. }))` et, s'il rend `false`, `feed(SyncInput::WriteFailed { offer, outcome_unknown: false })`. Identique en mode `immediat` : aucune préparation de téléchargement.
  - Limite connue à consigner dans le `//!` et le design §5.4 : le remplacement d'une connexion en double (reprise après coupure) ferme l'ancienne et peut interrompre un long collage ; l'Explorateur supprime alors le fichier partiel.

- [ ] **Step 1: Écrire les tests** (`node_e2e.rs`). Réutiliser les aides existantes (`paired`, `three_connected`, `tree`, `noise_bytes`, `assert_same`, `offer_folders`, `eventually`, `expect_event`, `secs`, `strict`, `hold_serves`, `serving`, `serves_started`, `block_peer`) ; ajouter `paired_with(a_config, b_config)` (`paired` ne règle que B) et `virtual_write` sur le modèle de `deferred_write`. Les lectures bloquantes passent par `spawn_blocking`.

```rust
large_file_is_pasted_as_a_virtual_file      // 3 Mio, plafond 1 Mio des deux côtés : on_demand_kind() == Some("virtual"), octets identiques, rien sous recus
large_folder_is_read_file_by_file           // tree() : dossier, sous-dossier, tous les fichiers
large_offer_is_virtual_even_in_immediate_mode
large_files_off_on_the_receiver_skips_the_offer   // Skipped(OverUserCap)
source_change_fails_the_paste               // fichier modifié sur A avant la lecture : Err(Changed) + TransferFailed
small_files_keep_the_v1_path                // sous le plafond : Some("deferred")
receiver_pause_fails_a_virtual_paste        // B en pause pendant la lecture : Err(SourceGone), TransferFailed(SourceGone), A : serving(b) revient à 0
a_receiver_pause_refuses_a_held_object      // objet tenu, B en pause : open -> SourceGone, serves_started de A inchangé
a_source_switched_off_cannot_be_read        // b.set_peer_sharing(a, false) : SourceGone, serves_started inchangé
a_revoked_disconnected_source_is_withdrawn  // auteur révoqué et déconnecté : l'offre virtuelle est retirée du presse-papiers de B
large_files_switched_off_cuts_a_running_virtual_read
a_held_virtual_object_reads_after_a_new_copy
```

- [ ] **Step 2: Lancer** `cargo test -p hyphen-core --test node_e2e virtual` — Expected: échec.
- [ ] **Step 3: Implémenter**.
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): place and read virtual-file offers on the receiver`

---

### Task 9: Nœud, côté source — collage protégé, pause, révocation

**Files:**
- Modify: `crates/hyphen-core/src/node.rs`
- Test: `crates/hyphen-core/tests/node_e2e.rs`

**Interfaces:**
- Consumes: Task 4 (`Grant`, `ServeLimit`, quotas), Task 6 (`StopServing { retire }`, `Served.large`, `large_files()`).
- Existant à ne pas refaire : la pause, la rotation, `StorageFailed`, le groupe saturé ou trop grand, un pair désactivé, non approuvé, en attente de révocation ou révoqué **coupent déjà les envois en cours** (`cut_off_unshareable` → `abort_serves`). `Msg::ServeDone` n'est envoyé qu'au retour du dernier travail disque, fermeture du fichier comprise.
- Produces:
  - `const MAX_RETIRED_OFFERS: usize = 8;` ; `State.retired: Vec<Arc<Served>>` (gros envois remplacés, encore tirés) ; `State.pulls: HashMap<(OfferId, DeviceId), Pull>` avec `struct Pull { active: usize, last_end: Option<Instant>, epoch: u64 }` ; `State.next_pull_epoch: u64` ; `State.pull_grace` (`PULL_GRACE`), réglable en test par `NodeHandle::set_pull_grace(&self, Duration)` (async, `Cmd` `test-util`, sur le modèle de `set_standby_timeout`). Un pull est **vivant** si `active > 0` ou `last_end` date de moins de la grâce.
  - Un accord `ServeJob::File` sur un gros envoi (courant ou retiré) crée le pull s'il manque, avec une époque neuve, et incrémente `active`. `ServeGuard` porte `pull: Option<(OfferId, u64)>` ; `Msg::ServeDone { peer, pull }` ne met à jour `active`/`last_end` que si le pull existe **avec cette époque** : un `ServeDone` tardif (travail disque bloqué) ne doit ni recréer une protection ni raccourcir un pull plus récent. Jamais `entry().or_default()`.
  - `StopServing { retire: true }` d'un gros envoi avec au moins un pull vivant → `retired` (le plus ancien sort au-delà de `MAX_RETIRED_OFFERS`) ; sinon abandon comme avant.
  - `decide_fetch` : le contrôle « membre » (`is_live` et `shares_with`) reste **en premier** et aucune offre retirée ne le contourne ; puis l'offre courante ; puis une offre retirée seulement si ce pair y a un pull vivant, sinon `Gone` ; les quotas en dernier. Nettoyage paresseux à chaque demande et à chaque `ServeDone`.
  - Effacement des protections : dans `cut_off_unshareable` (appelé après toute pause et tout changement de membres, de confiance, de réglages ou d'enregistrement), tous les pulls d'un pair qui n'est plus `shares_with`, et tout `retired` + `pulls` quand le partage est arrêté (`sharing_stopped()`). Sans cela, un partage qui reprend avant la fin de la grâce rendrait de nouveau servable une offre remplacée. Dans `use_config`, avant `refresh_blocked(true)`, quand `large_files()` devient faux ou `text_only` vrai : `retired` et `pulls` vidés, gros envois en cours coupés. À la fermeture d'une connexion, les pulls du pair ne tombent que s'il ne lui en reste **aucune** (`!self.peers.contains_key(&peer)` après la promotion éventuelle d'une autre). L'arrêt du nœud vide `retired`.
  - Coupure sur réglage : `State.large_cut: tokio::sync::watch::Sender<u64>`, **seulement** pour ce cas (le pair reste partageable). `Grant` porte `cut: Option<watch::Receiver<u64>>`, pris au moment de l'accord d'un gros envoi ; `serve_fetch` le sort de l'accord avant `ServeSlot::new(guard)` et fait un `select!` entre `cut.changed()` et `serve_stream` (lâcher ce dernier réinitialise le flux).

- [ ] **Step 1: Écrire les tests** (`node_e2e.rs` ; les grâces des tests sont mises à l'échelle par `secs()` / `HYPHEN_TEST_TIME_SCALE`)

```rust
copy_on_the_source_during_a_paste_lets_it_finish   // 2 fichiers ; B lit le 0 ; A copie du texte ; B lit le 1 : Ok
copy_on_the_receiver_or_a_third_peer_lets_the_paste_finish
another_peer_cannot_use_a_retired_offer            // C demande le fichier 1 : Gone
a_retired_offer_expires_after_the_grace
pause_cuts_a_running_large_serve                   // garde de non-régression : passe déjà sans le code de cette tâche
pause_then_resume_does_not_revive_a_retired_offer  // reprise avant la fin de la grâce : Gone
switching_a_puller_off_drops_its_protection        // A désactive puis réactive B : fichier suivant -> Gone
large_files_off_on_the_source_cuts_a_running_large_serve
a_late_serve_done_does_not_shorten_a_new_pull      // stall_serve_closes sur A, nouveau pull, levée du blocage : la protection du nouveau pull tient
small_offers_are_not_protected                     // v1 : Gone après une copie
```

- [ ] **Step 2: Lancer** les tests ci-dessus — Expected: échec, sauf la garde de non-régression.
- [ ] **Step 3: Implémenter** ; compléter le `//!` de `node.rs`.
- [ ] **Step 4: Lancer** `cargo test -p hyphen-core` — Expected: PASS.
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
  - Flux `#[implement(IStream)]` (état derrière son propre `Mutex`, jamais celui de l'objet) : `open` au **premier `Read`** ; `Read` **remplit le tampon** en appelant `FileStream::read` en boucle jusqu'à `cb` octets, `Ok(0)` ou une erreur (un `cbRead < cb` peut être pris pour la fin du fichier) ; `Err` → `E_FAIL` ; `Seek` : courant, ou vers 0 (si des octets ont été lus et que le fichier n'est pas fini, l'ancien `FileStream` est lâché tout de suite et un nouveau est ouvert au prochain `Read`) ; `Stat` : taille et nom (`CoTaskMemAlloc`) ; le reste `E_NOTIMPL` / `STG_E_INVALIDFUNCTION` ; `Drop` libère le `FileStream`.
  - Fil du presse-papiers : `OleInitialize` au démarrage (échec = erreur de `start`), `OleUninitialize` à la fin ; une écriture `Virtual` fait `OleSetClipboard(&obj)` (pas d'`OpenClipboard`, **aucun verrou tenu pendant l'appel** : il rappelle la procédure de fenêtre, comme la règle existante du verrou `deferred`), retient l'objet courant, renvoie `GetClipboardSequenceNumber()` ; `clear_unrendered*` et l'arrêt : si `OleIsCurrentClipboard(obj) == S_OK` (appel brut : la crate confond `S_FALSE` et `S_OK`), `OleSetClipboard(None)` — jamais `OleFlushClipboard` (le nettoyage final de l'arrêt est borné par `FINAL_CLEAR_TIMEOUT`, 1 s) ; une écriture Win32 suivante remplace naturellement l'objet (OLE le libère).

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

### Task 11: Application et CLI — case « gros fichiers », stratégie, messages

**Files:**
- Modify: `crates/hyphen-app/src/update.rs` (stratégie ; `read_policy_dword`, `Hive` et `POLICY_SUBKEY` sont déjà publics)
- Modify: `crates/hyphen-app/src/app_core.rs` (`AppOptions`, `NodeOptions.large_files_blocked`, appel de `settings_view`)
- Modify: `crates/hyphen-app/src/shell/mod.rs` (remplit `AppOptions`), `crates/hyphen-app/src/shell/commands.rs` (à côté de `keep_stored_updates`), `crates/hyphen-app/src/shell/notify.rs` (littéral `AppOptions` d'un test)
- Modify: `crates/hyphen-app/src/settings.rs`, `crates/hyphen-app/ui/index.html`, `crates/hyphen-app/ui/app.js`
- Modify: `crates/hyphen-app/locales/en/hyphen.ftl`, `crates/hyphen-app/locales/fr/hyphen.ftl`
- Modify: `crates/hyphen-cli/Cargo.toml` (`windows-registry`, même version que l'application), `crates/hyphen-cli/src/app.rs` (lit `DisableLargeFiles` : **jamais `false` en dur**, le CLI n'est pas une dérogation à la stratégie), `crates/hyphen-cli/src/display.rs`
- Test: `settings.rs`, `update.rs`, `messages.rs` (textes français exacts), `tests/app_core.rs`, `tests/language.rs` (littéral `AppOptions`), `tests/ui_static.rs`, `display.rs`

**Interfaces:**
- Consumes: Task 6 (`Config.large_files`, `NodeOptions.large_files_blocked`).
- Produces:
  - `update.rs` : `pub const LARGE_FILES_POLICY_VALUE: &str = "DisableLargeFiles";` ; `pub fn large_files_policy(hklm: Option<u32>, hkcu: Option<u32>) -> bool` (l'un des deux vaut 1) ; `pub fn large_files_blocked() -> bool` (les deux ruches sous `POLICY_SUBKEY`).
  - La stratégie est lue **une fois, au démarrage** : `AppOptions.large_files_blocked`, rempli par `shell/mod.rs` (les tests passent la valeur sans dépendre du registre du poste), gardé par `AppCore`, passé à `NodeOptions.large_files_blocked` et à `settings_view`, exposé par `pub fn large_files_blocked(&self) -> bool`. La fenêtre et le nœud ne peuvent donc pas se contredire.
  - `pub fn settings_view(c: &Config, in_group: bool, updates_locked: bool, large_files_locked: bool) -> SettingsView` ; `SettingsView.large_files` (= `c.large_files && !large_files_locked`) et `large_files_locked` ; `SettingsForm.large_files`, repris par `apply_form` ; `SettingsForm::keep_stored_large_files(&mut self, current: &Config)`, appelé dans `save_settings` quand la stratégie s'applique. La clé s'ajoute à la liste du test `wire_shapes`.
  - Page, après le bloc du plafond :

```html
<div class="champ">
  <input id="largeFiles" name="largeFiles" type="checkbox" aria-describedby="large-files-verrou">
  <label for="largeFiles" class="en-ligne" data-i18n="ui-large-files"></label>
  <p id="large-files-verrou" class="aide" hidden data-i18n="ui-large-files-locked"></p>
  <p id="err-largeFiles" class="erreur-champ" hidden></p>
</div>
```

  - `app.js` : `"largeFiles"` dans `FIELDS` **et** `CHECKBOXES` (sinon chaque enregistrement échoue) ; `fillSettings` grise la case et montre le paragraphe selon `largeFilesLocked`.
  - Catalogues (textes exacts) :

| Id | Anglais | Français |
|---|---|---|
| `ui-large-files` (nouveau) | `Large files: above this size, offer them for pasting in File Explorer` | `Gros fichiers : au-delà de cette taille, les proposer au collage dans l'Explorateur` |
| `ui-large-files-locked` (nouveau) | `Set by your organization's policy.` | `Réglage imposé par la stratégie de l'organisation.` |
| `ui-file-cap` (modifié) | `Maximum size of files pasted anywhere, and of large images (MiB, 1 to 50)` | `Taille maximale des fichiers collés partout et des grandes images (Mio, 1 à 50)` |
| `toast-files-too-large` (modifié) | `Files not shared: more than 10,000 items, or over the maximum size while large files are off.` | `Fichiers non partagés : plus de 10 000 éléments, ou taille maximale dépassée alors que les gros fichiers sont désactivés.` |
| `toast-over-user-cap` (modifié) | `Received content refused: over the maximum size you set, or sent as large files while large files are off here.` | `Contenu reçu non accepté : taille maximale réglée dépassée, ou envoi de gros fichiers alors qu'ils sont désactivés ici.` |

  - CLI (`display.rs`) : `Files not shared: more than 10,000 items, or over the configured size limit while large files are off.` et `Received content not accepted: over the configured size limit, or sent as large files while large files are off.`

- [ ] **Step 1: Écrire les tests** : `settings_view_locks_large_files`, `form_keeps_stored_large_files_when_locked`, `large_files_roundtrip`, `wire_shapes` complété (settings) ; `large_files_policy_of_either_hive` et la lecture d'un DWORD nommé `DisableLargeFiles` sous la clé de test de `policy_dword_is_read_from_hkcu` (update) ; `a_blocked_large_files_policy_reaches_the_window` (`tests/app_core.rs`, par `AppOptions`) ; `ui_has_the_large_files_field` (`ui_static` : la case, le paragraphe, `"largeFiles"` dans `CHECKBOXES` et `FIELDS`, `largeFilesLocked` dans `fillSettings`) ; textes exacts mis à jour (`messages.rs`, `display.rs`).
- [ ] **Step 2: Lancer** `cargo test -p hyphen-app` et `cargo test -p hyphen-cli` — Expected: échec.
- [ ] **Step 3: Implémenter**.
- [ ] **Step 4: Lancer** `cargo test -p hyphen-app` et `cargo test -p hyphen-cli` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): large-files setting and DisableLargeFiles policy`

---

### Task 12: Documentation, validation complète

**Files:**
- Modify: `docs/manual-testing.md` : nouvelle section `### 6.6 Large files` après 6.5 (même format de tableau, numéros 6.6.n), reprise du §7 du design avec les résultats attendus, dont un pair resté en 0.2.0 ; corriger les lignes que la fonction rend fausses (note du mode de transfert du §6.1 ; ligne « Outlook attachment » ; 6.2.6, 6.2.18, 6.4.7, 6.4.12) ; stratégie `DisableLargeFiles` près de 5.6 à 5.8 ou en 6.6 ; revue informatique du §8.
- Modify: `docs/releasing.md` §5 « Managed machines (Intune / GPO) » : un bloc propre à `DisableLargeFiles` (effet, HKLM ou HKCU, DWORD 1 seul, lue au démarrage) et le marquage « Internet » partiel ; le renvoi du §6 à `DisableUpdates` reste sans ambiguïté.
- Modify: `docs/installation.md` : la stratégie (§6) et un paragraphe sur les gros fichiers et le Mark-of-the-Web partiel, pour les utilisateurs et l'informatique.
- Modify: `README.md` : « Current limits » (50 Mio ; les fichiers virtuels sont **écrits** chez le récepteur mais toujours pas lus comme source, par exemple une pièce jointe Outlook), la section sur les fichiers et dossiers (collage dans l'Explorateur au-delà du plafond, modes de transfert limités au plafond, rien dans `recus`, « every received file carries the Mark-of-the-Web » devenu faux, un collage de dossier en échec peut laisser les fichiers déjà complets, copie sur la source pendant un collage), « Known risks » (marquage partiel), contenu de `config.toml` (`large_files`).
- Modify: `CHANGELOG.md`, « Unreleased » : la fonction, la case, la stratégie, le marquage partiel, et le fait qu'un pair resté en 0.2.0 ne reçoit rien d'un gros envoi, sans avertissement dans l'application.

La version de l'application n'est pas changée ici (elle l'est au moment de publier).

- [ ] **Step 1: Rédiger** les sections, en anglais, avec les libellés anglais de l'interface.
- [ ] **Step 2: Lancer la validation complète**

Run: `cargo fmt --all --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace --no-fail-fast`
Expected: tout passe (hors le test instable connu), aucun avertissement.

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
