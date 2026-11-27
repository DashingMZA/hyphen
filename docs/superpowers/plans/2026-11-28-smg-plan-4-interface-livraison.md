# share-my-glue — Plan 4: interface, installer, updates, hardening (+ Deskflow doc, v1.5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** share-my-glue becomes an application a person installs and forgets: a tray icon (three states) that owns the node, a settings window created on demand, Windows notifications, autostart, a per-user NSIS installer, signed updates that IT can switch off, the §8 options still missing (text-only mode, per-peer sharing, direct-pairing requirement, "content received" notice), stable-toolchain robustness tests of every decoder fed by peers, the Deskflow page (v1.5) and the two-PC test matrix.

**Architecture:** A new binary crate `smg-app` (Tauri 2) hosts `smg-core` in-process (§5). Everything testable lives in Tauri-free modules of `smg-app` (`app_core`, `tray_model`, `settings`, `messages`, `autostart`, `update`, `deskflow`), tested with `cargo test -p smg-app` against real loopback nodes on `FakeClipboard`. A thin Tauri shell (`shell/`) wires them to the tray, one on-demand `WebviewWindow` (static HTML/CSS/JS, no npm), the notification plugin and the updater plugin. `smg-core` gains the missing settings and §8 options, a live `apply_config`, a deadline-driven dial timer (no wakeup when idle) and a single-instance lock shared with `smg-cli`, which stays as a debug tool.

**Tech Stack:** as plan 3, plus `tauri` 2 (latest stable, features `tray-icon`, `image-png`), `tauri-build`, `tauri-plugin-notification`, `tauri-plugin-updater` (TLS through `native-tls` = SChannel, see decision 6), `windows-registry`, `serde_json`, `tracing-appender`, dev-only `proptest` and `minisign`; `tauri-cli` installed with `cargo install tauri-cli --locked` (a cargo tool, allowed).

**Spec:** `docs/superpowers/specs/2026-11-26-share-my-glue-design.md` (§5, §6.5, §6.6, §6.7, §6.8, §7, §8 M2–M4/M7/M9–M11, §8.3, §9, §10 jalon 4, §11, §12). Previous plans: `docs/superpowers/plans/2026-11-26-smg-plan-1-fondations-texte.md`, `2026-11-27-smg-plan-2-formats-riches.md`, `2026-11-27-smg-plan-3-fichiers.md`. This plan starts once plan 3 has landed; the code on the branch is the truth for every interface not defined here (in particular plan 3's `FileTransfer`, `NodeEvent::TransferFailed(FetchFailure)`, `SkipReason::{FilesTooLarge, FilesUnsupported}`, `transfer::MAX_TRANSFER_BYTES`).

## Global Constraints

- Windows 11 only. **No admin rights**: neither to install (per-user NSIS, `%LOCALAPPDATA%`), nor to run, nor to update. `smg-core` depends on no UI library.
- Local data under `%LOCALAPPDATA%\ShareMyGlue\` (the node's `data_dir`), never in the roaming profile. App logs in `<data_dir>\journaux\`.
- Logs (`tracing`) contain metadata only (types, sizes, counts, peer ids, error kinds). **Never clipboard content, file names, paths of shared content, pairing codes or keys**, including through `{:?}`.
- §7 idle: CPU ≈ 0 %, memory < 50 MB with the settings window closed; **the WebView exists only while the window is open** (created on open, destroyed on close; no window declared in `tauri.conf.json`).
- §7 updates: signed (Tauri/minisign key), verified before installation, HTTPS only; disabled by the setting or by `HKLM\Software\Policies\ShareMyGlue\DisableUpdates = 1` (DWORD) or the same value under `HKCU`.
- **Never generate, commit or log a private key, certificate or password.** Updater public key and endpoint are build-time inputs (`SMG_UPDATER_PUBKEY`, `SMG_UPDATE_ENDPOINT`); unset means updates "non configurées".
- Frontend: static files in `crates/smg-app/ui/`, no npm/Node, no external resource (CSP `default-src 'self'`), peer-supplied strings only through `textContent`.
- User-facing strings (UI, notifications, docs, README) in French. Implementer-facing text in English.
- Crypto/TLS backend: `ring` for rustls; **no `aws-lc-rs` anywhere in the tree** (`cargo tree -i aws-lc-rs` prints nothing). No system tools (no protoc, cmake, NASM, NSIS installed by agents).
- Protocol unchanged: `PROTO_MAJOR` 1, `PROTO_MINOR` 3.
- Tests touching the real clipboard, registry policy under HKLM, the real tray or a second PC are human gates (`docs/tests-manuels.md`). Everything else runs in `cargo test --workspace --all-features`.
- Rust not on PATH: bash `export PATH="$HOME/.cargo/bin:$PATH";`.
- TDD, one commit per task at least; before each commit `cargo fmt --all`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, output free of warnings.

## Plan decisions (controller rulings and builder choices)

1. **`smg-app` owns the node; the WebView is on demand.** One process (§5). The tray is native (Tauri `TrayIconBuilder`); « Machines connectées » is a native submenu, so the most frequent look-up never creates a WebView. Every page (Réglages, Machines, Ajouter une machine, Rejoindre un groupe, À propos) is a section of one window, label `principale`, created by `WebviewWindowBuilder` on demand and destroyed on close; `RunEvent::ExitRequested { code: None }` is prevented so closing it keeps the tray. Frontend: `ui/index.html`, `ui/app.css`, `ui/app.js`, `app.withGlobalTauri = true` (`window.__TAURI__.core.invoke`), no build step. The `tauri` dependency enables `custom-protocol` so a plain `cargo build` embeds `ui/` (no dev server).
2. **Settings go through the node.** The node is the only writer of `config.toml` (it already saves `manual_peers`). New `NodeHandle::apply_config(Config)` validates, saves, applies live what can be (excluded apps, expiry, caps, text-only, per-peer sharing, file-transfer mode, notifications, updates, autostart flag) and reports `restart_required` when `port` or `device_name` changed; the shell then restarts the process (`AppHandle::restart`) and the new process waits up to 5 s for the instance lock (`--apres-redemarrage`). **The device name is editable only outside a group** (it is in the certificate CN and in the signed membership entry; renaming a member would need a membership change the protocol does not have) — the field is read-only with « Quittez le groupe pour renommer cette machine ».
3. **New `Config` fields** (all `#[serde(default)]`, normalized at load): `autostart` (true), `file_cap_mib` (50, 1..=50 — the « plafonds » of §6.7: the user may lower the 50 Mio file/large-image cap; the 2 Mio inline budget and 10 000 entries are protocol limits, shown read-only), `text_only` (false, M11 « texte seul »), `require_direct_pairing` (false, M4), `disabled_peers` (empty, M3 « partage activable pair par pair », lowercase hex ids), `notify_received` (false, M3 « contenu reçu de X »), `updates_enabled` (true), `deskflow_reminder_shown` (false).
4. **§8 options semantics.** `text_only`: local copies broadcast `text` only (HTML/RTF/images dropped; files or an image-only copy → `Notify(TextOnly)`), remote offers are reduced with `downgrade_offer` (nothing left → ignored silently). Disabled peer: we send it nothing and ignore its offers and fetch requests (`Gone`); the connection and membership log sync stay (revocation still propagates). `require_direct_pairing`: every member added to our log that this machine did not pair with directly (host or joiner side) is appended to `disabled_peers` and its `MemberJoined` carries `sharing_enabled: false`; the user enables it in Machines. `notify_received`: the node emits `NodeEvent::Received { from }` when a remote offer is written to the clipboard; the app shows at most one notice per peer per 10 s.
5. **Autostart = our own HKCU Run value** (`Software\Microsoft\Windows\CurrentVersion\Run`, value `ShareMyGlue`, data `"<exe>" --demarrage`), via `windows-registry`, instead of `tauri-plugin-autostart` (spec §5 allows substitution): same mechanism, but reconciled at each start (an update or a move changes the exe path) and testable on a scratch HKCU subkey. Per-user, no admin.
6. **Updates: `tauri-plugin-updater`, verify-then-install, one click to install.** The plugin verifies the minisign signature against the public key during `download` and refuses a mismatch before anything runs. Checks run 60 s after start then every 24 h, download in the background, then a notification and a tray item « Installer la mise à jour X ». Installation (node shutdown first, so unrendered offers are cleared, §6.4) needs that click: an automatic restart would silently drop the clipboard owner in the middle of the user's work. Policy and setting are re-read before every check and before install. The plugin is built with `default-features = false, features = ["native-tls"]` (SChannel: no C toolchain, honours enterprise proxies' root CAs) so neither `aws-lc-rs` nor `ring` duplicates appear; the endpoint must be `https://`. **Human gates:** the real key pair, the update host, the code-signing certificate (§12).
7. **Installer: NSIS, `installMode: "currentUser"`.** MSI from the Tauri bundler (WiX) is per-machine and needs elevation to install and to update; NSIS per-user installs under `%LOCALAPPDATA%` without UAC, which is what §3 and §7 ask and what the updater's passive mode re-runs. The bundler downloads NSIS and its plugins on first use: the automated check of the last task is `cargo tauri build --no-bundle`; the installer build is a human gate if downloads are blocked.
8. **Single instance per machine** (§5): `smg_core::instance::InstanceLock` on the named mutex `Global\ShareMyGlue.Instance`, used by `smg-app` and by `smg-cli` (the CLI skips it only when `--data-dir` is given, its debug use). A second `smg-app` shows « Share My Glue est déjà lancé : son icône est dans la zone de notification. » (`MessageBoxW`) and exits.
9. **Idle budget.** The node's 200 ms dial tick (`DIAL_TICK`) wakes the central task 5 times a second forever; it becomes a sleep until the next due dial (none pending → no timer). A test-util counter of central-loop turns proves no busy loop; a separate test binary measures process CPU time; memory is a manual measurement (matrix).
10. **Robustness without nightly.** `proptest` (stable) drives every decoder that reads peer bytes, from arbitrary input and from mutations of valid seeds: frames and `Envelope`, `SyncEngine` remote offers (rich and file parts), `FileManifest`/`ImageRef`/fetch requests, CF_HTML/RTF blocks, PNG/DIB, `DROPFILES`, membership entries, pairing handshakes, mDNS TXT, pairing codes. Properties: no panic, bounded time, and any accepted value satisfies the documented invariants. `fuzz/` holds optional `cargo-fuzz` targets (nightly), excluded from the workspace and from CI.
11. **Deskflow (v1.5) is documentation plus a one-time reminder.** `docs/deskflow.md`; at start the app looks for Deskflow, Synergy, Barrier or Input Leap and, unless a readable server configuration says `clipboardSharing = false`, shows one notification (then `deskflow_reminder_shown = true`). No keyboard or mouse code.
12. **Messages.** The GUI has its own French wording (`smg-app/src/messages.rs`): the CLI's messages name CLI commands (`add`, `leave`) and stay in `smg-cli`.
13. **Two tray-only actions do not need the window**: pause/resume and quit. A left click on the icon opens Réglages. When launched without `--demarrage` and not yet in a group, the window opens on « Rejoindre un groupe ».

## Review Focus

Cases the spec implies without detailing them, most likely first. Each has its test in the named task.

1. **A peer-chosen device name with markup or bidi characters** (`<img onerror=…>`, U+202E) shown in the window, the tray submenu or a notification: displayed as inert, cleaned text, never interpreted (Task 7 `member_names_are_cleaned`, Task 8 `ui_never_builds_html_from_strings`).
2. **Saving settings while `config.toml` is invalid on disk**: a clear French error, nothing half-applied, the user's file untouched (Task 7 `save_with_invalid_file_on_disk_reports_error`).
3. **The app launched twice** (Start menu click while the logon instance runs; the new process after an update or a port change while the old one is exiting): the second never runs a second node; after a restart it waits for the lock instead of quitting (Task 5 `lock_is_exclusive_then_released`, `waiting_acquire_succeeds_after_release`).
4. **A burst of received content with `notify_received` on**: no toast storm (Task 9 `received_toasts_are_rate_limited`).
5. **The exe moved by an update or a reinstall elsewhere**: autostart points to the new path at the next start, never to a stale one (Task 9 `reconcile_rewrites_stale_path`).

---

## File structure

```
Cargo.toml                                    exclude "fuzz"; workspace dev-dep proptest
crates/smg-core/src/config.rs                 new fields, normalization, file_cap_bytes, sharing_disabled
crates/smg-core/src/sync.rs                   SyncConfig fields, reconfigure, text-only, disabled peers, cap
crates/smg-core/src/node.rs                   apply_config, config(), is_paused(), Received, sharing_enabled,
                                              direct-pairing rule, deadline dial timer, loop_turns (test-util)
crates/smg-core/src/instance.rs               InstanceLock (Windows)
crates/smg-core/tests/node_e2e.rs             settings and §8 option e2e, idle turns
crates/smg-core/tests/idle_cpu.rs             process CPU time while idle (own binary)
crates/smg-core/tests/robustness.rs           proptest suite over public decoders
crates/smg-proto/src/lib.rs                   proptest frame/envelope tests
crates/smg-cli/src/{app.rs,display.rs}        instance lock, TextOnly message
crates/smg-app/Cargo.toml, build.rs, tauri.conf.json, capabilities/principale.json, icons/
crates/smg-app/src/lib.rs                     module list (Tauri-free modules + shell)
crates/smg-app/src/main.rs                    entry: logs, lock, Tauri builder
crates/smg-app/src/app_core.rs                AppCore: node lifecycle, status, actions
crates/smg-app/src/tray_model.rs              TrayState, tooltip, MenuModel
crates/smg-app/src/settings.rs                SettingsView/Form, validation, MemberView, address parsing
crates/smg-app/src/messages.rs                French notification texts, ReceivedLimiter
crates/smg-app/src/autostart.rs               RunKey, reconcile
crates/smg-app/src/update.rs                  UpdateSource, policy, UpdatePolicy
crates/smg-app/src/deskflow.rs                detection and server-config parsing
crates/smg-app/src/shell/{mod.rs,tray.rs,window.rs,commands.rs,notify.rs,updater.rs}
crates/smg-app/ui/{index.html,app.css,app.js}
crates/smg-app/tests/{app_core.rs,ui_static.rs,conf.rs,updater_signature.rs}
fuzz/{Cargo.toml,README.md,fuzz_targets/*.rs}
docs/deskflow.md, docs/installation.md, docs/publication.md, docs/tests-manuels.md, README.md
```

---

### Task 1: Configuration — new settings and their normalization

**Files:**
- Modify: `crates/smg-core/src/config.rs`

**Interfaces:**
- Consumes: `DeviceId::{from_hex, to_hex}`, `transfer::MAX_TRANSFER_BYTES`, plan 3's `FileTransfer`.
- Produces:

```rust
pub const MIN_FILE_CAP_MIB: u32 = 1;
pub const MAX_FILE_CAP_MIB: u32 = 50;
pub const MAX_EXCLUDED_APPS: usize = 100;
pub const MAX_EXCLUDED_APP_LEN: usize = 260;
pub struct Config {                       // added, all #[serde(default)] through the struct default
    pub autostart: bool,                  // true
    pub file_cap_mib: u32,                // 50
    pub text_only: bool,                  // false
    pub require_direct_pairing: bool,     // false
    pub disabled_peers: Vec<String>,      // lowercase hex device ids
    pub notify_received: bool,            // false
    pub updates_enabled: bool,            // true
    pub deskflow_reminder_shown: bool,    // false
    /* existing fields unchanged */
}
impl Config {
    /// The rules `load` applies, also used by `NodeHandle::apply_config`: expiry clamped
    /// 10..=600, blank name -> default, port 0 -> default, file_cap_mib clamped 1..=50,
    /// excluded apps trimmed, blanks and case-insensitive duplicates removed, entries longer
    /// than 260 chars dropped, at most 100 kept; disabled_peers: invalid hex dropped,
    /// lowercased, deduplicated.
    pub fn normalized(self) -> Config;
    /// `file_cap_mib` MiB, never above MAX_TRANSFER_BYTES.
    pub fn file_cap_bytes(&self) -> u64;
    pub fn sharing_disabled(&self, id: &DeviceId) -> bool;
    pub fn disabled_peer_ids(&self) -> HashSet<DeviceId>;
}
```

`load` now ends with `normalized()`; existing clamps move there unchanged.

- [ ] **Step 1: Write the failing tests** (in `config.rs`)

```rust
#[test] fn new_fields_default() {
    let c = Config::default();
    assert_eq!((c.autostart, c.file_cap_mib, c.text_only, c.require_direct_pairing, c.notify_received,
                c.updates_enabled, c.deskflow_reminder_shown), (true, 50, false, false, false, true, false));
    assert!(c.disabled_peers.is_empty());
    assert_eq!(c.file_cap_bytes(), 50 * 1024 * 1024);
}
#[test] fn plan_3_file_without_new_fields_loads() { /* "port = 5000\nfile_transfer = \"immediat\"" -> new fields default, not invalid_on_disk */ }
#[test] fn cap_is_clamped() { /* file_cap_mib = 0 -> 1; 999 -> 50; 10 -> file_cap_bytes 10 MiB */ }
#[test] fn excluded_apps_are_normalized() {
    // [" KeePass.exe ", "keepass.EXE", "", "x".repeat(261)] + 150 distinct names -> first is "KeePass.exe",
    // no duplicate (case-insensitive), no blank, no 261-char entry, len == 100.
}
#[test] fn disabled_peers_are_normalized() {
    // [hex(A).to_uppercase(), hex(A), "zz", ""] -> [hex(A)]; sharing_disabled(&A) true, (&B) false.
}
#[test] fn save_load_roundtrip_keeps_new_fields() { /* all new fields non-default -> save -> load == same */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core config::`
Expected: compile error, no field `autostart`.

- [ ] **Step 3: Implement the fields, `normalized`, the helpers; fix full `Config { .. }` literals elsewhere with `..Config::default()`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-core config:: && cargo test --workspace --all-features`
Expected: 6 new tests pass; everything else passes.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core crates/smg-cli
git commit -m "feat(core): settings for caps, text-only, per-peer sharing, updates and autostart"
```

---

### Task 2: Sync engine — text-only mode, disabled peers, user cap, live reconfiguration

**Files:**
- Modify: `crates/smg-core/src/sync.rs`, `crates/smg-core/src/node.rs` (construct the extended `SyncConfig` only), `crates/smg-cli/src/display.rs`

**Interfaces:**
- Consumes: `Config::{file_cap_bytes, disabled_peer_ids}`, `downgrade_offer`, plan 3's file/image rules.
- Produces:

```rust
pub struct SyncConfig {                  // added fields
    pub text_only: bool,
    /// Files and on-demand images above this are refused on both sides (<= MAX_TRANSFER_BYTES).
    pub max_transfer_bytes: u64,
    pub disabled_peers: HashSet<DeviceId>,
    /* me, text_expiry, excluded_apps unchanged */
}
impl SyncConfig { pub fn from_config(me: DeviceId, c: &Config) -> SyncConfig; }
impl SyncEngine {
    /// Replaces the settings, keeps clock, current offer, rate windows and serving state.
    /// Panics in debug if `cfg.me` differs.
    pub fn reconfigure(&mut self, cfg: SyncConfig);
}
pub enum SkipReason { /* existing */ TextOnly }
```

Rules (after the existing echo/pause/marker/excluded-app filters, before plan 3's file and budget rules):
- Local, `text_only`: a snapshot with `files` or `file_drop`, or with no text → `[Notify(TextOnly)]` (plus `StopServing` when serving); otherwise only `text` is offered (HTML, RTF, PNG and `large_png` wiped first).
- Local, files with `manifest.total_bytes() > max_transfer_bytes` → `Notify(FilesTooLarge)`; a PNG above `max_transfer_bytes` → `Notify(ImageTooLarge)`.
- Remote from a peer in `disabled_peers`: `[]`, no clock or current change, no rate-window entry.
- Remote, `text_only`: the offer is reduced with `downgrade_offer` first; `None` → `[]`.
- Remote, a manifest total or `ImageRef.size` above `max_transfer_bytes` → `Skipped(TooLarge)` as for the protocol cap.

`display.rs` (CLI): `TextOnly` → « Contenu non partagé : le mode texte seul est activé. » ; `FilesTooLarge` becomes « Fichiers non partagés : taille maximale réglée dépassée ou plus de 10 000 éléments. »

- [ ] **Step 1: Write the failing tests** (in `sync.rs`, existing helpers plus plan 3's `files_snapshot`, `large`, `remote_files`)

```rust
#[test] fn text_only_strips_everything_but_text() {
    // text_only: snapshot text+html+rtf+png -> Broadcast whose offer has text Some, html/rtf/png None.
    // files snapshot -> [Notify(TextOnly)]; image-only snapshot -> [Notify(TextOnly)].
}
#[test] fn text_only_reduces_remote_offers() {
    // remote text+html -> Write with text only; remote files-only -> []; current offer unchanged.
}
#[test] fn disabled_peer_is_ignored_entirely() {
    // disabled {PEER_LO}: remote offer from PEER_LO -> []; then the same clock from PEER_HI is accepted
    // (no clock bump from the ignored one); 100 offers from PEER_LO never produce RateLimited.
}
#[test] fn user_cap_applies_on_both_sides() {
    // max_transfer_bytes = 10 MiB: local files of 10 MiB + 1 -> Notify(FilesTooLarge); 10 MiB -> Broadcast;
    // remote manifest of 10 MiB + 1 -> Skipped(TooLarge); remote ImageRef size 10 MiB + 1 -> Skipped(TooLarge).
}
#[test] fn reconfigure_keeps_state() {
    // accept remote clock 7, reconfigure(text_only: true), a local copy -> its offer clock > 7;
    // live_remote_offer() unchanged by reconfigure.
}
```

Display test: the two strings above.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util sync::`
Expected: compile error, no field `text_only` in `SyncConfig`.

- [ ] **Step 3: Implement the fields, the rules, `reconfigure`, `from_config` (used by `Node::start`) and the CLI strings**

- [ ] **Step 4: Run the tests**

Run: `cargo test --workspace --all-features`
Expected: 5 new engine tests and the display test pass; all previous tests pass.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/sync.rs crates/smg-core/src/node.rs crates/smg-cli/src/display.rs
git commit -m "feat(core): text-only mode, per-peer sharing and user cap in the sync engine"
```

---

### Task 3: Node — live settings, sharing per peer, direct-pairing rule, received notice

**Files:**
- Modify: `crates/smg-core/src/node.rs`, `crates/smg-cli/src/display.rs`, `crates/smg-cli/src/app.rs` (pattern updates only)
- Test: `crates/smg-core/tests/node_e2e.rs`

**Interfaces:**
- Consumes: `Config::normalized`, `SyncConfig::from_config`, `SyncEngine::reconfigure`.
- Produces:

```rust
pub enum NodeEvent {
    MemberJoined { member: DeviceId, name: String, via: DeviceId, sharing_enabled: bool },  // field added
    /// A remote offer from `from` was written to the clipboard (once per offer).
    Received { from: DeviceId },
    /* others unchanged */
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied { pub restart_required: bool }
impl NodeHandle {
    /// The configuration in use (including manual_peers and disabled_peers the node changed).
    pub async fn config(&self) -> Config;
    pub async fn is_paused(&self) -> bool;
    /// Normalizes `new`, keeps the node's own `manual_peers`, saves `config.toml` (an error ->
    /// Err(Io), nothing applied), then applies live: SyncEngine::reconfigure, file_transfer,
    /// disabled peers. `restart_required` = the port differs from the bound one, or the
    /// device_name changed (saved, used by mDNS and pairing after the restart). A name change
    /// inside a group -> Err(Membership(AlreadyInGroup)), nothing saved.
    pub async fn apply_config(&self, new: Config) -> Result<Applied, NodeError>;
    /// Shorthand: apply_config with `id` added to / removed from disabled_peers.
    pub async fn set_peer_sharing(&self, id: DeviceId, enabled: bool) -> Result<(), NodeError>;
}
```

Node rules:
- `broadcast_offer` skips peers in `disabled_peers`; a fetch request from a disabled peer → `Gone`; a disabled peer's running serve finishes (same rule as a stale offer).
- `Received { from }` is emitted when the clipboard worker confirms the write (`WriteDone`) of a remote offer, or the immediate-mode write of an on-demand one; never for our own content.
- Direct pairings are remembered for the process lifetime in a `HashSet<DeviceId>`: on the host, the joiner of a successful `PairDone`; on the joiner, the host of `JoinDone`. On a membership merge that adds a member X ≠ me with `require_direct_pairing` on and X not in that set → X appended to `disabled_peers`, config saved, `MemberJoined { sharing_enabled: false, .. }`. Otherwise `sharing_enabled` = `!sharing_disabled(X)`.
- CLI: `MemberJoined` with `sharing_enabled: false` → « {nom} a rejoint le groupe (partage désactivé : appairage direct exigé). » ; `Received` → nothing printed.

- [ ] **Step 1: Write the failing e2e tests**

```rust
#[tokio::test] async fn apply_config_is_live_and_saved() {
    // a, b paired; b.apply_config(text_only: true) -> Ok(Applied { restart_required: false });
    // a copies text+html -> b's fake has text and no html; Config::load(b_dir).text_only == true.
    // b.apply_config(port: other) -> restart_required true, b.local_addr() unchanged.
}
#[tokio::test] async fn apply_config_refuses_invalid_file_on_disk() {
    // write "port = \"abc\"" to b_dir/config.toml, start b (invalid_on_disk), apply_config(..) -> Err(Io(_));
    // the file still reads "port = \"abc\""; b.config().await.text_only unchanged.
}
#[tokio::test] async fn rename_refused_inside_a_group() {
    // paired a: apply_config(device_name: "autre") -> Err(Membership(AlreadyInGroup)); unpaired c: Ok.
}
#[tokio::test] async fn disabled_peer_gets_nothing_and_is_ignored() {
    // a, b, c connected; a.set_peer_sharing(c, false): a copies "x" -> b gets it, c gets nothing in 500 ms;
    // c copies "y" -> a's clipboard is still "x"; c still appears connected in a.members().
    // a.set_peer_sharing(c, true): a copies "z" -> c gets it.
}
#[tokio::test] async fn direct_pairing_required_disables_introduced_members() {
    // c has require_direct_pairing; a pairs with b; c joins via a -> on c, b is reported with
    // sharing_enabled false and Config::load(c_dir).disabled_peers == [hex(b)]; a (c's direct host) is not
    // disabled. b copies "t" -> c's clipboard unchanged; a copies "u" -> c gets "u".
}
#[tokio::test] async fn received_event_once_per_offer() {
    // a, b paired; a copies "x" -> b emits Received { from: a } exactly once within 1 s; a's own copy emits none on a.
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util --test node_e2e`
Expected: compile error, `apply_config` not found.

- [ ] **Step 3: Implement the node changes and the CLI strings**

- [ ] **Step 4: Run the tests**

Run: `cargo test --workspace --all-features`
Expected: 6 new e2e tests pass; every previous e2e test passes (patterns on `MemberJoined` updated with `..`).

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core crates/smg-cli
git commit -m "feat(core): live settings, per-peer sharing, direct-pairing rule and received events"
```

---

### Task 4: Idle budget — no periodic wakeup, measured

**Files:**
- Modify: `crates/smg-core/src/node.rs`
- Create: `crates/smg-core/tests/idle_cpu.rs`
- Test: `crates/smg-core/tests/node_e2e.rs`

**Interfaces:**
- Produces:

```rust
// node.rs (State)
/// Earliest instant at which `schedule_dials` has something to do (a backoff expiring, a
/// manual or discovered peer due); None when nothing is pending.
fn next_dial_due(&self) -> Option<Instant>;
#[cfg(feature = "test-util")] impl NodeHandle { pub async fn loop_turns(&self) -> u64; }
```

The central `select!` replaces `tick.tick()` by `sleep_until(due)` on `next_dial_due()` (a disabled branch when `None`), recomputed each turn; every event that can create a due dial (connection closed, discovery, manual peer, membership change) already passes through the loop, so no dial is lost. `loop_turns` counts every `select!` wake. Periodic work that must stay (purge every hour from plan 3, expiry timers) is unaffected.

- [ ] **Step 1: Write the failing tests**

```rust
// node_e2e.rs
#[tokio::test] async fn idle_nodes_do_not_spin() {
    // a, b paired and connected, 2 s to settle; t0 = a.loop_turns(); sleep 10 s; a.loop_turns() - t0 <= 5
    // (5 s QUIC keep-alives are handled by quinn's own tasks, not the central loop). Same for b.
}
#[tokio::test] async fn reconnect_still_happens_without_the_tick() {
    // a, b connected; b.shutdown(); restart b on the same dir and port -> a reconnects within BACKOFF_MAX + 2 s
    // (existing reconnect test helpers).
}

// idle_cpu.rs  (#![cfg(all(windows, feature = "test-util"))], one test only so the process is quiet)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)] async fn idle_cpu_time_is_negligible() {
    // two paired connected nodes on FakeClipboard, mdns off, 3 s settle; process user+kernel time from
    // GetProcessTimes before and after 10 s; delta <= 100 ms (1 % of one core).
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util --test node_e2e idle && cargo test -p smg-core --features test-util --test idle_cpu`
Expected: compile error `loop_turns`, then `idle_nodes_do_not_spin` fails (≈ 50 turns in 10 s).

- [ ] **Step 3: Implement `next_dial_due`, the deadline sleep and the counter** (`GetProcessTimes` comes from the already enabled `Win32_System_Threading` feature)

- [ ] **Step 4: Run the tests**

Run: `cargo test --workspace --all-features`
Expected: both new tests pass, all reconnect and dial tests still pass.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core
git commit -m "perf(core): dial timer sleeps until the next due dial; idle checks"
```

---

### Task 5: `smg-app` core — instance lock, node lifecycle, tray model

**Files:**
- Create: `crates/smg-core/src/instance.rs` (`#[cfg(windows)] pub mod instance;` in `lib.rs`)
- Create: `crates/smg-app/Cargo.toml`, `crates/smg-app/src/lib.rs`, `crates/smg-app/src/app_core.rs`, `crates/smg-app/src/tray_model.rs`, `crates/smg-app/tests/app_core.rs`
- Modify: `crates/smg-cli/src/app.rs`, `crates/smg-cli/src/display.rs`

**Interfaces:**
- Consumes: `NodeHandle::{apply_config, config, is_paused, set_peer_sharing, members, discovered, open_pairing, join, revoke, leave_group, reset_identity, set_paused, events, shutdown}`.
- Produces:

```rust
// smg-core/src/instance.rs
pub const INSTANCE_LOCK_NAME: &str = r"Global\ShareMyGlue.Instance";
/// Holds a named mutex; released on drop.
pub struct InstanceLock { /* HANDLE */ }
impl InstanceLock {
    /// Ok(None) when another holder exists (CreateMutexW -> ERROR_ALREADY_EXISTS; handle closed).
    pub fn acquire(name: &str) -> io::Result<Option<InstanceLock>>;
    /// Retries every 100 ms until `timeout`.
    pub fn acquire_waiting(name: &str, timeout: Duration) -> io::Result<Option<InstanceLock>>;
}

// smg-app/src/app_core.rs  (Tauri-free)
pub struct AppOptions { pub data_dir: PathBuf, pub mdns: bool, pub protector: Arc<dyn Protector>,
                        pub clipboard: Arc<dyn Clipboard>, pub bind_ip: IpAddr /* 0.0.0.0; tests 127.0.0.1 */,
                        /** tests: Some(0) for an ephemeral port; None = config.port */ pub port_override: Option<u16> }
#[derive(Clone, Debug)]
pub struct Status { pub paused: bool, pub connected: usize, pub in_group: bool, pub members: Vec<MemberStatus> }
#[derive(Clone)]                                   // cheap clone (Arc inside)
pub struct AppCore { /* NodeHandle, data_dir, AppOptions copy */ }
impl AppCore {
    /// Config::load(data_dir), bind (bind_ip, port_override or config.port), Node::start.
    pub async fn start(opts: AppOptions) -> Result<AppCore, NodeError>;
    pub fn node(&self) -> &NodeHandle;
    pub async fn status(&self) -> Status;          // in_group: members().len() > 1 or Membership::is_stored
    pub async fn toggle_pause(&self) -> bool;      // returns the new paused state
    pub async fn shutdown(&self);
}

// smg-app/src/tray_model.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState { Actif, EnPause, AucunPair }
pub fn tray_state(paused: bool, connected: usize) -> TrayState;   // paused wins; 0 connected -> AucunPair
pub fn tooltip(state: TrayState, connected: usize) -> String;
pub struct MachineLine { pub label: String }
pub struct MenuModel { pub pause_label: &'static str, pub machines: Vec<MachineLine>, pub update: Option<String> }
pub fn menu_model(status: &Status, update_version: Option<&str>) -> MenuModel;
pub const MENU_ADD: &str = "Ajouter une machine…";
pub const MENU_JOIN: &str = "Rejoindre un groupe…";
pub const MENU_SETTINGS: &str = "Réglages…";
pub const MENU_MACHINES: &str = "Machines connectées";
pub const MENU_QUIT: &str = "Quitter";
```

Exact copy: tooltip « Share My Glue — actif (1 machine connectée) » / « … (N machines connectées) », « Share My Glue — en pause », « Share My Glue — aucune machine connectée » ; pause label « Mettre en pause » / « Reprendre » ; machine lines « {nom nettoyé} — connectée » / « {nom} — non connectée » for every other member, or a single « Aucune autre machine » ; update label « Installer la mise à jour {version} ». Names go through `clean_name_chars` and are cut to 64 chars.

`Cargo.toml` of `smg-app` (this task): `smg-core`, `tokio`, `tracing`; dev: `smg-core` with `test-util`, `tempfile`. The `[[bin]]` comes in Task 6. CLI: `main_async` takes `InstanceLock::acquire(INSTANCE_LOCK_NAME)` unless `--data-dir` was given; held elsewhere → « Share My Glue est déjà lancé sur cette machine (application ou autre smg). Utilisez --data-dir pour une seconde instance de test. » and exit code 1.

- [ ] **Step 1: Write the failing tests**

```rust
// instance.rs
#[test] fn lock_is_exclusive_then_released() {                           // Review Focus 3
    let name = format!(r"Local\smg-test-{}", random_hex());
    let a = InstanceLock::acquire(&name).unwrap().expect("first");
    assert!(InstanceLock::acquire(&name).unwrap().is_none());
    drop(a);
    assert!(InstanceLock::acquire(&name).unwrap().is_some());
}
#[test] fn waiting_acquire_succeeds_after_release() {                     // Review Focus 3
    // hold, release from another thread after 300 ms -> acquire_waiting(name, 2 s) is Some within ~0.4 s;
    // still held -> acquire_waiting(name, 200 ms) is None after >= 200 ms.
}

// tray_model.rs
#[test] fn three_states() {
    assert_eq!(tray_state(true, 3), TrayState::EnPause);
    assert_eq!(tray_state(false, 0), TrayState::AucunPair);
    assert_eq!(tray_state(false, 2), TrayState::Actif);
    assert_eq!(tooltip(TrayState::Actif, 1), "Share My Glue — actif (1 machine connectée)");
    assert_eq!(tooltip(TrayState::Actif, 2), "Share My Glue — actif (2 machines connectées)");
}
#[test] fn menu_lists_other_members_with_clean_names() {
    // members [self "moi", "pc\u{202e}b" connected, "pc-c" not] -> machines labels
    // ["pcb — connectée", "pc-c — non connectée"] (self excluded); empty -> ["Aucune autre machine"];
    // paused -> pause_label "Reprendre"; update Some("1.2.0") -> "Installer la mise à jour 1.2.0".
}

// tests/app_core.rs (FakeClipboard, PlainProtector, 127.0.0.1, port_override Some(0))
#[tokio::test] async fn status_follows_pairing_and_pause() {
    // two AppCores; status: in_group false, connected 0; pair through node(); eventually connected == 1;
    // toggle_pause() == true and status().paused; toggle again == false.
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core instance:: && cargo test -p smg-app`
Expected: compile errors (`instance`, crate `smg-app` missing).

- [ ] **Step 3: Implement `instance.rs`, the crate, `AppCore`, `tray_model`, the CLI lock**

- [ ] **Step 4: Run the tests**

Run: `cargo test --workspace --all-features`
Expected: 5 new tests pass.

- [ ] **Step 5: Commit**

```bash
git add Cargo.lock crates/smg-core crates/smg-app crates/smg-cli
git commit -m "feat(app): instance lock, app core and tray model"
```

---

### Task 6: Tauri shell — tray icon, menu, on-demand window, logs

**Files:**
- Create: `crates/smg-app/build.rs`, `crates/smg-app/tauri.conf.json`, `crates/smg-app/capabilities/principale.json`, `crates/smg-app/icons/` (`icon.ico`, `icon.png`, `tray-actif.png`, `tray-pause.png`, `tray-deconnecte.png`), `crates/smg-app/src/main.rs`, `crates/smg-app/src/shell/{mod.rs,tray.rs,window.rs}`, `crates/smg-app/ui/index.html` (placeholder page, filled in Task 8), `crates/smg-app/tests/conf.rs`
- Modify: `crates/smg-app/Cargo.toml`, `crates/smg-app/src/lib.rs`

**Interfaces:**
- Consumes: `AppCore`, `tray_model::*`, `InstanceLock`.
- Produces:

```rust
// shell/window.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page { Reglages, Machines, Ajouter, Rejoindre, APropos }
impl Page { pub fn anchor(self) -> &'static str; }   // "reglages", "machines", "ajouter", "rejoindre", "a-propos"
pub const WINDOW_LABEL: &str = "principale";
/// Creates the window on `index.html#<anchor>` (title « Share My Glue », 720×560, resizable, centered)
/// or, if it exists, emits `smg://page` with the anchor, unminimizes and focuses it.
pub fn open_page<R: Runtime>(app: &AppHandle<R>, page: Page) -> tauri::Result<()>;
// shell/tray.rs
pub fn build_tray(app: &AppHandle, core: AppCore) -> tauri::Result<TrayIcon>;
/// Rebuilds icon, tooltip and menu from AppCore::status() (+ ready update); called on every node event.
pub async fn refresh(app: &AppHandle, core: &AppCore);
// shell/mod.rs
pub fn run(args: Args) -> ExitCode;   // Args: --demarrage, --apres-redemarrage
```

Decisions:
- `Cargo.toml`: `[[bin]] name = "smg-app"`; `tauri = { version = "2", features = ["tray-icon", "image-png", "custom-protocol"] }`, `tauri-build` build-dependency, `serde`, `serde_json`, `tracing-subscriber`, `tracing-appender`, `windows` (`Win32_UI_WindowsAndMessaging` for `MessageBoxW`). `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` in `main.rs`.
- `tauri.conf.json`: `productName` « Share My Glue », `identifier` `fr.sharemyglue.desktop`, `version` from `../smg-app/Cargo.toml` (omit the key so Cargo's version is used), `build.frontendDist` `"ui"`, no `devUrl`, `app.windows: []`, `app.withGlobalTauri: true`, `app.security.csp` `"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src ipc: http://ipc.localhost"`, `bundle.active: false` for now (Task 13 configures it), `bundle.icon` the icons.
- `capabilities/principale.json`: windows `["principale"]`, permissions `core:default` and `core:event:default` only (plugins add theirs in Tasks 9–10).
- Icons: a throwaway generator (not committed) draws a 1024×1024 PNG (rounded square, two overlapping sheets) with the `png` crate; `cargo tauri icon` makes `icon.ico`/`icon.png`; the three 32×32 tray PNGs are the same drawing in green (actif), amber with a pause bar (pause), grey (aucun pair).
- `main.rs` order: parse args; logs to `<data_dir>\journaux\smg-app.log` (`tracing_appender::rolling::daily`, 7 files kept by deleting older ones at start), INFO; `InstanceLock` (`acquire_waiting` 5 s with `--apres-redemarrage`, else `acquire`), refused → `MessageBoxW` with the Plan-decision-8 text, exit 0; Tauri builder; in `setup`: `WindowsClipboard::start`, `DpapiProtector`, `AppCore::start` on the Tokio runtime Tauri provides (`tauri::async_runtime`), `app.manage(core)`, `build_tray`, spawn the event task (node events → `refresh`), and when not `--demarrage` and not in a group `open_page(Rejoindre)`. A start failure shows `MessageBoxW` « Share My Glue n'a pas pu démarrer : {describe_error} » and exits 1.
- Menu actions: pause item → `toggle_pause` + `refresh`; machines submenu items disabled (information only); Ajouter/Rejoindre/Réglages → `open_page`; Quitter → `core.shutdown().await` then `app.exit(0)`. Left click on the icon → `open_page(Reglages)` (`show_menu_on_left_click(false)`).
- `RunEvent::ExitRequested { code: None, api, .. }` → `api.prevent_exit()` (closing the window keeps the tray); `RunEvent::Exit` → `core.shutdown()` bounded by 3 s.

- [ ] **Step 1: Write the failing test** (`tests/conf.rs`, reads `tauri.conf.json` with `serde_json`)

```rust
#[test] fn webview_is_never_created_at_start() {
    let c = conf();
    assert_eq!(c["app"]["windows"], json!([]));
    assert_eq!(c["app"]["withGlobalTauri"], json!(true));
    assert!(c["build"].get("devUrl").is_none());
    let csp = c["app"]["security"]["csp"].as_str().unwrap();
    assert!(csp.contains("default-src 'self'") && !csp.contains("unsafe-eval") && !csp.contains("http:/"));
    assert!(Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/index.html").exists());
}
#[test] fn capability_is_limited_to_the_main_window() { /* principale.json windows == ["principale"], no "*" */ }
#[test] fn pages_have_distinct_anchors() { /* 5 anchors, all distinct, all [a-z-]+ */ }
```

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p smg-app --test conf`
Expected: FAIL, `tauri.conf.json` not found.

- [ ] **Step 3: Implement the shell, the configuration files and the icons**

- [ ] **Step 4: Run the tests and build**

Run: `cargo test -p smg-app && cargo build -p smg-app && cargo tree -i aws-lc-rs`
Expected: tests pass; build succeeds; `cargo tree` reports no `aws-lc-rs`. **Human gate:** run `target\debug\smg-app.exe`: the grey icon appears, menu entries match, « Réglages… » opens the window, closing it keeps the icon, Quitter exits; a second launch shows the message box.

- [ ] **Step 5: Commit**

```bash
git add Cargo.lock crates/smg-app
git commit -m "feat(app): tray icon with three states, menu and on-demand window"
```

---

### Task 7: Settings, machines, pairing — views, validation and commands

**Files:**
- Create: `crates/smg-app/src/settings.rs`, `crates/smg-app/src/shell/commands.rs`, `crates/smg-app/src/messages.rs` (error texts here; notification texts in Task 9)
- Modify: `crates/smg-app/src/app_core.rs`, `crates/smg-app/src/shell/mod.rs` (register commands)
- Test: `crates/smg-app/tests/app_core.rs`

**Interfaces:**
- Consumes: `AppCore`, `NodeHandle::*`, `Config::normalized`, `clean_name_chars`, `PairingCode`, `DiscoveredPeer`, `update::UpdatePolicy` (Task 10 fills it; until then `updates_locked` is `false`).
- Produces:

```rust
// settings.rs (serde, camelCase on the wire)
#[derive(Serialize)] pub struct SettingsView {
    pub device_name: String, pub name_editable: bool, pub port: u16, pub file_cap_mib: u32,
    pub text_expiry_enabled: bool, pub text_expiry_secs: u64, pub excluded_apps: Vec<String>,
    pub autostart: bool, pub file_transfer: String /* "differe" | "immediat" */, pub text_only: bool,
    pub require_direct_pairing: bool, pub notify_received: bool, pub updates_enabled: bool,
    pub updates_locked: bool, pub version: String }
#[derive(Deserialize)] pub struct SettingsForm { /* the same fields minus name_editable, updates_locked, version */ }
#[derive(Serialize, Debug, PartialEq)] pub struct FieldError { pub field: &'static str, pub message: String }
pub fn settings_view(c: &Config, in_group: bool, updates_locked: bool) -> SettingsView;
/// Every error at once; Ok is the new Config (current's manual_peers, disabled_peers,
/// deskflow_reminder_shown kept).
pub fn apply_form(current: &Config, form: SettingsForm, in_group: bool) -> Result<Config, Vec<FieldError>>;
#[derive(Serialize)] pub struct MemberView { pub id: String, pub short: String, pub name: String,
    pub connected: bool, pub is_self: bool, pub sharing: bool, pub introduced_by: Option<String>,
    pub introducer_revoked: bool }
pub fn member_views(members: &[MemberStatus], c: &Config) -> Vec<MemberView>;
#[derive(Serialize)] pub struct PairingView { pub code: String /* "123 456" */, pub expires_in_secs: u64 }
#[derive(Serialize)] pub struct NearbyView { pub index: usize, pub name: String, pub addr: String }
#[derive(Deserialize)] #[serde(tag = "kind", rename_all = "camelCase")]
pub enum JoinTarget { Nearby { index: usize }, Address { text: String } }
/// "192.168.1.5", "192.168.1.5:47600", "[fe80::1]:47600", "pc-b", "pc-b:5000" -> (host, port);
/// default port 47600; Err for empty, spaces, port 0 or > 65535, more than 253 chars.
pub fn parse_address(text: &str) -> Result<(String, u16), ()>;
#[derive(Serialize)] pub struct SaveResult { pub errors: Vec<FieldError>, pub restart: bool, pub message: Option<String> }

// app_core.rs (added)
impl AppCore {
    pub async fn settings(&self, updates_locked: bool) -> SettingsView;
    pub async fn save_settings(&self, form: SettingsForm) -> SaveResult;
    pub async fn member_views(&self) -> Vec<MemberView>;
    pub async fn set_sharing(&self, id_hex: &str, enabled: bool) -> Result<(), String>;
    pub async fn revoke(&self, id_hex: &str) -> Result<(), String>;
    pub async fn open_pairing(&self) -> Result<PairingView, String>;
    pub async fn nearby(&self) -> Vec<NearbyView>;     // the node's discovered() order, index = position
    pub async fn join(&self, target: JoinTarget, code: &str) -> Result<(), String>;  // tokio lookup_host
    pub async fn leave_group(&self) -> Result<(), String>;
    pub async fn reset_identity(&self) -> Result<(), String>;   // then the shell restarts the app
}
// shell/commands.rs: one #[tauri::command] per AppCore method above, named
pub const COMMANDS: &[&str] = &["get_settings", "save_settings", "list_members", "set_sharing", "revoke",
    "open_pairing", "nearby", "join", "leave_group", "reset_identity", "app_info"];
```

Validation (French messages): name 1..=64 bytes after trim, `clean_name_chars(name) == name` (« Nom invalide : 1 à 64 caractères, sans caractère de contrôle. »), ignored when `!name_editable` and unchanged, a change while in a group → « Quittez le groupe pour renommer cette machine. » ; port 1..=65535 (« Port invalide (1 à 65535). ») ; cap 1..=50 (« Taille maximale : 1 à 50 Mio. ») ; expiry 10..=600 (« Durée d'expiration : 10 à 600 secondes. ») ; each excluded app: no `\ / :`, ends with `.exe` case-insensitively, ≤ 260 chars (« Exclusion n° {i} : nom de programme attendu, par exemple KeePass.exe. »), at most 100 ; `file_transfer` ∈ {differe, immediat}. `restart` is `Applied.restart_required`; `message` « Le port sera utilisé après le redémarrage de Share My Glue (automatique). » when true. Node errors → `messages::describe_error` (GUI wording: « Appairage refusé : code incorrect. », « Aucun code valide n'est ouvert sur l'autre machine : cliquez sur « Ajouter une machine » sur celle-ci. », « Aucune réponse de l'autre machine : vérifiez la règle de pare-feu et le profil réseau Privé (voir la documentation d'installation). », the membership errors of the CLI without command names). `save_settings` with `updates_locked` keeps the stored `updates_enabled` unchanged. Commands return `Result<T, String>` (French message), never a Rust `Debug`.

- [ ] **Step 1: Write the failing tests**

```rust
// settings.rs
#[test] fn form_errors_are_all_reported() {
    // port 0, cap 51, expiry 5, apps ["C:\\x.exe", "notepad"] -> 4 FieldErrors: port, fileCapMib,
    // textExpirySecs, excludedApps (index 1 and 2 named in messages).
}
#[test] fn valid_form_keeps_node_owned_fields() {
    // current has manual_peers [a], disabled_peers [b], deskflow_reminder_shown true -> kept in Ok(config).
}
#[test] fn rename_only_outside_a_group() {
    // in_group true and a new name -> FieldError deviceName "Quittez le groupe pour renommer cette machine.";
    // in_group true, same name -> Ok; in_group false, new name -> Ok with the name.
}
#[test] fn member_names_are_cleaned() {                                     // Review Focus 1
    // member named "<img src=x onerror=alert(1)>\u{202e}gpj.exe" -> view name without U+202E, same length
    // limit 64, markup kept as plain characters (escaping is the UI's job: Task 8 uses textContent).
}
#[test] fn addresses_parse() {
    // the examples in the doc comment; "a b", ":5", "pc:0", "pc:70000", "" -> Err.
}

// tests/app_core.rs
#[tokio::test] async fn pairing_and_join_through_app_core() {
    // a.open_pairing() -> code "ddd ddd", expires_in_secs in 115..=120; b.join(Address { text: a's "127.0.0.1:port" },
    // code without space) -> Ok; both member_views list the other connected within 2 s; wrong code -> Err
    // "Appairage refusé : code incorrect.".
}
#[tokio::test] async fn save_settings_roundtrip_and_restart_flag() {
    // save_settings(text_only true) -> errors empty, restart false, settings().text_only; port change -> restart true.
}
#[tokio::test] async fn save_with_invalid_file_on_disk_reports_error() {     // Review Focus 2
    // config.toml "port = \"abc\"" before start; save_settings(valid form) -> errors empty but message ==
    // Some("Réglages non enregistrés : config.toml est illisible. Corrigez-le ou supprimez-le, puis réessayez.");
    // file unchanged.
}
#[tokio::test] async fn sharing_toggle_and_revoke() {
    // three cores; set_sharing(c, false) -> member_views(c).sharing false; revoke(c) -> c absent from a's views;
    // revoke("zz") -> Err("Machine inconnue.").
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-app`
Expected: compile error, `apply_form` not found.

- [ ] **Step 3: Implement `settings.rs`, the error texts, the `AppCore` methods and the commands** (`app_info` returns `{ version, updateStatus }`, the status text filled by Task 10)

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-app && cargo build -p smg-app`
Expected: 9 new tests pass; build succeeds.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-app
git commit -m "feat(app): settings, machines and pairing commands with validation"
```

---

### Task 8: Settings window — static frontend

**Files:**
- Create/replace: `crates/smg-app/ui/index.html`, `crates/smg-app/ui/app.css`, `crates/smg-app/ui/app.js`
- Modify: `crates/smg-app/Cargo.toml` (dev `regex`), `crates/smg-app/src/shell/tray.rs` (`smg://etat`)
- Test: `crates/smg-app/tests/ui_static.rs`

**Interfaces:**
- Consumes: `COMMANDS` and the views of Task 7; the `smg://page` event (Task 6); a `smg://etat` event the shell emits to the window on every node event (add to `shell/tray.rs::refresh`: `app.emit_to(WINDOW_LABEL, "smg://etat", ())`, ignored when no window).
- Produces: five sections switched by `location.hash` and `smg://page`:
  - **Réglages** — form for `SettingsView` (number inputs with min/max as the validation, textarea one app per line, radio « Collage des fichiers : à la demande (recommandé) / dès la réception »), « Enregistrer » → `save_settings`; field errors shown next to their field; `message` shown in a banner. Inline budget and entry limit shown read-only: « Contenu joint : 2 Mio au plus ; fichiers : 10 000 éléments au plus. » `updates_locked` → checkbox disabled with « Désactivé par la stratégie de l'organisation. »
  - **Machines** — table name / état / partage (checkbox → `set_sharing`) / « Révoquer » (`confirm()` « Révoquer {nom} ? Elle ne pourra plus se connecter au groupe. ») ; a member whose introducer is revoked carries « introduite par une machine révoquée : à vérifier » ; « Avancé » with « Quitter le groupe » and « Nouvelle identité » (both confirmed). Refreshed on `smg://etat`.
  - **Ajouter une machine** — `open_pairing` on show; the code in 48 px digits, a countdown, « Sur l'autre machine : Rejoindre un groupe, puis saisissez ce code. » ; on `smg://etat` re-reads members and shows « {nom} a rejoint le groupe. » when a new one appears; expiry → « Code expiré » + « Nouveau code ».
  - **Rejoindre un groupe** — `nearby` every 3 s while this section is visible (stopped otherwise), radio list « nom (adresse) », or « Adresse (IP ou nom, port facultatif) », 6-digit code input (`inputmode="numeric"`, spaces accepted), « Rejoindre » → `join`; result or error in a banner.
  - **À propos** — version, update status (`app_info`), the Deskflow checklist (Task 12 copy: TLS activé, partage du presse-papiers désactivé, réseau local seulement).
- Rules: all text from Rust goes through `textContent` / `value`; no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, inline `on*=` attributes or inline `<script>`/`style` (CSP); every `invoke` rejection is shown as text. System font stack, light/dark through `prefers-color-scheme`, keyboard reachable, labels tied to inputs.

- [ ] **Step 1: Write the failing test** (`tests/ui_static.rs`)

```rust
#[test] fn every_invoked_command_exists() {
    // regex invoke\(\s*["']([a-z_]+)["'] over ui/app.js -> each name in smg_app::shell::commands::COMMANDS,
    // and each COMMANDS entry is invoked at least once.
}
#[test] fn ui_never_builds_html_from_strings() {                           // Review Focus 1
    let js = read("ui/app.js");
    for bad in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"] {
        assert!(!js.contains(bad), "{bad}");
    }
    let html = read("ui/index.html");
    assert!(!Regex::new(r"\son[a-z]+\s*=").unwrap().is_match(&html));
    assert!(!html.contains("<script>") && !html.contains("style=\""));
}
#[test] fn no_external_resource() { /* no "http://" or "https://" in ui/*; index.html loads only app.css and app.js */ }
#[test] fn all_sections_exist() { /* index.html has id="reglages", "machines", "ajouter", "rejoindre", "a-propos" */ }
```

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p smg-app --test ui_static`
Expected: FAIL (placeholder page has no sections, no invocations).

- [ ] **Step 3: Write the three files**

- [ ] **Step 4: Run the tests and build**

Run: `cargo test -p smg-app && cargo build -p smg-app`
Expected: 4 tests pass. **Human gate:** in the running app, each section works against a second machine (or a second `smg-app` from another data dir is impossible because of the lock: use `smg --data-dir <tmp> --port 47601` as the peer).

- [ ] **Step 5: Commit**

```bash
git add crates/smg-app
git commit -m "feat(app): settings window (static HTML, no build step)"
```

---

### Task 9: Notifications and autostart

**Files:**
- Modify: `crates/smg-app/src/messages.rs`, `crates/smg-app/Cargo.toml` (`tauri-plugin-notification`, `windows-registry`), `crates/smg-app/src/shell/mod.rs` (the capability file is unchanged: notifications are sent from Rust only)
- Create: `crates/smg-app/src/autostart.rs`, `crates/smg-app/src/shell/notify.rs`

**Interfaces:**
- Consumes: `NodeEvent` (incl. `TransferFailed`, `Received`, `MemberJoined.sharing_enabled`), `Config::{autostart, notify_received}`.
- Produces:

```rust
// messages.rs
pub const TITLE: &str = "Share My Glue";
#[derive(Debug, PartialEq)] pub struct Toast { pub body: String }
/// §6.7 notifications; None for events that only update the tray.
pub fn toast_for(event: &NodeEvent, name: impl Fn(&DeviceId) -> String) -> Option<Toast>;
pub const RECEIVED_MIN_GAP: Duration = Duration::from_secs(10);
pub struct ReceivedLimiter { /* last instant per peer */ }
impl ReceivedLimiter { pub fn new() -> Self; pub fn allow(&mut self, from: DeviceId, now: Instant) -> bool; }

// autostart.rs
pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE: &str = "ShareMyGlue";
pub fn command_line(exe: &Path) -> String;          // "\"<exe>\" --demarrage"
pub struct RunKey { subkey: String }                // HKCU only
impl RunKey {
    pub fn user_run() -> RunKey;
    pub fn at(subkey: &str) -> RunKey;              // tests
    pub fn get(&self) -> io::Result<Option<String>>;
    pub fn set(&self, data: &str) -> io::Result<()>;
    pub fn remove(&self) -> io::Result<()>;          // absent is Ok
}
/// wanted -> value == command_line(exe) (written if absent or different); !wanted -> removed.
pub fn reconcile(key: &RunKey, wanted: bool, exe: &Path) -> io::Result<()>;
```

Mapping (`toast_for`), names cleaned: `TransferFailed(f)` → the seven plan-3 « Collage impossible : … » texts; `Skipped(TooLarge)` → « Contenu non partagé : trop volumineux (2 Mio au maximum). » ; `Skipped(ImageTooLarge)` → « Image non partagée : trop volumineuse. » ; `Skipped(FilesTooLarge)` → « Fichiers non partagés : taille maximale dépassée ou plus de 10 000 éléments. » ; `Skipped(FilesUnsupported)` → « Fichiers non partagés : lien, nom ou chemin non pris en charge, ou fichier illisible. » ; `Skipped(TextOnly)` → « Contenu non partagé : le mode texte seul est activé. » ; `MemberJoined { sharing_enabled: true }` → « {nom} a rejoint le groupe via {via}. » (via self: « {nom} a rejoint le groupe. ») ; `sharing_enabled: false` → « {nom} a rejoint le groupe via {via}. Partage désactivé : activez-le dans Machines si vous reconnaissez cette machine. » ; `MemberRevoked` → « {nom} a été révoquée du groupe. » ; `SelfRevoked` → « Cette machine a été révoquée du groupe. Réglages > Machines > Nouvelle identité pour la rajouter. » ; `IncompatiblePeer` → « {nom} utilise une version incompatible de Share My Glue : mettez-la à jour. » (once per peer per run, the shell keeps a set) ; `Received { from }` → « Contenu reçu de {nom}. » (only when `notify_received` and the limiter allows) ; `PeerConnected`, `PeerDisconnected`, `RateLimited`, `Malformed` → `None` (logged).

Shell: the event task calls `toast_for` and `app.notification().builder().title(TITLE).body(..).show()`; failures logged at warn. Autostart: `reconcile(user_run(), config.autostart, current_exe)` at start and after each successful `save_settings`; errors logged, shown in the save banner « Démarrage automatique non modifié : {erreur} ».

- [ ] **Step 1: Write the failing tests**

```rust
// messages.rs
#[test] fn notifications_cover_section_6_7() {
    // TransferFailed(SourceGone), Skipped(TooLarge), MemberJoined, MemberRevoked -> Some with the exact texts;
    // PeerConnected, Skipped(RateLimited(x)) -> None; a name "a\u{202e}b" appears as "ab".
}
#[test] fn received_toasts_are_rate_limited() {                            // Review Focus 4
    // allow(A, t0) true; allow(A, t0 + 9 s) false; allow(B, t0 + 1 s) true; allow(A, t0 + 10 s) true;
    // 1000 calls for A within 9 s -> exactly 1 true.
}
// autostart.rs (scratch subkey Software\ShareMyGlue-tests\<random>\Run, deleted in a drop guard)
#[test] fn command_line_quotes_the_path() {
    assert_eq!(command_line(Path::new(r"C:\Users\x\AppData\Local\Share My Glue\smg-app.exe")),
               r#""C:\Users\x\AppData\Local\Share My Glue\smg-app.exe" --demarrage"#);
}
#[test] fn reconcile_sets_and_removes() { /* wanted -> get == Some(command_line); !wanted -> None; twice -> no error */ }
#[test] fn reconcile_rewrites_stale_path() {                                // Review Focus 5
    // set("\"C:\\old\\smg-app.exe\" --demarrage"); reconcile(wanted, new exe) -> get == command_line(new exe).
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-app messages:: autostart::`
Expected: compile error, `toast_for` not found.

- [ ] **Step 3: Implement messages, the limiter, autostart and the shell wiring**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-app && cargo build -p smg-app`
Expected: 5 new tests pass. **Human gate:** a revoked peer and a failed paste show Windows toasts titled « Share My Glue »; after a reboot the app is in the tray.

- [ ] **Step 5: Commit**

```bash
git add Cargo.lock crates/smg-app
git commit -m "feat(app): Windows notifications and per-user autostart"
```

---

### Task 10: Signed updates, policy key, release documentation

**Files:**
- Create: `crates/smg-app/src/update.rs`, `crates/smg-app/src/shell/updater.rs`, `crates/smg-app/tests/updater_signature.rs`, `docs/publication.md`
- Modify: `crates/smg-app/Cargo.toml` (`tauri-plugin-updater = { default-features = false, features = ["native-tls"] }`; dev `minisign`, `tauri` feature `test`), `crates/smg-app/tauri.conf.json` (`plugins.updater.windows.installMode = "passive"`), `crates/smg-app/src/shell/{mod.rs,tray.rs}`, `crates/smg-app/src/app_core.rs` (`app_info` status)

**Interfaces:**
- Consumes: `Config::updates_enabled`, `RunKey`-style registry reads (`windows-registry`), `tray_model::menu_model(.., update_version)`.
- Produces:

```rust
pub const BUILD_ENDPOINT: Option<&str> = option_env!("SMG_UPDATE_ENDPOINT");
pub const BUILD_PUBKEY: Option<&str> = option_env!("SMG_UPDATER_PUBKEY");
pub const POLICY_SUBKEY: &str = r"Software\Policies\ShareMyGlue";
pub const POLICY_VALUE: &str = "DisableUpdates";
pub const CHECK_DELAY: Duration = Duration::from_secs(60);
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
#[derive(Debug, Clone, PartialEq)] pub struct UpdateSource { pub endpoint: String, pub pubkey: String }
/// Both set and non-blank, endpoint starts with "https://", pubkey is base64 that decodes to text
/// starting with "untrusted comment:" (minisign public key file). Else None.
pub fn update_source(endpoint: Option<&str>, pubkey: Option<&str>) -> Option<UpdateSource>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatePolicy { Enabled, DisabledBySetting, DisabledByPolicy, NotConfigured }
/// Policy (either hive == 1) wins over everything, then NotConfigured, then the setting.
pub fn update_policy(setting: bool, hklm: Option<u32>, hkcu: Option<u32>, configured: bool) -> UpdatePolicy;
/// DWORD under HKLM / HKCU\<subkey>; None if absent or not a DWORD.
pub fn read_policy_dword(hive: Hive, subkey: &str, value: &str) -> Option<u32>;
pub fn status_text(p: UpdatePolicy, ready: Option<&str>) -> String;
```

`status_text`: « Mises à jour automatiques activées. » / « … désactivées dans les réglages. » / « … désactivées par la stratégie de l'organisation (Intune / GPO). » / « … non configurées pour cette version. » ; ready → « Mise à jour {v} prête : menu de l'icône > Installer la mise à jour. »

`shell/updater.rs` loop: wait `CHECK_DELAY`; each round re-reads the policy and the setting; if `Enabled`: `app.updater_builder().pubkey(src.pubkey).endpoints(vec![src.endpoint.parse()?])?.build()?.check().await`; `Some(update)` → `update.download(|_, _| {}, || {}).await` (signature verified there by the plugin; an error is logged with its kind and retried next round) → keep `Ready { update, bytes }`, toast « Mise à jour {v} prête. », `refresh` the tray. Click on the tray item: re-check the policy (`DisabledByPolicy` → toast « Mise à jour bloquée par la stratégie de l'organisation. » and drop it), `core.shutdown()`, `update.install(bytes)` (the NSIS installer runs passive and restarts the app), `app.exit(0)` if install returns. `NotConfigured` builds never contact anything.

`docs/publication.md` (French, the human gates of §12, exact commands):
1. **Clé de mise à jour** : `cargo tauri signer generate -w "%USERPROFILE%\.smg\smg-updater.key"` on the release PC, strong password in a password manager, back up the key offline; never in the repo (`.gitignore` gets `*.key`); losing it means installed copies can no longer be updated.
2. **Serveur** : any static HTTPS host the user controls (choice left open, §12); layout `https://<hôte>/smg/latest.json` + installer + `.sig`; `latest.json` format of the Tauri updater (`version`, `notes`, `pub_date`, `platforms."windows-x86_64".{signature,url}`).
3. **Signature de code** : certificate (OV/EV or Azure Trusted Signing); `bundle.windows.certificateThumbprint`, `digestAlgorithm: "sha256"`, `timestampUrl`, or `signCommand` for a cloud HSM, in a local `release.conf.json` not committed.
4. **Compilation de publication** (PowerShell): set `SMG_UPDATER_PUBKEY` (content of `smg-updater.key.pub`), `SMG_UPDATE_ENDPOINT`, `TAURI_SIGNING_PRIVATE_KEY` (path or content), `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`; `cargo tauri build --config release.conf.json` with `bundle.createUpdaterArtifacts: true`; check `signtool verify /pa`; upload; test from an older installed version.
5. **Postes gérés (Intune)** : `reg add HKLM\Software\Policies\ShareMyGlue /v DisableUpdates /t REG_DWORD /d 1 /f` (or an Intune Settings Catalog / custom OMA-URI registry policy); per-user alternative under HKCU; then IT deploys new installers itself.
6. **Vérification du refus** : publish a `latest.json` whose signature belongs to another key → the app logs « signature » and installs nothing.

- [ ] **Step 1: Write the failing tests**

```rust
// update.rs
#[test] fn source_requires_https_and_a_minisign_key() {
    let key = base64("untrusted comment: minisign public key\nRWQ...\n");
    assert!(update_source(Some("https://h/smg/latest.json"), Some(&key)).is_some());
    assert!(update_source(Some("http://h/latest.json"), Some(&key)).is_none());
    assert!(update_source(None, Some(&key)).is_none());
    assert!(update_source(Some("https://h/x"), Some("PLACEHOLDER")).is_none());
    assert!(update_source(Some(" "), Some(&key)).is_none());
}
#[test] fn policy_wins() {
    use UpdatePolicy::*;
    assert_eq!(update_policy(true, Some(1), None, true), DisabledByPolicy);
    assert_eq!(update_policy(true, None, Some(1), true), DisabledByPolicy);
    assert_eq!(update_policy(true, Some(0), None, false), NotConfigured);
    assert_eq!(update_policy(false, None, None, true), DisabledBySetting);
    assert_eq!(update_policy(true, Some(0), Some(2), true), Enabled);
}
#[test] fn policy_dword_is_read_from_hkcu() {
    // scratch HKCU\Software\ShareMyGlue-tests\<random>: absent -> None; DWORD 1 -> Some(1); a string "1" -> None.
}
#[test] fn build_without_env_is_not_configured() { /* in tests BUILD_ENDPOINT is None -> update_source(..) None */ }

// tests/updater_signature.rs  (tauri::test::mock_builder + plugin; local HTTP server on 127.0.0.1 serving
// latest.json and the payload; keys generated in the test with `minisign::KeyPair::generate_unencrypted_keypair`,
// never written to disk; plain http allowed through the builder's insecure-transport option in this test only)
#[tokio::test] async fn good_signature_downloads() { /* check() -> Some(v 9.9.9); download() == payload bytes */ }
#[tokio::test] async fn tampered_payload_is_refused() { /* one byte flipped after signing -> download() Err */ }
#[tokio::test] async fn other_key_is_refused() { /* signed with key B, app trusts key A -> Err */ }
```

If the plugin cannot run on the mock runtime, keep the three tests' intent as the human gate in `docs/publication.md` step 6 and report it (smallest adaptation rule).

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-app update:: && cargo test -p smg-app --test updater_signature`
Expected: compile error, `update_source` not found.

- [ ] **Step 3: Implement `update.rs`, the updater loop, the tray item, `app_info`, `docs/publication.md`, `.gitignore` entry**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-app && cargo build -p smg-app && cargo tree -i aws-lc-rs`
Expected: 7 new tests pass; no `aws-lc-rs`. **Human gates:** publication steps 1–6 of `docs/publication.md`.

- [ ] **Step 5: Commit**

```bash
git add .gitignore Cargo.lock crates/smg-app docs/publication.md
git commit -m "feat(app): signed updates with policy switch and release guide"
```

---

### Task 11: Hardening — property tests of every peer-fed decoder; optional fuzz targets

**Files:**
- Modify: `Cargo.toml` (`exclude = ["spikes", "fuzz"]`, `[workspace.dependencies] proptest`), `crates/smg-proto/Cargo.toml`, `crates/smg-core/Cargo.toml` (dev `proptest`), `crates/smg-proto/src/lib.rs` (tests), `crates/smg-core/src/clipboard/windows.rs` (tests of `parse_dropfiles`)
- Create: `crates/smg-core/tests/robustness.rs`, `fuzz/Cargo.toml`, `fuzz/README.md`, `fuzz/fuzz_targets/{envelope,manifest,cf_html,png,dib,membership}.rs`

**Interfaces:**
- Consumes (public unless noted): `read_frame`, `read_frame_max`, `v1::Envelope::decode`, `SyncEngine::handle(SyncInput::Remote { .. })`, `FileManifest::from_proto`, `ImageRef::from_proto`, `parse_request`, `parse_cf_html`, `parse_rtf_block`, `png_dimensions`, `decode_png`, `dib_to_rgba`, `parse_dropfiles` (private: in-module test), `Membership::merge`, `MembershipSync::decode`, `host_handshake`, `join_handshake`, `peer_from_txt`, `PairingCode::parse`.
- Produces: helper strategies in `robustness.rs`: `fn mutated(seed: Vec<u8>) -> impl Strategy<Value = Vec<u8>>` (bit flips, byte overwrites, truncation, insertion of 0x00/0xFF runs, length-varint inflation; 1–8 edits) and `fn any_offer() -> impl Strategy<Value = Offer>` (every field optional: text up to 4 KiB with control/bidi chars, html/rtf/png bytes from `mutated(valid seed)`, `files` with 0–40 entries of 0–40 arbitrary path components incl. `..`, `CON`, `:`, U+202E, sizes up to u64::MAX, hashes of 0–40 bytes, `image` with arbitrary fields). `ProptestConfig { cases: 256, failure_persistence: None, .. }` (no files written), `timeout` 5 s per case.

Properties (one `proptest!` per line):
1. `read_frame` on arbitrary bytes (and a 4-byte prefix declaring up to `u32::MAX`): returns, never allocates more than `MAX_FRAME_LEN` (a reader that counts requested bytes stops there), `TooLarge` for declared length > `MAX_FRAME_LEN`.
2. `Envelope::decode` on arbitrary and mutated valid envelopes (one seed per body: Hello, Offer with every part, MembershipSync, FetchRequest, FetchResponse): no panic; `Ok` re-encodes and decodes to an equal value.
3. `SyncEngine::handle(Remote { offer: any_offer() })` on a fresh engine with expiry on: no panic; every `Write`/`WriteOnDemand` has `inline_len() <= MAX_INLINE_BYTES`, a manifest whose every component is `name_allowed` and total ≤ cap, an image passing `dimensions_allowed`; text contains no NUL.
4. `FileManifest::from_proto` on arbitrary `FileList`: `Ok` ⇒ structure rules of plan 3 hold (re-checked by an independent model in the test: parents first, depth, length, no case duplicates); `ImageRef::from_proto` `Some` ⇒ size in 1..=50 Mio, 32-byte hash.
5. `parse_request` on arbitrary `FetchRequest`: `Ok` only for a 16-byte offer id and one item.
6. `parse_cf_html` / `parse_rtf_block` on arbitrary and mutated valid blocks: no panic; `Some(html)` ⇒ fragment offsets inside the block.
7. `png_dimensions`, `decode_png`, `dib_to_rgba` on mutated valid PNG/DIB seeds (and headers declaring 65 535 × 65 535): no panic, under 2 s, `Ok` ⇒ dimensions allowed and buffer length = w × h × 4.
8. `parse_dropfiles` (in `windows.rs`) on arbitrary and mutated valid blocks: no panic; `Some` ⇒ ≤ `MAX_ENTRIES` paths, none empty.
9. `Membership::merge` of arbitrary `SignedEntry` vectors (random payloads and mutated valid entries) into a 3-member group: no panic; `active_members()` unchanged unless an entry carries a valid signature from a member (none can in random data).
10. `host_handshake` fed arbitrary bytes over `tokio::io::duplex` (and `join_handshake` likewise): returns `Err` within 2 s, never `Ok`.
11. `peer_from_txt` on arbitrary properties and `PairingCode::parse` on arbitrary strings: no panic; `Some(code)` ⇒ exactly 6 ASCII digits.

`fuzz/`: `cargo-fuzz` layout (`libfuzzer-sys`, `smg-core`/`smg-proto` path deps, `[workspace]` empty table so it stays standalone), one target per file above using public APIs only. `fuzz/README.md` (French): `cargo install cargo-fuzz`, `rustup toolchain install nightly`, `cargo +nightly fuzz run envelope -- -max_total_time=600`, where crashes land, how to turn one into a regression test; « Facultatif, non exécuté par la CI. »

- [ ] **Step 1: Write the property tests** (the 11 properties above)

- [ ] **Step 2: Run them**

Run: `cargo test -p smg-proto && cargo test -p smg-core --features test-util --test robustness && cargo test -p smg-core clipboard::windows`
Expected: they compile and run. Any failure is a real bug: fix it in the owning module in this task with a named regression test (`regression_<short description>`) and note it in the report. The whole suite runs in under 90 s in debug.

- [ ] **Step 3: Add `fuzz/`**

- [ ] **Step 4: Run everything**

Run: `cargo test --workspace --all-features && cargo clippy --workspace --all-targets --all-features -- -D warnings`
Expected: pass, no warnings; `fuzz/` is not built by the workspace.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates fuzz
git commit -m "test: property-based robustness of every peer-fed decoder; optional fuzz targets"
```

---

### Task 12: Deskflow (v1.5) — documentation and one-time reminder

**Files:**
- Create: `docs/deskflow.md`, `crates/smg-app/src/deskflow.rs`
- Modify: `crates/smg-app/src/shell/mod.rs`, `crates/smg-app/ui/index.html` (À propos checklist, if not already final)

**Interfaces:**
- Consumes: `NodeHandle::apply_config` (to set `deskflow_reminder_shown`), the notification path of Task 9.
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum KvmTool { Deskflow, Synergy, Barrier, InputLeap }
#[derive(Debug, Clone, PartialEq)] pub struct Detection { pub tool: KvmTool, pub clipboard_sharing: Option<bool> }
/// Server config grammar ("section: options" … "end"): the last `clipboardSharing = true|false`
/// inside an options section (keys and values ASCII-case-insensitive, `#` comments); None if absent.
pub fn clipboard_sharing_in_server_config(text: &str) -> Option<bool>;
/// Settings INI (QSettings style): value of a `clipboardSharing` key in any section, or the path of the
/// server config from keys `configFile` / `externalConfigFile` / `serverConfigFile`.
pub fn ini_hints(text: &str) -> (Option<bool>, Option<PathBuf>);
pub struct DetectEnv { pub local_app_data: PathBuf, pub app_data: PathBuf, pub program_data: PathBuf,
                       pub program_files: Vec<PathBuf>, pub uninstall_names: Vec<String> }
/// Installed when an uninstall DisplayName starts with the tool name (case-insensitive) or its folder
/// exists in program_files; sharing read from <local_app_data|app_data|program_data>\<Tool>\*.conf|*.ini|*.sgc
/// (files ≤ 1 MiB, not following links), INI first, then the referenced server config.
pub fn detect(env: &DetectEnv) -> Vec<Detection>;
pub fn detect_env() -> DetectEnv;                         // real folders + HKCU/HKLM Uninstall names
/// Any detection whose sharing is not Some(false), and not already shown.
pub fn should_remind(found: &[Detection], already_shown: bool) -> bool;
pub fn reminder_text(tool: KvmTool) -> String;
```

Folder names: `Deskflow`, `Synergy`, `Barrier`, `InputLeap`. Reminder: « {Outil} est installé sur cette machine. Désactivez son partage du presse-papiers (Deskflow : Réglages du serveur > décocher « Partage du presse-papiers ») pour éviter les conflits avec Share My Glue. Voir la documentation Deskflow de Share My Glue. » The shell runs `detect(&detect_env())` on the blocking pool 30 s after start, once per run; when `should_remind` → toast, then `apply_config` with `deskflow_reminder_shown = true`. Detection reads only; it never changes Deskflow's settings.

`docs/deskflow.md` (French) sections: Pourquoi Deskflow (clavier/souris partagés, v1.5, aucun code dans Share My Glue) ; Installation (site officiel / page des versions GitHub, ou `winget search Deskflow` — vérifier l'identifiant du paquet avant d'installer) ; Rôles serveur et client ; **TLS activé** et vérification de l'empreinte du certificat au premier appairage (comparer l'empreinte affichée sur les deux PC) ; **partage du presse-papiers désactivé** côté serveur (option de l'interface, ou `clipboardSharing = false` dans `section: options` d'un fichier de configuration) — sinon les deux outils écrivent le presse-papiers et peuvent se renvoyer les copies ; disposition des écrans ; pare-feu : port TCP de Deskflow (24800 par défaut) sur le profil Privé seulement, jamais hors du réseau local ; le risque (§8.3 : le serveur Deskflow peut taper sur les autres machines, c'est une prise de contrôle complète) ; mode service (écran de verrouillage, fenêtres UAC) seulement si nécessaire, car il tourne avec des privilèges élevés ; le rappel automatique de Share My Glue et comment le revoir (`deskflow_reminder_shown = false` dans `config.toml`).

- [ ] **Step 1: Write the failing tests** (in `deskflow.rs`, temp-dir `DetectEnv`)

```rust
#[test] fn server_config_option_is_read() {
    let t = "section: screens\n a:\nend\nsection: options\n  # comment\n  clipboardSharing = true\n  ClipboardSharing = FALSE\nend\n";
    assert_eq!(clipboard_sharing_in_server_config(t), Some(false));
    assert_eq!(clipboard_sharing_in_server_config("section: screens\nclipboardSharing = false\nend"), None);
    assert_eq!(clipboard_sharing_in_server_config(""), None);
}
#[test] fn ini_hints_find_value_and_path() { /* "[core]\nclipboardSharing=false" -> (Some(false), None); "configFile=C:/x/s.conf" -> path */ }
#[test] fn detection_by_uninstall_name_or_folder() {
    // uninstall ["Deskflow 1.20"] -> [Deskflow, None]; program_files/Barrier exists -> Barrier; nothing -> [].
}
#[test] fn sharing_off_in_config_means_no_reminder() {
    // local_app_data/Deskflow/Deskflow.conf with configFile -> server.conf "clipboardSharing = false" ->
    // Some(false); should_remind == false; with true or absent -> true; already_shown -> false.
}
#[test] fn hostile_files_are_bounded() { /* a 2 MiB .conf is skipped; invalid UTF-8 -> lossy, no panic */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-app deskflow::`
Expected: compile error, module `deskflow` not found.

- [ ] **Step 3: Implement `deskflow.rs`, the shell hook and `docs/deskflow.md`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-app && cargo build -p smg-app`
Expected: 5 new tests pass. **Human gate:** with Deskflow installed and clipboard sharing on, the reminder appears once; after switching it off and resetting the flag, it does not (confirms the INI keys of the installed Deskflow version; adjust `ini_hints` keys if they differ).

- [ ] **Step 5: Commit**

```bash
git add crates/smg-app docs/deskflow.md
git commit -m "feat(app): Deskflow guide and one-time clipboard-sharing reminder"
```

---

### Task 13: Per-user NSIS installer, installation guide, manual test matrix

**Files:**
- Modify: `crates/smg-app/tauri.conf.json`, `crates/smg-app/tests/conf.rs`, `README.md`
- Create: `docs/installation.md`, `docs/tests-manuels.md`

**Interfaces:**
- Consumes: everything above.
- Produces: `tauri.conf.json` `bundle`: `active: true`, `targets: ["nsis"]`, `publisher` « Share My Glue », `shortDescription`, `windows.nsis: { installMode: "currentUser", languages: ["French"], displayLanguageSelector: false, startMenuFolder: "Share My Glue" }`, `windows.webviewInstallMode: { type: "downloadBootstrapper", silent: true }` (Windows 11 ships WebView2; the bootstrapper runs only if it is missing), `createUpdaterArtifacts: false` (release overrides it, Task 10). The product name gives the install folder `%LOCALAPPDATA%\Share My Glue\`, distinct from the data folder `%LOCALAPPDATA%\ShareMyGlue\`; the uninstaller's « supprimer les données » removes only Tauri's WebView data, never `ShareMyGlue\` (documented).

- [ ] **Step 1: Write the failing test** (`tests/conf.rs`)

```rust
#[test] fn installer_is_per_user_nsis() {
    let b = &conf()["bundle"];
    assert_eq!(b["targets"], json!(["nsis"]));
    assert_eq!(b["windows"]["nsis"]["installMode"], json!("currentUser"));
    assert_eq!(b["createUpdaterArtifacts"], json!(false));
    assert!(conf()["productName"].as_str().unwrap() != "ShareMyGlue"); // install dir must not be the data dir
}
#[test] fn updater_installs_passively() { assert_eq!(conf()["plugins"]["updater"]["windows"]["installMode"], json!("passive")); }
```

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p smg-app --test conf`
Expected: FAIL, `bundle.targets` missing.

- [ ] **Step 3: Configure the bundle; write `docs/installation.md`, `docs/tests-manuels.md`, update `README.md`**

`docs/installation.md` (French): installer sans droits administrateur ; où vont le programme et les données ; règle de pare-feu par programme, une seule fois avec élévation (PowerShell administrateur) :
`New-NetFirewallRule -DisplayName "ShareMyGlue" -Direction Inbound -Action Allow -Protocol UDP -Program "$env:LOCALAPPDATA\Share My Glue\smg-app.exe" -Profile Private,Domain -RemoteAddress LocalSubnet` (à lancer depuis la session de l'utilisateur concerné pour que le chemin soit le sien ; pour Intune/GPO, le même chemin développé par utilisateur) ; profil réseau Privé ; mises à jour et clé de stratégie (renvoi vers `publication.md`) ; démarrage automatique ; désinstallation ; `smg` (CLI) reste un outil de diagnostic, non installé.

`docs/tests-manuels.md` (French) — the checklist of every human gate, each with how to run it and the expected result:
1. **Matrice §10** on two real PCs: for each of Notepad, Word, Excel, Outlook, Teams, Chrome, Edge, Explorateur, Outil Capture d'écran — as **source** on A and as **destination** on B, with **Win+V activé puis désactivé** — the content kinds that apply (texte, texte mis en forme, image, fichiers/dossiers), in `differe` then `immediat`; expected result per cell, a blank column « OK / remarque » to fill. Includes plan 3's delayed-rendering rows (Win+V or right-click without paste triggers no download; closing smg-app on B with an unpasted offer empties the clipboard; source gone → notification in < 10 s; 50 Mio paste time wired/Wi-Fi; throughput ≥ 80 % of `quic-echo`).
2. **Spike** (`docs/superpowers/specs/2026-11-26-spike-results.md`) and the `file_transfer` choice.
3. **Tests du presse-papiers réel** : `cargo test -p smg-core --test clipboard_windows -- --ignored --test-threads=1` (plans 1–3).
4. **Fichiers OneDrive** présents localement partagés ; fichier « cloud uniquement » refusé sans téléchargement.
5. **Deux grandes captures d'écran copiées coup sur coup** : la seconde arrive (plan 2).
6. **Ressources au repos** : after 10 min idle with the window closed, Task Manager (Détails) or `Get-Process smg-app, msedgewebview2 -ErrorAction SilentlyContinue | Select Name, Id, @{n='Privé (Mo)';e={[math]::Round($_.PrivateMemorySize64/1MB,1)}}, CPU` — smg-app < 50 Mo privés, CPU ≈ 0 %; after opening then closing Réglages, the `msedgewebview2` processes of smg-app disappear within 30 s.
7. **Application** : first launch opens « Rejoindre un groupe » ; three icon states ; pause/resume ; machines submenu ; second launch refused ; port change restarts the app ; autostart after reboot ; notifications of §6.7 ; « contenu reçu de X » with the option ; text-only, per-peer sharing, direct-pairing option across three PCs.
8. **Installateur** : `cargo tauri build` (downloads NSIS — human step if blocked), install without UAC prompt, Start menu entry, uninstall keeps `%LOCALAPPDATA%\ShareMyGlue\`.
9. **Mises à jour** : `docs/publication.md` steps 1–6 ; policy key HKLM and HKCU each disable checks (status text in À propos).
10. **Deskflow** reminder (Task 12 gate) and `docs/deskflow.md` walkthrough on two PCs.
11. **Fuzzing facultatif** (`fuzz/README.md`, nightly).
12. **DLP / conformité** (M11) : validation with IT before deployment on managed PCs.

`README.md`: the application (`smg-app`) is the normal way to use share-my-glue; `smg` stays a diagnostic tool; links to `docs/installation.md`, `docs/deskflow.md`, `docs/tests-manuels.md`, `docs/publication.md`; the « Tests manuels à faire » section moves to `docs/tests-manuels.md` (README keeps a link).

- [ ] **Step 4: Run the checks**

Run: `cargo test --workspace --all-features && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo install tauri-cli --locked && cargo tauri build --no-bundle` (from `crates/smg-app`)
Expected: tests and clippy pass; release `smg-app.exe` built without bundling. **Human gate:** `cargo tauri build` produces `target\release\bundle\nsis\Share My Glue_<version>_x64-setup.exe` (needs the NSIS download) and the `docs/tests-manuels.md` checklist.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-app README.md docs/installation.md docs/tests-manuels.md
git commit -m "feat(app): per-user NSIS installer, installation guide and manual test matrix"
```

---

## Spec coverage

| Spec | Task |
|---|---|
| §5 Tauri hosts the core, one process, one instance (named mutex), WebView on demand | 5, 6 (decisions 1, 8) |
| §6.5 excluded apps configurable; pause from the tray | 1, 7, 6 |
| §6.6 pairing code display and code entry, manual address, revocation | 7, 8 |
| §6.7 tray with three states, menu, settings (name, port, caps, exclusions, autostart, peers + revocation), notifications | 5, 6, 7, 8, 9 |
| §6.8 errors surfaced as notifications | 9 |
| §7 idle CPU ≈ 0 %, memory < 50 MB, WebView only while open | 4, 6, 13 (manual) |
| §7 signed per-user installer; signed, verified, disableable updates (setting, policy key) | 10, 13; signing = human gate |
| §8 M3 per-peer sharing, « contenu reçu de X » ; M4 direct pairing ; M7 robustness of decoders ; M9 firewall per program, Private/Domain, local subnet ; M10 ; M11 text-only | 2, 3, 9, 11, 13, 10 |
| §8.3 / §9 Deskflow page, optional detection | 12 |
| §10 jalon 4: fuzzing, two-PC manual matrix | 11, 13 |
| §11 NSIS chosen | 13 (decision 7) |
| §12 code signing, update host | 10 (`docs/publication.md`, human gates) |

**Deferred:** virtual files (v1.1); Linux (v2); a TCP fallback if the spike shows UDP blocked (§12, decided by the spike); renaming a machine inside a group (needs a membership rename entry).
