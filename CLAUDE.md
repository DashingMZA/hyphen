# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Hyphen shares the clipboard between up to 10 Windows 11 PCs on the same LAN (QUIC with mutual TLS, pairing by 6-digit code). Windows only: Win32 clipboard, DPAPI, Windows firewall. The scope is deliberately small; widening it (Internet relay, other platforms) needs a discussion first.

The project language is **English** (code, comments, commits, docs). The app's UI is localized (English, the reference, and French; see "UI texts" below); the `hyphen` CLI is English only (mainly `hyphen-cli/src/display.rs`).

## Commands

Checks, as CI runs them (CI also sets `HYPHEN_TEST_TIME_SCALE=3` and installs NSIS):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
```

CI also runs `cargo deny check` (`deny.toml`) and fails if `aws-lc` enters the dependency tree (the rustls crypto provider is `ring`; check new dependencies' default features).

Single tests:

```sh
cargo test -p hyphen-core --test node_e2e <name_filter>
cargo test -p hyphen-core --lib <name_filter>
cargo test -p hyphen-app --test conf <name_filter>
```

- `HYPHEN_TEST_TIME_SCALE=3` widens the wall-clock bounds of timing tests.
- The NSIS firewall hook tests in `conf.rs` use `HYPHEN_MAKENSIS=<path to makensis.exe>`, which then makes them mandatory. Without it they use the NSIS downloaded by Tauri (`%LOCALAPPDATA%\tauri\NSIS`) and are skipped only if it is absent.
- Run tests without `HYPHEN_UPDATE_ENDPOINT` / `HYPHEN_UPDATER_PUBKEY` set: they are compiled into the app, and the "no update source" check is then skipped.
- Real clipboard tests are `#[ignore]` and **overwrite the machine's clipboard**: `cargo test -p hyphen-core --test clipboard_windows -- --ignored --test-threads=1`. On a PC where File Explorer or `msrdc` read delayed formats at once, three of them can fail even without any change (`deferred_files_render_on_first_read_only`, `expiry_keeps_a_delayed_image_unrendered`, `local_copy_produces_a_snapshot`); the others pass.

Build and run:

```sh
cargo build --release -p hyphen-app     # tray app, hyphen-app.exe
cargo run -p hyphen-cli -- --data-dir <folder> --port <port> [--no-mdns] [--verbose]
cd crates/hyphen-app && cargo tauri build     # unsigned NSIS installer (needs tauri-cli)
```

The app and the CLI cannot share a data folder (single-instance lock). The default is `%LOCALAPPDATA%\HyphenData`, so give the CLI its own `--data-dir` and `--port` when the app is running.

Fuzzing (`fuzz/`, nightly, optional) and `spikes/` are outside the workspace. Behaviour that cannot be automated (real clipboard, two PCs, installer, updates) is covered by `docs/manual-testing.md`.

## Architecture

Crates: `hyphen-proto` (protobuf and framing) → `hyphen-core` (everything about the node) → two front ends, `hyphen-app` (Tauri tray app, the product) and `hyphen-cli` (`hyphen.exe`, diagnostic tool, not installed).

### Core: one owner task, pure decisions, I/O at the edges

- `node.rs`: **one central task owns all the state** (membership log, sync engine, connections, pairing window, dial schedule) and must never block. I/O runs in its own tasks and reports back on a single channel; front ends talk to it through `NodeHandle` and receive `NodeEvent`s. Saving the membership log is the deliberate exception, done in order on that task.
- `sync.rs`: **sans-I/O** engine, `SyncInput` → `SyncEffect`. It never reads the clock (time arrives as arguments). Rules about what is shared, ordering, expiry and rate limits belong here; the node only executes the effects.
- `clipboard/mod.rs`: the platform-independent `Clipboard` trait. `windows.rs` does every clipboard access on one dedicated OS thread owning a message-only window (it is the owner for delayed rendering). `fake.rs` (`test-util`) is the in-memory version, so tests run real nodes over QUIC on localhost. A trait change must be made in both.
- `transport.rs` / `tls.rs` only authenticate a device id (Ed25519 key, self-signed certificate, no CA, validity dates ignored on purpose). **Membership is checked by the caller.**
- `membership.rs`: signed, replicated, unordered log (`Genesis` / `Add` / `Revoke`). Group state is a pure function of the set of stored entries, independent of merge order. `pairing.rs` (SPAKE2) is how a machine gets added.
- `transfer/`: files, folders and large images are not in the `Offer`; only a manifest or image reference is. The content is pulled over separate lower-priority QUIC streams, on paste (`differe`) or on receipt (`immediat`). **Large copies** (over the size limit of the sender or the receiver, setting `large_files`, policy `DisableLargeFiles`) are the exception: they are never transferred on receipt, whatever the mode. The receiver places them on the clipboard as OLE virtual files (`clipboard/virtual_files.rs`: `IDataObject` and `IStream`, no `CF_HDROP`), and File Explorer pulls each file on paste through `transfer/stream.rs` (own quota, unhashed manifests, served through a handle that denies writers). While a machine pastes, the source keeps the copy available ("protected paste" in `node.rs`) even if its own clipboard changes. `manifest.rs` validates peer-supplied names; `source.rs` and `receive.rs` do all file access relative to open folder handles (`handle.rs`) so that a swapped junction cannot redirect a read or write. Do not reintroduce path-based access there.

The `//!` header of each module is its design document (protocol steps, invariants, threat model, accepted risks). Read it before changing the module, and update it when behaviour changes.

### App: testable logic apart from Tauri

Everything in `hyphen-app/src/` outside `shell/` is free of UI libraries (`app_core` drives the node, `tray_model` computes what the tray shows, `settings`, `update`, `download`, `network_profile`). `shell/` is the Tauri glue. `shell/commands.rs` holds what the settings window can invoke: mostly thin wrappers over `AppCore` methods (plus `app_info`, `ui_strings`, `network_warning`, `make_network_private` and `open_network_settings`), with error messages in the current language. Other `AppCore` methods (start, status, pause, shutdown) have no command.

`ui/` is static HTML/CSS/JS with no bundler or npm. No WebView exists until a window is opened.

Some tests in `hyphen-app/tests/` are text checks that constrain non-Rust files:

- `ui_static.rs`: every invoked command exists, no HTML built from strings (peer-chosen names are text), no external resources, no UI text outside the catalogs, every text key the window asks for exists and every `ui-` message is used;
- `conf.rs`: `tauri.conf.json`, capabilities (minimal permissions, strict CSP) and the installer hooks;
- `workflows.rs`: `.github/workflows` (actions pinned by SHA, per-job least privilege, updater signing key reachable only by the `sign` job).

The updater (`shell/updater.rs` + `download.rs`) makes its own size- and time-bounded requests and does not call the Tauri plugin's `check` or `download`, which buffer without limit.

### UI texts

- All app texts are in the Fluent catalogs `hyphen-app/locales/{en,fr}/hyphen.ftl` (`i18n.rs`), never literals in Rust or `ui/`; add each new message to both. A catalog is offered only if it has every English message (see "Translating Hyphen" in `CONTRIBUTING.md`). The installer's own texts are in `windows/hooks.nsh`.
- In Rust, `tr!("key", name = value)` checks the key and argument names against the English catalog at compile time.
- The current language is process-wide. The crate's unit tests start in French (`cfg(test)`) and assert exact French texts; integration tests that do so call `hyphen_app::i18n::set_language("fr")` first. Tests about another language use their own `i18n::load` loader and never change it.
- The window gets its `ui-…` messages (plain variables, no selectors) from the `ui_strings` command and applies them through `data-i18n`, `data-i18n-label`, `data-i18n-placeholder` or `t("ui-…")` in `app.js`.

## Rules that matter here

- **Clipboard content never goes to the logs**, even at `debug`; the node also keeps file names, paths and pairing material out. Log sizes, formats, identifiers and error kinds. `hyphen-proto/build.rs` disables the derived `Debug` (`skip_debug`) for messages carrying content or secrets: do the same for a new one and give it a redacting `Debug`.
- Anything decoded from the network or disk is bounded and must not panic. A new decoder needs a `proptest` property test. `wire.rs` pre-scans frames against element caps before protobuf decoding, so update it when adding repeated fields to `hyphen.proto`.
- Never commit keys, certificates, passwords or `release.conf.json`.

## Commits, PRs and releases

- Conventional Commits with the crate as scope: `fix(core): …`, `feat(app): …`, `test(proto): …`, `docs: …`, `ci: …`. PRs target `main`.
- User-visible changes get a line under "Unreleased" in `CHANGELOG.md`; update `README.md` and `docs/` when behaviour changes.
- A `v<version>` tag on `main` triggers the signed release. It must match the `hyphen-app` version, and `CHANGELOG.md` needs a non-empty `## [<version>]` section (`docs/releasing.md`).
- `docs/superpowers/` holds design notes (specs in English, plans in French). Its README treats the plans as historical records; for current behaviour, use the module headers, `README.md` and `docs/*.md`.
