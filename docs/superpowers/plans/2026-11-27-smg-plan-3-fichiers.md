# share-my-glue — Plan 3: files, folders and large images

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Files and folders copied in Explorer on one PC (up to 50 Mio and 10 000 entries) and images too large to travel inline (over 2 Mio as PNG) are pastable on the others. Their content crosses the network only toward the machine that pastes (`differe`, §6.4 nominal) or, when the spike says otherwise, as soon as the offer arrives (`immediat`, the §6.4 fallback).

**Architecture:** An offer now carries a validated **file manifest** (relative names, sizes, BLAKE3 hashes, folder structure) and/or an **image reference** (size, dimensions, hash). The content travels on a dedicated QUIC bidirectional stream per request (`FetchRequest` → `FetchResponse` + raw bytes), never on the control stream. A new `transfer` module holds the pure pieces: name and manifest rules, source scanning, the receive folder (sanitized writes, Mark-of-the-Web, purge) and the stream protocol. The sync engine decides what is served and what is placed. The node serves its current offer to members and downloads on demand through a `Render` callback that the clipboard adapter calls from `WM_RENDERFORMAT`. Both modes share the protocol and download code; only the trigger differs.

**Tech Stack:** as plan 2, plus `blake3` (feature `pure`: no C or assembly build, keeps the Rust SIMD paths) and, dev-only, `junction` (creates NTFS junctions without admin rights, for the reparse-point tests).

**Spec:** `docs/superpowers/specs/2026-11-26-share-my-glue-design.md` (§6.1, §6.2, §6.4, §6.5, §6.8, §7, §8 M5/M6/M7). Previous plans: `docs/superpowers/plans/2026-11-26-smg-plan-1-fondations-texte.md`, `docs/superpowers/plans/2026-11-27-smg-plan-2-formats-riches.md`. Spike template: `docs/superpowers/specs/2026-11-26-spike-results.md` (not filled in yet). The code on the branch is the truth for every interface not defined here. Plan 2's last task (node: `broadcast_offer`, `ConnInfo.proto_minor`, image normalization in `forward_clipboard`) lands before this plan starts: when this plan names those pieces, use them as they landed.

## Global Constraints

- Windows 11 only. No admin rights at runtime. `smg-core` depends on no UI library.
- Local data under `%LOCALAPPDATA%\ShareMyGlue\` (the node's `data_dir`), never in the roaming profile. Received files go to `<data_dir>\recus\<offer-id in 32 lowercase hex>\`.
- Logs (`tracing`) contain metadata only (types, sizes, counts, peer ids, error kinds). **Never clipboard content, and never file names, paths or hashes of shared content**, including through `{:?}`.
- Control message: 16 MiB max (`MAX_FRAME_LEN`). Inline content: 2 MiB max (`MAX_INLINE_BYTES`) for all inline parts together, checked on sender AND receiver. A worst-case manifest (10 000 entries × 160 UTF-16 units) is ≈ 5.5 MB, so an offer stays under 16 MiB.
- Transfers: total ≤ `MAX_TRANSFER_BYTES = 50 * 1024 * 1024` (« 50 Mo », read as 50 Mio like plan 2's « 2 Mo »), ≤ `MAX_ENTRIES = 10_000` entries (files + folders), checked on sender AND receiver, on the metadata AND while streaming.
- Delayed rendering: a paste waits at most `RENDER_TIMEOUT = 10 s`, then fails cleanly with a notification.
- Content never travels on the control stream: one QUIC bidirectional stream per fetch, at lower priority than the control stream, so text is never blocked.
- Received content is written with `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0` and `ShareMyGlue.Origin`, in the same clipboard session; every received file carries the Mark-of-the-Web (`Zone.Identifier`, `ZoneId=3`).
- Protocol changes are additive proto3 fields only; `PROTO_MAJOR` stays 1, `PROTO_MINOR` becomes 3.
- Crypto backend `ring`, never `aws-lc-rs`. No system tools (no protoc, cmake, NASM). Latest stable crates via `cargo add`, `Cargo.lock` committed.
- Rust is not on PATH: bash `export PATH="$HOME/.cargo/bin:$PATH";`.
- Tests that touch the real clipboard are `#[ignore]` in `crates/smg-core/tests/clipboard_windows.rs` (the sandbox gets `ERROR_ACCESS_DENIED` on `OpenClipboard`); in the sandbox they are only compiled (`--no-run`). Two-PC checks are manual (README matrix). Everything else runs on `FakeClipboard` and loopback nodes on different ports.
- TDD: tests first, seen failing, then code. One commit per task at least. Before each commit: `cargo fmt --all`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, output free of warnings.
- User-facing strings (CLI, README) in French.

## Plan decisions (beyond the spec)

1. **Spike not run yet: both modes ship.** `config.toml` key `file_transfer = "differe" | "immediat"`, default `"differe"`. `differe`: CF_HDROP (and the large image) declared with `SetClipboardData(fmt, NULL)`, downloaded on `WM_RENDERFORMAT`, bounded by 10 s. `immediat`: download when the offer arrives (bounded by `IMMEDIATE_DEADLINE = 60 s`), then the clipboard is written with real data; same caps. One protocol, one download path; only the trigger differs. Real delayed-render behaviour is a human gate (ignored tests + README matrix); the user picks the mode once the spike table is filled.
2. **Protocol (minor 3).** `Offer.files: FileList` (entries in pre-order, each a list of path components — never a joined string — a folder flag, a size and a 32-byte BLAKE3 hash for files) and `Offer.image: ImageRef` (size, width, height, BLAKE3). `Envelope` gains `FetchRequest` (offer id + one of: all files, one file by index, the image) and `FetchResponse` (status). Peers below minor 3 never see `files`/`image` (downgrade as in plan 2; nothing sent when nothing else is left). The per-file item is unused by v1 receivers; it is there so v1.1 virtual files (§6.4) can use the protocol as is.
3. **Hash: BLAKE3** (`blake3`, feature `pure`). Pure Rust, maintained, several GB/s with SIMD (hashing 50 Mio at copy time costs tens of ms on the blocking pool), 32 bytes. SHA-256 (`sha2`, already a dependency) would also do but is 3–5× slower without SHA-NI; the hash is an integrity check against corruption and source changes, not a signature (the channel is already authenticated).
4. **Source serving rules.** Only the offer the engine reports as live and ours (`SyncEffect::Serve` … `StopServing`), only to the established connection of an active member, only paths captured at copy time (requests carry indices, never paths), sizes and modification times re-checked before the first byte (`Changed`) and guarded while streaming (short read → stream reset). At most `MAX_SERVES = 4` transfers at once, `MAX_SERVES_PER_PEER = 2` (`Busy` beyond). A transfer already running when the offer stops being current finishes; new requests get `Gone`.
5. **Receiver rules.** Names are refused, never rewritten: a manifest with one bad name, a case-insensitive duplicate, an orphan entry, a depth over `MAX_DEPTH = 32` or a relative path over `MAX_REL_PATH_UNITS = 160` UTF-16 units (base folder + 160 < `MAX_PATH`, so Explorer can copy them) is `Malformed`. The source applies the same rules before offering, so legitimate Windows names always pass. Writes use only `create_dir` and `create_new` inside a freshly created offer folder whose root is not a reparse point; sizes are read exactly (`take`) and one byte past the total must be EOF; each file's BLAKE3 must match; any failure removes the whole offer folder. Free disk space ≥ total + 64 MiB is checked before the first byte. Mark-of-the-Web failure fails the download (fail closed).
6. **Purge.** When a new offer replaces the previous one (local copy broadcast, or a remote offer placed), every offer folder except the new one is removed, and its downloads are cancelled. At start and every hour, folders older than 24 h are removed (folders of a previous run are otherwise kept: rendered paths may still be on the clipboard).
7. **Large images** (PNG over 2 Mio after normalization, up to 50 Mio): offered as `ImageRef` with the same machinery; `differe` declares PNG + CF_DIBV5 delayed, `immediat` downloads then writes them as plan 2 does. The receiver checks hash, IHDR dimensions against `ImageRef` and `dimensions_allowed`. A PNG over 50 Mio → `ImageTooLarge` (message now « 50 Mio »).
8. **Offers with files carry nothing else** (Explorer's other formats are file names or shell data). **Text expiry is not armed for an offer with an on-demand part** (an image too large to be inline is never a password-manager copy); the text-like parts of such an offer stay until replaced. This keeps expiry from ever having to re-declare unrendered formats.
9. **Windows.** The clipboard thread's window stays the owner. `WM_RENDERFORMAT` calls `Render::render` synchronously (the node's implementation forwards to the async runtime and waits at most 10 s on a std channel), then `SetClipboardData` without opening the clipboard. `WM_RENDERALLFORMATS` (and `Clipboard::clear_unrendered`, called at node shutdown) empties the clipboard if one of our declared formats is still unrendered — it never downloads. `WM_DESTROYCLIPBOARD` forgets the deferred state. The listener never reads formats of content tagged with our origin, so our own delayed formats are never rendered by us. `Preferred DropEffect = DROPEFFECT_COPY` is set with every received CF_HDROP so Explorer copies out of `recus` instead of moving.
10. **Failures → `NodeEvent::TransferFailed(FetchFailure)`** on the receiver (French message in the CLI); source-side refusals → `SkipReason::FilesTooLarge` / `FilesUnsupported`. Symbolic links and junctions inside a copied tree are never followed: such a copy is `FilesUnsupported`. Other reparse points (OneDrive placeholders) are read normally.

## Review Focus

Cases the spec implies without detailing them, most likely first. Each has its test in the named task.

1. **A folder from a real profile** (OneDrive folder, a tree containing a junction like `Application Data`, a symlink): never followed, no loop, no hang; the copy is reported unsupported, while OneDrive-style ordinary files are read (Task 3, `junction_and_symlink_inside_tree_are_unsupported`).
2. **The source file is edited, truncated or deleted between copy and paste**: the paste fails with « ont changé », no partial file is left in `recus` (Task 5, `changed_file_is_refused_before_streaming`, `truncation_during_streaming_fails_and_removes_folder`).
3. **Paste after the source copied something else, went to sleep or quit**: failure notified in well under 10 s, the pasting app is released (Task 8, `paste_after_source_moved_on_fails_fast`).
4. **Ordinary but unusual names** (accents, CJK, emoji, spaces, leading dots, `a.b.c`, names differing only by case in different folders) must pass; names Windows itself refuses must not (Task 2, `legit_names_pass`, `case_duplicates_only_within_one_folder`).
5. **Explorer asking twice, or two pastes in a row**: one download, the same paths, no second transfer (Task 8, `second_paste_reuses_the_download`).

---

## File structure

```
Cargo.toml                                   profile.dev.package.blake3 opt-level 3
crates/smg-proto/proto/smg.proto             FileEntry, FileList, ImageRef, FetchRequest, FetchResponse
crates/smg-proto/build.rs                    skip_debug for the new content-bearing messages
crates/smg-proto/src/lib.rs                  PROTO_MINOR = 3, FILE_TRANSFER_MINOR, Debug redaction
crates/smg-core/Cargo.toml                   + blake3 (pure), dev + junction, windows feature Win32_Storage_FileSystem
crates/smg-core/src/lib.rs                   pub mod transfer
crates/smg-core/src/transfer/mod.rs          constants, ImageRef, FetchFailure, FetchStatus
crates/smg-core/src/transfer/manifest.rs     name rules, FileManifest (validated), proto conversion
crates/smg-core/src/transfer/source.rs       scan of a CF_HDROP list -> LocalFiles, hashing, re-checks
crates/smg-core/src/transfer/receive.rs      OfferDir, Mark-of-the-Web, free space, purge
crates/smg-core/src/transfer/fetch.rs        stream protocol: serve side and fetch side
crates/smg-core/src/transport.rs             stream limits
crates/smg-core/src/clipboard/mod.rs         FileDrop, LargePng, snapshot fields, OnDemand, Render, trait methods
crates/smg-core/src/clipboard/image.rs       bounded normalization up to 50 Mio
crates/smg-core/src/clipboard/fake.rs        file copies, on-demand writes, simulated paste
crates/smg-core/src/clipboard/windows.rs     CF_HDROP read/write, delayed rendering
crates/smg-core/src/sync.rs                  file/image offers, Serve/StopServing, WriteOnDemand, offer_for_minor
crates/smg-core/src/config.rs                file_transfer
crates/smg-core/src/node.rs                  serving, downloads, render bridge, purge, events
crates/smg-core/tests/node_e2e.rs            file and large-image e2e, both modes
crates/smg-core/tests/clipboard_windows.rs   ignored CF_HDROP / delayed-render tests
crates/smg-cli/src/display.rs                new messages
README.md                                    files, modes, manual matrix
```

---

### Task 1: Protocol — file and image references, fetch messages (minor 3)

**Files:**
- Modify: `crates/smg-proto/proto/smg.proto`, `crates/smg-proto/build.rs`, `crates/smg-proto/src/lib.rs`
- Modify (compile fixes only: `..Default::default()` on `Offer` literals that list every field): `crates/smg-core/src/sync.rs`, `crates/smg-core/tests/node_e2e.rs`

**Interfaces:**
- Produces:

```proto
// Path components from the copied root, e.g. ["Photos", "2026", "a.jpg"]; entries in pre-order
// (a folder before its content). Folders: dir = true, size 0, no hash.
message FileEntry { repeated string path = 1; bool dir = 2; uint64 size = 3; bytes blake3 = 4; }
message FileList { repeated FileEntry entries = 1; }
message ImageRef { uint64 size = 1; uint32 width = 2; uint32 height = 3; bytes blake3 = 4; }
message Offer { /* fields 1..6 unchanged */ optional FileList files = 7; optional ImageRef image = 8; }
// First frame of a fetch stream (client -> source). `file_index` counts files only, in manifest order.
message FetchRequest { bytes offer_id = 1; oneof item { bool all_files = 2; uint32 file_index = 3; bool image = 4; } }
// First frame of the answer; with status 0 the raw bytes follow, then the stream finishes.
// 0 ok, 1 gone (not the current offer / not allowed), 2 changed, 3 busy, 4 bad request, 5 failed.
message FetchResponse { uint32 status = 1; }
// Envelope.body gains: FetchRequest fetch_request = 4; FetchResponse fetch_response = 5;
```

```rust
pub const PROTO_MINOR: u32 = 3;
/// First minor version whose peers understand `Offer.files`, `Offer.image` and fetch streams.
pub const FILE_TRANSFER_MINOR: u32 = 3;
// Debug for v1::Offer adds files: entry count and image_size (never names or hashes).
// Debug for v1::FileList: entries count and total of sizes; v1::FileEntry: depth, dir, size;
// v1::ImageRef: size, width, height. None prints a name, a path component or a hash.
```

`build.rs`: add `"smg.v1.FileList"`, `"smg.v1.FileEntry"`, `"smg.v1.ImageRef"` to `skip_debug`.

- [ ] **Step 1: Write the failing tests** (in `smg-proto/src/lib.rs` tests)

```rust
#[test] fn file_offer_debug_redacts_names_and_hashes() {
    let o = Offer { id: vec![1; 16], clock: 3, files: Some(FileList { entries: vec![
        FileEntry { path: vec!["s3cret-dir".into()], dir: true, ..Default::default() },
        FileEntry { path: vec!["s3cret-dir".into(), "p4yroll.xlsx".into()], dir: false, size: 42, blake3: vec![0xab; 32] }] }),
        image: Some(ImageRef { size: 9_000_000, width: 4000, height: 3000, blake3: vec![0xcd; 32] }), ..Default::default() };
    let d = format!("{o:?}");
    for s in ["s3cret", "p4yroll", "abab", "cdcd"] { assert!(!d.contains(s), "{s} leaked"); }
    assert!(d.contains("files: 2") && d.contains("image_size: 9000000"));
}
#[test] fn plan_2_reader_skips_file_fields_and_keeps_text() {
    // LegacyOffer with tags 1..=6 only (as plan 2's test does for tags 1..=3): decoding an
    // Offer with text + files + image keeps id, clock, text; re-encoding drops files/image.
}
#[test] fn fetch_messages_roundtrip_in_an_envelope() {
    // Envelope { FetchRequest { offer_id: [7;16], item: FileIndex(3) } } and
    // Envelope { FetchResponse { status: 2 } } survive encode/decode.
}
#[test] fn minor_version_is_3() { assert_eq!((PROTO_MAJOR, PROTO_MINOR, RICH_FORMATS_MINOR, FILE_TRANSFER_MINOR), (1, 3, 2, 3)); }
```

The existing `minor_version_is_2` test is replaced by `minor_version_is_3`.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-proto`
Expected: compile error, no field `files` on `Offer`.

- [ ] **Step 3: Update `smg.proto`, `build.rs`, the constants and the `Debug` impls; fix full `Offer { .. }` literals in `smg-core`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-proto && cargo test --workspace --all-features`
Expected: 4 new tests pass, everything else still passes.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-proto crates/smg-core/src/sync.rs crates/smg-core/tests/node_e2e.rs
git commit -m "feat(proto): file manifests, image references and fetch streams (minor 3)"
```

---

### Task 2: Names and manifests (pure)

**Files:**
- Create: `crates/smg-core/src/transfer/mod.rs`, `crates/smg-core/src/transfer/manifest.rs`
- Modify: `crates/smg-core/src/lib.rs` (`pub mod transfer;`), `crates/smg-core/Cargo.toml`, `Cargo.lock`, `Cargo.toml` (`cargo add blake3 -p smg-core --features pure`; `[profile.dev.package.blake3] opt-level = 3`)

**Interfaces:**
- Consumes: `smg_proto::v1::{FileList, FileEntry as WireEntry, ImageRef as WireImage}`, `crate::discovery::is_unsafe_name_char`, `clipboard::image::dimensions_allowed`.
- Produces (`transfer/mod.rs`):

```rust
pub const MAX_TRANSFER_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_DEPTH: usize = 32;
pub const MAX_NAME_UNITS: usize = 255;          // UTF-16 units per component
pub const MAX_REL_PATH_UNITS: usize = 160;      // UTF-16 units, components joined by '\'
pub const HASH_LEN: usize = 32;

/// On-demand image, validated (size 1..=MAX_TRANSFER_BYTES, dimensions_allowed, 32-byte hash).
#[derive(Clone, Copy, PartialEq, Eq)]           // manual Debug: size and dimensions only
pub struct ImageRef { pub size: u64, pub width: u32, pub height: u32, pub hash: [u8; 32] }
impl ImageRef {
    pub fn from_proto(w: &WireImage) -> Option<ImageRef>;
    pub fn to_proto(&self) -> WireImage;
}
/// Why a download failed (receiver side). Copy, no payload, safe to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchFailure { SourceGone, Changed, Busy, Timeout, NoSpace, Corrupt, Io }
```

- Produces (`transfer/manifest.rs`):

```rust
/// One component is acceptable as a Windows file or folder name (rules below).
pub fn name_allowed(name: &str) -> bool;
#[derive(Clone, PartialEq, Eq)]                 // manual Debug: kind and size only
pub enum EntryKind { Dir, File { size: u64, hash: [u8; 32] } }
#[derive(Clone, PartialEq, Eq)]
pub struct FileEntry { pub path: Vec<String>, pub kind: EntryKind }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError { TooLarge, Invalid }
/// A manifest that satisfies every rule below; only `new` / `from_proto` build one.
#[derive(Clone, PartialEq, Eq)]                 // manual Debug: entry count and total bytes
pub struct FileManifest { /* entries, total */ }
impl FileManifest {
    pub fn new(entries: Vec<FileEntry>) -> Result<FileManifest, ManifestError>;
    pub fn from_proto(list: &FileList) -> Result<FileManifest, ManifestError>;
    pub fn to_proto(&self) -> FileList;
    pub fn entries(&self) -> &[FileEntry];
    pub fn total_bytes(&self) -> u64;
    /// Files only, in manifest order (the order of `all_files` bytes; `file_index` indexes it).
    pub fn files(&self) -> impl Iterator<Item = (&[String], u64, &[u8; 32])>;
    /// Indices into `entries()` of the top-level entries (what CF_HDROP lists).
    pub fn top_level(&self) -> impl Iterator<Item = usize> + '_;
}
```

**Name rules** (`name_allowed`): 1..=`MAX_NAME_UNITS` UTF-16 units; not `.` or `..`; no character below U+0020, no `< > : " / \ | ? *`, none for which `is_unsafe_name_char` holds (control and bidi format characters); does not end with `.` or space; the part before the first `.`, with trailing spaces removed, compared ASCII-case-insensitively (and with `¹ ² ³` as digits), is not `CON PRN AUX NUL COM0–COM9 LPT0–LPT9 CONIN$ CONOUT$`.

**Manifest rules** (`new`): at least one entry; ≤ `MAX_ENTRIES` (else `TooLarge`); sum of file sizes with `checked_add` ≤ `MAX_TRANSFER_BYTES` (else `TooLarge`); every component `name_allowed`; depth 1..=`MAX_DEPTH`; joined length ≤ `MAX_REL_PATH_UNITS`; an entry of depth > 1 has its parent as an earlier `Dir` entry; no two entries whose paths are equal after `to_uppercase()` of each component. `from_proto`: additionally `Dir` entries have size 0 and an empty hash, files a hash of exactly 32 bytes; else `Invalid`. Size errors are reported only when the structure is otherwise valid (`Invalid` wins).

- [ ] **Step 1: Write the failing tests** (in `manifest.rs`; helpers `dir(&[&str])`, `file(&[&str], size)` with hash `[1; 32]`)

```rust
#[test] fn legit_names_pass() {                                         // Review Focus 4
    for n in ["a", "é", "日本語.txt", "🎉 fête.docx", ".gitignore", "a.b.c", " lead", "CONSOLE", "COM10", "nul1.txt", "x".repeat(255).as_str()] {
        assert!(name_allowed(n), "{n}");
    }
}
#[test] fn hostile_names_fail() {
    for n in ["", ".", "..", "a/b", "a\\b", "C:", "a:stream", "a\u{7}", "a\u{202e}txt.exe", "trail.", "trail ",
              "CON", "con.txt", "Nul ", "COM1", "lpt9.log", "COM¹", "CONOUT$", "a*b", "a?b", "a\"b", "a<b", "a|b"] {
        assert!(!name_allowed(n), "{n:?}");
    }
    assert!(!name_allowed(&"x".repeat(256)));
}
#[test] fn structure_rules() {
    assert!(FileManifest::new(vec![dir(&["d"]), file(&["d", "f"], 1)]).is_ok());
    assert_eq!(FileManifest::new(vec![]), Err(ManifestError::Invalid));
    assert_eq!(FileManifest::new(vec![file(&["d", "f"], 1)]), Err(ManifestError::Invalid));      // orphan
    assert_eq!(FileManifest::new(vec![file(&["d"], 1), file(&["d", "f"], 1)]), Err(ManifestError::Invalid)); // parent is a file
    assert_eq!(FileManifest::new(vec![file(&["..", "x"], 1)]), Err(ManifestError::Invalid));
    // depth 33 chain of dirs -> Invalid; joined length 161 units -> Invalid; 160 -> Ok
}
#[test] fn case_duplicates_only_within_one_folder() {                   // Review Focus 4
    assert_eq!(FileManifest::new(vec![file(&["A.txt"], 1), file(&["a.TXT"], 1)]), Err(ManifestError::Invalid));
    assert!(FileManifest::new(vec![dir(&["x"]), dir(&["y"]), file(&["x", "a"], 1), file(&["y", "A"], 1)]).is_ok());
}
#[test] fn caps_are_too_large() {
    let m = MAX_TRANSFER_BYTES;
    assert!(FileManifest::new(vec![file(&["a"], m)]).is_ok());
    assert_eq!(FileManifest::new(vec![file(&["a"], m), file(&["b"], 1)]), Err(ManifestError::TooLarge));
    assert_eq!(FileManifest::new(vec![file(&["a"], u64::MAX), file(&["b"], u64::MAX)]), Err(ManifestError::TooLarge));
    // 10 000 entries Ok, 10 001 TooLarge (names "f00000".."f10000")
}
#[test] fn proto_roundtrip_and_wire_checks() {
    // new(..).to_proto() -> from_proto == same manifest; a wire file with a 31-byte hash,
    // a wire dir with size 5 or a hash -> Invalid; total_bytes and files() order as built;
    // top_level() of [d, d/f, g] == [0, 2].
}
#[test] fn image_ref_validation() {
    // size 0, size MAX_TRANSFER_BYTES + 1, width 16_385, 31-byte hash -> None; a valid one roundtrips.
}
#[test] fn debug_never_prints_names() { /* format!("{m:?}") of a manifest with "s3cret" contains "s3cret" nowhere */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core transfer::manifest`
Expected: compile error, module `transfer` not found.

- [ ] **Step 3: Implement `transfer/mod.rs` and `transfer/manifest.rs`; add `blake3`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-core transfer::manifest`
Expected: 8 tests pass.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/smg-core
git commit -m "feat(core): file name and manifest rules for transfers"
```

---

### Task 3: Source scanning and hashing

**Files:**
- Create: `crates/smg-core/src/transfer/source.rs`
- Modify: `crates/smg-core/Cargo.toml`, `Cargo.lock` (`cargo add --dev junction -p smg-core`)

**Interfaces:**
- Consumes: `FileManifest::new`, `FileEntry`, `EntryKind`, `name_allowed`, the constants.
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesRefusal { TooLarge, Unsupported }
/// Source file captured at copy time, aligned with `manifest.files()`.
#[derive(Clone, PartialEq)]                        // manual Debug: size only
pub struct SourceFile { pub path: PathBuf, pub size: u64, pub modified: SystemTime }
#[derive(Clone, PartialEq)]                        // manual Debug: counts and total only
pub struct LocalFiles { pub manifest: FileManifest, pub sources: Vec<SourceFile> }
/// Walks the dropped paths (CF_HDROP order), refuses what cannot be shared, then hashes.
/// Blocking: call it on the blocking pool.
pub fn scan(paths: &[PathBuf]) -> Result<LocalFiles, FilesRefusal>;
/// Opens a source file for serving; `None` if its size or modification time changed.
pub fn open_unchanged(src: &SourceFile) -> io::Result<Option<std::fs::File>>;
/// `open_unchanged` for every file, without keeping them open (pre-check before streaming).
pub fn all_unchanged(files: &LocalFiles) -> bool;
```

**Scan rules:** each dropped path's `symlink_metadata`; `file_type().is_symlink()` (Rust reports symlinks *and* junctions there) → `Unsupported`, at the top level or anywhere below; names that are not valid UTF-16→UTF-8 (`to_str()` fails) or fail `name_allowed` → `Unsupported`; two dropped paths with the same name (case-insensitive) → `Unsupported`; folders are walked depth-first with `read_dir` entries sorted by name; the walk stops with `TooLarge` as soon as the entry count passes `MAX_ENTRIES` or the running size passes `MAX_TRANSFER_BYTES` (no hashing yet); depth / path-length violations → `Unsupported`; then each file is hashed with `blake3::Hasher` from a 256 KiB buffer, and its byte count must equal the size recorded by the walk (else `Unsupported`: it changed during the scan); `FileManifest::new` errors map to the same refusals; an unreadable file or folder → `Unsupported`. Empty folders are kept; hidden and system files are included (as Explorer copies them).

- [ ] **Step 1: Write the failing tests** (in `source.rs`, on `tempfile::tempdir()`)

```rust
#[test] fn tree_is_scanned_in_preorder_with_hashes() {
    // tmp/Photos/{b.txt "bb", a.txt "a", empty/}, tmp/note.txt "n" ; scan([Photos, note.txt]):
    // manifest paths == [["Photos"], ["Photos","a.txt"], ["Photos","b.txt"], ["Photos","empty"], ["note.txt"]]
    // hash of a.txt == *blake3::hash(b"a").as_bytes(); sources[i].path == the absolute path; total 4.
}
#[test] fn junction_and_symlink_inside_tree_are_unsupported() {          // Review Focus 1
    // tmp/d/loop = junction::create(tmp/d, tmp/d/loop) -> scan([d]) == Err(Unsupported), returns at once;
    // a top-level junction -> Unsupported; a file symlink (std::os::windows::fs::symlink_file, test
    // skipped with a message when it returns ERROR_PRIVILEGE_NOT_HELD) -> Unsupported.
}
#[test] fn caps_stop_the_walk_early() {
    // a file set_len(MAX_TRANSFER_BYTES + 1) (sparse, fast) -> TooLarge; exactly MAX_TRANSFER_BYTES -> Ok;
    // 10 001 empty files -> TooLarge; 10 000 -> Ok (allow a few seconds).
}
#[test] fn bad_names_and_duplicates_are_unsupported() {
    // "trail." cannot be created by Win32: use r"\\?\" + path to create "x." -> Unsupported;
    // two dropped files a\Same.txt and b\same.txt -> Unsupported.
}
#[test] fn changed_files_are_detected() {
    // after scan: unchanged -> open_unchanged is Some and all_unchanged true; append a byte -> None, false;
    // rewrite same length with a later mtime (File::set_modified) -> None; delete -> Err(NotFound) / false.
}
#[test] fn debug_prints_no_path() { /* LocalFiles Debug contains neither the temp dir name nor a file name */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core transfer::source`
Expected: compile error, `scan` not found.

- [ ] **Step 3: Implement `source.rs`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-core transfer::source`
Expected: 6 tests pass.

- [ ] **Step 5: Commit**

```bash
git add Cargo.lock crates/smg-core
git commit -m "feat(core): scan and hash copied files without following links"
```

---

### Task 4: Receive folder — confined writes, Mark-of-the-Web, purge

**Files:**
- Create: `crates/smg-core/src/transfer/receive.rs`
- Modify: `crates/smg-core/Cargo.toml` (windows feature `Win32_Storage_FileSystem`)

**Interfaces:**
- Consumes: `FileManifest`, `EntryKind`, `OfferId`, `FetchFailure`.
- Produces:

```rust
pub const RECEIVED_DIR: &str = "recus";
pub const PURGE_AGE: Duration = Duration::from_secs(24 * 3600);
pub const DISK_MARGIN: u64 = 64 * 1024 * 1024;
pub const ZONE_IDENTIFIER: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";
/// `<root>\<offer hex>` being filled. Dropping it without `finish` removes the folder.
pub struct OfferDir { /* root, path, manifest, next file, finished */ }
impl OfferDir {
    /// Checks `root` (created if missing) is a directory and not a reparse point, checks free
    /// space >= manifest.total_bytes() + DISK_MARGIN (`NoSpace`), removes any leftover folder
    /// of this offer, creates it fresh with `create_dir` and every `Dir` entry in order.
    pub fn create(root: &Path, offer: OfferId, manifest: &FileManifest) -> Result<OfferDir, FetchFailure>;
    /// Writes the next file of `manifest.files()` from `bytes` (async, exactly `size` bytes,
    /// `create_new`), checks BLAKE3, writes `<file>:Zone.Identifier`. Short read or hash
    /// mismatch -> `Corrupt`; any I/O error -> `Io`.
    pub async fn write_next<R: AsyncRead + Unpin>(&mut self, bytes: &mut R) -> Result<(), FetchFailure>;
    /// All files written: returns the absolute paths of the top-level entries (CF_HDROP order).
    pub fn finish(self) -> Result<Vec<PathBuf>, FetchFailure>;
}
pub fn offer_dir_name(offer: OfferId) -> String;                    // 32 lowercase hex chars
/// Free bytes for the caller on the volume of `path` (`GetDiskFreeSpaceExW`).
pub fn free_space(path: &Path) -> io::Result<u64>;
/// Removes every offer folder in `root` except `keep`. Entries whose name is not 32 hex
/// chars are left alone. Never follows links (`remove_dir_all`). Returns how many went.
pub fn purge_except(root: &Path, keep: Option<OfferId>) -> usize;
/// Removes offer folders created more than `age` before `now`.
pub fn purge_older_than(root: &Path, now: SystemTime, age: Duration) -> usize;
```

Writes go through `tokio::fs::File` (buffered 256 KiB), no `fsync` (temporary files). A failure at any point drops the `OfferDir`, which removes the folder.

- [ ] **Step 1: Write the failing tests** (in `receive.rs`, `#[tokio::test]`, on a tempdir root)

```rust
#[tokio::test] async fn files_land_under_the_offer_folder_with_motw() {
    // manifest [d, d/a "aa", b "b"]; create + write_next twice from byte slices + finish ->
    // paths == [root/<hex>/d, root/<hex>/b]; contents equal;
    // fs::read_to_string(root/<hex>/d/a:Zone.Identifier) == ZONE_IDENTIFIER.
}
#[tokio::test] async fn wrong_bytes_are_corrupt_and_remove_the_folder() {
    // hash mismatch -> Err(Corrupt); a reader shorter than size -> Err(Corrupt); in both cases,
    // once the OfferDir is dropped, root/<hex> does not exist.
}
#[test] fn reparse_root_is_refused() {
    // root = junction to another tempdir -> OfferDir::create == Err(Io) and nothing created in the target.
}
#[test] fn not_enough_space_is_no_space() {
    // a manifest whose total + DISK_MARGIN > free_space(root) cannot be built under the 50 Mio cap,
    // so test the predicate: fn enough_space(free: u64, total: u64) -> bool (private, used by create):
    // enough_space(DISK_MARGIN + 10, 10) true, (DISK_MARGIN + 9, 10) false, (u64::MAX, u64::MAX) false.
}
#[test] fn leftover_folder_of_the_same_offer_is_replaced() { /* pre-existing root/<hex>/junk -> create succeeds, junk gone */ }
#[test] fn purge_rules() {
    // root with folders for offers o1, o2 and a folder "keep-me" and a file "x":
    // purge_except(root, Some(o1)) == 1, only o1, "keep-me" and "x" remain;
    // purge_older_than(root, now + 25 h, PURGE_AGE) removes o1; purge_older_than(root, now, PURGE_AGE) removes nothing.
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core transfer::receive`
Expected: compile error, `OfferDir` not found.

- [ ] **Step 3: Implement `receive.rs`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-core transfer::receive`
Expected: 6 tests pass.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core Cargo.lock
git commit -m "feat(core): confined receive folder with Mark-of-the-Web and purge"
```

---

### Task 5: Fetch streams — serve and download

**Files:**
- Create: `crates/smg-core/src/transfer/fetch.rs`
- Modify: `crates/smg-core/src/transport.rs` (`transport_config`: `max_concurrent_bidi_streams(16)`, `max_concurrent_uni_streams(0)`)

**Interfaces:**
- Consumes: `read_frame_max`, `write_frame`, `v1::{FetchRequest, FetchResponse, fetch_request::Item}`, `LocalFiles`, `all_unchanged`, `open_unchanged`, `OfferDir`, `ImageRef`, `FileManifest`, `FetchFailure`.
- Produces:

```rust
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_REQUEST_FRAME: usize = 4096;
pub const CHUNK: usize = 256 * 1024;
/// Fetch streams yield to the control stream (default priority 0).
pub const FETCH_PRIORITY: i32 = -1;
#[repr(u32)] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchStatus { Ok = 0, Gone = 1, Changed = 2, Busy = 3, BadRequest = 4, Failed = 5 }
/// What a source streams after `Ok`, decided by the node (never by the peer).
pub enum ServeJob { AllFiles(Arc<LocalFiles>), File(Arc<LocalFiles>, usize), Image(Bytes) }

/// Server side: first frame of a fetch stream (bounded by MAX_REQUEST_FRAME; the caller
/// applies REQUEST_TIMEOUT).
pub async fn read_request<R: AsyncRead + Unpin>(recv: &mut R) -> Result<FetchRequest, FrameError>;
/// Writes a non-Ok status and finishes.
pub async fn refuse<W: AsyncWrite + Unpin>(send: &mut W, status: FetchStatus) -> io::Result<()>;
/// Pre-checks files (`Changed` header if one changed), writes `Ok`, streams the bytes in
/// CHUNK pieces. A file shorter than recorded while streaming -> Err (caller resets the stream).
pub async fn serve<W: AsyncWrite + Unpin>(send: &mut W, job: ServeJob) -> io::Result<()>;

/// Client side over any stream pair: writes the request, reads the status, then the bytes.
pub async fn fetch_files_on<W, R>(send: W, recv: R, offer: OfferId, manifest: &FileManifest,
                                  root: &Path) -> Result<Vec<PathBuf>, FetchFailure>
    where W: AsyncWrite + Unpin, R: AsyncRead + Unpin;
pub async fn fetch_image_on<W, R>(send: W, recv: R, offer: OfferId, image: &ImageRef) -> Result<Bytes, FetchFailure>
    where W: AsyncWrite + Unpin, R: AsyncRead + Unpin;
/// QUIC wrappers: open_bi, set_priority(FETCH_PRIORITY), then the `_on` function.
pub async fn fetch_files(conn: &quinn::Connection, offer: OfferId, manifest: &FileManifest, root: &Path) -> Result<Vec<PathBuf>, FetchFailure>;
pub async fn fetch_image(conn: &quinn::Connection, offer: OfferId, image: &ImageRef) -> Result<Bytes, FetchFailure>;
```

Client rules: status `Gone` → `SourceGone`, `Changed` → `Changed`, `Busy` → `Busy`, others → `SourceGone`; a stream or connection error before the status → `SourceGone`, after it → `Corrupt` (reset, short) or `Io` (local write). Files: `OfferDir::create`, then `write_next(&mut recv)` once per file (it reads exactly that file's size), then one more read must return EOF (else `Corrupt`), then `finish`. Image: read exactly `size` bytes into a buffer reserved up front only to `min(size, MAX_TRANSFER_BYTES)`, one more read must be EOF, BLAKE3 equal, `png_dimensions == (width, height)` and `dimensions_allowed`, else `Corrupt`. The client never sends anything but the request and finishes its send side right after it.

- [ ] **Step 1: Write the failing tests** (in `fetch.rs`; helper `pipe()` returning two `tokio::io::duplex(1 << 20)` halves split into (client send, client recv) and (server send, server recv); `served(tmp)` builds a `LocalFiles` with `source::scan`)

```rust
#[tokio::test] async fn all_files_roundtrip() {
    // scan tmp/[d/a "aaa", b 300 KiB random]; server: read_request -> item AllFiles, serve(AllFiles);
    // client: fetch_files_on(..) -> paths under root/<hex>, contents equal.
}
#[tokio::test] async fn single_file_and_image_items() {
    // file_index 1 -> exactly b's bytes (read by a raw client: status Ok then bytes then EOF);
    // Image(png of 3 MiB noise) with a matching ImageRef -> fetch_image_on == the png.
}
#[tokio::test] async fn changed_file_is_refused_before_streaming() {        // Review Focus 2
    // after scan, append to a file -> serve writes status Changed and no byte;
    // fetch_files_on -> Err(Changed); root/<hex> does not exist.
}
#[tokio::test] async fn truncation_during_streaming_fails_and_removes_folder() {  // Review Focus 2
    // a fake server writes Ok then only half of the bytes and drops the stream -> Err(Corrupt),
    // root/<hex> absent. Also serve() itself returns Err when a file shrinks after the pre-check:
    // 2-file job, serve into a test AsyncWrite that truncates the second source file on its first
    // write call (so after the pre-check, before the second file is opened).
}
#[tokio::test] async fn extra_or_wrong_bytes_are_corrupt() {
    // server sends the right bytes plus one -> Corrupt; right length, one byte flipped -> Corrupt;
    // image with right hash but IHDR dimensions different from the ImageRef -> Corrupt.
}
#[tokio::test] async fn statuses_map_to_failures() {
    // refuse(Gone/Busy/BadRequest) -> SourceGone/Busy/SourceGone; server drops before status -> SourceGone.
}
#[tokio::test] async fn oversized_request_frame_is_refused() {
    // a 5000-byte frame -> read_request Err(TooLarge) before reading the payload.
}
#[tokio::test] async fn quic_fetch_streams_are_independent_of_the_control_stream() {
    // two Transports on 127.0.0.1: the client opens a control stream (write_frame Hello) and a fetch;
    // the server accepts the first bi stream as control and the second as fetch, serves 8 MiB;
    // while it streams, a Hello written on the control stream is read in under 300 ms.
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core transfer::fetch`
Expected: compile error, `serve` not found.

- [ ] **Step 3: Implement `fetch.rs` and the transport stream limits**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-core transfer:: && cargo test -p smg-core transport::`
Expected: 8 new fetch tests pass, transport tests unchanged.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/transfer crates/smg-core/src/transport.rs
git commit -m "feat(core): fetch streams for files and images"
```

---

### Task 6: Clipboard model — file drops, large PNGs, on-demand writes, fake

**Files:**
- Modify: `crates/smg-core/src/clipboard/mod.rs`, `crates/smg-core/src/clipboard/image.rs`, `crates/smg-core/src/clipboard/fake.rs`
- Modify (stub implementations only, real ones in Task 9): `crates/smg-core/src/clipboard/windows.rs`

**Interfaces:**
- Consumes: `LocalFiles`, `FilesRefusal`, `source::scan`, `ImageRef`, `MAX_TRANSFER_BYTES`, `FetchFailure`.
- Produces (`clipboard/mod.rs`):

```rust
/// Paths of a CF_HDROP list as read locally. Manual Debug: count and `truncated` only.
#[derive(Clone, PartialEq, Default)]
pub struct FileDrop { pub paths: Vec<PathBuf>, /** more than MAX_ENTRIES paths */ pub truncated: bool }
/// Normalized PNG over the inline budget (≤ MAX_TRANSFER_BYTES). Manual Debug: the ImageRef.
#[derive(Clone, PartialEq)]
pub struct LargePng { pub png: Bytes, pub image: ImageRef }

pub struct ClipboardSnapshot {           // added fields (all Default):
    pub file_drop: Option<FileDrop>,                               // set by the adapter
    pub files: Option<Result<LocalFiles, FilesRefusal>>,           // set by `prepare`
    pub large_png: Option<LargePng>,                               // set by `normalize_image`
    /* existing fields unchanged */
}
impl ClipboardSnapshot {
    /// `normalize_image` (now bounded by MAX_TRANSFER_BYTES: ≤ 2 MiB -> content.png, larger ->
    /// large_png with its BLAKE3 and dimensions, beyond -> image_oversized), then the file scan:
    /// `file_drop` -> `files` (`truncated` -> Err(TooLarge)). Tagged or marked snapshots are
    /// neither normalized nor scanned. Blocking: the node calls it on the blocking pool.
    pub fn prepare(&mut self) -> Result<(), image::ImageError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderKind { Files, Image }
pub enum Rendered { Files(Vec<PathBuf>), Png(Bytes) }              // manual Debug: count / length
/// Supplies the content of delayed formats. Called on the clipboard thread; blocks at most
/// RENDER_TIMEOUT (the implementation enforces it).
pub trait Render: Send + Sync + 'static {
    fn render(&self, offer: OfferId, kind: RenderKind) -> Result<Rendered, FetchFailure>;
}
pub enum OnDemand {
    /// `immediat`: files already downloaded; top-level paths for CF_HDROP.
    Files(Vec<PathBuf>),
    /// `differe`: declare CF_HDROP (`files`) and/or PNG + CF_DIBV5 (`image`) with no data.
    Deferred { files: bool, image: bool, render: Arc<dyn Render> },
}

pub trait Clipboard {                    // added:
    /// Like `write_remote` (same tags and markers, one session), plus the on-demand parts;
    /// `content` may be empty. Also sets `Preferred DropEffect = DROPEFFECT_COPY` with CF_HDROP.
    fn write_remote_on_demand(&self, offer: OfferId, content: &ClipboardContent, on_demand: OnDemand) -> io::Result<u32>;
    /// If the clipboard holds one of our offers with a delayed format still unrendered, empties
    /// it (never renders). Returns whether it did.
    fn clear_unrendered(&self) -> io::Result<bool>;
}
```

- `image.rs`: `normalize(raw)` becomes `normalize(raw: RawImage, max_len: usize) -> Result<Vec<u8>, ImageError>` (PNG pass-through checks `trim_png(..).len() <= max_len`; DIB conversion passes `max_len` to `encode_png`). The Windows PNG block cap `MAX_PNG_BLOCK_BYTES` becomes `MAX_TRANSFER_BYTES as usize + 4096` in Task 9.
- `fake.rs`: `pub fn copy_files(&self, paths: Vec<PathBuf>)` (local copy snapshot with `file_drop`); `write_remote_on_demand` stores content + the `OnDemand` (and counts as a remote write, emits the origin-tagged snapshot like `write_remote`); `pub fn paste(&self, kind: RenderKind) -> Result<Rendered, FetchFailure>` — for `Deferred`, calls `render` **without holding the lock** and marks the kind rendered on success; for `Files(paths)` returns them; for `Image` with a stored `content.png` returns it; otherwise `Err(SourceGone)`; `pub fn on_demand_kind(&self) -> Option<&'static str>` (`"files"`, `"deferred"` or `None`) for assertions; `clear_unrendered` implements the trait doc (a deferred kind declared and not rendered → content and origin cleared, `Ok(true)`). Plain `write_remote` and the expire methods clear any stored `OnDemand`.
- `windows.rs` (this task): both new methods return `Err(io::ErrorKind::Unsupported)`; Task 9 replaces them.

- [ ] **Step 1: Write the failing tests**

```rust
// clipboard/mod.rs
#[test] fn prepare_scans_and_bounds() {
    // snapshot with file_drop of a temp file -> files == Some(Ok(_)); truncated -> Some(Err(TooLarge));
    // origin Some -> file_drop dropped, files None; markers.any() -> same.
    // Dib of 1500x1500 noise -> content.png None, large_png Some with image.size == png.len(),
    // hash == blake3(png), (width, height) == (1500, 1500); Dib of 1x1 -> content.png Some.
}
#[test] fn new_snapshot_fields_never_print_paths() { /* Debug of a snapshot with file_drop + files: no temp path */ }

// clipboard/image.rs
#[test] fn normalize_honours_max_len() {
    // Png of 3 MiB: normalize(.., MAX_INLINE_BYTES) == Err(TooLarge), normalize(.., MAX_TRANSFER_BYTES as usize) is Ok.
}

// clipboard/fake.rs
#[test] fn deferred_paste_calls_render_once_per_success_and_clear_unrendered() {
    // a counting Render returning Files([p]); write_remote_on_demand(o, empty, Deferred{files: true, image: false, ..})
    // -> paste(Files) == Files([p]) and the count is 1; clear_unrendered() == false (all declared kinds rendered).
    // A second write with Deferred{files: true, image: true} -> paste(Files) ok, clear_unrendered() == true,
    // current() empty, the origin gone.
}
#[test] fn immediate_files_are_returned_without_render() { /* OnDemand::Files([p]) -> paste(Files) == Files([p]), on_demand_kind == "files" */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util clipboard::`
Expected: compile error, `prepare` / `write_remote_on_demand` not found.

- [ ] **Step 3: Implement the types, `prepare`, the bounded `normalize`, the fake, the Windows stubs; replace the node's call to `normalize_image` by `prepare`**

- [ ] **Step 4: Run the tests**

Run: `cargo test --workspace --all-features && cargo test -p smg-core --test clipboard_windows --no-run`
Expected: 5 new tests pass, plan 2's image and fake tests still pass (calls to `normalize` updated to pass `MAX_INLINE_BYTES`), ignored tests compile.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core
git commit -m "feat(core): file drops, large PNGs and on-demand clipboard writes"
```

---

### Task 7: Sync engine — file and image offers, serving, placing, downgrade

**Files:**
- Modify: `crates/smg-core/src/sync.rs`, `crates/smg-cli/src/display.rs`

**Interfaces:**
- Consumes: `LocalFiles`, `FilesRefusal`, `LargePng`, `ImageRef`, `FileManifest::{from_proto, to_proto}`, `ManifestError`, `FILE_TRANSFER_MINOR`, `RICH_FORMATS_MINOR`, existing `downgrade_offer`.
- Produces:

```rust
/// What the node may serve for our current offer.
pub struct Served { pub offer: OfferId, pub files: Option<Arc<LocalFiles>>, pub png: Option<Bytes>,
                    pub image: Option<ImageRef> }                   // manual Debug: kinds and sizes
/// On-demand parts of a remote offer, validated.
#[derive(Clone, PartialEq)]                                          // manual Debug
pub struct RemoteParts { pub files: Option<FileManifest>, pub image: Option<ImageRef> }
pub enum SyncEffect {                    // added variants:
    /// Our new current offer has on-demand parts (replaces any previous `Served`).
    Serve(Served),
    /// The served offer is no longer our current clipboard content.
    StopServing,
    /// Like `Write`, for an offer with on-demand parts (`content` holds its inline parts).
    WriteOnDemand { offer: OfferId, from: DeviceId, content: ClipboardContent, parts: RemoteParts },
    /* existing variants unchanged */
}
pub enum SkipReason {                    // added:
    FilesTooLarge, FilesUnsupported,
    /* existing */
}
/// The offer as a peer speaking `minor` may receive it: >= 3 as is, 2 without files/image
/// (None if nothing is left), below 2 `downgrade_offer`.
pub fn offer_for_minor(offer: &Offer, minor: u32) -> Option<Offer>;
```

**Local copy rules** (after the unchanged echo, pause, marker, excluded-app filters):

1. `files: Some(Err(TooLarge))` → `[Notify(FilesTooLarge)]`; `Some(Err(Unsupported))` → `[Notify(FilesUnsupported)]`; nothing broadcast.
2. `files: Some(Ok(local))` → the offer carries `files = local.manifest.to_proto()` and **no other part** (text, HTML, RTF, images of that snapshot are wiped): `[Broadcast(offer), Serve(Served { files: Some(Arc::new(local)), .. })]`.
3. Otherwise plan 2's budget runs. A PNG skipped by the budget (≤ 2 MiB, hash computed here with `blake3`), or `large_png`, becomes `offer.image`; `Served.png`/`image` hold it; no `ImageTooLarge`. `image_oversized` (over 50 Mio) still → `Notify(ImageTooLarge)`.
4. A broadcast without on-demand parts while something was served, and every later non-echo local snapshot (filtered or not), emits `StopServing` once (before the other effects).

**Remote offer rules** (after plan 2's checks, in the same order of precedence):

1. `files` present: `FileManifest::from_proto` → `Invalid` → `Malformed`, `TooLarge` → `TooLarge`. `image` present: `ImageRef::from_proto` → `None` → `Malformed`.
2. Accepted and newer: if it has on-demand parts → `[StopServing?, WriteOnDemand { .. }]` with no `ArmExpiry` (decision 8); else plan 2's `Write` + `ArmExpiry`. `StopServing` precedes when we were serving.
3. `live_remote_offer()` reports such an offer like any other.

`display.rs`: `FilesTooLarge` → « Fichiers non partagés : plus de 50 Mio au total ou plus de 10 000 éléments. » ; `FilesUnsupported` → « Fichiers non partagés : lien, nom ou chemin non pris en charge, ou fichier illisible. » ; `ImageTooLarge` becomes « Image non partagée : trop volumineuse (50 Mio au maximum). »

- [ ] **Step 1: Write the failing tests** (in `sync.rs`; helpers `files_snapshot(seq, local)` with a `LocalFiles` built from `FileManifest::new` + dummy `SourceFile`s, `large(seq, n)` with a `LargePng` of `n` bytes, `remote_files(clock, list)`)

```rust
#[test] fn file_copy_is_broadcast_alone_and_served() {
    // snapshot with files Ok + text "t" -> [Broadcast(o), Serve(s)]; o.files has the entries, o.text None;
    // s.offer == o.id, s.files Some.
}
#[test] fn source_refusals_notify() { /* Err(TooLarge) -> [Notify(FilesTooLarge)]; Err(Unsupported) -> [Notify(FilesUnsupported)] */ }
#[test] fn large_or_pushed_out_png_goes_on_demand() {
    // large(seq, 3 MiB) + text "t" -> Broadcast with text and image (size 3 MiB), Serve with png; no notification.
    // text MAX_INLINE_BYTES - 10 + inline png 100 bytes -> png on demand with hash == blake3(png).
    // image_oversized -> Notify(ImageTooLarge) as before.
}
#[test] fn serving_stops_when_our_offer_is_no_longer_current() {
    // after a served file copy: a filtered local copy (markers) -> [StopServing]; a newer remote
    // offer -> [StopServing, Write, ArmExpiry]; a second local copy without parts -> no second StopServing.
}
#[test] fn remote_files_are_validated_and_placed_on_demand() {
    // valid list -> [WriteOnDemand { parts.files Some, content empty, from: PEER_LO }], no ArmExpiry even
    // with text and expiry enabled; a ".." component, a 31-byte hash, an orphan -> Malformed;
    // total MAX_TRANSFER_BYTES + 1 -> TooLarge; image with width 16_385 -> Malformed.
}
#[test] fn offer_for_minor_strips_what_older_peers_cannot_read() {
    // files-only offer: minor 3 -> Some(same); minor 2 -> None; minor 1 -> None.
    // text + image: minor 2 -> text only (no image); minor 1 -> downgrade_offer.
}
```

In `display.rs` tests: the three strings above for their reasons.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util sync::`
Expected: compile error, `Serve` / `offer_for_minor` not found.

- [ ] **Step 3: Implement the rules and the CLI messages** (the node ignores the new effects until Task 8: add arms that log at debug and drop them)

- [ ] **Step 4: Run the tests**

Run: `cargo test --workspace --all-features`
Expected: 6 new engine tests and the display assertions pass; every previous test passes.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/sync.rs crates/smg-core/src/node.rs crates/smg-cli/src/display.rs
git commit -m "feat(core): file and on-demand image offers in the sync engine"
```

---

### Task 8: Node — serving, downloads in both modes, render bridge, purge

**Files:**
- Modify: `crates/smg-core/src/node.rs`, `crates/smg-core/src/config.rs`, `crates/smg-cli/src/display.rs`
- Test: `crates/smg-core/tests/node_e2e.rs`

**Interfaces:**
- Consumes: Tasks 4–7 (`OfferDir`, `purge_except`, `purge_older_than`, `fetch_files`, `fetch_image`, `read_request`, `refuse`, `serve`, `ServeJob`, `Served`, `RemoteParts`, `SyncEffect::{Serve, StopServing, WriteOnDemand}`, `offer_for_minor`, `Render`, `OnDemand`, `Clipboard::{write_remote_on_demand, clear_unrendered}`, `ClipboardSnapshot::prepare`).
- Produces:

```rust
// config.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileTransfer { #[default] Differe, Immediat }
pub struct Config { /* existing */ pub file_transfer: FileTransfer }

// transfer/mod.rs
pub const RENDER_TIMEOUT: Duration = Duration::from_secs(10);
/// The node gives up a little before the clipboard does, so its notification is the one shown.
pub const DOWNLOAD_DEADLINE: Duration = Duration::from_millis(9_500);
pub const IMMEDIATE_DEADLINE: Duration = Duration::from_secs(60);
pub const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
pub const MAX_SERVES: usize = 4;
pub const MAX_SERVES_PER_PEER: usize = 2;

// node.rs
pub enum NodeEvent { /* existing */ TransferFailed(FetchFailure) }
#[cfg(feature = "test-util")] impl NodeHandle { pub async fn serves_started(&self) -> usize; }
```

**Decisions:**

- **Preparation:** `forward_clipboard` runs `prepare` (replacing plan 2's `normalize_image` call) in the same `spawn_blocking`, keeping snapshot order.
- **Broadcast:** the plan-2 `broadcast_offer` sends `offer_for_minor(&offer, info.proto_minor)` to each peer (nothing on `None`).
- **Serving:** `Serve(s)` → `self.served = Some(Arc::new(s))`; `StopServing` → `None`. `read_frames`, after its first (control) stream, keeps calling `accept_bi` in a second future of the same `join!`; each extra stream gets a task that sets `FETCH_PRIORITY`, reads the request under `REQUEST_TIMEOUT`, and sends `Msg::FetchRequest { peer, gen, request, reply: oneshot::Sender<Result<(ServeJob, ServeGuard), FetchStatus>> }`. The central task answers `Gone` unless the connection is the live one of `peer` (in `peers`, or `standby`), `peer` is an active member, `request.offer_id` equals `served.offer` and the item exists in `served` (`BadRequest` for an index out of range); `Busy` when `MAX_SERVES` / `MAX_SERVES_PER_PEER` would be exceeded. `ServeGuard` sends `Msg::ServeDone { peer }` on drop (counters cannot leak). A `serve` error resets the stream (`send.reset(0)`); request read failures just drop the stream.
- **Remote on-demand offer:** `WriteOnDemand` → `self.remote = Some(RemoteOffer { offer, from, parts, files: Slot, image: Slot })` where `Slot` is `Idle | Running { waiters, abort } | Done(Rendered value)`; any previous remote offer's downloads are aborted. Then `differe`: `ClipOp::WriteOnDemand(offer, content, Deferred { files, image, render: Arc::new(NodeRender { tx }) })`. `immediat`: start both downloads at once with `IMMEDIATE_DEADLINE`; when every requested part is done and `engine.live_remote_offer() == Some(offer)`, write `OnDemand::Files(paths)` (and the image as `content.png`, through `write_remote_on_demand` so one session holds everything); a failure emits `TransferFailed` and writes nothing.
- **Render bridge:** `NodeRender::render` sends `Msg::Render { offer, kind, reply: std::sync::mpsc::Sender<Result<Rendered, FetchFailure>> }` and waits with `recv_timeout(RENDER_TIMEOUT)` (`Timeout` on expiry, `SourceGone` if the node is gone). The central task: not the current remote offer or kind not offered → `SourceGone`; `Done` → reply at once (second paste, no new transfer); `Running` → join the waiters; `Idle` → spawn the download with `DOWNLOAD_DEADLINE`. The source must be connected (`peers.get(&from)`), else `SourceGone` at once. A download task reports `Msg::DownloadDone { offer, kind, result }`; failures go back to `Idle`, emit `TransferFailed(f)` once per attempt and are replied to every waiter.
- **Purge:** the first effect of a new local broadcast or of a new remote placement spawns `purge_except(recus, keep)` on the blocking pool (`keep` = the new remote offer, or `None` for a local copy). At start `purge_older_than(recus, now, PURGE_AGE)`, then every `PURGE_INTERVAL`.
- **Shutdown:** after `expire_received_text`, `clear_unrendered()` (bounded by `FINAL_CLEAR_TIMEOUT`); running downloads are aborted with the tasks.
- `display.rs`: `TransferFailed` messages — `SourceGone` « Collage impossible : la machine source n'est plus disponible ou a copié autre chose. » ; `Changed` « Collage impossible : les fichiers ont changé sur la machine source. » ; `Busy` « Collage impossible : la machine source est occupée, réessayez. » ; `Timeout` « Collage impossible : le transfert a dépassé le délai. » ; `NoSpace` « Collage impossible : espace disque insuffisant. » ; `Corrupt` « Collage impossible : les données reçues sont invalides. » ; `Io` « Collage impossible : les fichiers reçus n'ont pas pu être écrits. »

- [ ] **Step 1: Write the failing e2e tests** (helpers: `tree(dir)` writing `Photos/{a.txt, sub/b.bin 2 MiB random}` and `note.txt`; `paste(fake, kind)` = `spawn_blocking` of `fake.paste(kind)`; `spawn_with(name, config.with(file_transfer))`; `noise_dib(side)`)

```rust
#[tokio::test] async fn folder_is_downloaded_only_when_pasted() {
    // a copies [Photos, note.txt]; b's fake gets a deferred write within 1 s; b_dir/recus/<hex> does not
    // exist and a.serves_started() == 0; paste(Files) -> 2 top-level paths under b_dir/recus/<hex>,
    // every file equal to the source, a:Zone.Identifier present; a.serves_started() == 1.
}
#[tokio::test] async fn immediate_mode_downloads_at_reception() {
    // b with FileTransfer::Immediat: within 3 s b's fake holds OnDemand::Files with the same paths,
    // without any paste; contents equal.
}
#[tokio::test] async fn large_image_in_both_modes() {
    // a copies noise_dib(1500) (PNG > 2 MiB); b (differe): paste(Image) -> Png decoding to the image;
    // c (immediat, a third node paired with a): current().png decodes to the same image without paste.
}
#[tokio::test] async fn second_paste_reuses_the_download() {                    // Review Focus 5
    // two concurrent paste(Files) on b, then a third after both returned -> identical paths;
    // a.serves_started() == 1.
}
#[tokio::test] async fn paste_after_source_moved_on_fails_fast() {              // Review Focus 3
    // a copies files; b gets the deferred write; a copies content with markers.exclude_monitor
    // (filtered: not broadcast, b keeps the files offer) -> paste(Files) == Err(SourceGone) in under 2 s
    // and b emits TransferFailed(SourceGone). Then a.shutdown(): a second paste fails the same way in under 2 s.
}
#[tokio::test] async fn source_changes_are_reported() {
    // a copies a file, the test appends to it, b pastes -> Err(Changed), TransferFailed(Changed),
    // b_dir/recus/<hex> absent.
}
#[tokio::test] async fn text_flows_during_a_large_transfer() {
    // a copies a 40 MiB file; b starts paste(Files); 50 ms later a copies text "vite";
    // b's clipboard text is "vite" within 500 ms of the copy.
}
#[tokio::test] async fn replacement_purges_received_files_and_shutdown_clears_unrendered() {
    // after a successful paste on b, a copies text -> b_dir/recus/<old hex> disappears within 2 s.
    // a copies files again, b gets the deferred write, b.shutdown() -> b's fake is empty and on_demand_kind() None.
}
#[tokio::test] async fn fetches_are_refused_unless_for_the_current_offer() {
    // raw member client (Hello minor 3, as in legacy_peer_gets_text_only_offers) receives a's files offer;
    // a fetch stream for a random offer id -> FetchResponse status 1; for the received offer id with
    // file_index 99 -> status 4; all_files -> status 0 and the right byte count;
    // a fetch stream opened before its Hello -> status 1.
}
#[tokio::test] async fn older_peers_get_no_file_parts() {
    // raw member client with Hello minor 2: a copies files -> no Offer within 500 ms;
    // a copies text + noise_dib(1500) -> Offer with text Some and image None.
}
```

Config unit tests (`config.rs`): `file_transfer` defaults to `Differe`; `file_transfer = "immediat"` loads; `file_transfer = "autre"` makes the file invalid (`invalid_on_disk`), defaults in use. Display assertions for the seven `TransferFailed` messages.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util --test node_e2e && cargo test -p smg-core config::`
Expected: compile errors (`FileTransfer`, `serves_started`), then the new tests fail.

- [ ] **Step 3: Implement the node changes, `FileTransfer`, the constants and the CLI messages**

- [ ] **Step 4: Run everything**

Run: `cargo test --workspace --all-features && cargo clippy --workspace --all-targets --all-features -- -D warnings`
Expected: 10 new e2e tests and the config/display tests pass, no warnings, earlier e2e tests unchanged.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src crates/smg-core/tests/node_e2e.rs crates/smg-cli/src/display.rs
git commit -m "feat(core): serve and download files and large images, delayed or immediate"
```

---

### Task 9: Windows adapter — CF_HDROP and delayed rendering; README

**Files:**
- Modify: `crates/smg-core/src/clipboard/windows.rs`, `README.md`
- Test: `crates/smg-core/tests/clipboard_windows.rs`

**Interfaces:**
- Consumes: `FileDrop`, `OnDemand`, `Render`, `RenderKind`, `Rendered`, `MAX_ENTRIES`, `MAX_TRANSFER_BYTES`, `image::png_to_dibv5`, plan 2's `payloads` / `write_formats`.
- Produces (module-private, unit-tested):

```rust
pub const DROP_EFFECT_FORMAT: &str = "Preferred DropEffect";
const DROPEFFECT_COPY: u32 = 1;
/// Largest CF_HDROP block read.
const MAX_HDROP_BYTES: usize = 16 * 1024 * 1024;
/// DROPFILES (20-byte header, pFiles offset, fWide = 1) + NUL-separated UTF-16 paths + final NUL.
fn encode_dropfiles(paths: &[PathBuf]) -> Vec<u8>;
/// Reverse; `None` for ANSI lists (fWide = 0), a bad offset or no terminator. More than
/// MAX_ENTRIES paths -> the first MAX_ENTRIES and `truncated = true`.
fn parse_dropfiles(block: &[u8]) -> Option<FileDrop>;
/// Delayed formats declared for our current offer.
struct Deferred { offer: OfferId, files: bool, image: bool, rendered: Vec<u32>, render: Arc<dyn Render> }
/// Formats to declare with NULL data, in order: CF_HDROP; PNG then CF_DIBV5.
fn deferred_formats(files: bool, image: bool, f: &Formats) -> Vec<u32>;
/// `WM_RENDERALLFORMATS` / `clear_unrendered`: empty only if something declared is unrendered.
fn must_empty(d: Option<&Deferred>, formats: &Formats) -> bool;
```

Decisions:

- **Read:** in `on_update`, when the origin format is absent and no marker is set, a `CF_HDROP` block ≤ `MAX_HDROP_BYTES` → `parse_dropfiles` → `snapshot.file_drop` (a larger block → `FileDrop { paths: vec![], truncated: true }`). With the origin present nothing but the origin and text is read — our own delayed formats are never requested by us. `MAX_PNG_BLOCK_BYTES` = `MAX_TRANSFER_BYTES as usize + 4096`.
- **Write:** `write_remote_on_demand` encodes the inline payloads on the calling thread (as `write_remote`), plus `encode_dropfiles` for `OnDemand::Files` and the drop-effect DWORD whenever CF_HDROP is written or declared. In the clipboard session: empty, tags and markers, inline payloads, real CF_HDROP or `SetClipboardData(fmt, None)` for each `deferred_formats`, then store `Deferred` in a `Mutex<Option<Deferred>>` of `ThreadState` (never held across a Win32 call or `render`).
- **`WM_RENDERFORMAT(fmt)`:** clone `render` and `offer` out of the lock, call `render(offer, kind)`; on `Files(paths)` → `SetClipboardData(CF_HDROP, encode_dropfiles)`; on `Png(png)` → PNG block, or `png_to_dibv5` for CF_DIBV5 (a conversion error leaves the format empty); record `fmt` in `rendered`. The clipboard is not opened (Win32 rule for this message). On `Err` nothing is set: the application gets no data and the node has notified.
- **`WM_RENDERALLFORMATS`:** if `must_empty`: `OpenClipboard(hwnd)`, and only if `GetClipboardOwner() == hwnd`, `EmptyClipboard`; close; drop `Deferred`. Never renders. `Request::ClearUnrendered` (from `clear_unrendered`) does the same and answers whether it emptied.
- **`WM_DESTROYCLIPBOARD`:** `Deferred` = `None`.
- **Expire:** `expire_text_if_origin` returns `Ok(false)` without opening the clipboard when `Deferred` names that offer (decision 8 means the node never asks, this is a guard).

- [ ] **Step 1: Write the failing unit tests** (in `windows.rs`)

```rust
#[test] fn dropfiles_roundtrip_and_layout() {
    // encode_dropfiles([r"C:\a\é.txt", r"D:\b"]) -> bytes[0..4] == 20u32, bytes[16..20] == 1u32, ends with
    // four zero bytes; parse_dropfiles(..) == FileDrop { paths: same, truncated: false }.
}
#[test] fn hostile_dropfiles_are_none() {
    // pFiles past the end, fWide = 0, missing final terminator, odd length, empty -> None; never panics on
    // 2000 xorshift mutations of a valid block.
}
#[test] fn more_than_max_entries_is_truncated() { /* 10 001 short paths -> 10 000 paths, truncated = true */ }
#[test] fn deferred_formats_and_must_empty() {
    // (files, image) = (true, false) -> [CF_HDROP]; (false, true) -> [png, CF_DIBV5]; both -> all three.
    // must_empty: None -> false; nothing rendered -> true; every declared format rendered -> false;
    // image declared, only CF_DIBV5 rendered -> true.
}
```

- [ ] **Step 2: Write the ignored real-clipboard tests** (`tests/clipboard_windows.rs`; a `CountingRender` returning fixed `Rendered` values and counting calls; `read_raw` from plan 2 reads from a helper thread, which makes Windows send `WM_RENDERFORMAT` to the adapter's thread)

```rust
#[tokio::test] #[ignore] async fn local_file_drop_is_read() {
    // set_raw(CF_HDROP, encode via a copy of the test helper) of two temp files -> snapshot.file_drop paths equal
}
#[tokio::test] #[ignore] async fn immediate_files_write_hdrop_and_copy_effect() {
    // write_remote_on_demand(o, empty, Files([p])) -> read_raw(CF_HDROP) lists p; Preferred DropEffect == 1;
    // origin == o; history and cloud markers 0
}
#[tokio::test] #[ignore] async fn deferred_files_render_on_first_read_only() {
    // Deferred{files} -> wait 500 ms: render count 0 (the listener did not render our own offer);
    // read_raw(CF_HDROP) -> paths, count 1; a second read_raw -> count still 1
}
#[tokio::test] #[ignore] async fn deferred_image_renders_png_and_dibv5() {
    // Deferred{image}, render returns a 3x3 PNG -> read_raw(PNG) == png; read_raw(CF_DIBV5) decodes to the same pixels
}
#[tokio::test] #[ignore] async fn failed_render_leaves_no_data() { /* render Err(SourceGone) -> read_raw(CF_HDROP) None */ }
#[tokio::test] #[ignore] async fn clear_unrendered_and_closing_never_render() {
    // Deferred{files} unrendered -> clear_unrendered() == true, clipboard empty, render count 0;
    // again, then drop the adapter (WM_RENDERALLFORMATS) -> clipboard has no CF_HDROP, render count 0;
    // a fully rendered offer -> clear_unrendered() == false and the data stays.
}
```

- [ ] **Step 3: Run the unit tests to see them fail**

Run: `cargo test -p smg-core clipboard::windows`
Expected: compile error, `encode_dropfiles` not found.

- [ ] **Step 4: Implement the read, write, render and clear paths**

- [ ] **Step 5: Update `README.md`** (French): files and folders up to 50 Mio / 10 000 éléments, images au-delà de 2 Mio à la demande ; the `file_transfer` setting (`"differe"` par défaut, `"immediat"` si le spike montre des rendus sans collage ou un Explorateur figé à 4 s — renvoi vers `docs/superpowers/specs/2026-11-26-spike-results.md`) ; where received files go and when they are purged ; Mark-of-the-Web ; liens et jonctions non suivis. Manual matrix on two PCs, each in both modes and with Win+V on then off: dossier copié dans l'Explorateur sur A collé dans l'Explorateur sur B ; fichier collé comme pièce jointe dans Outlook et dans Teams, et dans Word ; champ d'envoi de fichier de Chrome et d'Edge ; ouvrir Win+V ou faire un clic droit dans un dossier sans coller ne déclenche aucun téléchargement (journal debug « render ») ; fermer smg sur B avec une offre non collée vide le presse-papiers ; coller après que A a copié autre chose ou s'est éteinte affiche la notification en moins de 10 s ; capture d'écran 4K (PNG > 2 Mio) collée dans Paint ; temps de collage de 50 Mio en filaire et en Wi-Fi, et débit comparé à `quic-echo` (≥ 80 %).

- [ ] **Step 6: Run the tests**

Run: `cargo test -p smg-core clipboard::windows && cargo test -p smg-core --test clipboard_windows --no-run && cargo test --workspace --all-features`
Expected: 4 new unit tests pass; ignored tests compile; everything else passes. **Human gate** (normal terminal, overwrites the clipboard): `cargo test -p smg-core --test clipboard_windows -- --ignored --test-threads=1` → all pass; then the README matrix on two PCs.

- [ ] **Step 7: Commit**

```bash
git add crates/smg-core/src/clipboard/windows.rs crates/smg-core/tests/clipboard_windows.rs README.md
git commit -m "feat(core): CF_HDROP and delayed rendering on the Windows clipboard"
```

---

## Spec coverage

| Spec | Task |
|---|---|
| §6.1 metadata in the offer, content on demand, conflict rule unchanged | 1, 7, 8 |
| §6.2 `CF_HDROP` files and folders; `CF_DIBV5` / `PNG` over 2 Mo on demand | 6, 7, 9 |
| §6.3 anti-loop: origin on every received write, own delayed formats never read | 6, 9 |
| §6.4 delayed rendering, 50 Mo cap, 10 s bound, offer folder, purge on replacement and ≤ 24 h, `WM_RENDERALLFORMATS` without download, source serves while current, failure → notification; fallback « transfert immédiat » | 4, 5, 8, 9 (decision 1) |
| §6.5 caps at the source (> 50 Mo, > 10 000 entries) with notification; received content out of history/cloud; images and files not expired | 3, 7, 9 |
| §6.8 vanished source: clean failure, no block beyond the bound | 5, 8 |
| §7 dedicated QUIC streams, text never blocked, ≥ 80 % throughput (manual), minor-version compatibility | 1, 5, 8, 9 |
| §8 M5 names sanitized, confined writes, Mark-of-the-Web; M6 caps on both sides and while streaming, disk space check; M7 bounded frames and image checks | 2, 3, 4, 5, 7 |

**Deferred:** virtual files (`CFSTR_FILEDESCRIPTORW` / `CFSTR_FILECONTENTS`, v1.1 — the `file_index` request is ready for it); « texte seul » mode, fuzzing of the manifest decoder and `parse_dropfiles` in CI, settings UI for `file_transfer` and the caps (plan 4).
