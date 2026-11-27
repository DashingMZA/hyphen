# share-my-glue — Plan 2: HTML, RTF and images

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Copying formatted text (HTML Format, Rich Text Format) or an image (PNG, CF_DIBV5, CF_DIB) on one PC makes it pastable on the others with its formatting, inline in the offer up to 2 MiB, while text-only peers from plan 1 keep receiving the text.

**Architecture:** The clipboard content model (`ClipboardContent`) grows from text to a platform-independent pivot: UTF-8 text, HTML (markup + fragment range), RTF bytes, PNG bytes. Pure codecs translate Windows formats to and from that pivot (`clipboard/html.rs`, `clipboard/image.rs`); the sans-I/O engine composes offers under the 2 MiB budget, validates remote offers and decides what expires; the Windows adapter reads and writes all formats in one atomic clipboard session; the node normalizes local images off the async threads and downgrades offers for peers that only speak protocol minor 1.

**Tech Stack:** as plan 1, plus the `png` crate (pure Rust decoder and encoder; no `image` crate, no system tools). `prost-build` `bytes` mapping for the PNG field so fan-out to peers shares one buffer.

**Spec:** `docs/superpowers/specs/2026-11-26-share-my-glue-design.md` (§5, §6.1, §6.2, §6.3, §6.5, §7, §8 M2/M6/M7). Previous plan: `docs/superpowers/plans/2026-11-26-smg-plan-1-fondations-texte.md`. The code on branch `feat/plan-2-formats-riches` is the truth for every interface not defined here.

## Global Constraints

- Windows 11 only. No admin rights at runtime. `smg-core` depends on no UI library.
- Local data under `%LOCALAPPDATA%\ShareMyGlue\`, never in the roaming profile.
- Logs (`tracing`) contain metadata only (types, sizes, peer ids). **Never clipboard content** — no text, markup, RTF, pixels or `SourceURL`, including through `{:?}`.
- Control message: 16 MiB max (`MAX_FRAME_LEN`), rejected before any allocation.
- Inline content in an offer: 2 MiB max (`MAX_INLINE_BYTES = 2 * 1024 * 1024`) for **all parts together**, checked on sender AND receiver.
- Text latency: under 300 ms end to end locally.
- Received-text expiry: 60 s default, configurable 10–600 s, can be disabled. It applies to text-like parts only (text, HTML, RTF); "Les images et les fichiers reçus ne sont pas concernés."
- Received content is written with `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0` and `ShareMyGlue.Origin`, in the same clipboard session as the content.
- Protocol changes are additive proto3 fields only; `PROTO_MAJOR` stays 1, `PROTO_MINOR` becomes 2.
- Crypto backend `ring`, never `aws-lc-rs`. No system tools (no protoc, cmake, NASM). Latest stable crates via `cargo add`, `Cargo.lock` committed.
- Rust is not on PATH: bash `export PATH="$HOME/.cargo/bin:$PATH";`.
- Tests that touch the real clipboard are `#[ignore]` in `crates/smg-core/tests/clipboard_windows.rs` (the sandbox gets `ERROR_ACCESS_DENIED` on `OpenClipboard`); in the sandbox they are only compiled (`--no-run`). Everything else runs on `FakeClipboard`.
- TDD: tests first, seen failing, then code. One commit per task at least. Before each commit: `cargo fmt --all`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, output free of warnings.
- User-facing strings (CLI, README) in French.

## Plan decisions (beyond the spec)

1. **Images larger than 2 MiB after PNG normalization are not shared in this plan; on-demand transfer is deferred to plan 3.** Fetching on demand needs exactly what plan 3 builds for files: a request/response protocol on a dedicated QUIC stream, the source keeping the offer available while it is its current clipboard content (§6.4), and delayed rendering on the receiver (`WM_RENDERFORMAT`, 10 s timeout) whose viability the plan-1 spike still has to confirm. Building it here would duplicate that machinery before the spike result. Plan 2 does what plan 1 did for text over 2 MiB: no transfer, a notification (`SkipReason::ImageTooLarge`, « Image non partagée : trop volumineuse (2 Mio au maximum). »). Plan 3 adds image metadata to the offer additively.
2. **Pivot:** `text: String` (UTF-8), `html: Html { markup: String, fragment: Range<usize>, source_url: Option<String> }`, `rtf: Vec<u8>` (starts with `{\rtf`, no NUL), `png: Vec<u8>`. Nothing Windows-specific crosses the wire (no CF_HTML header, no DIB).
3. **Budget when the parts exceed 2 MiB together:** text is mandatory (text over 2 MiB → `TooLarge`, nothing sent, as in plan 1); then HTML, RTF and PNG are added greedily in that order, a part that does not fit is skipped and the next ones are still tried. A dropped or oversized image also emits `ImageTooLarge`.
4. **Expiry of rich content:** HTML and RTF are text-like and expire with the text. When the expiry fires (or at shutdown, or at the next start after a crash), the text-like formats are removed and **an image of the same offer stays** on the clipboard, still tagged with its origin and the privacy markers. An offer without any text-like part arms no expiry and is never removed by expiry, shutdown or start.
5. **Interop with plan-1 peers:** a node records each peer's `proto_minor`. Peers below 2 get a text-only copy of each offer (`downgrade_offer`), and nothing when the offer has no text — a plan-1 node would report an offer without text as « message invalide ». Conversely an offer carrying no part this build knows (a future format) is ignored silently instead of `Malformed`, and an offer with text plus unknown fields places the text (prost skips unknown fields).
6. **Image bounds (M6/M7):** width and height ≤ 16 384 and width × height ≤ 2²⁵ (33 554 432 pixels, an 8K screen) for every decoded or parsed image, local or remote, checked from the header before any pixel allocation. Local DIB blocks over `MAX_DIB_BYTES` are not even copied.
7. **Image normalization runs off every latency-sensitive thread:** the Windows clipboard thread only copies raw bytes (`RawImage::Png` / `RawImage::Dib`); the node converts them to PNG inside `spawn_blocking`, and PNG encoding aborts as soon as its output passes 2 MiB. Received PNGs are converted to CF_DIBV5 on the caller's blocking thread before the clipboard is opened. Delayed rendering of the DIB is left to plan 3.

## Review Focus

Cases the spec implies without detailing them, most likely first. Each has its test in the named task.

1. **Copy from Excel or Word** (text + HTML + RTF + picture, more than 2 MiB together): the offer still carries the text and every part that fits, in priority order; the user is told the image was dropped (Task 5, `parts_that_do_not_fit_are_skipped_in_order`).
2. **Text + image received, then the 60 s expiry, a quit or a crash-restart**: the text disappears, the image stays pastable and is still excluded from history and cloud (Task 5, `expiry_is_armed_only_for_text_like_parts`; Task 6, `expiry_keeps_received_image` (ignored); Task 7, `received_image_survives_text_expiry_and_shutdown`).
3. **A peer still running the plan-1 build**: text keeps flowing both ways, image-only copies are not sent to it, it never reports « message invalide » (Task 5, `downgrade_keeps_only_text`; Task 7, `legacy_peer_gets_text_only_offers`).
4. **Hostile or broken image from a peer**, never with a large allocation or a panic. A missing or hostile IHDR (no valid signature + IHDR, dimensions outside `dimensions_allowed`) makes the whole offer `Malformed`: nothing is placed. A broken body behind a valid IHDR (truncated chunks, garbage after the header) is found only when the receiver decodes it to write `CF_DIBV5`: that image is dropped and the other parts are still placed (Task 4, `oversized_dimensions_are_refused_before_decoding`, `mutated_inputs_never_panic`; Task 5, `invalid_remote_parts_are_malformed`; Task 6, `payloads` drops a PNG that `png_to_dibv5` rejects).
5. **A large screenshot followed at once by a text copy**: the text goes out promptly because PNG encoding stops as soon as the output exceeds 2 MiB and runs off the async threads (Task 4, `encoding_stops_once_output_exceeds_limit`; Task 7, `text_after_oversized_image_still_flows`).

---

## File structure

```
crates/smg-proto/proto/smg.proto          + Html message, Offer.html/rtf/png
crates/smg-proto/build.rs                 skip_debug Html, bytes mapping for Offer.png
crates/smg-proto/src/lib.rs               PROTO_MINOR = 2, RICH_FORMATS_MINOR, Debug redaction
crates/smg-core/Cargo.toml                + png
crates/smg-core/src/clipboard/mod.rs      pivot types (Html, RawImage, ClipboardContent), trait rename
crates/smg-core/src/clipboard/html.rs     CF_HTML parse/encode, RTF helpers (pure)
crates/smg-core/src/clipboard/image.rs    PNG/DIB codecs, bounds, normalization (pure)
crates/smg-core/src/clipboard/fake.rs     rich content, image-keeping expiry
crates/smg-core/src/clipboard/windows.rs  read/write all formats, expiry keeps image
crates/smg-core/src/sync.rs               offer composition, validation, expiry rules, downgrade
crates/smg-core/src/node.rs               normalization task, legacy peers, expiry wiring
crates/smg-core/tests/clipboard_windows.rs  + ignored rich-format tests
crates/smg-core/tests/node_e2e.rs         + rich, expiry, legacy-peer tests
crates/smg-cli/src/display.rs             ImageTooLarge message
README.md                                 formats, expiry, manual checks
```

---

### Task 1: Protocol — rich offer fields

**Files:**
- Modify: `crates/smg-proto/proto/smg.proto:17`, `crates/smg-proto/build.rs`, `crates/smg-proto/src/lib.rs`
- Modify (compile fixes only, `..Default::default()` on `Offer` literals): `crates/smg-core/src/sync.rs` (code and tests), `crates/smg-core/tests/node_e2e.rs:519`

**Interfaces:**
- Consumes: existing `v1::Offer { id: Vec<u8>, clock: u64, text: Option<String> }`, hand-written `Debug for v1::Offer`.
- Produces:

```proto
// Fragment offsets are UTF-8 byte offsets into `markup`.
message Html { string markup = 1; uint32 fragment_start = 2; uint32 fragment_end = 3; optional string source_url = 4; }
message Offer { bytes id = 1; uint64 clock = 2; optional string text = 3;
                optional Html html = 4; optional bytes rtf = 5; optional bytes png = 6; }
```

```rust
// Generated: v1::Offer { id: Vec<u8>, clock: u64, text: Option<String>, html: Option<v1::Html>,
//                        rtf: Option<Vec<u8>>, png: Option<prost::bytes::Bytes> }
pub const PROTO_MINOR: u32 = 2;
/// First minor version whose peers understand `Offer.html`, `rtf`, `png`.
pub const RICH_FORMATS_MINOR: u32 = 2;
// Debug for v1::Offer prints id, clock, text_len, html_len (markup bytes), rtf_len, png_len.
// Debug for v1::Html prints markup_len, fragment_start, fragment_end, has_source_url.
```

`build.rs`: `.skip_debug(["smg.v1.Offer", "smg.v1.Html"])` and `.bytes([".smg.v1.Offer.png"])` (cloning an `Envelope` per peer then shares the image buffer).

- [ ] **Step 1: Write the failing tests** (in `smg-proto/src/lib.rs` tests)

```rust
#[test] fn rich_offer_debug_redacts_every_part() {
    let o = Offer { id: vec![1; 16], clock: 7, text: Some("s3cret".into()),
        html: Some(Html { markup: "<b>m4rkup</b>".into(), fragment_start: 0, fragment_end: 13, source_url: Some("https://intra/x".into()) }),
        rtf: Some(b"{\\rtf1 r1ch}".to_vec()), png: Some(Bytes::from_static(b"\x89PNGpix3ls")) };
    let d = format!("{o:?}");
    for secret in ["s3cret", "m4rkup", "intra", "r1ch", "pix3ls"] { assert!(!d.contains(secret), "{secret} leaked"); }
    assert!(d.contains("html_len: 13") && d.contains("rtf_len: 12") && d.contains("png_len: 10"));
}
#[test] fn envelope_debug_redacts_offer() {   // deferred plan-1 minor
    let env = Envelope { body: Some(Body::Offer(Offer { text: Some("s3cret".into()), ..Default::default() })) };
    assert!(!format!("{env:?}").contains("s3cret"));
}
#[test] fn plan_1_reader_skips_rich_fields_and_keeps_text() {
    #[derive(Clone, PartialEq, prost::Message)]
    struct LegacyOffer { #[prost(bytes = "vec", tag = "1")] id: Vec<u8>, #[prost(uint64, tag = "2")] clock: u64,
                         #[prost(string, optional, tag = "3")] text: Option<String> }
    let new = Offer { id: vec![2; 16], clock: 9, text: Some("t".into()), rtf: Some(b"{\\rtf1}".to_vec()),
                      png: Some(Bytes::from_static(b"png")), ..Default::default() };
    let old = LegacyOffer::decode(new.encode_to_vec().as_slice()).unwrap();
    assert_eq!((old.id, old.clock, old.text.as_deref()), (vec![2; 16], 9, Some("t")));
    let back = Offer::decode(old.encode_to_vec().as_slice()).unwrap();
    assert!(back.html.is_none() && back.rtf.is_none() && back.png.is_none());
}
#[test] fn minor_version_is_2() { assert_eq!((PROTO_MAJOR, PROTO_MINOR, RICH_FORMATS_MINOR), (1, 2, 2)); }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-proto`
Expected: compile error, no field `html` on `Offer`.

- [ ] **Step 3: Update `smg.proto`, `build.rs`, `PROTO_MINOR`, `RICH_FORMATS_MINOR` and both `Debug` impls; fix `Offer { .. }` literals in `smg-core` with `..Default::default()`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-proto && cargo test --workspace --all-features`
Expected: 4 new tests pass, all previous tests still pass.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-proto crates/smg-core/src/sync.rs crates/smg-core/tests/node_e2e.rs
git commit -m "feat(proto): HTML, RTF and PNG parts in offers (minor 2)"
```

---

### Task 2: Pivot content model and fake clipboard

**Files:**
- Modify: `crates/smg-core/src/clipboard/mod.rs`, `crates/smg-core/src/clipboard/fake.rs`
- Modify (mechanical rename and constructor only, behaviour unchanged): `crates/smg-core/src/clipboard/windows.rs`, `crates/smg-core/src/node.rs`, `crates/smg-core/src/sync.rs`, `crates/smg-core/tests/clipboard_windows.rs`, `crates/smg-core/tests/node_e2e.rs`

**Interfaces:**
- Consumes: `MAX_INLINE_BYTES` (`config.rs`).
- Produces (`clipboard/mod.rs`):

```rust
/// HTML pivot: a UTF-8 document and the byte range of the copied fragment in it.
#[derive(Clone, PartialEq)]            // manual Debug: markup_len, fragment, has_source_url
pub struct Html { pub markup: String, pub fragment: std::ops::Range<usize>, pub source_url: Option<String> }
impl Html {
    /// Non-empty markup; fragment.start <= fragment.end <= markup.len(), both on char
    /// boundaries; source_url (if any) <= 2048 bytes without control characters.
    pub fn is_valid(&self) -> bool;
}
pub const MAX_SOURCE_URL_BYTES: usize = 2048;
/// `{\rtf` prefix (RTF content as the pivot stores it: no trailing NUL).
pub fn is_rtf(bytes: &[u8]) -> bool;

/// Raw local image bytes as read from the clipboard, before normalization.
#[derive(Clone, PartialEq)]            // manual Debug: kind and length only
pub enum RawImage { Png(Vec<u8>), Dib(Vec<u8>) }

/// Clipboard content in pivot form. Never printed by Debug (lengths only); every part
/// is wiped on drop. Struct-update syntax is impossible (Drop): use the constructors.
#[derive(Clone, PartialEq, Default)]
pub struct ClipboardContent { pub text: Option<String>, pub html: Option<Html>,
                              pub rtf: Option<Vec<u8>>, pub png: Option<Vec<u8>> }
impl ClipboardContent {
    pub fn from_text(text: impl Into<String>) -> Self;
    /// Sum of text, markup, source_url, rtf and png byte lengths.
    pub fn inline_len(&self) -> usize;
    /// Text, HTML or RTF present.
    pub fn has_text_like(&self) -> bool;
    pub fn is_empty(&self) -> bool;
    /// Only the image part (what survives text expiry).
    pub fn image_only(&self) -> ClipboardContent;
}

pub struct ClipboardSnapshot {        // existing fields kept; added:
    /// Local image not yet normalized (set by the Windows adapter, consumed by
    /// `normalize_image`); always `None` in snapshots of our own writes.
    pub image: Option<RawImage>,
    /// An image is present but too large to be shared inline.
    pub image_oversized: bool,
    /* seq, content, markers, origin, owner_exe, oversized: unchanged */
}

pub trait Clipboard: Send + Sync + 'static {
    fn watch(&self) -> UnboundedReceiver<ClipboardSnapshot>;
    fn write_remote(&self, offer: OfferId, content: &ClipboardContent) -> io::Result<u32>;
    /// Removes the text-like parts (text, HTML, RTF) of received content if the clipboard
    /// still holds this offer. An image of the same offer is kept, re-tagged with the
    /// same origin and privacy markers; with nothing left, the clipboard is emptied.
    /// Returns false (and touches nothing) when the offer is not there or has no
    /// text-like part. (Renamed from `clear_if_origin`.)
    fn expire_text_if_origin(&self, offer: OfferId) -> io::Result<bool>;
    /// Same for content we wrote from any offer (origin tag present, whatever its
    /// value); a malformed tag cannot be re-applied, so such content is emptied.
    /// (Renamed from `clear_if_any_origin`.)
    fn expire_text_if_any_origin(&self) -> io::Result<bool>;
}
```

- Produces (`clipboard/fake.rs`): `FakeClipboard` stores a full `ClipboardContent`; `copy(snapshot)` stores `snapshot.content` (a raw `image` is delivered in the snapshot but not stored); new `pub fn current(&self) -> ClipboardContent`; `current_text`, `copy_text`, `remote_writes` unchanged. The fake's two expire methods implement the trait doc exactly; the image-keeping case bumps `seq` and emits a snapshot with `origin: Some(offer)` and the image-only content, like Windows will.

In `windows.rs` and `node.rs` this task only renames the two methods and replaces `ClipboardContent { text: .. }` literals with `from_text` (the Windows adapter still writes and empties text only; Task 6 adds the rest).

- [ ] **Step 1: Write the failing tests**

```rust
// clipboard/mod.rs
#[test] fn content_debug_prints_lengths_only() {
    let c = ClipboardContent { text: Some("s3cret".into()),
        html: Some(Html { markup: "<i>m4rk</i>".into(), fragment: 3..7, source_url: Some("https://intra".into()) }),
        rtf: Some(b"{\\rtf1 r1ch}".to_vec()), png: Some(vec![7; 5]) };
    let d = format!("{c:?}");
    for s in ["s3cret", "m4rk", "intra", "r1ch"] { assert!(!d.contains(s)); }
    assert_eq!(c.inline_len(), 6 + 11 + 13 + 12 + 5);
}
#[test] fn text_like_and_image_only() {
    // Struct-update syntax does not compile on a Drop type: build values with full literals
    // or a local helper content(text, html, rtf, png).
    // has_text_like(): false for png-only and default(), true for text / html / rtf alone;
    // image_only() of a full content == png-only content; is_empty() true only for default().
}
#[test] fn html_validity() {
    let h = |m: &str, f: std::ops::Range<usize>, u: Option<&str>| Html { markup: m.into(), fragment: f, source_url: u.map(Into::into) };
    assert!(h("<b>é</b>", 3..5, None).is_valid());
    assert!(!h("<b>é</b>", 3..4, None).is_valid());          // inside 'é'
    assert!(!h("<b>x</b>", 5..3, None).is_valid());
    assert!(!h("<b>x</b>", 0..99, None).is_valid());
    assert!(!h("", 0..0, None).is_valid());
    assert!(!h("<b>x</b>", 0..8, Some("a\r\nb")).is_valid());
    assert!(!h("<b>x</b>", 0..8, Some(&"u".repeat(MAX_SOURCE_URL_BYTES + 1))).is_valid());
}
#[test] fn rtf_prefix() { assert!(is_rtf(b"{\\rtf1\\ansi x}")); assert!(!is_rtf(b"rtf")); assert!(!is_rtf(b"")); }

// clipboard/fake.rs
#[test] fn expire_keeps_the_image_of_the_same_offer() {
    // write_remote(o, text+png) -> expire_text_if_origin(o) == true; current() == png only;
    // the emitted snapshot has origin Some(o); a second expire returns false and changes nothing.
}
#[test] fn expire_of_text_only_content_empties_and_image_only_is_untouched() {
    // write_remote(o, text) -> expire -> current() == default, origin gone (as plan 1).
    // write_remote(p, png only) -> expire_text_if_origin(p) == false, expire_text_if_any_origin() == false,
    // current().png still Some.
}
```

The existing fake tests `clear_if_any_origin_only_clears_received_content` and `write_remote_tags_origin_and_clear_respects_it` are renamed to the new method names, assertions unchanged.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util clipboard::`
Expected: compile error, `Html` / `expire_text_if_origin` not found.

- [ ] **Step 3: Implement the types, the fake, the renames and the `from_text` call sites**

- [ ] **Step 4: Run the tests**

Run: `cargo test --workspace --all-features && cargo test -p smg-core --test clipboard_windows --no-run`
Expected: 6 new tests pass, every previous test still passes, the ignored Windows tests compile.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core
git commit -m "feat(core): platform-independent rich clipboard content"
```

---

### Task 3: CF_HTML and RTF codecs

**Files:**
- Create: `crates/smg-core/src/clipboard/html.rs` (declared `pub mod html;` in `clipboard/mod.rs`)

**Interfaces:**
- Consumes: `Html`, `Html::is_valid`, `is_rtf`, `MAX_INLINE_BYTES`, `MAX_SOURCE_URL_BYTES`.
- Produces:

```rust
/// Largest "HTML Format" block that is parsed (2 MiB of markup + header room).
pub const MAX_CF_HTML_BYTES: usize = MAX_INLINE_BYTES + 4096;
/// Largest "Rich Text Format" block that is read (2 MiB + NUL).
pub const MAX_RTF_BLOCK_BYTES: usize = MAX_INLINE_BYTES + 1;
/// Parses a Windows "HTML Format" block. `None` when it cannot yield valid HTML.
pub fn parse_cf_html(block: &[u8]) -> Option<Html>;
/// Encodes the pivot as a NUL-terminated "HTML Format" block. `html` must be valid.
pub fn encode_cf_html(html: &Html) -> Vec<u8>;
/// "Rich Text Format" block -> pivot: cut at the first NUL, `None` unless `is_rtf`.
pub fn parse_rtf_block(block: &[u8]) -> Option<Vec<u8>>;
/// Pivot -> block: the bytes plus a terminating NUL.
pub fn encode_rtf_block(rtf: &[u8]) -> Vec<u8>;
```

**Parsing rules** (header offsets are byte offsets from the block start; apps get them wrong often, so every failure falls back instead of failing):

1. Cut `block` at its first NUL (GlobalSize may round the block up). No `<` byte at all → `None`. `header` = bytes before the first `<`.
2. Header lines split on `\n` (trailing `\r` trimmed), each `Key:Value`; read `StartHTML`, `EndHTML`, `StartFragment`, `EndFragment` (decimal, `-1` or unparsable = absent) and `SourceURL`.
3. `start_html` = StartHTML or the header length; `end_html` = EndHTML or the block length. If not `header.len() <= start_html <= end_html <= len`, use the header length and the block length.
4. `markup` = `block[start_html..end_html]` as UTF-8; invalid UTF-8 → `None` (never lossy: offsets would shift).
5. Fragment: StartFragment..EndFragment shifted by `start_html`, if both present, inside the markup and on char boundaries; else the text between `<!--StartFragment-->` and the next `<!--EndFragment-->` (case-sensitive, as Windows writes them); else the whole markup.
6. `source_url`: kept only if non-empty, ≤ `MAX_SOURCE_URL_BYTES`, no control characters.

**Encoding:** header `Version:0.9\r\nStartHTML:{:010}\r\nEndHTML:{:010}\r\nStartFragment:{:010}\r\nEndFragment:{:010}\r\n` plus `SourceURL:{url}\r\n` when present, then the markup, then one NUL (not counted in EndHTML). If the markup does not contain `<!--StartFragment-->`, the comments are inserted around the fragment, and the offsets point just inside them.

- [ ] **Step 1: Write the failing tests** (in `html.rs`)

```rust
const CHROME: &[u8] = b"Version:0.9\r\nStartHTML:0000000105\r\nEndHTML:0000000199\r\nStartFragment:0000000141\r\nEndFragment:0000000163\r\nSourceURL:https://ex.org/a\r\n<html><body>\r\n<!--StartFragment--><b>h\xc3\xa9llo</b><!--EndFragment-->\r\n</body>\r\n</html>\0\0\0";
// (the implementer fixes the offsets of this sample so they are exact for its bytes)
#[test] fn chrome_block_parses() {
    let h = parse_cf_html(CHROME).unwrap();
    assert_eq!(&h.markup[h.fragment.clone()], "<b>héllo</b>");
    assert_eq!(h.source_url.as_deref(), Some("https://ex.org/a"));
    assert!(h.is_valid());
}
#[test] fn bogus_offsets_fall_back_to_comments_then_whole_markup() {
    // same sample with StartFragment:0000099999 -> fragment from the comments;
    // a block "Version:0.9\r\nStartHTML:-1\r\n<p>x</p>" -> markup "<p>x</p>", fragment 0..8.
}
#[test] fn offset_inside_a_multibyte_char_falls_back() { /* EndFragment one byte into 'é' -> comment fallback */ }
#[test] fn unusable_blocks_are_none() {
    assert_eq!(parse_cf_html(b"Version:0.9\r\nno markup"), None);
    assert_eq!(parse_cf_html(b"Version:0.9\r\n<p>\xff\xfe</p>"), None);
    assert_eq!(parse_cf_html(b""), None);
}
#[test] fn control_chars_in_source_url_are_dropped() { /* SourceURL:a\x07b -> source_url None, markup kept */ }
#[test] fn encode_then_parse_keeps_fragment_and_url() {
    // property: deterministic xorshift64 (seed 0x5eed), 1000 cases; markup built from
    // ["<p>", "</p>", "é", "€", "a", "\r\n", "<!-- x -->"] pieces, fragment on random
    // char boundaries, source_url None or Some("https://h/p"); then
    // let back = parse_cf_html(&encode_cf_html(&h)).unwrap();
    // assert_eq!(&back.markup[back.fragment.clone()], &h.markup[h.fragment.clone()]);
    // assert_eq!(back.source_url, h.source_url); assert!(back.is_valid());
}
#[test] fn encoded_offsets_are_exact() {
    // decode the four numbers back from encode_cf_html(&h) and check that
    // block[StartFragment..EndFragment] == fragment bytes and block[EndHTML] == 0.
}
#[test] fn mutated_blocks_never_panic() {
    // xorshift, 2000 cases: take CHROME, flip/truncate/insert random bytes; parse_cf_html
    // returns None or Some(h) with h.is_valid().
}
#[test] fn rtf_blocks() {
    assert_eq!(parse_rtf_block(b"{\\rtf1 x}\0\0"), Some(b"{\\rtf1 x}".to_vec()));
    assert_eq!(parse_rtf_block(b"plain\0"), None);
    assert_eq!(encode_rtf_block(b"{\\rtf1}"), b"{\\rtf1}\0");
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core clipboard::html`
Expected: compile error, `parse_cf_html` not found.

- [ ] **Step 3: Implement `html.rs`** following the rules above.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-core clipboard::html`
Expected: 9 tests pass.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/clipboard
git commit -m "feat(core): HTML Format and RTF codecs"
```

---

### Task 4: Image codecs and bounds

**Files:**
- Create: `crates/smg-core/src/clipboard/image.rs` (declared `pub mod image;`)
- Modify: `crates/smg-core/src/clipboard/mod.rs` (`ClipboardSnapshot::normalize_image`), `crates/smg-core/Cargo.toml`, `Cargo.lock` (`cargo add png -p smg-core`, `default-features = false` if it still builds the encoder and decoder)

**Interfaces:**
- Consumes: `RawImage`, `ClipboardSnapshot`, `MAX_INLINE_BYTES`.
- Produces:

```rust
pub const MAX_IMAGE_DIMENSION: u32 = 16_384;
pub const MAX_IMAGE_PIXELS: u64 = 1 << 25;                        // 33 554 432
/// Largest local DIB block copied from the clipboard.
pub const MAX_DIB_BYTES: usize = 4 * (1 << 25) + 64 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError { TooLarge, Unsupported, Invalid }
/// 8-bit RGBA, straight alpha, rows top to bottom.
#[derive(Clone, PartialEq)]                                       // manual Debug: dimensions only
pub struct Rgba { pub width: u32, pub height: u32, pub pixels: Vec<u8> }

pub fn dimensions_allowed(width: u32, height: u32) -> bool;       // both >= 1, bounds above
/// Signature + IHDR only (no decompression).
pub fn png_dimensions(png: &[u8]) -> Option<(u32, u32)>;
/// The PNG up to and including IEND (walks chunk lengths, checked arithmetic); `None`
/// if the signature, a chunk length or IEND is missing.
pub fn trim_png(png: &[u8]) -> Option<&[u8]>;
pub fn decode_png(png: &[u8]) -> Result<Rgba, ImageError>;
/// `TooLarge` as soon as the output exceeds `max_len` (the encoder writes into a
/// bounded writer that fails past the limit). Opaque images are encoded as RGB.
pub fn encode_png(img: &Rgba, max_len: usize) -> Result<Vec<u8>, ImageError>;
pub fn dib_to_rgba(dib: &[u8]) -> Result<Rgba, ImageError>;      // CF_DIB or CF_DIBV5 block
pub fn rgba_to_dibv5(img: &Rgba) -> Vec<u8>;
/// PNG passes through trimmed (dimensions checked, not decoded); DIB is converted.
/// Result <= MAX_INLINE_BYTES, else TooLarge.
pub fn normalize(raw: RawImage) -> Result<Vec<u8>, ImageError>;
pub fn png_to_dibv5(png: &[u8]) -> Result<Vec<u8>, ImageError>;

// clipboard/mod.rs
impl ClipboardSnapshot {
    /// Moves `image` into `content.png` via `normalize`. Content tagged with an origin or
    /// carrying privacy markers is never normalized (the raw image is just dropped).
    /// `TooLarge` sets `image_oversized`; other errors drop the image and are returned
    /// for logging.
    pub fn normalize_image(&mut self) -> Result<(), ImageError>;
}
```

**Decoding PNG:** `png::Decoder` with `Limits { bytes: 4 * MAX_IMAGE_PIXELS as usize }`; after `read_info`, `dimensions_allowed` must hold (else `TooLarge`) before the frame buffer is allocated; transformations expand palette/low bit depth, strip 16-bit and add alpha (`EXPAND | STRIP_16 | ALPHA`, or the equivalent of the crate version), then gray/gray-alpha are widened to RGBA. First frame only. Any decoder error → `Invalid`.

**Parsing DIB** (all reads little-endian, all arithmetic checked, any short read → `Invalid`):

| Field | Rule |
|---|---|
| header size | 40, 52, 56, 108 or 124; else `Unsupported` |
| width / height | width > 0; height ≠ 0, negative = top-down (`i32::MIN` → `Invalid`); `dimensions_allowed` else `TooLarge` |
| planes / bits | planes = 1; bit count 24 or 32, else `Unsupported` |
| compression | 0 `BI_RGB`; 3 `BI_BITFIELDS` or 6 `BI_ALPHABITFIELDS` only at 32 bpp; else `Unsupported` |
| masks | inside the header when size ≥ 52 (alpha at 52 when size ≥ 56), else right after a 40-byte header (12 bytes for 3, 16 for 6). Only R `0x00FF0000`, G `0x0000FF00`, B `0x000000FF`, A `0` or `0xFF000000`; else `Unsupported` |
| colour table | `biClrUsed` × 4 bytes skipped (> 256 → `Invalid`) |
| pixels | offset = header + trailing masks + table; stride = `((width * bits + 31) / 32) * 4`; offset + stride × \|height\| ≤ len (trailing bytes such as a V5 profile are ignored) |
| alpha | 24 bpp, or alpha mask 0, → opaque. 32 bpp `BI_RGB`: alpha bytes as stored, except all zero → opaque (PrintScreen) |

**Writing DIBV5** (bottom-up, many apps mishandle top-down): `BITMAPV5HEADER` of 124 bytes: width, height = +h, planes 1, 32 bpp, `BI_BITFIELDS` (3), size image w×h×4, pels-per-meter 0, clr used/important 0, masks R `0x00FF0000` G `0x0000FF00` B `0x000000FF` A `0xFF000000`, CS type `0x73524742` (`LCS_sRGB`), endpoints and gammas 0, intent 4 (`LCS_GM_IMAGES`), profile data/size 0, reserved 0; then BGRA rows from the bottom.

- [ ] **Step 1: Write the failing tests** (in `image.rs`; helpers: `xorshift(seed)`, `random_rgba(rng, max_side)`, `dib24(w, h, rows)` / `dib32(w, h, compression, alpha)` building headers by hand, `png_with_ihdr(w, h)` building signature + IHDR + CRC + IEND)

```rust
#[test] fn rgba_survives_png_and_dibv5_roundtrips() {
    // xorshift 300 cases, sides 1..=64, random alpha:
    // decode_png(&encode_png(&img, usize::MAX)?)? == img; dib_to_rgba(&rgba_to_dibv5(&img))? == img
}
#[test] fn dibv5_header_is_exact() {
    let d = rgba_to_dibv5(&Rgba { width: 2, height: 1, pixels: vec![1, 2, 3, 4, 5, 6, 7, 8] });
    assert_eq!(d.len(), 124 + 8);
    assert_eq!(&d[0..4], &124u32.to_le_bytes()); assert_eq!(&d[8..12], &1i32.to_le_bytes());
    assert_eq!(&d[16..20], &3u32.to_le_bytes()); assert_eq!(&d[56..60], &0x7352_4742u32.to_le_bytes());
    assert_eq!(&d[108..112], &4u32.to_le_bytes()); assert_eq!(&d[124..], &[3, 2, 1, 4, 7, 6, 5, 8]);
}
#[test] fn bottom_up_and_top_down_dibs_give_the_same_image() { /* dib24 with height 2 and -2, rows swapped */ }
#[test] fn padded_24bpp_rows_are_read() { /* width 3 -> stride 12; pixels exact, alpha 255 */ }
#[test] fn zero_alpha_32bpp_is_opaque_and_real_alpha_is_kept() {
    // BI_RGB all-zero alpha -> every alpha 255; BI_RGB with one alpha 0x80 -> kept as stored;
    // BI_BITFIELDS with masks after a 40-byte header and A mask 0 -> opaque.
}
#[test] fn unsupported_dibs_are_reported() {
    // 16 bpp, 8 bpp, BI_RLE8 (1), BI_BITFIELDS with a 565 mask, header size 12 -> Unsupported
}
#[test] fn oversized_dimensions_are_refused_before_decoding() {          // Review Focus 4
    for (w, h) in [(16_385, 1), (1, 16_385), (8_192, 8_192)] {
        assert_eq!(png_dimensions(&png_with_ihdr(w, h)), Some((w, h)));
        assert_eq!(decode_png(&png_with_ihdr(w, h)), Err(ImageError::TooLarge));
        assert_eq!(dib_to_rgba(&dib32_header_only(w, h)), Err(ImageError::TooLarge));
    }
    assert!(dimensions_allowed(16_384, 2_048) && !dimensions_allowed(0, 5));
}
#[test] fn mutated_inputs_never_panic() {                                 // Review Focus 4
    // xorshift 2000 cases on a valid 8x8 PNG and a valid 8x8 DIBV5: truncate at a random
    // length, flip random bytes, set random u32 fields to 0xFFFF_FFFF. png_dimensions,
    // trim_png, decode_png, dib_to_rgba never panic; any Ok image satisfies dimensions_allowed
    // and pixels.len() == 4 * width * height.
}
#[test] fn trim_png_drops_trailing_bytes_and_rejects_broken_chunks() {
    // valid + [0; 13] -> trimmed == valid; missing IEND -> None; a chunk length past the end -> None
}
#[test] fn encoding_stops_once_output_exceeds_limit() {                   // Review Focus 5
    // 1024x1024 random noise: encode_png(&img, 64 * 1024) == Err(TooLarge), in under 2 s
    // in debug; encode_png(&img, usize::MAX) is Ok and longer than 64 KiB.
}
#[test] fn opaque_images_are_encoded_as_rgb() { /* png color type byte in IHDR == 2 */ }
#[test] fn normalize_passes_png_through_and_converts_dib() {
    // Png(valid + trailing zeros) -> Ok(valid); Dib(dibv5 of img) -> Ok(p), decode_png(&p) == img;
    // Png of 2 MiB + 1 -> TooLarge; Png(garbage) -> Invalid.
}
#[test] fn normalize_image_skips_tagged_or_marked_snapshots() {
    // origin Some -> image None, png None, Ok(()); markers.exclude_monitor -> same;
    // plain snapshot with a Dib -> content.png Some, image None;
    // too-large noise Dib -> image_oversized true, png None.
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core clipboard::image`
Expected: compile error, `dib_to_rgba` not found.

- [ ] **Step 3: Add `png` and implement `image.rs` and `normalize_image`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p smg-core clipboard::image`
Expected: 13 tests pass.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core Cargo.lock
git commit -m "feat(core): bounded PNG and DIB codecs"
```

---

### Task 5: Sync engine — compose, validate, expire, downgrade

**Files:**
- Modify: `crates/smg-core/src/sync.rs`, `crates/smg-core/src/node.rs` (effect rename only), `crates/smg-cli/src/display.rs`

**Interfaces:**
- Consumes: `ClipboardContent`, `Html::is_valid`, `is_rtf`, `image::png_dimensions`, `image::dimensions_allowed`, `v1::{Offer, Html}`.
- Produces:

```rust
pub enum SyncEffect {
    Broadcast(Offer),
    Write { offer: OfferId, content: ClipboardContent },
    ArmExpiry { offer: OfferId, after: Duration },
    /// Renamed from `Clear`: the node calls `Clipboard::expire_text_if_origin`.
    ExpireText { offer: OfferId },
    Notify(SkipReason),
}
pub enum SkipReason { TooLarge, ImageTooLarge, RateLimited(DeviceId), Malformed(DeviceId) }
/// Offer for a peer below `RICH_FORMATS_MINOR`: id, clock and text only; `None` when
/// there is no text.
pub fn downgrade_offer(offer: &Offer) -> Option<Offer>;
```

Conversion helpers stay private: `fn offer_parts(content: ClipboardContent) -> (Option<String>, Option<v1::Html>, Option<Vec<u8>>, Option<Bytes>)` and the reverse; `fragment` ↔ `fragment_start/fragment_end` as `u32` (markup ≤ 2 MiB).

**Local copy rules** (after the unchanged echo, pause, marker and excluded-app filters):

1. `oversized` (text) → `[Notify(TooLarge)]`, nothing sent (plan 1).
2. Text `Some("")` counts as absent. Text over `MAX_INLINE_BYTES` → `[Notify(TooLarge)]`.
3. Budget: start with the text; add HTML (markup + source_url), then RTF, then PNG, each only if the running total stays ≤ `MAX_INLINE_BYTES`; a skipped part does not stop the next ones.
4. `image_dropped` = `image_oversized` or the PNG skipped by the budget.
5. No part left → `[Notify(ImageTooLarge)]` if `image_dropped`, else `[]`. Otherwise `[Broadcast(offer)]` followed by `Notify(ImageTooLarge)` if `image_dropped`. Clock and `Current` as in plan 1.

**Remote offer rules:**

1. Unchanged: 16-byte id, clock skew bound → `Malformed`.
2. `text == Some("")`, HTML not `is_valid` (after conversion), RTF not `is_rtf`, PNG without valid IHDR or outside `dimensions_allowed` → `Malformed`.
3. `inline_len` > `MAX_INLINE_BYTES` → `TooLarge`.
4. On every rejection, text, markup and RTF of the offer are zeroized before it is dropped (deferred plan-1 minor).
5. Well-formed offers advance the clock (unchanged). Then: paused → `[]`; **no known part → `[]`** (forward compatibility, replaces plan 1's `Malformed` for a missing text); rate limit; conflict order; `Write` with every part; `ArmExpiry` only if `has_text_like()` and expiry is enabled.
6. `ExpiryDue(o)` on the live current offer → `[ExpireText { offer: o }]` (was `Clear`), same liveness rules.

`display.rs`: `SkipReason::ImageTooLarge` → `"Image non partagée : trop volumineuse (2 Mio au maximum)."`. `node.rs`: `SyncEffect::ExpireText` replaces `Clear` (same `ClipOp`).

- [ ] **Step 1: Write the failing tests** (in `sync.rs`; helpers: `rich(seq, text, html, rtf, png)` snapshot builder, `tiny_png()` = `encode_png` of a 1×1 image, `remote_rich(clock, ..)` offer builder)

```rust
#[test] fn rich_local_copy_carries_every_part() {
    // text "t", html "<b>t</b>" fragment 0..8, rtf "{\\rtf1 t}", png tiny_png()
    // -> [Broadcast(o)] with all four parts and fragment_start/end == 0/8
}
#[test] fn image_or_html_alone_is_broadcast() { /* png only -> Broadcast; html only -> Broadcast; nothing -> [] */ }
#[test] fn parts_that_do_not_fit_are_skipped_in_order() {                 // Review Focus 1
    let m = MAX_INLINE_BYTES;
    // text m/2, html m/2 + 1 (m/2 + m/2 + 1 > m -> skipped), rtf m/4, png m/4 (total exactly m)
    // -> [Broadcast] with text, rtf, png and no html; no notification.
    // text m/2, html m/4, rtf m/4, png 10 -> text, html, rtf; png skipped -> [Broadcast, Notify(ImageTooLarge)].
    // png only of m + 1 bytes -> [Notify(ImageTooLarge)].
    // snapshot with image_oversized and text "x" -> [Broadcast(text only), Notify(ImageTooLarge)].
}
#[test] fn expiry_is_armed_only_for_text_like_parts() {                   // Review Focus 2
    // remote text+png -> [Write(all), ArmExpiry]; ExpiryDue -> [ExpireText{o}]
    // remote html only -> [Write, ArmExpiry]; remote rtf only -> [Write, ArmExpiry]
    // remote png only -> [Write] and live_remote_offer() == Some(o)
}
#[test] fn invalid_remote_parts_are_malformed() {                         // Review Focus 4
    // text "" ; html fragment 5..2 ; html fragment past the end ; rtf b"nope" ;
    // png b"\x89PNG garbage" ; png_with_ihdr(16_385, 1)  -> each [Notify(Malformed(PEER_LO))]
}
#[test] fn oversized_rich_remote_offer_is_too_large() { /* text m/2 + png m/2 + 1 -> [Notify(TooLarge)] */ }
#[test] fn offer_without_known_parts_is_ignored_but_orders_the_clock() {
    // Offer { id, clock: WALL + 5, ..Default } -> [] ; next local copy has clock WALL + 6
}
#[test] fn downgrade_keeps_only_text() {                                  // Review Focus 3
    // full offer -> Some(Offer { id, clock, text, html: None, rtf: None, png: None });
    // png-only offer -> None; text Some("") -> None
}
```

Existing tests updated, intent kept: `malformed_and_oversized_remote_offers_are_refused` loses its `no_text` case (now covered by `offer_without_known_parts_is_ignored_but_orders_the_clock`); every `SyncEffect::Clear` becomes `ExpireText`. In `display.rs` tests: `describe_event(&NodeEvent::Skipped(SkipReason::ImageTooLarge), name)` equals the string above.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util sync::`
Expected: compile error, `downgrade_offer` / `ExpireText` not found.

- [ ] **Step 3: Implement the rules, the rename in `node.rs` and the CLI message**

- [ ] **Step 4: Run the tests**

Run: `cargo test --workspace --all-features`
Expected: 8 new engine tests and the new display assertion pass; every previous test passes.

- [ ] **Step 5: Commit**

```bash
git add crates/smg-core/src/sync.rs crates/smg-core/src/node.rs crates/smg-cli/src/display.rs
git commit -m "feat(core): rich offers in the sync engine"
```

---

### Task 6: Windows adapter — read and write every format

**Files:**
- Modify: `crates/smg-core/src/clipboard/windows.rs`
- Test: `crates/smg-core/tests/clipboard_windows.rs`

**Interfaces:**
- Consumes: `parse_cf_html`, `encode_cf_html`, `parse_rtf_block`, `encode_rtf_block`, `MAX_CF_HTML_BYTES`, `MAX_RTF_BLOCK_BYTES`, `image::{trim_png, png_to_dibv5, MAX_DIB_BYTES}`, `RawImage`, the renamed trait.
- Produces (module-private, unit-tested):

```rust
/// Registered format names (with ORIGIN_FORMAT and the markers).
pub const HTML_FORMAT: &str = "HTML Format";
pub const RTF_FORMAT: &str = "Rich Text Format";
pub const PNG_FORMAT: &str = "PNG";
enum Slot { Origin, History, Cloud, Png, Dib, Rtf, Html, Text }
/// Encoded blocks for `content`, in write order Png, Dib, Rtf, Html, Text. A PNG that
/// `png_to_dibv5` rejects contributes neither Png nor Dib.
fn payloads(content: &ClipboardContent) -> Vec<(Slot, Vec<u8>)>;
/// Puts Origin, History, Cloud, then `payloads` in order; empties the clipboard on any
/// failure (generalizes the plan-1 `write_formats`).
fn write_formats(offer: &OfferId, payloads: &[(Slot, Vec<u8>)],
                 put: &mut dyn FnMut(Slot, &[u8]) -> io::Result<()>, empty: &mut dyn FnMut()) -> io::Result<()>;
#[derive(Debug, PartialEq)] enum ExpirePlan { Nothing, Empty, KeepImage }
/// `matches`: should_clear said yes; `image`: PNG present and the origin id parsed.
fn expire_plan(matches: bool, text_like: bool, image: bool) -> ExpirePlan;
```

Decisions:

- **Read** (`on_update`, clipboard open): text as in plan 1. When `ORIGIN_FORMAT` is present (our own write) nothing else is read. Otherwise: HTML block ≤ `MAX_CF_HTML_BYTES` → `parse_cf_html`; RTF block ≤ `MAX_RTF_BLOCK_BYTES` → `parse_rtf_block` (larger blocks are skipped: they cannot fit the offer); image: `PNG` block ≤ `MAX_INLINE_BYTES` → `RawImage::Png`, larger → `image_oversized`; else `CF_DIBV5` (Windows synthesizes it from `CF_DIB` / `CF_BITMAP`) ≤ `MAX_DIB_BYTES` → `RawImage::Dib`, larger → `image_oversized`. Blocks may be longer than what was written (GlobalSize rounding): every parser relies on its own terminator or header, never on the block size. The debug log gets lengths and the image kind only.
- **Write**: `write_remote` computes `payloads(content)` on the calling (blocking) thread **before** sending the request, so PNG decoding never holds the clipboard open nor counts against `CALL_TIMEOUT`; `Request::Write` carries the payloads instead of a cloned `ClipboardContent` (deferred plan-1 minor). Empty payloads → `Err(InvalidData)` without touching the clipboard. Text-like payload buffers are zeroized after the call. The clipboard thread opens once, empties, `write_formats`, closes: all formats and markers appear in one session.
- **Expire** (`expire_text_if_origin` / `_any_origin`, one open session): `should_clear` on the origin; `text_like` = `CF_UNICODETEXT`, HTML or RTF available; for `KeepImage` copy the `PNG` block (`trim_png`) and the `CF_DIBV5` block, empty, then `write_formats` with the parsed origin id and `[(Png, ..), (Dib, ..)]`. `Nothing` → `Ok(false)`; `Empty`/`KeepImage` → `Ok(true)`.

- [ ] **Step 1: Write the failing unit tests** (in `windows.rs`)

```rust
#[test] fn payloads_follow_content() {
    // from_text("t") -> [Text]; text+html+rtf+tiny png -> [Png, Dib, Rtf, Html, Text];
    // png b"junk" + text -> [Text]; Html slot bytes parse back with parse_cf_html; Rtf ends with NUL
}
#[test] fn remote_write_sets_tags_before_content_and_text_last() {
    // full payloads -> stored == [Origin, History, Cloud, Png, Dib, Rtf, Html, Text]
}
#[test] fn failed_remote_write_empties_the_clipboard() {
    // full payloads, fail_at in 1..=8: Err, emptied, stored.len() == fail_at - 1, and no
    // content slot was put before all three tags
}
#[test] fn expire_plan_table() {
    use ExpirePlan::*;
    assert_eq!(expire_plan(false, true, true), Nothing);
    assert_eq!(expire_plan(true, false, true), Nothing);
    assert_eq!(expire_plan(true, true, false), Empty);
    assert_eq!(expire_plan(true, true, true), KeepImage);
}
```

The plan-1 tests `remote_write_sets_tag_and_markers_before_text` and `failed_remote_write_empties_the_clipboard` are replaced by the two above.

- [ ] **Step 2: Write the ignored real-clipboard tests** (`tests/clipboard_windows.rs`; extend `set_raw` to take `(Format, Vec<u8>)` where `Format` is a registered name or a standard id, and add `read_raw(format) -> Option<Vec<u8>>` reading from a helper window like `set_raw`)

```rust
#[tokio::test] #[ignore] async fn local_html_rtf_and_png_are_read() {
    // set text + HTML_FORMAT (encode_cf_html of "<b>x</b>") + RTF_FORMAT + PNG_FORMAT (tiny png)
    // -> snapshot: html fragment "<b>x</b>", rtf without NUL, image == Some(RawImage::Png(p)) with trim_png(p) == tiny png
}
#[tokio::test] #[ignore] async fn local_dib_is_read_when_there_is_no_png() {
    // set CF_DIB (2x2, 24 bpp) only -> image Some(RawImage::Dib(d)), dib_to_rgba(&d) is 2x2 with the same pixels
}
#[tokio::test] #[ignore] async fn remote_rich_write_sets_every_format() {
    // write_remote(o, text+html+rtf+tiny png) -> read_raw: CF_UNICODETEXT, HTML (fragment equal),
    // RTF (+NUL), PNG (== bytes), CF_DIBV5 (decodes to the same pixels), origin == o, both DWORD markers 0
}
#[tokio::test] #[ignore] async fn expiry_keeps_received_image() {             // Review Focus 2
    // write_remote(o, text+png); expire_text_if_origin(o) == true; CF_UNICODETEXT and HTML absent,
    // PNG and CF_DIBV5 present, origin still o, history and cloud markers still 0
}
#[tokio::test] #[ignore] async fn expiry_of_image_only_content_touches_nothing() {
    // write_remote(o, png only) -> expire_text_if_origin(o) == false, expire_text_if_any_origin() == false,
    // sequence number unchanged
}
```

Plan-1 ignored tests keep their assertions with the renamed methods.

- [ ] **Step 3: Run the unit tests to see them fail**

Run: `cargo test -p smg-core clipboard::windows`
Expected: compile error, `payloads` not found.

- [ ] **Step 4: Implement the read, write and expire paths**

- [ ] **Step 5: Run the tests**

Run: `cargo test -p smg-core clipboard::windows && cargo test -p smg-core --test clipboard_windows --no-run`
Expected: 4 unit tests pass (plus the unchanged ones); the ignored tests compile. **Human gate** (normal terminal, overwrites the clipboard): `cargo test -p smg-core --test clipboard_windows -- --ignored --test-threads=1` → all pass.

- [ ] **Step 6: Commit**

```bash
git add crates/smg-core/src/clipboard/windows.rs crates/smg-core/tests/clipboard_windows.rs
git commit -m "feat(core): HTML, RTF and images on the Windows clipboard"
```

---

### Task 7: Node wiring, legacy peers, README

**Files:**
- Modify: `crates/smg-core/src/node.rs`, `README.md`
- Test: `crates/smg-core/tests/node_e2e.rs`

**Interfaces:**
- Consumes: `ClipboardSnapshot::normalize_image`, `downgrade_offer`, `RICH_FORMATS_MINOR`, `SyncEffect::ExpireText`, `Clipboard::expire_text_if_origin` / `expire_text_if_any_origin`, `FakeClipboard::current`, `image::{rgba_to_dibv5, decode_png, Rgba}`.
- Produces: no new public API. Internal: `ConnInfo.proto_minor: u32` (0 until the peer's `Hello`, then `hello.proto_minor`), `fn broadcast_offer(&mut self, offer: Offer)`.

Decisions:

- `forward_clipboard`: a snapshot with `image: Some(_)` goes through `spawn_blocking(move || { let r = s.normalize_image(); (s, r) })` before `Msg::Clip`; errors are logged with their kind only. The loop stays sequential, so snapshot order is kept.
- `Hello` handling sets `info.proto_minor` before `establish`. `SyncEffect::Broadcast(offer)` → `broadcast_offer`: peers with `proto_minor >= RICH_FORMATS_MINOR` get the full envelope, older ones `downgrade_offer(&offer)` (or nothing). Slow-peer handling as `broadcast`.
- `ClipOp::Clear` becomes `ClipOp::ExpireText` → `expire_text_if_origin`; shutdown's `clear_received_text` and start's leftover clearing call the expire methods (renamed `expire_received_text`; doc comments say an image stays). Clipboard calls stay in `spawn_blocking`; `TimedOut` stays "outcome unknown".

- [ ] **Step 1: Write the failing e2e tests** (helper `dib_snapshot(seq, text: Option<&str>, img: &Rgba) -> ClipboardSnapshot` with `image: Some(RawImage::Dib(rgba_to_dibv5(img)))`)

```rust
#[tokio::test] async fn rich_copy_arrives_with_every_part() {
    // a copies text "t" + html + rtf + dib of a 4x4 image; on b: current().text == "t", html fragment
    // equal, rtf equal, decode_png(png) == the 4x4 image
}
#[tokio::test] async fn received_image_survives_text_expiry_and_shutdown() {   // Review Focus 2
    // b with with_text_expiry(200 ms); a copies text + dib -> on b within 1 s: text None, html None,
    // png Some. Then a copies a dib only -> b gets it, still there after 500 ms, still there after
    // b.shutdown(). A fresh node started (start_with_clipboard) on a FakeClipboard pre-loaded with
    // write_remote(png only) leaves the image in place (watch() can be taken only once per fake).
}
#[tokio::test] async fn legacy_peer_gets_text_only_offers() {                  // Review Focus 3
    // raw member client (as in offers_from_revoked_peer_are_refused) sends Hello { proto_major: 1,
    // proto_minor: 1, .. } to a, accepts the stream a opens and reads frames:
    // a copies text + dib -> the Offer read has text Some, html/rtf/png None;
    // a copies a dib only -> no Offer within 500 ms; a copies "after" -> Offer with text "after".
}
#[tokio::test] async fn text_after_oversized_image_still_flows() {             // Review Focus 5
    // a copies a dib of 1024x1024 noise (PNG > 2 MiB) then at once copy_text("next");
    // a emits Skipped(ImageTooLarge); b gets "next" within 2 s and never receives a png
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p smg-core --features test-util --test node_e2e`
Expected: the 4 new tests fail (no png on b, rich parts sent to the legacy peer, …).

- [ ] **Step 3: Implement the node changes**

- [ ] **Step 4: Update `README.md`** (French): the « texte seul » limitation becomes « texte, HTML, RTF et images jusqu'à 2 Mio (pas de fichiers) » ; the expiry section says the HTML/RTF formatting expires with the text and received images are not erased ; add manual checks: capture d'écran (outil Capture d'écran) sur A collée dans Paint sur B ; cellules Excel sur A collées dans Word sur B avec la mise en forme ; image copiée dans Edge collée dans Paint ; après 60 s le texte reçu disparaît, l'image reçue reste ; une machine encore en version précédente reçoit toujours le texte.

- [ ] **Step 5: Run everything**

Run: `cargo test --workspace --all-features && cargo clippy --workspace --all-targets --all-features -- -D warnings`
Expected: all tests pass (4 new e2e), no warnings.

- [ ] **Step 6: Commit**

```bash
git add crates/smg-core/src/node.rs crates/smg-core/tests/node_e2e.rs README.md
git commit -m "feat(core): rich formats end to end, text-only offers for older peers"
```

---

## Spec coverage

| Spec | Task |
|---|---|
| §5 platform-independent core, clipboard adapter per OS | 2, 3, 4, 6 |
| §6.1 inline content ≤ 2 MiB, attached to the offer | 5, 7 |
| §6.2 `HTML Format`, `Rich Text Format`, `CF_DIBV5` / `PNG` normalized to PNG; pivot independent of Windows | 1–6 |
| §6.2 images over 2 MiB "à la demande" | deferred to plan 3 (decision 1), notification in 5 |
| §6.3 anti-loop with origin on every format written | 6 (origin read first, nothing else read), 5 |
| §6.5 filters apply to every part; received content excluded from history/cloud; text expiry not applied to images | 4 (`normalize_image`), 5, 6, 7 |
| §7 16 MiB frames, metadata-only logs, minor-version compatibility | 1, 6, 7 |
| §8 M2 (zeroize, no history), M6 (image dimension limits), M7 (maintained Rust image decoder, bounded inputs) | 2, 4, 5 |

**Deferred:** on-demand large images and delayed rendering of `CF_DIBV5` (plan 3); fuzzing of the codecs in CI (plan 4, the property tests here are its seed); « texte seul » mode (plan 4).
