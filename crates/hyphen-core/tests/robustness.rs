//! Property-based robustness of every decoder fed by a peer (or by another local
//! application): arbitrary and mutated inputs never panic, stay bounded in time
//! and memory, and whatever they accept satisfies the documented invariants.
//!
//! Run with `cargo test -p hyphen-core --features test-util --test robustness`.
//! No file is written (no failure persistence) and no case forks a subprocess:
//! each case bounds its own run time (tokio timeout or an elapsed-time check).

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use proptest::test_runner::Config as ProptestConfig;
use prost::bytes::Bytes;
use prost::Message;

use hyphen_core::clipboard::html::{
    encode_cf_html, encode_rtf_block, parse_cf_html, parse_rtf_block,
};
use hyphen_core::clipboard::image::{
    decode_png, dib_to_rgba, dimensions_allowed, encode_png, png_dimensions, rgba_to_dibv5, Rgba,
};
use hyphen_core::clipboard::{is_rtf, Html as PivotHtml};
use hyphen_core::config::MAX_INLINE_BYTES;
use hyphen_core::discovery::{is_unsafe_name_char, peer_from_txt};
use hyphen_core::identity::{DeviceId, Identity};
use hyphen_core::membership::Membership;
use hyphen_core::pairing::{host_handshake, join_handshake, PairingCode, PairingWindow};
use hyphen_core::sync::{SyncConfig, SyncEffect, SyncEngine, SyncInput};
use hyphen_core::transfer::fetch::{parse_request, Wanted};
use hyphen_core::transfer::manifest::{name_allowed, EntryKind, FileManifest};
use hyphen_core::transfer::{
    ImageRef, HASH_LEN, MAX_DEPTH, MAX_ENTRIES, MAX_REL_PATH_UNITS, MAX_TRANSFER_BYTES,
};
use hyphen_proto::v1::envelope::Body;
use hyphen_proto::v1::fetch_request::Item;
use hyphen_proto::v1::{
    entry, Entry, Envelope, FetchRequest, FetchResponse, FileEntry, FileList, Hello, Html,
    ImageRef as WireImage, MembershipSync, Offer, PairConfirm, PairReply, PairResult, PairStart,
    Revoke, SignedEntry,
};

/// A fixed wall clock for the engine (Unix ms, 2027).
const WALL_MS: u64 = 1_800_000_000_000;

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        failure_persistence: None,
        // A case that hangs leaks its thread (see `bounded`): shrinking it would
        // leak one per attempt, so shrinking is capped in count and in time.
        max_shrink_iters: 16,
        max_shrink_time: 30_000 * time_scale(),
        ..ProptestConfig::default()
    }
}

// ---------------------------------------------------------------------------
// Helper strategies
// ---------------------------------------------------------------------------

/// One edit of a byte string (positions are reduced modulo its length).
#[derive(Clone, Debug)]
enum Edit {
    FlipBit(usize, u8),
    Overwrite(usize, u8),
    Truncate(usize),
    /// A run of 0x00 or 0xFF bytes inserted.
    InsertRun(usize, u8, usize),
    /// The byte at the position becomes the first of a 4-byte varint (~2^28 more):
    /// a length prefix announces far more than follows.
    InflateVarint(usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<usize>(), 0u8..8).prop_map(|(at, bit)| Edit::FlipBit(at, bit)),
        (any::<usize>(), any::<u8>()).prop_map(|(at, b)| Edit::Overwrite(at, b)),
        any::<usize>().prop_map(Edit::Truncate),
        (
            any::<usize>(),
            prop_oneof![Just(0u8), Just(0xFF)],
            1usize..64
        )
            .prop_map(|(at, b, n)| Edit::InsertRun(at, b, n)),
        any::<usize>().prop_map(Edit::InflateVarint),
    ]
}

fn apply(seed: &[u8], edits: &[Edit]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for e in edits {
        match *e {
            Edit::FlipBit(at, bit) if !b.is_empty() => {
                let i = at % b.len();
                b[i] ^= 1 << bit;
            }
            Edit::Overwrite(at, v) if !b.is_empty() => {
                let i = at % b.len();
                b[i] = v;
            }
            Edit::Truncate(at) => b.truncate(at % (b.len() + 1)),
            Edit::InsertRun(at, v, n) => {
                let i = at % (b.len() + 1);
                b.splice(i..i, std::iter::repeat_n(v, n));
            }
            Edit::InflateVarint(at) if !b.is_empty() => {
                let i = at % b.len();
                let first = b[i] | 0x80;
                b.splice(i..=i, [first, 0xFF, 0xFF, 0x7F]);
            }
            _ => {}
        }
    }
    b
}

/// `seed` with 1–8 edits: bit flips, byte overwrites, truncation, insertion of
/// 0x00/0xFF runs and length-varint inflation.
fn mutated(seed: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(edit(), 1..=8).prop_map(move |edits| apply(&seed, &edits))
}

/// `seed` itself or a mutation of it.
fn seed_or_mutated(seed: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![1 => Just(seed.clone()), 3 => mutated(seed)]
}

/// Characters that tend to break parsers and displays.
fn nasty_char() -> impl Strategy<Value = char> {
    prop_oneof![
        3 => any::<char>(),
        2 => prop::char::range('a', 'z'),
        1 => prop::sample::select(vec![
            '\0', '\r', '\n', '\t', '\u{7F}', '\u{85}', '\u{200B}', '\u{200F}', '\u{202A}',
            '\u{202E}', '\u{2066}', '\u{2069}', '\u{FEFF}', '\u{FFFD}', '<', '>', ':', '\\',
            '/', '.', ' ',
        ]),
    ]
}

fn nasty_string(max_chars: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(nasty_char(), 0..=max_chars).prop_map(|c| c.into_iter().collect())
}

/// Text up to 4 KiB with control and bidi characters, or (rarely) a text just
/// around the inline budget.
fn any_text() -> impl Strategy<Value = String> {
    prop_oneof![
        9 => nasty_string(1024),
        1 => (MAX_INLINE_BYTES - 64..MAX_INLINE_BYTES + 64).prop_map(|n| "a".repeat(n)),
    ]
}

fn tiny_rgba(width: u32, height: u32) -> Rgba {
    let pixels = (0..width * height * 4)
        .map(|i| (i * 37 % 251) as u8)
        .collect();
    Rgba {
        width,
        height,
        pixels,
    }
}

fn tiny_png() -> Vec<u8> {
    encode_png(&tiny_rgba(3, 2), 1 << 20).unwrap()
}

fn tiny_dib() -> Vec<u8> {
    rgba_to_dibv5(&tiny_rgba(3, 2))
}

/// A 40-byte `BITMAPINFOHEADER` 24 bpp DIB of 2 x 2 (rows padded to 4 bytes).
fn tiny_dib24() -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&40u32.to_le_bytes());
    d.extend_from_slice(&2i32.to_le_bytes());
    d.extend_from_slice(&2i32.to_le_bytes());
    d.extend_from_slice(&1u16.to_le_bytes());
    d.extend_from_slice(&24u16.to_le_bytes());
    d.extend_from_slice(&[0; 24]); // BI_RGB, size, resolution, palette
    d.extend_from_slice(&[1, 2, 3, 4, 5, 6, 0, 0, 7, 8, 9, 10, 11, 12, 0, 0]);
    d
}

/// CRC-32 (IEEE) for hand-made PNG chunks.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A PNG whose (correctly checksummed) IHDR declares `width` x `height`,
/// followed by the IDAT and IEND of the tiny PNG.
fn png_declaring(width: u32, height: u32) -> Vec<u8> {
    let mut png = tiny_png();
    let mut ihdr = b"IHDR".to_vec();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&png[24..29]);
    png[16..29].copy_from_slice(&ihdr[4..]);
    png[29..33].copy_from_slice(&crc32(&ihdr).to_be_bytes());
    png
}

/// A DIB whose header declares `width` x `height` (data of the tiny one).
fn dib_declaring(mut dib: Vec<u8>, width: i32, height: i32) -> Vec<u8> {
    dib[4..8].copy_from_slice(&width.to_le_bytes());
    dib[8..12].copy_from_slice(&height.to_le_bytes());
    dib
}

const CF_HTML_MARKUP: &str =
    "<html><body><!--StartFragment--><b>gras</b> é<!--EndFragment--></body></html>";

fn cf_html_seed() -> Vec<u8> {
    encode_cf_html(&PivotHtml {
        markup: CF_HTML_MARKUP.into(),
        fragment: 32..46,
        source_url: Some("https://example.org/page".into()),
    })
    .unwrap()
}

fn rtf_seed() -> Vec<u8> {
    b"{\\rtf1\\ansi{\\fonttbl\\f0 Arial;}\\f0 hello \\b world\\b0}".to_vec()
}

fn any_html() -> impl Strategy<Value = Html> {
    let offset = || prop_oneof![0u32..96, any::<u32>()];
    (
        seed_or_mutated(CF_HTML_MARKUP.as_bytes().to_vec()),
        offset(),
        offset(),
        prop::option::of(prop_oneof![
            Just("https://example.org/p".to_string()),
            nasty_string(64),
            (2040usize..2060).prop_map(|n| "u".repeat(n)),
        ]),
    )
        .prop_map(|(markup, fragment_start, fragment_end, source_url)| Html {
            markup: String::from_utf8_lossy(&markup).into_owned(),
            fragment_start,
            fragment_end,
            source_url,
        })
}

/// A path component: plain names, case twins, and every kind of hostile name.
fn component() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => "[a-cA-C]{1,2}",
        3 => "[a-zA-Z0-9_]{1,12}(\\.[a-z]{1,4})?",
        1 => prop::sample::select(vec![
            "..", ".", "", "CON", "con.txt", "NUL", "COM1", "LPT¹", "CONOUT$", "a:b", "a\\b",
            "a/b", "\u{202E}gpj.exe", "trailing.", "trailing ", "x\u{0}y", "*", "?",
        ])
        .prop_map(str::to_string),
        1 => nasty_string(12),
        1 => (250usize..260).prop_map(|n| "n".repeat(n)),
    ]
}

fn any_size() -> impl Strategy<Value = u64> {
    prop_oneof![
        0u64..4096,
        Just(MAX_TRANSFER_BYTES),
        Just(MAX_TRANSFER_BYTES + 1),
        Just(u64::MAX),
        any::<u64>(),
    ]
}

fn any_hash() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => prop::collection::vec(any::<u8>(), HASH_LEN),
        1 => prop::collection::vec(any::<u8>(), 0..=40),
    ]
}

/// 0–40 entries of 0–40 arbitrary components.
fn hostile_files() -> impl Strategy<Value = FileList> {
    prop::collection::vec(
        (
            prop::collection::vec(component(), 0..=40),
            any::<bool>(),
            any_size(),
            any_hash(),
        )
            .prop_map(|(path, dir, size, blake3)| FileEntry {
                path,
                dir,
                size,
                blake3,
            }),
        0..=40,
    )
    .prop_map(|entries| FileList { entries })
}

/// A pre-order tree (each entry under an earlier folder or at the root), with
/// occasional case twins, bad names, sizes and hashes: often valid. One tree in
/// four is a large one (files without a hash), where the odd hashes make mixes.
fn tree_files() -> impl Strategy<Value = FileList> {
    let item = || {
        (
            any::<prop::sample::Index>(),
            prop_oneof![
                12 => "[a-zA-Z0-9_]{1,10}",
                3 => "[a-cA-C]",
                1 => component(),
            ],
            any::<bool>(),
            prop_oneof![12 => 0u64..(1 << 20), 1 => any_size()],
            prop_oneof![24 => Just(None), 1 => any_hash().prop_map(Some)],
        )
    };
    let items = prop_oneof![
        3 => prop::collection::vec(item(), 1..=6),
        1 => prop::collection::vec(item(), 1..=40),
    ];
    (items, prop::bool::weighted(0.25)).prop_map(|(items, large)| {
        let file_hash = if large { vec![] } else { vec![7; HASH_LEN] };
        let mut dirs: Vec<Vec<String>> = vec![vec![]];
        let mut entries = Vec::new();
        for (parent, name, dir, size, hash) in items {
            let mut path = parent.get(&dirs).clone();
            path.push(name);
            if dir {
                dirs.push(path.clone());
            }
            entries.push(FileEntry {
                path,
                dir,
                size: if dir && hash.is_none() { 0 } else { size },
                blake3: hash.unwrap_or_else(|| if dir { vec![] } else { file_hash.clone() }),
            });
        }
        FileList { entries }
    })
}

fn any_files() -> impl Strategy<Value = FileList> {
    prop_oneof![hostile_files(), tree_files()]
}

fn any_image() -> impl Strategy<Value = WireImage> {
    let side =
        || prop_oneof![6 => 1u32..64, 1 => 16_380u32..16_390, 1 => Just(0u32), 1 => any::<u32>()];
    (
        prop_oneof![3 => 1u64..=MAX_TRANSFER_BYTES, 1 => any_size()],
        side(),
        side(),
        any_hash(),
    )
        .prop_map(|(size, width, height, blake3)| WireImage {
            size,
            width,
            height,
            blake3,
        })
}

fn any_offer_id() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => prop::collection::vec(any::<u8>(), 16),
        1 => prop::collection::vec(any::<u8>(), 0..=40),
    ]
}

/// Every field optional: text up to 4 KiB with control/bidi chars, html/rtf/png
/// bytes from mutated valid seeds, 0–40 file entries of 0–40 arbitrary
/// components, an image reference with arbitrary fields.
fn any_offer() -> impl Strategy<Value = Offer> {
    prop_oneof![
        3 => any_mixed_offer(),
        // Shapes the engine accepts (files alone; an image reference with text),
        // so the on-demand paths are reached too.
        1 => (any_offer_id(), any_files()).prop_map(|(id, files)| Offer {
            id,
            clock: 1,
            files: Some(files),
            ..Default::default()
        }),
        1 => (
            any_offer_id(),
            prop::option::of(any_text()),
            prop::option::of(any_html()),
            prop::option::of(seed_or_mutated(rtf_seed())),
            prop::option::of(seed_or_mutated(tiny_png())),
        )
            .prop_map(|(id, text, html, rtf, png)| Offer {
                id,
                clock: 1,
                text,
                html,
                rtf,
                png: png.map(Bytes::from),
                ..Default::default()
            }),
        1 => (any_offer_id(), prop::option::of(any_text()), any_image()).prop_map(
            |(id, text, image)| Offer {
                id,
                clock: 1,
                text,
                image: Some(image),
                ..Default::default()
            }
        ),
    ]
}

fn any_mixed_offer() -> impl Strategy<Value = Offer> {
    (
        any_offer_id(),
        prop_oneof![3 => 0u64..WALL_MS, 1 => any::<u64>()],
        prop::option::weighted(0.6, any_text()),
        prop::option::weighted(0.4, any_html()),
        prop::option::weighted(0.4, seed_or_mutated(rtf_seed())),
        prop::option::weighted(0.4, seed_or_mutated(tiny_png())),
        prop::option::weighted(0.3, any_files()),
        prop::option::weighted(0.3, any_image()),
    )
        .prop_map(|(id, clock, text, html, rtf, png, files, image)| Offer {
            id,
            clock,
            text,
            html,
            rtf,
            png: png.map(Bytes::from),
            files,
            image,
        })
}

/// Multiplier for wall-clock bounds (`HYPHEN_TEST_TIME_SCALE`, at least 1).
fn time_scale() -> u32 {
    std::env::var("HYPHEN_TEST_TIME_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
        .max(1)
}

/// Panics (a failed case) when `f` takes longer than `limit`: F11 replaces
/// proptest's forked timeout with this in-process bound. `f` runs on its own thread
/// and this one waits for it at most `limit`, so a case that never returns is
/// reported too (its thread is leaked, which a test can afford). A panic of `f`
/// surfaces as a panic here.
/// The bound is multiplied by `HYPHEN_TEST_TIME_SCALE` (default 1; CI sets it for
/// slower shared runners).
fn bounded<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let limit = limit * time_scale();
    let (tx, rx) = std::sync::mpsc::channel();
    let start = Instant::now();
    std::thread::Builder::new()
        .name("bounded-case".into())
        .spawn(move || {
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            // The receiver is gone once the bound has tripped.
            let _ = tx.send(out);
        })
        .expect("spawn the case thread");
    match rx.recv_timeout(limit) {
        Ok(Ok(out)) => out,
        Ok(Err(panic)) => std::panic::resume_unwind(panic),
        Err(_) => panic!("case took {:?} (bound {limit:?})", start.elapsed()),
    }
}

const CASE_BOUND: Duration = Duration::from_secs(5);

/// A fresh engine with text expiry on; only the varied fields are named.
fn engine(
    immediate_transfers: bool,
    text_only: bool,
    max_transfer_bytes: u64,
    large_files: bool,
) -> SyncEngine {
    let me = DeviceId([0xAA; 32]);
    SyncEngine::new(SyncConfig {
        text_expiry: Some(Duration::from_secs(60)),
        immediate_transfers,
        text_only,
        max_transfer_bytes,
        large_files,
        ..SyncConfig::from_config(me, &hyphen_core::config::Config::default(), false)
    })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

// ---------------------------------------------------------------------------
// 2. Envelope::decode
// ---------------------------------------------------------------------------

fn envelope_seeds() -> Vec<Vec<u8>> {
    let full_offer = Offer {
        id: vec![1; 16],
        clock: 42,
        text: Some("texte \u{202E} é".into()),
        html: Some(Html {
            markup: CF_HTML_MARKUP.into(),
            fragment_start: 32,
            fragment_end: 46,
            source_url: Some("https://example.org/".into()),
        }),
        rtf: Some(rtf_seed()),
        png: Some(Bytes::from(tiny_png())),
        files: Some(FileList {
            entries: vec![
                FileEntry {
                    path: vec!["d".into()],
                    dir: true,
                    size: 0,
                    blake3: vec![],
                },
                FileEntry {
                    path: vec!["d".into(), "f.txt".into()],
                    dir: false,
                    size: 5,
                    blake3: vec![9; 32],
                },
            ],
        }),
        image: Some(WireImage {
            size: 9,
            width: 3,
            height: 2,
            blake3: vec![8; 32],
        }),
    };
    let entry = SignedEntry {
        payload: vec![1, 2, 3],
        signer: vec![4; 32],
        signature: vec![5; 64],
    };
    [
        Body::Hello(Hello {
            proto_major: 1,
            proto_minor: 3,
            device_name: "pc-a".into(),
            clock: 7,
        }),
        Body::Offer(full_offer),
        Body::Membership(MembershipSync {
            entries: vec![entry.clone(), entry.clone()],
        }),
        Body::FetchRequest(FetchRequest {
            offer_id: vec![3; 16],
            item: Some(Item::FileIndex(2)),
        }),
        Body::FetchResponse(FetchResponse { status: 2 }),
        Body::PairResult(PairResult {
            ok: true,
            confirm: vec![6; 32],
            entries: vec![entry],
            reason: 0,
        }),
    ]
    .into_iter()
    .map(|body| Envelope { body: Some(body) }.encode_to_vec())
    .collect()
}

/// Each unmutated seed is pinned: it decodes and re-encodes to the same bytes,
/// so property 2 mutates canonical wire encodings.
#[test]
fn envelope_seeds_are_canonical() {
    for seed in envelope_seeds() {
        let env = Envelope::decode(seed.as_slice()).unwrap();
        assert_eq!(env.encode_to_vec(), seed);
    }
}

/// The TXT `id` value of property 11 (often a valid id).
fn txt_id() -> impl Strategy<Value = Option<String>> {
    prop::option::of(prop_oneof![
        "[0-9a-fA-F]{64}",
        "[0-9a-fA-F+ -]{60,68}",
        nasty_string(70),
    ])
}

/// A typed pairing code of property 11.
fn typed_code() -> impl Strategy<Value = String> {
    prop_oneof![
        "[0-9 \\-]{0,12}",
        " *[0-9]{3}[ -]?[0-9]{3} *",
        nasty_string(16),
    ]
}

fn envelope_bytes() -> impl Strategy<Value = Vec<u8>> {
    let seeds = envelope_seeds();
    prop_oneof![
        1 => prop::collection::vec(any::<u8>(), 0..512),
        4 => prop::sample::select(seeds).prop_flat_map(mutated),
    ]
}

// ---------------------------------------------------------------------------
// 4. FileManifest::from_proto: independent model of the structure rules
// ---------------------------------------------------------------------------

/// The manifest rules, re-checked without the production code (names use
/// `name_allowed`, which property 3 and the manifest unit tests cover).
fn model_accepts(list: &FileList) -> bool {
    let entries = &list.entries;
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return false;
    }
    let mut total: u64 = 0;
    // Files with a full hash, and without one: never both.
    let (mut hashed, mut unhashed) = (0usize, 0usize);
    for (i, e) in entries.iter().enumerate() {
        if e.path.is_empty() || e.path.len() > MAX_DEPTH {
            return false;
        }
        if !e.path.iter().all(|c| name_allowed(c)) {
            return false;
        }
        let units: usize = e
            .path
            .iter()
            .map(|c| c.encode_utf16().count())
            .sum::<usize>()
            + e.path.len()
            - 1;
        if units > MAX_REL_PATH_UNITS {
            return false;
        }
        if e.dir && (e.size != 0 || !e.blake3.is_empty()) {
            return false;
        }
        if !e.dir {
            match e.blake3.len() {
                0 => unhashed += 1,
                HASH_LEN => hashed += 1,
                _ => return false,
            }
            total = match total.checked_add(e.size) {
                Some(t) => t,
                None => return false,
            };
        }
        let parent = &e.path[..e.path.len() - 1];
        if !parent.is_empty()
            && !entries[..i]
                .iter()
                .any(|p| p.dir && p.path.as_slice() == parent)
        {
            return false;
        }
        let upper = |p: &[String]| p.iter().map(|c| c.to_uppercase()).collect::<Vec<_>>();
        if entries[..i]
            .iter()
            .any(|p| upper(&p.path) == upper(&e.path))
        {
            return false;
        }
    }
    // Without hashes, any total a u64 holds (checked above) is fine.
    match (hashed, unhashed) {
        (_, 0) => total <= MAX_TRANSFER_BYTES,
        (0, _) => true,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// 9. Membership::merge
// ---------------------------------------------------------------------------

struct Group {
    log: Membership,
    members: Vec<DeviceId>,
}

/// A 3-member group (founder a adds b and c), built once.
fn group() -> &'static Group {
    static GROUP: OnceLock<Group> = OnceLock::new();
    GROUP.get_or_init(|| {
        let a = Identity::generate("a");
        let b = Identity::generate("b");
        let c = Identity::generate("c");
        let mut log = Membership::create_group(&a, "a", 1_000);
        log.add(&a, b.device_id(), "b", 1_001).unwrap();
        log.add(&a, c.device_id(), "c", 1_002).unwrap();
        assert_eq!(log.active_members().len(), 3);
        Group {
            members: vec![a.device_id(), b.device_id(), c.device_id()],
            log,
        }
    })
}

/// Random entries, mutations of entries already in the log (F20) and
/// well-formed but unsigned revokes of a member, signed by a member's id.
fn any_signed_entries() -> impl Strategy<Value = Vec<SignedEntry>> {
    let g = group();
    let seeds = g.log.entries();
    let members = g.members.clone();
    let group_id = g.log.group_id().unwrap().to_vec();
    let head = g.log.heads()[0].to_vec();
    let member_id = move || prop::sample::select(members.clone()).prop_map(|d| d.0.to_vec());
    let random = (
        prop::collection::vec(any::<u8>(), 0..128),
        prop_oneof![
            member_id(),
            prop::collection::vec(any::<u8>(), 32),
            prop::collection::vec(any::<u8>(), 0..40)
        ],
        prop_oneof![
            prop::collection::vec(any::<u8>(), 64),
            prop::collection::vec(any::<u8>(), 0..80)
        ],
    )
        .prop_map(|(payload, signer, signature)| SignedEntry {
            payload,
            signer,
            signature,
        });
    let mutated_seed = (
        prop::sample::select(seeds),
        0usize..3,
        prop::collection::vec(edit(), 1..=8),
    )
        .prop_map(|(mut e, field, edits)| {
            match field {
                0 => e.payload = apply(&e.payload, &edits),
                1 => e.signer = apply(&e.signer, &edits),
                _ => e.signature = apply(&e.signature, &edits),
            }
            e
        });
    let unsigned_revoke = (
        member_id(),
        member_id(),
        any::<u64>(),
        prop::collection::vec(any::<u8>(), 64),
    )
        .prop_map(
            move |(signer, subject, created_ms, signature)| SignedEntry {
                payload: Entry {
                    group_id: group_id.clone(),
                    created_ms,
                    kind: Some(entry::Kind::Revoke(Revoke { subject })),
                    parents: vec![head.clone()],
                }
                .encode_to_vec(),
                signer,
                signature,
            },
        );
    prop::collection::vec(prop_oneof![random, mutated_seed, unsigned_revoke], 0..12)
}

// ---------------------------------------------------------------------------
// 10. Pairing handshakes
// ---------------------------------------------------------------------------

fn framed(body: Body) -> Vec<u8> {
    let payload = Envelope { body: Some(body) }.encode_to_vec();
    let mut out = (payload.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out
}

/// Arbitrary bytes, or plausible frame sequences of a peer, mutated.
fn pairing_stream() -> impl Strategy<Value = Vec<u8>> {
    let spake = || prop::collection::vec(any::<u8>(), 0..40);
    let tag = || prop::collection::vec(any::<u8>(), 0..40);
    let host_side = (spake(), tag()).prop_map(|(s, c)| {
        [
            framed(Body::PairStart(PairStart {
                spake: s,
                device_name: "intrus".into(),
            })),
            framed(Body::PairConfirm(PairConfirm { confirm: c })),
        ]
        .concat()
    });
    let join_side = (spake(), tag(), any::<bool>(), any::<u32>()).prop_map(|(s, c, ok, reason)| {
        [
            framed(Body::PairReply(PairReply { spake: s })),
            framed(Body::PairResult(PairResult {
                ok,
                confirm: c,
                entries: vec![],
                reason,
            })),
        ]
        .concat()
    });
    prop_oneof![
        1 => prop::collection::vec(any::<u8>(), 0..512),
        1 => host_side.clone(),
        1 => join_side.clone(),
        2 => host_side.prop_flat_map(mutated),
        2 => join_side.prop_flat_map(mutated),
    ]
}

/// A reader end that yields `bytes`, then end of stream.
async fn feed(bytes: &[u8]) -> tokio::io::DuplexStream {
    use tokio::io::AsyncWriteExt;
    let (mut tx, rx) = tokio::io::duplex(bytes.len().max(1));
    tx.write_all(bytes).await.unwrap();
    drop(tx);
    rx
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    /// 2. No panic; a decoded envelope re-encodes and decodes to an equal value.
    #[test]
    fn envelope_decode_roundtrips_what_it_accepts(bytes in envelope_bytes()) {
        bounded(CASE_BOUND, move || -> Result<(), TestCaseError> {
            if let Ok(env) = Envelope::decode(bytes.as_slice()) {
                let again = Envelope::decode(env.encode_to_vec().as_slice());
                prop_assert_eq!(again.ok(), Some(env));
            }
            Ok(())
        })?;
    }

    /// 3. Whatever a remote offer holds, every write respects the caps: files over
    /// the user cap or without hashes only ever as a large offer, with large
    /// files on.
    #[test]
    fn remote_offers_only_write_what_is_within_caps(
        offers in prop::collection::vec(any_offer(), 1..=3),
        immediate in any::<bool>(),
        text_only in prop::bool::weighted(0.2),
        large_files in any::<bool>(),
        cap in prop_oneof![3 => Just(MAX_TRANSFER_BYTES), 1 => Just(1024 * 1024u64)],
    ) {
        bounded(CASE_BOUND, move || -> Result<(), TestCaseError> {
            let mut engine = engine(immediate, text_only, cap, large_files);
            let now = Instant::now();
            for (i, offer) in offers.into_iter().enumerate() {
                let from = DeviceId([i as u8 + 1; 32]);
                let effects = engine.handle(SyncInput::Remote { from, offer }, now, WALL_MS);
                for effect in &effects {
                    let (content, parts) = match effect {
                        SyncEffect::Write { content, .. } => (content, None),
                        SyncEffect::WriteOnDemand { content, parts, .. } => (content, Some(parts)),
                        _ => continue,
                    };
                    prop_assert!(content.inline_len() <= MAX_INLINE_BYTES);
                    prop_assert!(content.text.as_deref() != Some(""));
                    prop_assert!(content.html.as_ref().is_none_or(PivotHtml::is_valid));
                    prop_assert!(content.rtf.as_deref().is_none_or(is_rtf));
                    let png_ok = content
                        .png
                        .as_deref()
                        .is_none_or(|p| png_dimensions(p).is_some_and(|(w, h)| dimensions_allowed(w, h)));
                    prop_assert!(png_ok);
                    if text_only {
                        let only_text = content.html.is_none()
                            && content.rtf.is_none()
                            && content.png.is_none()
                            && parts.is_none();
                        prop_assert!(only_text, "text-only mode writes text alone");
                    }
                    let Some(parts) = parts else { continue };
                    prop_assert!(parts.files.is_some() || parts.image.is_some());
                    prop_assert!(large_files || !parts.large, "large files are off");
                    prop_assert!(parts.files.is_some() || !parts.large, "only files are large");
                    if let Some(m) = &parts.files {
                        prop_assert!(content.is_empty(), "files carry nothing else");
                        // The version 1 way is for hashed files within the cap,
                        // and for them alone.
                        prop_assert_eq!(parts.large, m.is_large() || m.total_bytes() > cap);
                        prop_assert!(m.is_large() || m.total_bytes() <= MAX_TRANSFER_BYTES);
                        prop_assert!(!m.entries().is_empty() && m.entries().len() <= MAX_ENTRIES);
                        for e in m.entries() {
                            prop_assert!(!e.path.is_empty() && e.path.len() <= MAX_DEPTH);
                            prop_assert!(e.path.iter().all(|c| name_allowed(c)));
                        }
                        let sum: u64 = m.files().map(|(_, size, _)| size).sum();
                        prop_assert_eq!(sum, m.total_bytes());
                    }
                    if let Some(img) = &parts.image {
                        prop_assert!(dimensions_allowed(img.width, img.height));
                        prop_assert!((1..=cap).contains(&img.size));
                        prop_assert!(content.png.is_none());
                    }
                }
            }
            Ok(())
        })?;
    }

    /// 4. `from_proto` accepts exactly what the independent model accepts, and
    ///    keeps the entries; `ImageRef::from_proto` only yields in-range values.
    #[test]
    fn manifest_and_image_ref_follow_the_rules(list in any_files(), image in any_image()) {
        bounded(CASE_BOUND, move || -> Result<(), TestCaseError> {
            let parsed = FileManifest::from_proto(&list);
            prop_assert_eq!(parsed.is_ok(), model_accepts(&list));
            if let Ok(m) = parsed {
                prop_assert_eq!(m.entries().len(), list.entries.len());
                for (got, wire) in m.entries().iter().zip(&list.entries) {
                    prop_assert_eq!(&got.path, &wire.path);
                    match &got.kind {
                        EntryKind::Dir => prop_assert!(wire.dir),
                        EntryKind::File { size, hash } => {
                            prop_assert!(!wire.dir);
                            prop_assert_eq!(*size, wire.size);
                            // No hash is the empty one on the wire.
                            let hash = hash.as_ref().map_or(&[][..], |h| &h[..]);
                            prop_assert_eq!(hash, &wire.blake3[..]);
                            prop_assert_eq!(m.is_large(), wire.blake3.is_empty());
                        }
                    }
                }
                if !m.is_large() {
                    prop_assert!(m.total_bytes() <= MAX_TRANSFER_BYTES);
                }
                prop_assert_eq!(m.to_proto(), list);
            }
            if let Some(r) = ImageRef::from_proto(&image) {
                prop_assert!((1..=MAX_TRANSFER_BYTES).contains(&r.size));
                prop_assert!(dimensions_allowed(r.width, r.height));
                prop_assert_eq!(image.blake3.len(), HASH_LEN);
                prop_assert_eq!(&r.hash[..], &image.blake3[..]);
                prop_assert_eq!(r.to_proto(), image);
            }
            Ok(())
        })?;
    }

    /// 5. Only a 16-byte offer id with exactly one (true / indexed) item is a request.
    #[test]
    fn fetch_requests_need_an_id_and_one_item(
        offer_id in any_offer_id(),
        item in prop::option::of(prop_oneof![
            any::<bool>().prop_map(Item::AllFiles),
            any::<u32>().prop_map(Item::FileIndex),
            any::<bool>().prop_map(Item::Image),
        ]),
    ) {
        let req = FetchRequest { offer_id: offer_id.clone(), item };
        let expected = match (offer_id.len(), item) {
            (16, Some(Item::AllFiles(true))) => Some(Wanted::AllFiles),
            (16, Some(Item::FileIndex(i))) => Some(Wanted::File(i as usize)),
            (16, Some(Item::Image(true))) => Some(Wanted::Image),
            _ => None,
        };
        let got = parse_request(&req);
        prop_assert_eq!(got.as_ref().ok().map(|(_, w)| *w), expected);
        if let Ok((id, _)) = got {
            prop_assert_eq!(&id.0[..], &offer_id[..]);
        }
        // The same request through the wire decodes to the same answer.
        let wire = FetchRequest::decode(req.encode_to_vec().as_slice()).unwrap();
        prop_assert_eq!(parse_request(&wire).ok(), parse_request(&req).ok());
    }

    /// 6. CF_HTML and RTF blocks: no panic; what is accepted lies inside the block.
    #[test]
    fn cf_html_and_rtf_blocks_stay_inside_the_block(
        html_block in prop_oneof![
            1 => prop::collection::vec(any::<u8>(), 0..512),
            4 => seed_or_mutated(cf_html_seed()),
        ],
        rtf_block in prop_oneof![
            1 => prop::collection::vec(any::<u8>(), 0..256),
            4 => seed_or_mutated(encode_rtf_block(&rtf_seed())),
        ],
    ) {
        bounded(CASE_BOUND, move || -> Result<(), TestCaseError> {
            if let Some(html) = parse_cf_html(&html_block) {
                prop_assert!(html.is_valid());
                let markup = html.markup.as_bytes();
                prop_assert!(html.fragment.start <= html.fragment.end);
                prop_assert!(html.fragment.end <= markup.len());
                prop_assert!(markup.len() <= html_block.len());
                prop_assert!(html_block.windows(markup.len()).any(|w| w == markup));
            }
            if let Some(rtf) = parse_rtf_block(&rtf_block) {
                prop_assert!(is_rtf(&rtf) && rtf.len() <= MAX_INLINE_BYTES);
                prop_assert!(rtf_block.starts_with(&rtf));
            }
            Ok(())
        })?;
    }

    /// 7. Image decoders: no panic, under 2 s, and a decoded image is allowed and
    ///    exactly `w * h * 4` bytes.
    #[test]
    fn image_decoders_are_bounded(
        png in prop_oneof![
            seed_or_mutated(tiny_png()),
            seed_or_mutated(png_declaring(65_535, 65_535)),
            seed_or_mutated(png_declaring(16_384, 2_048)),
        ],
        dib in prop_oneof![
            seed_or_mutated(tiny_dib()),
            seed_or_mutated(tiny_dib24()),
            seed_or_mutated(dib_declaring(tiny_dib(), 65_535, 65_535)),
            seed_or_mutated(dib_declaring(tiny_dib24(), 65_535, -65_535)),
        ],
    ) {
        bounded(Duration::from_secs(2), move || -> Result<(), TestCaseError> {
            let dims = png_dimensions(&png);
            if let Ok(img) = decode_png(&png) {
                prop_assert!(dimensions_allowed(img.width, img.height));
                prop_assert_eq!(img.pixels.len(), img.width as usize * img.height as usize * 4);
                prop_assert_eq!(dims, Some((img.width, img.height)));
            }
            if let Ok(img) = dib_to_rgba(&dib) {
                prop_assert!(dimensions_allowed(img.width, img.height));
                prop_assert_eq!(img.pixels.len(), img.width as usize * img.height as usize * 4);
            }
            Ok(())
        })?;
    }

    /// 9. No entry without a member's valid signature changes the members.
    #[test]
    fn unsigned_entries_never_change_the_members(entries in any_signed_entries()) {
        bounded(CASE_BOUND, move || -> Result<(), TestCaseError> {
            let g = group();
            let mut log = g.log.clone();
            let outcome = log.merge(entries);
            prop_assert!(outcome.joined.is_empty() && outcome.revoked.is_empty());
            prop_assert_eq!(log.active_members(), g.log.active_members());
            prop_assert_eq!(log.entries(), g.log.entries());
            Ok(())
        })?;
    }

    /// 10. A peer sending arbitrary bytes never completes a pairing, and gives up
    ///     within 2 s once the stream ends.
    #[test]
    fn pairing_handshakes_refuse_arbitrary_streams(bytes in pairing_stream()) {
        let rt = runtime();
        rt.block_on(async {
            let limit = Duration::from_secs(2);
            let (me, peer) = (DeviceId([1; 32]), DeviceId([2; 32]));

            let mut window = PairingWindow::open(Instant::now());
            let mut r = feed(&bytes).await;
            let mut w = tokio::io::sink();
            let host = tokio::time::timeout(
                limit,
                host_handshake(&mut r, &mut w, &mut window, Instant::now(), me, peer),
            )
            .await;
            prop_assert!(matches!(host, Ok(Err(_))), "host: {:?}", host.map(|r| r.map(|_| ())));

            let code = PairingCode::parse("123456").unwrap();
            let mut r = feed(&bytes).await;
            let mut w = tokio::io::sink();
            let join = tokio::time::timeout(
                limit,
                join_handshake(&mut r, &mut w, &code, me, "nouveau", peer),
            )
            .await;
            prop_assert!(matches!(join, Ok(Err(_))), "join: {:?}", join.map(|r| r.map(|_| ())));
            Ok::<(), TestCaseError>(())
        })?;
    }

    /// 11. mDNS TXT data and typed pairing codes: no panic; what is accepted is clean.
    #[test]
    fn txt_properties_and_codes_are_validated(
        name in nasty_string(80),
        id in txt_id(),
        code in typed_code(),
    ) {
        if let Some(p) = peer_from_txt(&name, id.as_deref(), vec![]) {
            let id = id.unwrap();
            prop_assert!(id.eq_ignore_ascii_case(&p.id.to_hex()));
            prop_assert!(!p.name.chars().any(is_unsafe_name_char));
            prop_assert!(p.addrs.is_empty());
        }
        if let Some(c) = PairingCode::parse(&code) {
            let s = c.as_str();
            prop_assert!(s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()));
            let digits: String = code.chars().filter(char::is_ascii_digit).collect();
            prop_assert_eq!(s, digits.as_str());
        }
    }
}

/// The generators reach the accepting paths often enough for the properties
/// above not to hold vacuously (deterministic seed).
#[test]
fn generators_reach_the_accepting_paths() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};
    let mut runner = TestRunner::new_with_rng(
        ProptestConfig::default(),
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    );
    let mut rate = |name: &str, n: usize, f: &mut dyn FnMut(&mut TestRunner) -> bool| {
        let hits = (0..n).filter(|_| f(&mut runner)).count();
        eprintln!("{name}: {hits}/{n}");
        hits
    };
    let files = rate("manifest ok", 200, &mut |r| {
        let l = any_files().new_tree(r).unwrap().current();
        FileManifest::from_proto(&l).is_ok()
    });
    let large = rate("large manifest ok", 200, &mut |r| {
        let l = any_files().new_tree(r).unwrap().current();
        FileManifest::from_proto(&l).is_ok_and(|m| m.is_large())
    });
    let writes = rate("offer written", 200, &mut |r| {
        let o = any_offer().new_tree(r).unwrap().current();
        let mut e = engine(false, false, MAX_TRANSFER_BYTES, true);
        e.handle(
            SyncInput::Remote {
                from: DeviceId([1; 32]),
                offer: o,
            },
            Instant::now(),
            WALL_MS,
        )
        .iter()
        .any(|x| {
            matches!(
                x,
                SyncEffect::Write { .. } | SyncEffect::WriteOnDemand { .. }
            )
        })
    });
    let on_demand = rate("offer on demand", 200, &mut |r| {
        let o = any_offer().new_tree(r).unwrap().current();
        let mut e = engine(false, false, MAX_TRANSFER_BYTES, true);
        e.handle(
            SyncInput::Remote {
                from: DeviceId([1; 32]),
                offer: o,
            },
            Instant::now(),
            WALL_MS,
        )
        .iter()
        .any(|x| matches!(x, SyncEffect::WriteOnDemand { .. }))
    });
    let env = rate("envelope ok", 200, &mut |r| {
        let b = envelope_bytes().new_tree(r).unwrap().current();
        Envelope::decode(b.as_slice()).is_ok()
    });
    let html = rate("cf_html some", 200, &mut |r| {
        let b = seed_or_mutated(cf_html_seed())
            .new_tree(r)
            .unwrap()
            .current();
        parse_cf_html(&b).is_some()
    });
    let png = rate("png ok", 200, &mut |r| {
        let b = seed_or_mutated(tiny_png()).new_tree(r).unwrap().current();
        decode_png(&b).is_ok()
    });
    let dib = rate("dib ok", 200, &mut |r| {
        let b = seed_or_mutated(tiny_dib24()).new_tree(r).unwrap().current();
        dib_to_rgba(&b).is_ok()
    });
    let image = rate("image ref some", 200, &mut |r| {
        ImageRef::from_proto(&any_image().new_tree(r).unwrap().current()).is_some()
    });
    let peer = rate("peer_from_txt some", 200, &mut |r| {
        let name = nasty_string(80).new_tree(r).unwrap().current();
        let id = txt_id().new_tree(r).unwrap().current();
        peer_from_txt(&name, id.as_deref(), vec![]).is_some()
    });
    let code = rate("pairing code some", 200, &mut |r| {
        PairingCode::parse(&typed_code().new_tree(r).unwrap().current()).is_some()
    });
    // Last, so that the draws of the rates above stay as they were.
    let large_placed = rate("large offer placed", 400, &mut |r| {
        let files = any_files().new_tree(r).unwrap().current();
        let offer = Offer {
            id: vec![1; 16],
            clock: 1,
            files: Some(files),
            ..Default::default()
        };
        let from = DeviceId([1; 32]);
        engine(false, false, 1024 * 1024, true)
            .handle(SyncInput::Remote { from, offer }, Instant::now(), WALL_MS)
            .iter()
            .any(|x| matches!(x, SyncEffect::WriteOnDemand { parts, .. } if parts.large))
    });
    for hits in [
        files,
        large,
        writes,
        on_demand,
        env,
        html,
        png,
        dib,
        image,
        peer,
        code,
        large_placed,
    ] {
        assert!(hits >= 10, "{hits}");
    }
}

/// C9: a closure that never returns is reported by the bound instead of hanging.
#[test]
#[should_panic(expected = "case took")]
fn bounded_reports_a_hanging_case() {
    bounded(Duration::from_millis(200), || loop {
        std::thread::park();
    });
}

/// `bounded` hands back the value of a case within its bound, and a panic of the
/// case surfaces as a panic of the test.
#[test]
fn bounded_passes_the_value_and_the_panic_through() {
    assert_eq!(bounded(Duration::from_secs(5), || 7), 7);
    let caught = std::panic::catch_unwind(|| bounded(Duration::from_secs(5), || panic!("inner")));
    let payload = caught.expect_err("the case panic must surface");
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"inner"));
}
