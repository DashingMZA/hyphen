//! Wire pre-scan of received frames before they are decoded: a peer cannot make
//! the decoder allocate far more than it sent (decode amplification: every 2-byte
//! repeated element costs a decoded struct).
//!
//! The node's connections read through [`read_budgeted_frame`]: once a frame's
//! length is known and within its limit, the frame's inbound budget is taken
//! (`budget.rs`) before its body is read, and the body must then arrive within
//! its deadline (`budget::frame_body_deadline`: 5 s plus 1 s per MiB, at most 30 s).

use hyphen_proto::v1::Envelope;
use hyphen_proto::FrameError;
use prost::Message as _;
use tokio::io::AsyncRead;

use crate::budget::{scaled, ConnBudget, FramePermit, Wait, INBOUND_STALL};
use crate::transfer::{MAX_DEPTH, MAX_ENTRIES};

/// Most entries in a `MembershipSync` or a `PairResult`: the most a membership
/// log ever stores (a saturated one). The file cap (`transfer::MAX_ENTRIES`) is
/// not borrowed any more.
pub(crate) const MAX_LOG_ENTRIES: usize = crate::membership::MAX_STORED_ENTRIES;

/// Wire pre-scan of a frame before it is decoded. Refused (`false`) without
/// allocating them:
/// - an `Offer` whose `files` list holds more than `MAX_ENTRIES` entries, or an
///   entry of more than `MAX_DEPTH` path components;
/// - a `MembershipSync` or a `PairResult` of more than `MAX_LOG_ENTRIES` entries.
///
/// Fails closed: whatever it cannot parse on the path it inspects (the envelope,
/// the offer, its file list and entries, the log entries) is refused too: groups
/// (wire types 3/4, which the decoder would skip, hiding what follows), a truncated
/// field, a bad or overlong varint, field number 0, or a known field with the wrong
/// wire type.
pub(crate) fn frame_within_caps(payload: &[u8]) -> bool {
    /// Calls `f(field, wire_type, value)` for each field of `msg`, `value` being the
    /// bytes of a length-delimited field (else empty). `false` on a parse error or
    /// as soon as `f` says so.
    fn fields(msg: &[u8], mut f: impl FnMut(u64, u8, &[u8]) -> bool) -> bool {
        let mut pos = 0;
        while pos < msg.len() {
            let Some(key) = varint(msg, &mut pos) else {
                return false;
            };
            let (field, wire) = (key >> 3, (key & 7) as u8);
            if field == 0 || field > u64::from(u32::MAX >> 3) {
                return false;
            }
            let value: &[u8] = match wire {
                0 => {
                    if varint(msg, &mut pos).is_none() {
                        return false;
                    }
                    &[]
                }
                1 | 5 => {
                    let width = if wire == 1 { 8 } else { 4 };
                    match pos.checked_add(width).filter(|p| *p <= msg.len()) {
                        Some(p) => pos = p,
                        None => return false,
                    }
                    &[]
                }
                2 => {
                    let Some(len) = varint(msg, &mut pos).and_then(|l| usize::try_from(l).ok())
                    else {
                        return false;
                    };
                    let Some(end) = pos.checked_add(len).filter(|e| *e <= msg.len()) else {
                        return false;
                    };
                    let v = &msg[pos..end];
                    pos = end;
                    v
                }
                // Groups (3, 4) and undefined wire types.
                _ => return false,
            };
            if !f(field, wire, value) {
                return false;
            }
        }
        true
    }
    /// At most 10 bytes, the 10th carrying at most the top bit, as the decoder requires.
    fn varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        for i in 0..10 {
            let b = *buf.get(*pos)?;
            *pos += 1;
            if i == 9 && b > 1 {
                return None;
            }
            value |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
    /// `msg` holds at most `max` occurrences of the length-delimited `field`
    /// (`count` accumulates across merged occurrences of `msg`).
    fn at_most(msg: &[u8], field: u64, count: &mut usize, max: usize) -> bool {
        fields(msg, |f, wire, _| {
            if f != field {
                return true;
            }
            *count += 1;
            wire == 2 && *count <= max
        })
    }
    // Envelope.membership = 2 (MembershipSync.entries = 1), Envelope.pair_result =
    // 13 (PairResult.entries = 3), Envelope.offer = 3 (Offer.files = 7,
    // FileList.entries = 1, FileEntry.path = 1); all length-delimited; repeated
    // message occurrences merge, so they add up.
    let (mut log, mut paired) = (0usize, 0usize);
    let mut entries = 0usize;
    fields(payload, |field, wire, offer| match field {
        2 => wire == 2 && at_most(offer, 1, &mut log, MAX_LOG_ENTRIES),
        13 => wire == 2 && at_most(offer, 3, &mut paired, MAX_LOG_ENTRIES),
        _ => {
            field != 3
                || (wire == 2
                    && fields(offer, |field, wire, list| {
                        field != 7
                            || (wire == 2
                                && fields(list, |field, wire, entry| {
                                    if field != 1 {
                                        return true;
                                    }
                                    entries += 1;
                                    let mut depth = 0usize;
                                    wire == 2
                                        && entries <= MAX_ENTRIES
                                        && fields(entry, |field, wire, _| {
                                            if field != 1 {
                                                return true;
                                            }
                                            depth += 1;
                                            wire == 2 && depth <= MAX_DEPTH
                                        })
                                }))
                    }))
        }
    })
}

/// Why a budgeted frame read failed.
#[derive(Debug)]
pub(crate) enum ReadError {
    Frame(FrameError),
    /// The connection's own budget stayed full for the stall time, or the body
    /// did not arrive within its deadline: closed with `CLOSE_SLOW`.
    Slow,
}

impl From<FrameError> for ReadError {
    fn from(e: FrameError) -> Self {
        ReadError::Frame(e)
    }
}

impl From<prost::DecodeError> for ReadError {
    fn from(e: prost::DecodeError) -> Self {
        ReadError::Frame(e.into())
    }
}

/// Reads one frame whose size limit is `limit(announced length)`, then pre-scans
/// it ([`frame_within_caps`]) before decoding: `Ok(None)` for a frame refused by
/// the pre-scan (the stream stays in step). No inbound budget (pairing streams).
pub(crate) async fn read_checked_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    limit: impl FnOnce(usize) -> usize,
) -> Result<Option<Envelope>, FrameError> {
    match read_budgeted_frame(r, limit, None).await {
        Ok(frame) => Ok(frame.map(|(env, _)| env)),
        Err(ReadError::Frame(e)) => Err(e),
        // Only a budget produces it; never a panic on the network path.
        Err(ReadError::Slow) => Err(FrameError::Io(std::io::ErrorKind::TimedOut.into())),
    }
}

/// [`read_checked_frame`] with an optional inbound budget.
///
/// With a `budget`, the frame's permit is taken once its length is known and within
/// the limit, and its body must then arrive within its deadline (`frame_body_deadline`);
/// otherwise (or when the own budget stays full for `INBOUND_STALL`) the read fails
/// with [`ReadError::Slow`] and the permit is dropped. The permit of a decoded
/// frame is returned with it; that of a refused frame is dropped at once.
pub(crate) async fn read_budgeted_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    limit: impl FnOnce(usize) -> usize,
    budget: Option<&ConnBudget>,
) -> Result<Option<(Envelope, Option<FramePermit>)>, ReadError> {
    let len = hyphen_proto::read_frame_len(r).await?;
    if len > limit(len).min(hyphen_proto::MAX_FRAME_LEN) {
        return Err(FrameError::TooLarge(len).into());
    }
    let (payload, permit) = match budget {
        None => (hyphen_proto::read_frame_body(r, len).await?, None),
        Some(budget) => {
            let permit = match budget.acquire(len, scaled(INBOUND_STALL)).await {
                Wait::Granted(p) => p,
                Wait::Stalled => return Err(ReadError::Slow),
                Wait::TooLarge => return Err(FrameError::TooLarge(len).into()),
            };
            let body = hyphen_proto::read_frame_body(r, len);
            match tokio::time::timeout(budget.body_deadline(len), body).await {
                Ok(body) => (body?, Some(permit)),
                Err(_) => return Err(ReadError::Slow),
            }
        }
    };
    if !frame_within_caps(&payload) {
        return Ok(None);
    }
    Ok(Some((Envelope::decode(payload.as_slice())?, permit)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyphen_proto::v1::{envelope::Body, MembershipSync, PairResult, SignedEntry};

    fn entry() -> SignedEntry {
        SignedEntry {
            payload: vec![1],
            signer: vec![2],
            signature: vec![3],
        }
    }

    fn sync(n: usize) -> Vec<u8> {
        Envelope {
            body: Some(Body::Membership(MembershipSync {
                entries: vec![entry(); n],
            })),
        }
        .encode_to_vec()
    }

    fn pair_result(n: usize) -> Vec<u8> {
        Envelope {
            body: Some(Body::PairResult(PairResult {
                ok: true,
                confirm: vec![9; 32],
                entries: vec![entry(); n],
                reason: 0,
            })),
        }
        .encode_to_vec()
    }

    #[test]
    fn logs_over_the_entry_cap_are_refused_before_decoding() {
        assert_eq!(MAX_LOG_ENTRIES, crate::membership::MAX_STORED_ENTRIES);
        assert!(frame_within_caps(&sync(1_001)));
        assert!(!frame_within_caps(&sync(1_002)));
        assert!(frame_within_caps(&pair_result(1_001)));
        assert!(!frame_within_caps(&pair_result(1_002)));
        assert!(frame_within_caps(&sync(MAX_LOG_ENTRIES)));
        assert!(!frame_within_caps(&sync(MAX_LOG_ENTRIES + 1)));
        assert!(frame_within_caps(&pair_result(MAX_LOG_ENTRIES)));
        assert!(!frame_within_caps(&pair_result(MAX_LOG_ENTRIES + 1)));
        // Merged occurrences add up.
        let half = MAX_LOG_ENTRIES / 2 + 1;
        assert!(!frame_within_caps(&[sync(half), sync(half)].concat()));
        assert!(!frame_within_caps(
            &[pair_result(half), pair_result(half)].concat()
        ));
        // Empty logs pass.
        assert!(frame_within_caps(&sync(0)));
    }

    #[test]
    fn unparsable_logs_are_refused() {
        let ld = |field: u8, body: &[u8]| {
            let mut out = vec![field << 3 | 2, body.len() as u8];
            out.extend_from_slice(body);
            out
        };
        let group = [9 << 3 | 3, 9 << 3 | 4];
        let good_entry = ld(1, &[]);
        // A group inside the log, entries with the wrong wire type, a truncated log.
        for (name, bad) in [
            (
                "group in sync",
                ld(2, &[&group[..], &good_entry[..]].concat()),
            ),
            (
                "group in pair result",
                ld(13, &[&group[..], &ld(3, &[])[..]].concat()),
            ),
            ("sync entry as varint", ld(2, &[1 << 3, 1])),
            ("pair entry as varint", ld(13, &[3 << 3, 1])),
            ("sync as varint", vec![2 << 3, 1]),
            ("truncated", ld(2, &good_entry)[..3].to_vec()),
        ] {
            assert!(!frame_within_caps(&bad), "{name}");
        }
        assert!(frame_within_caps(&ld(2, &good_entry)));
    }

    /// Property tests of the pre-scan (plan 4, Task 11).
    mod properties {
        use super::*;
        use crate::transfer::{MAX_DEPTH, MAX_ENTRIES};
        use hyphen_proto::v1::{FileEntry, FileList, Offer};
        use proptest::prelude::*;

        fn config() -> proptest::test_runner::Config {
            proptest::test_runner::Config {
                cases: 256,
                failure_persistence: None,
                ..Default::default()
            }
        }

        /// A count that is either small or right around `cap`.
        fn count(cap: usize) -> impl Strategy<Value = usize> {
            prop_oneof![3 => 0..5usize, 1 => cap - 2..=cap + 2]
        }

        fn files_offer(n: usize, depth: usize) -> Vec<u8> {
            let entry = FileEntry {
                path: vec!["a".into(); depth],
                dir: false,
                size: 1,
                blake3: vec![],
            };
            Envelope {
                body: Some(Body::Offer(Offer {
                    id: vec![1; 16],
                    files: Some(FileList {
                        entries: vec![entry; n],
                    }),
                    ..Default::default()
                })),
            }
            .encode_to_vec()
        }

        /// Canonical encodings of the inspected bodies, sized around the caps.
        fn shaped() -> impl Strategy<Value = Vec<u8>> {
            prop_oneof![
                count(MAX_LOG_ENTRIES).prop_map(sync),
                count(MAX_LOG_ENTRIES).prop_map(pair_result),
                (
                    count(MAX_ENTRIES),
                    prop_oneof![1..4usize, MAX_DEPTH - 1..=MAX_DEPTH + 1]
                )
                    .prop_map(|(n, d)| files_offer(n, d)),
            ]
        }

        /// Decoded, the frame holds no more than the caps.
        fn within_caps(env: &Envelope) -> bool {
            match &env.body {
                Some(Body::Membership(m)) => m.entries.len() <= MAX_LOG_ENTRIES,
                Some(Body::PairResult(p)) => p.entries.len() <= MAX_LOG_ENTRIES,
                Some(Body::Offer(o)) => o.files.as_ref().is_none_or(|l| {
                    l.entries.len() <= MAX_ENTRIES
                        && l.entries.iter().all(|e| e.path.len() <= MAX_DEPTH)
                }),
                _ => true,
            }
        }

        /// Overwrites, a cut and an insertion (positions modulo the length).
        fn mutate(
            mut b: Vec<u8>,
            overwrites: Vec<(usize, u8)>,
            cut: Option<usize>,
            insert: Option<(usize, Vec<u8>)>,
        ) -> Vec<u8> {
            for (at, v) in overwrites {
                if !b.is_empty() {
                    let i = at % b.len();
                    b[i] = v;
                }
            }
            if let Some(at) = cut {
                b.truncate(at % (b.len() + 1));
            }
            if let Some((at, bytes)) = insert {
                let i = at % (b.len() + 1);
                b.splice(i..i, bytes);
            }
            b
        }

        fn mutated_shape() -> impl Strategy<Value = Vec<u8>> {
            (
                shaped(),
                prop::collection::vec((any::<usize>(), any::<u8>()), 0..4),
                prop::option::of(any::<usize>()),
                prop::option::of((any::<usize>(), prop::collection::vec(any::<u8>(), 1..6))),
            )
                .prop_map(|(b, o, c, i)| mutate(b, o, c, i))
        }

        /// A group key (wire type 3 or 4) or a malformed varint key.
        fn poison() -> impl Strategy<Value = Vec<u8>> {
            prop_oneof![
                (1u32..2000, 3u32..=4).prop_map(|(f, w)| {
                    let mut out = Vec::new();
                    prost::encoding::encode_varint(u64::from(f << 3 | w), &mut out);
                    out
                }),
                // An overlong varint (11 continuation bytes), and a 10th byte > 1.
                Just(vec![0xFF; 11]),
                Just([vec![0x80; 9], vec![0x02]].concat()),
                // Field number 0.
                Just(vec![0x00, 0x00]),
            ]
        }

        proptest! {
            #![proptest_config(config())]

            /// Never panics; when it accepts, a successful decode stays within
            /// the caps (decode amplification is bounded by `MAX_ENTRIES`).
            #[test]
            fn accepted_frames_decode_within_caps(
                bytes in prop_oneof![
                    1 => prop::collection::vec(any::<u8>(), 0..256),
                    2 => shaped(),
                    3 => mutated_shape(),
                    1 => (shaped(), shaped()).prop_map(|(a, b)| [a, b].concat()),
                ],
            ) {
                if frame_within_caps(&bytes) {
                    if let Ok(env) = Envelope::decode(bytes.as_slice()) {
                        prop_assert!(within_caps(&env));
                    }
                }
            }

            /// No false refusal: a canonical encoding within the caps passes, and
            /// one past them is refused.
            #[test]
            fn canonical_frames_pass_exactly_when_within_caps(bytes in shaped()) {
                let env = Envelope::decode(bytes.as_slice()).unwrap();
                prop_assert_eq!(frame_within_caps(&bytes), within_caps(&env));
            }

            /// A group or a bad varint key, at the top level or inside the
            /// inspected messages, is refused (fail closed).
            #[test]
            fn groups_and_bad_varints_are_refused(
                bytes in shaped(),
                poison in poison(),
                at_top in any::<bool>(),
            ) {
                let env = Envelope::decode(bytes.as_slice()).unwrap();
                // Only frames the scan would accept unpoisoned tell anything.
                prop_assume!(within_caps(&env));
                let (field, inner) = match env.body.clone().unwrap() {
                    Body::Membership(m) => (2u32, m.encode_to_vec()),
                    Body::PairResult(p) => (13, p.encode_to_vec()),
                    Body::Offer(o) => (3, o.encode_to_vec()),
                    _ => unreachable!(),
                };
                // Inside the body: re-wrap `body ++ extra` as the same field.
                let rewrap = |extra: &[u8]| {
                    let inner = [&inner[..], extra].concat();
                    let mut out = Vec::new();
                    prost::encoding::encode_key(
                        field,
                        prost::encoding::WireType::LengthDelimited,
                        &mut out,
                    );
                    prost::encoding::encode_varint(inner.len() as u64, &mut out);
                    out.extend_from_slice(&inner);
                    out
                };
                // Control: the same construction without the poison passes, so
                // the refusal below is the poison's doing.
                prop_assert!(frame_within_caps(&bytes));
                prop_assert_eq!(frame_within_caps(&rewrap(&[])), within_caps(&env));
                let poisoned = if at_top {
                    [bytes, poison].concat()
                } else {
                    rewrap(&poison)
                };
                prop_assert!(!frame_within_caps(&poisoned));
            }
        }
    }

    #[tokio::test]
    async fn a_refused_frame_leaves_the_stream_in_step() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let big = sync(MAX_LOG_ENTRIES + 1);
        let mut framed = (big.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&big);
        tokio::io::AsyncWriteExt::write_all(&mut a, &framed)
            .await
            .unwrap();
        let small = Envelope {
            body: Some(Body::Membership(MembershipSync { entries: vec![] })),
        };
        hyphen_proto::write_frame(&mut a, &small).await.unwrap();
        let max = |_| hyphen_proto::MAX_FRAME_LEN;
        assert!(matches!(read_checked_frame(&mut b, max).await, Ok(None)));
        assert_eq!(read_checked_frame(&mut b, max).await.unwrap(), Some(small));
    }

    #[tokio::test]
    async fn an_unfinished_body_releases_its_permit_at_the_deadline() {
        use crate::budget::InboundBudget;
        let global = InboundBudget::new(1 << 20, 1 << 20);
        let conn = global.conn(1024, 4);
        let (mut a, mut b) = tokio::io::duplex(4096);
        // A prefix of 100 bytes, then only 10 of them.
        tokio::io::AsyncWriteExt::write_all(&mut a, &100u32.to_be_bytes())
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut a, &[0; 10])
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let max = |_| hyphen_proto::MAX_FRAME_LEN;
        assert!(matches!(
            read_budgeted_frame(&mut b, max, Some(&conn)).await,
            Err(ReadError::Slow)
        ));
        assert!(started.elapsed() >= conn.body_deadline(100));
        // Its permit is back: the whole connection budget can be taken again.
        assert!(matches!(
            conn.acquire(1024, std::time::Duration::from_millis(100))
                .await,
            Wait::Granted(_)
        ));
    }
}
