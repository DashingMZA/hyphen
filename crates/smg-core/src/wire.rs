//! Wire pre-scan of received frames before they are decoded: a peer cannot make
//! the decoder allocate far more than it sent (decode amplification: every 2-byte
//! repeated element costs a decoded struct).

use prost::Message as _;
use smg_proto::v1::Envelope;
use smg_proto::FrameError;
use tokio::io::AsyncRead;

use crate::transfer::{MAX_DEPTH, MAX_ENTRIES};

/// Most entries in a `MembershipSync` or a `PairResult`.
pub(crate) const MAX_LOG_ENTRIES: usize = MAX_ENTRIES;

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

/// Reads one frame whose size limit is `limit(announced length)`, then pre-scans
/// it ([`frame_within_caps`]) before decoding: `Ok(None)` for a frame refused by
/// the pre-scan (the stream stays in step).
pub(crate) async fn read_checked_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    limit: impl FnOnce(usize) -> usize,
) -> Result<Option<Envelope>, FrameError> {
    let payload = smg_proto::read_frame_payload_with(r, limit).await?;
    if !frame_within_caps(&payload) {
        return Ok(None);
    }
    Ok(Some(Envelope::decode(payload.as_slice())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use smg_proto::v1::{envelope::Body, MembershipSync, PairResult, SignedEntry};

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
        smg_proto::write_frame(&mut a, &small).await.unwrap();
        let max = |_| smg_proto::MAX_FRAME_LEN;
        assert!(matches!(read_checked_frame(&mut b, max).await, Ok(None)));
        assert_eq!(read_checked_frame(&mut b, max).await.unwrap(), Some(small));
    }
}
