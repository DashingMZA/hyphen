//! Wire protocol of Hyphen: protobuf messages, length-prefixed framing
//! and the protocol version rule.

use std::fmt;

use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Generated protobuf types (`hyphen.v1`).
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/hyphen.v1.rs"));
}

/// Major 2 is Hyphen 0.2.0 (new group format); it shares nothing with major 1 (0.1.x).
pub const PROTO_MAJOR: u32 = 2;
pub const PROTO_MINOR: u32 = 3;
/// First minor version whose peers understand `Offer.html`, `rtf`, `png`.
pub const RICH_FORMATS_MINOR: u32 = 2;
/// First minor version whose peers understand `Offer.files`, `Offer.image` and fetch streams.
pub const FILE_TRANSFER_MINOR: u32 = 3;
/// Maximum size of one framed control message (16 MiB), checked before any allocation.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum FrameError {
    /// Announced or encoded length exceeds [`MAX_FRAME_LEN`].
    TooLarge(usize),
    Decode(prost::DecodeError),
    Io(std::io::Error),
    /// The peer closed the stream before a new frame started.
    Closed,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::TooLarge(n) => write!(f, "frame too large: {n} bytes"),
            FrameError::Decode(e) => write!(f, "frame decode error: {e}"),
            FrameError::Io(e) => write!(f, "frame i/o error: {e}"),
            FrameError::Closed => write!(f, "stream closed"),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FrameError::Decode(e) => Some(e),
            FrameError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for FrameError {
    fn from(e: std::io::Error) -> Self {
        FrameError::Io(e)
    }
}

impl From<prost::DecodeError> for FrameError {
    fn from(e: prost::DecodeError) -> Self {
        FrameError::Decode(e)
    }
}

/// Writes one frame: `u32` big-endian length, then the encoded envelope.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    env: &v1::Envelope,
) -> Result<(), FrameError> {
    let len = env.encoded_len();
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&(len as u32).to_be_bytes());
    env.encode(&mut buf).expect("buffer has enough capacity");
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame. The announced length is validated before any payload allocation.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<v1::Envelope, FrameError> {
    read_frame_max(r, MAX_FRAME_LEN).await
}

/// Reads one frame of at most `max` bytes (capped at [`MAX_FRAME_LEN`]); the
/// announced length is checked before any payload is read.
pub async fn read_frame_max<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<v1::Envelope, FrameError> {
    read_frame_with(r, |_| max).await
}

/// Reads one frame whose size limit is decided once its length prefix has
/// arrived: `limit(announced_len)` is called then (and only then), and its result
/// is clamped to [`MAX_FRAME_LEN`]. A caller whose limit can change while it waits
/// for the next frame thus applies the limit in force when the frame starts.
pub async fn read_frame_with<R: AsyncRead + Unpin>(
    r: &mut R,
    limit: impl FnOnce(usize) -> usize,
) -> Result<v1::Envelope, FrameError> {
    let payload = read_frame_payload_with(r, limit).await?;
    Ok(v1::Envelope::decode(payload.as_slice())?)
}

/// [`read_frame_with`] without the decoding: returns the frame's raw payload, so a
/// caller can inspect the wire before decoding it. Same length rules.
pub async fn read_frame_payload_with<R: AsyncRead + Unpin>(
    r: &mut R,
    limit: impl FnOnce(usize) -> usize,
) -> Result<Vec<u8>, FrameError> {
    let len = read_frame_len(r).await?;
    if len > limit(len).min(MAX_FRAME_LEN) {
        return Err(FrameError::TooLarge(len));
    }
    read_frame_body(r, len).await
}

/// Reads the `u32` big-endian length prefix of the next frame. A clean EOF before
/// its first byte is `Closed`; a cut prefix is `Io(UnexpectedEof)`. The length is
/// not checked here: the caller applies its limit (and may reserve a budget)
/// before reading the body with [`read_frame_body`].
pub async fn read_frame_len<R: AsyncRead + Unpin>(r: &mut R) -> Result<usize, FrameError> {
    let mut len_buf = [0u8; 4];
    let mut got = 0;
    while got < len_buf.len() {
        let n = r.read(&mut len_buf[got..]).await?;
        if n == 0 {
            // A clean EOF only at a frame boundary; a cut length prefix is an error.
            return Err(if got == 0 {
                FrameError::Closed
            } else {
                FrameError::Io(std::io::ErrorKind::UnexpectedEof.into())
            });
        }
        got += n;
    }
    Ok(u32::from_be_bytes(len_buf) as usize)
}

/// Reads the `len`-byte body of a frame whose prefix [`read_frame_len`] returned.
/// `len` above [`MAX_FRAME_LEN`] is `TooLarge`; a body cut short is
/// `Io(UnexpectedEof)`.
pub async fn read_frame_body<R: AsyncRead + Unpin>(
    r: &mut R,
    len: usize,
) -> Result<Vec<u8>, FrameError> {
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    // `take` + `read_to_end` grows the buffer as data actually arrives, so a peer
    // announcing a large length cannot force a large allocation up front.
    let mut payload = Vec::new();
    let read = r.take(len as u64).read_to_end(&mut payload).await?;
    if read < len {
        return Err(FrameError::Io(std::io::ErrorKind::UnexpectedEof.into()));
    }
    Ok(payload)
}

/// Two peers are compatible when their major versions are equal.
pub fn versions_compatible(local_major: u32, remote_major: u32) -> bool {
    local_major == remote_major
}

/// Hand-written `Debug`: never prints clipboard content, only the length of each part.
impl fmt::Debug for v1::Offer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id_hex: String = self.id.iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("Offer")
            .field("id", &id_hex)
            .field("clock", &self.clock)
            .field("text_len", &self.text.as_ref().map_or(0, |t| t.len()))
            .field(
                "html_len",
                &self.html.as_ref().map_or(0, |h| h.markup.len()),
            )
            .field("rtf_len", &self.rtf.as_ref().map_or(0, |r| r.len()))
            .field("png_len", &self.png.as_ref().map_or(0, |p| p.len()))
            .field("files", &self.files.as_ref().map_or(0, |l| l.entries.len()))
            .field("image_size", &self.image.as_ref().map_or(0, |i| i.size))
            .finish()
    }
}

/// Hand-written `Debug`: only the number of entries and the total of their sizes,
/// never a name or a hash.
impl fmt::Debug for v1::FileList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileList")
            .field("entries", &self.entries.len())
            .field(
                "total_size",
                &self
                    .entries
                    .iter()
                    .fold(0u64, |acc, e| acc.saturating_add(e.size)),
            )
            .finish()
    }
}

/// Hand-written `Debug`: depth, kind and size; never a path component or the hash.
impl fmt::Debug for v1::FileEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileEntry")
            .field("depth", &self.path.len())
            .field("dir", &self.dir)
            .field("size", &self.size)
            .finish()
    }
}

/// Hand-written `Debug`: size and dimensions; never the hash.
impl fmt::Debug for v1::ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageRef")
            .field("size", &self.size)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

/// Hand-written `Debug`: never prints the markup or the source URL.
impl fmt::Debug for v1::Html {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Html")
            .field("markup_len", &self.markup.len())
            .field("fragment_start", &self.fragment_start)
            .field("fragment_end", &self.fragment_end)
            .field("has_source_url", &self.source_url.is_some())
            .finish()
    }
}

/// Hand-written `Debug` for the pairing messages: SPAKE2 messages and key
/// confirmations are never printed, only their lengths.
impl fmt::Debug for v1::PairStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairStart")
            .field("spake_len", &self.spake.len())
            .field("device_name", &self.device_name)
            .finish()
    }
}

impl fmt::Debug for v1::PairReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairReply")
            .field("spake_len", &self.spake.len())
            .finish()
    }
}

impl fmt::Debug for v1::PairConfirm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairConfirm")
            .field("confirm_len", &self.confirm.len())
            .finish()
    }
}

impl fmt::Debug for v1::PairResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairResult")
            .field("ok", &self.ok)
            .field("confirm_len", &self.confirm.len())
            .field("entries", &self.entries.len())
            .field("reason", &self.reason)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::bytes::Bytes;
    use tokio::io::AsyncWriteExt;
    use v1::envelope::Body;
    use v1::{Envelope, Hello, Html, Offer};

    fn hello() -> Envelope {
        Envelope {
            body: Some(Body::Hello(Hello {
                proto_major: 1,
                proto_minor: 0,
                device_name: "pc-a".into(),
                clock: 0,
            })),
        }
    }
    #[tokio::test]
    async fn frame_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        write_frame(&mut a, &hello()).await.unwrap();
        assert_eq!(read_frame(&mut b).await.unwrap(), hello());
    }
    #[tokio::test]
    async fn payload_reader_returns_the_raw_encoded_frame() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        write_frame(&mut a, &hello()).await.unwrap();
        write_frame(&mut a, &hello()).await.unwrap();
        let payload = read_frame_payload_with(&mut b, |_| MAX_FRAME_LEN)
            .await
            .unwrap();
        assert_eq!(payload, hello().encode_to_vec());
        // Same limit rule as the decoding reader; the stream stays in step.
        assert!(matches!(
            read_frame_payload_with(&mut b, |_| 1).await,
            Err(FrameError::TooLarge(_))
        ));
        drop(a);
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        assert!(matches!(
            read_frame_payload_with(&mut b, |_| MAX_FRAME_LEN).await,
            Err(FrameError::Closed)
        ));
    }

    #[tokio::test]
    async fn split_frame_read_matches_read_frame() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        write_frame(&mut a, &hello()).await.unwrap();
        write_frame(&mut a, &hello()).await.unwrap();
        // Split: length, then body, give the same envelope as `read_frame`.
        let len = read_frame_len(&mut b).await.unwrap();
        assert_eq!(len, hello().encoded_len());
        let body = read_frame_body(&mut b, len).await.unwrap();
        assert_eq!(Envelope::decode(body.as_slice()).unwrap(), hello());
        assert_eq!(read_frame(&mut b).await.unwrap(), hello());
        // EOF at the boundary is `Closed`.
        drop(a);
        assert!(matches!(
            read_frame_len(&mut b).await,
            Err(FrameError::Closed)
        ));
        // A cut length prefix is `UnexpectedEof`.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 0]).await.unwrap();
        drop(a);
        assert!(matches!(
            read_frame_len(&mut b).await,
            Err(FrameError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        // A body cut short is `UnexpectedEof`; a body over the cap is refused.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[1, 2, 3]).await.unwrap();
        drop(a);
        assert!(matches!(
            read_frame_body(&mut b, 10).await,
            Err(FrameError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        let (_a, mut b) = tokio::io::duplex(64);
        assert!(matches!(
            read_frame_body(&mut b, MAX_FRAME_LEN + 1).await,
            Err(FrameError::TooLarge(_))
        ));
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_before_allocation() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&((MAX_FRAME_LEN as u32 + 1).to_be_bytes()))
            .await
            .unwrap();
        assert!(
            matches!(read_frame(&mut b).await, Err(FrameError::TooLarge(n)) if n == MAX_FRAME_LEN + 1)
        );
    }
    #[tokio::test]
    async fn local_limit_is_checked_before_reading() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&1025u32.to_be_bytes()).await.unwrap();
        assert!(matches!(
            read_frame_max(&mut b, 1024).await,
            Err(FrameError::TooLarge(1025))
        ));
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        write_frame(&mut a, &hello()).await.unwrap();
        assert_eq!(read_frame_max(&mut b, 1024).await.unwrap(), hello());
    }

    #[tokio::test]
    async fn eof_before_length_is_closed() {
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        assert!(matches!(read_frame(&mut b).await, Err(FrameError::Closed)));
    }
    #[tokio::test]
    async fn garbage_payload_is_decode_error() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 0, 0, 3, 0xff, 0xff, 0xff]).await.unwrap();
        assert!(matches!(
            read_frame(&mut b).await,
            Err(FrameError::Decode(_))
        ));
    }
    #[test]
    fn offer_debug_redacts_text() {
        let o = Offer {
            id: vec![1; 16],
            clock: 7,
            text: Some("s3cret".into()),
            ..Default::default()
        };
        let d = format!("{o:?}");
        assert!(!d.contains("s3cret"));
        assert!(d.contains("text_len: 6"));
    }
    #[tokio::test]
    async fn truncated_length_prefix_is_io_error_not_closed() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 0]).await.unwrap();
        drop(a);
        assert!(matches!(
            read_frame(&mut b).await,
            Err(FrameError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    }
    #[tokio::test]
    async fn truncated_payload_is_io_error() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 0, 0, 10, 1, 2, 3]).await.unwrap();
        drop(a);
        assert!(matches!(
            read_frame(&mut b).await,
            Err(FrameError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    }
    /// An `Envelope{Offer}` whose encoded length is exactly `target`.
    fn offer_of_encoded_len(target: usize) -> Envelope {
        let mut text_len = target;
        loop {
            let env = Envelope {
                body: Some(Body::Offer(Offer {
                    id: vec![],
                    clock: 0,
                    text: Some("a".repeat(text_len)),
                    ..Default::default()
                })),
            };
            let len = env.encoded_len();
            if len == target {
                return env;
            }
            text_len -= len - target;
        }
    }
    #[tokio::test]
    async fn write_frame_refuses_too_large() {
        let env = offer_of_encoded_len(MAX_FRAME_LEN + 1);
        let mut sink = tokio::io::sink();
        assert!(matches!(
            write_frame(&mut sink, &env).await,
            Err(FrameError::TooLarge(n)) if n == MAX_FRAME_LEN + 1
        ));
    }
    #[tokio::test]
    async fn exact_max_frame_is_accepted() {
        let env = offer_of_encoded_len(MAX_FRAME_LEN);
        let expected = env.clone();
        let (mut a, mut b) = tokio::io::duplex(1024 * 1024);
        let writer = async move { write_frame(&mut a, &env).await.unwrap() };
        let (_, got) = tokio::join!(writer, read_frame(&mut b));
        assert_eq!(got.unwrap(), expected);
    }
    #[test]
    fn envelope_offer_debug_redacts_text() {
        let env = Envelope {
            body: Some(Body::Offer(Offer {
                id: vec![1; 16],
                clock: 7,
                text: Some("s3cret".into()),
                ..Default::default()
            })),
        };
        let d = format!("{env:?}");
        assert!(!d.contains("s3cret"), "{d}");
        assert!(d.contains("text_len: 6"), "{d}");
    }
    #[test]
    fn pair_messages_debug_redacts_spake_and_confirm() {
        use v1::{PairConfirm, PairReply, PairResult, PairStart};
        let secret = vec![0xAB; 33];
        let bodies = [
            Body::PairStart(PairStart {
                spake: secret.clone(),
                device_name: "pc".into(),
            }),
            Body::PairReply(PairReply {
                spake: secret.clone(),
            }),
            Body::PairConfirm(PairConfirm {
                confirm: secret.clone(),
            }),
            Body::PairResult(PairResult {
                ok: true,
                confirm: secret.clone(),
                entries: vec![],
                reason: 0,
            }),
        ];
        for body in bodies {
            let d = format!("{:?}", Envelope { body: Some(body) });
            assert!(!d.contains("171"), "{d}");
            assert!(d.contains("_len: 33"), "{d}");
        }
    }
    #[test]
    fn rich_offer_debug_redacts_every_part() {
        let o = Offer {
            id: vec![1; 16],
            clock: 7,
            text: Some("s3cret".into()),
            html: Some(Html {
                markup: "<b>m4rkup</b>".into(),
                fragment_start: 0,
                fragment_end: 13,
                source_url: Some("https://intra/x".into()),
            }),
            rtf: Some(b"{\\rtf1 r1ch}".to_vec()),
            png: Some(Bytes::from_static(b"\x89PNGpix3ls")),
            ..Default::default()
        };
        let secrets = ["s3cret", "m4rkup", "intra", "r1ch", "pix3ls"];
        let d = format!("{o:?}");
        for secret in secrets {
            assert!(!d.contains(secret), "{secret} leaked: {d}");
        }
        assert!(
            d.contains("html_len: 13") && d.contains("rtf_len: 12") && d.contains("png_len: 10"),
            "{d}"
        );
        // Through the Envelope and through Html's own Debug as well.
        let env = Envelope {
            body: Some(Body::Offer(o.clone())),
        };
        let d = format!("{env:?} {:?}", o.html.as_ref().unwrap());
        for secret in secrets {
            assert!(!d.contains(secret), "{secret} leaked: {d}");
        }
        assert!(
            d.contains("markup_len: 13") && d.contains("has_source_url: true"),
            "{d}"
        );
    }
    #[test]
    fn plan_1_reader_skips_rich_fields_and_keeps_text() {
        #[derive(Clone, PartialEq, prost::Message)]
        struct LegacyOffer {
            #[prost(bytes = "vec", tag = "1")]
            id: Vec<u8>,
            #[prost(uint64, tag = "2")]
            clock: u64,
            #[prost(string, optional, tag = "3")]
            text: Option<String>,
        }
        let new = Offer {
            id: vec![2; 16],
            clock: 9,
            text: Some("t".into()),
            html: Some(Html {
                markup: "<p>é</p>".into(),
                fragment_start: 3,
                fragment_end: 7,
                source_url: Some("https://example.org/p".into()),
            }),
            rtf: Some(b"{\rtf1}".to_vec()),
            png: Some(Bytes::from_static(b"png")),
            ..Default::default()
        };
        // Every rich part survives a wire round-trip.
        let rt = Offer::decode(new.encode_to_vec().as_slice()).unwrap();
        assert_eq!(rt, new);
        let h = rt.html.as_ref().unwrap();
        assert_eq!(
            (h.markup.as_str(), h.fragment_start, h.fragment_end),
            ("<p>é</p>", 3, 7)
        );
        assert_eq!(h.source_url.as_deref(), Some("https://example.org/p"));
        assert_eq!(rt.rtf.as_deref(), Some(&b"{\rtf1}"[..]));
        assert_eq!(rt.png.as_deref(), Some(&b"png"[..]));
        // A plan-1 reader skips them all and keeps the text.
        let old = LegacyOffer::decode(new.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            (old.id.clone(), old.clock, old.text.as_deref()),
            (vec![2; 16], 9, Some("t"))
        );
        let back = Offer::decode(old.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back.text.as_deref(), Some("t"));
        assert!(back.html.is_none() && back.rtf.is_none() && back.png.is_none());
    }
    #[test]
    fn minor_version_is_3() {
        assert_eq!(
            (
                PROTO_MAJOR,
                PROTO_MINOR,
                RICH_FORMATS_MINOR,
                FILE_TRANSFER_MINOR
            ),
            (2, 3, 2, 3)
        );
    }
    #[test]
    fn file_offer_debug_redacts_names_and_hashes() {
        use v1::{FileEntry, FileList, ImageRef};
        let o = Offer {
            id: vec![1; 16],
            clock: 3,
            files: Some(FileList {
                entries: vec![
                    FileEntry {
                        path: vec!["s3cret-dir".into()],
                        dir: true,
                        ..Default::default()
                    },
                    FileEntry {
                        path: vec!["s3cret-dir".into(), "p4yroll.xlsx".into()],
                        dir: false,
                        size: 42,
                        blake3: vec![0xab; 32],
                    },
                ],
            }),
            image: Some(ImageRef {
                size: 9_000_000,
                width: 4000,
                height: 3000,
                blake3: vec![0xcd; 32],
            }),
            ..Default::default()
        };
        let d = format!("{o:?}");
        for s in ["s3cret", "p4yroll", "abab", "cdcd"] {
            assert!(!d.contains(s), "{s} leaked: {d}");
        }
        assert!(
            d.contains("files: 2") && d.contains("image_size: 9000000"),
            "{d}"
        );
        // Through the envelope and through each message's own Debug as well.
        let env = Envelope {
            body: Some(Body::Offer(o.clone())),
        };
        let files = o.files.as_ref().unwrap();
        let d = format!(
            "{env:?} {files:?} {:?} {:?} {:?}",
            files.entries[0],
            files.entries[1],
            o.image.as_ref().unwrap()
        );
        for s in ["s3cret", "p4yroll", "abab", "cdcd", "xlsx"] {
            assert!(!d.contains(s), "{s} leaked: {d}");
        }
    }
    #[test]
    fn plan_2_reader_skips_file_fields_and_keeps_text() {
        use v1::{FileEntry, FileList, ImageRef};
        // A plan-2 reader knows tags 1..=6 (text, html, rtf, png included) and nothing more.
        #[derive(Clone, PartialEq, prost::Message)]
        struct LegacyOffer {
            #[prost(bytes = "vec", tag = "1")]
            id: Vec<u8>,
            #[prost(uint64, tag = "2")]
            clock: u64,
            #[prost(string, optional, tag = "3")]
            text: Option<String>,
            #[prost(message, optional, tag = "4")]
            html: Option<Html>,
            #[prost(bytes = "vec", optional, tag = "5")]
            rtf: Option<Vec<u8>>,
            #[prost(bytes = "vec", optional, tag = "6")]
            png: Option<Vec<u8>>,
        }
        let new = Offer {
            id: vec![4; 16],
            clock: 11,
            text: Some("t".into()),
            html: Some(Html {
                markup: "<i>h</i>".into(),
                fragment_start: 0,
                fragment_end: 8,
                source_url: None,
            }),
            rtf: Some(b"{\rtf1 r}".to_vec()),
            png: Some(Bytes::from_static(b"png")),
            files: Some(FileList {
                entries: vec![FileEntry {
                    path: vec!["a".into(), "b.txt".into()],
                    dir: false,
                    size: 5,
                    blake3: vec![9; 32],
                }],
            }),
            image: Some(ImageRef {
                size: 7,
                width: 2,
                height: 3,
                blake3: vec![8; 32],
            }),
        };
        // The new fields survive a wire round-trip.
        let rt = Offer::decode(new.encode_to_vec().as_slice()).unwrap();
        assert_eq!(rt, new);
        // A plan-2 reader skips files and image and keeps tags 1..=6.
        let old = LegacyOffer::decode(new.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            (old.id.clone(), old.clock, old.text.as_deref()),
            (vec![4; 16], 11, Some("t"))
        );
        assert_eq!(old.html, new.html);
        assert_eq!(old.rtf, new.rtf);
        assert_eq!(old.png.as_deref(), Some(&b"png"[..]));
        // Re-encoding drops files and image and keeps everything else.
        let back = Offer::decode(old.clone().encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            (back.id.clone(), back.clock, back.text.as_deref()),
            (vec![4; 16], 11, Some("t"))
        );
        assert_eq!(
            (&back.html, &back.rtf, &back.png),
            (&new.html, &new.rtf, &new.png)
        );
        assert!(back.files.is_none() && back.image.is_none());
    }
    #[test]
    fn fetch_messages_roundtrip_in_an_envelope() {
        use v1::fetch_request::Item;
        use v1::{FetchRequest, FetchResponse};
        let request = Envelope {
            body: Some(Body::FetchRequest(FetchRequest {
                offer_id: vec![7; 16],
                item: Some(Item::FileIndex(3)),
            })),
        };
        let response = Envelope {
            body: Some(Body::FetchResponse(FetchResponse { status: 2 })),
        };
        for env in [request, response] {
            assert_eq!(
                Envelope::decode(env.encode_to_vec().as_slice()).unwrap(),
                env
            );
        }
        // The other two items too.
        for item in [Item::AllFiles(true), Item::Image(true)] {
            let env = Envelope {
                body: Some(Body::FetchRequest(FetchRequest {
                    offer_id: vec![7; 16],
                    item: Some(item),
                })),
            };
            assert_eq!(
                Envelope::decode(env.encode_to_vec().as_slice()).unwrap(),
                env
            );
        }
    }
    #[tokio::test]
    async fn read_frame_with_decides_the_limit_after_the_prefix() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        // The limit is asked for once the prefix is known, with the announced length.
        let limit = Arc::new(AtomicUsize::new(16));
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let shared = Arc::clone(&limit);
        let reader = tokio::spawn(async move {
            read_frame_with(&mut b, |announced| {
                assert_eq!(announced, hello().encoded_len());
                shared.load(Ordering::SeqCst)
            })
            .await
        });
        tokio::task::yield_now().await;
        limit.store(1024, Ordering::SeqCst); // raised after the read started
        write_frame(&mut a, &hello()).await.unwrap();
        assert_eq!(reader.await.unwrap().unwrap(), hello());
        // Below the announced length: refused before the payload.
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        write_frame(&mut a, &hello()).await.unwrap();
        assert!(matches!(
            read_frame_with(&mut b, |_| 4).await,
            Err(FrameError::TooLarge(_))
        ));
        // Always clamped to MAX_FRAME_LEN.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&((MAX_FRAME_LEN as u32 + 1).to_be_bytes()))
            .await
            .unwrap();
        assert!(matches!(
            read_frame_with(&mut b, |_| usize::MAX).await,
            Err(FrameError::TooLarge(n)) if n == MAX_FRAME_LEN + 1
        ));
    }

    #[test]
    fn version_rule() {
        assert!(versions_compatible(1, 1));
        assert!(!versions_compatible(1, 2));
    }

    #[test]
    fn proto_major_is_2() {
        assert_eq!(PROTO_MAJOR, 2);
        assert_eq!(PROTO_MINOR, 3);
        assert!(!versions_compatible(2, 1));
    }

    /// Property tests of the framing (plan 4, Task 11). No file is written and no
    /// case forks: each one is bounded by the data it is given.
    mod properties {
        use super::*;
        use proptest::prelude::*;
        use proptest::test_runner::Config;
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::ReadBuf;

        fn config() -> Config {
            Config {
                cases: 256,
                failure_persistence: None,
                ..Config::default()
            }
        }

        /// Serves `data`, then (if `endless`) zeros forever, else end of stream;
        /// records how many bytes were handed out and the largest single request.
        struct Counting {
            data: Vec<u8>,
            pos: usize,
            endless: bool,
            delivered: usize,
            largest_request: usize,
        }

        impl AsyncRead for Counting {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                let me = &mut *self;
                me.largest_request = me.largest_request.max(buf.remaining());
                let left = &me.data[me.pos.min(me.data.len())..];
                let n = if !left.is_empty() {
                    let n = left.len().min(buf.remaining());
                    buf.put_slice(&left[..n]);
                    n
                } else if me.endless {
                    let n = buf.remaining();
                    buf.put_slice(&vec![0; n]);
                    n
                } else {
                    0
                };
                me.pos += n;
                me.delivered += n;
                Poll::Ready(Ok(()))
            }
        }

        fn run<T>(f: impl std::future::Future<Output = T>) -> T {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(f)
        }

        fn declared_len() -> impl Strategy<Value = u32> {
            prop_oneof![
                any::<u32>(),
                0u32..4096,
                (MAX_FRAME_LEN as u32 - 8)..=(MAX_FRAME_LEN as u32 + 8),
                Just(u32::MAX),
            ]
        }

        proptest! {
            #![proptest_config(config())]

            /// 1. A frame is read without ever being handed more than its
            ///    (capped) announced length, and a length over `MAX_FRAME_LEN` is
            ///    `TooLarge` with nothing read past the prefix.
            #[test]
            fn read_frame_is_bounded_by_the_announced_length(
                declared in declared_len(),
                body in prop::collection::vec(any::<u8>(), 0..1024),
                endless in any::<bool>(),
            ) {
                // An endless supply only for small frames (a 16 MiB read per
                // case would be slow, not more telling).
                let endless = endless && declared < 64 * 1024;
                let mut data = declared.to_be_bytes().to_vec();
                data.extend_from_slice(&body);
                let mut r = Counting { data, pos: 0, endless, delivered: 0, largest_request: 0 };
                let result = run(read_frame(&mut r));
                let declared = declared as usize;
                prop_assert!(r.delivered <= 4 + declared.min(MAX_FRAME_LEN));
                prop_assert!(r.largest_request <= MAX_FRAME_LEN);
                if declared > MAX_FRAME_LEN {
                    prop_assert!(matches!(result, Err(FrameError::TooLarge(n)) if n == declared));
                    prop_assert_eq!(r.delivered, 4);
                } else {
                    prop_assert!(!matches!(result, Err(FrameError::TooLarge(_))));
                    if body.len() < declared && !endless {
                        prop_assert!(matches!(&result, Err(FrameError::Io(e))
                            if e.kind() == std::io::ErrorKind::UnexpectedEof));
                    }
                }
            }

            /// 1. Same bounds through `read_frame_max` (any `max`) and
            ///    `read_frame_with` (asked once, with the announced length): the
            ///    effective limit is `min(limit, MAX_FRAME_LEN)`.
            #[test]
            fn caller_limits_are_clamped_and_checked_before_reading(
                declared in declared_len(),
                limit in prop_oneof![any::<usize>(), 0usize..4096, Just(usize::MAX)],
                near in any::<bool>(),
                with in any::<bool>(),
                body in prop::collection::vec(any::<u8>(), 0..1024),
            ) {
                // Often a limit right at or below the announced length.
                let limit = if near { (declared as usize).saturating_sub(limit % 2) } else { limit };
                let endless = declared < 64 * 1024;
                let mut data = declared.to_be_bytes().to_vec();
                data.extend_from_slice(&body);
                let mut r = Counting { data, pos: 0, endless, delivered: 0, largest_request: 0 };
                let mut asked = Vec::new();
                let result = if with {
                    run(read_frame_with(&mut r, |announced| {
                        asked.push(announced);
                        limit
                    }))
                } else {
                    run(read_frame_max(&mut r, limit))
                };
                let declared = declared as usize;
                if with {
                    prop_assert_eq!(asked, vec![declared]);
                }
                let effective = limit.min(MAX_FRAME_LEN);
                prop_assert!(r.largest_request <= MAX_FRAME_LEN);
                if declared > effective {
                    prop_assert!(matches!(result, Err(FrameError::TooLarge(n)) if n == declared));
                    prop_assert_eq!(r.delivered, 4);
                } else {
                    prop_assert!(!matches!(result, Err(FrameError::TooLarge(_))));
                    prop_assert!(r.delivered <= 4 + declared);
                }
            }

            /// 1. Arbitrary bytes (any prefix) never panic and never hang.
            #[test]
            fn read_frame_returns_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
                let mut r = Counting { data: bytes, pos: 0, endless: false, delivered: 0, largest_request: 0 };
                let _ = run(read_frame(&mut r));
                prop_assert!(r.delivered <= 64);
            }

            /// 2. Arbitrary bytes: `Envelope::decode` never panics, and what it
            ///    accepts re-encodes and decodes to an equal value (mutated valid
            ///    envelopes: `hyphen-core/tests/robustness.rs`).
            #[test]
            fn envelope_decode_roundtrips_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
                if let Ok(env) = v1::Envelope::decode(bytes.as_slice()) {
                    let again = v1::Envelope::decode(env.encode_to_vec().as_slice());
                    prop_assert_eq!(again.ok(), Some(env));
                }
            }
        }
    }
}
