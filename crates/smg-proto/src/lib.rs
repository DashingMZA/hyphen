//! Wire protocol of share-my-glue: protobuf messages, length-prefixed framing
//! and the protocol version rule.

use std::fmt;

use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Generated protobuf types (`smg.v1`).
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/smg.v1.rs"));
}

pub const PROTO_MAJOR: u32 = 1;
pub const PROTO_MINOR: u32 = 1;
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
    let max = max.min(MAX_FRAME_LEN);
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max {
        return Err(FrameError::TooLarge(len));
    }
    // `take` + `read_to_end` grows the buffer as data actually arrives, so a peer
    // announcing a large length cannot force a large allocation up front.
    let mut payload = Vec::new();
    let read = r.take(len as u64).read_to_end(&mut payload).await?;
    if read < len {
        return Err(FrameError::Io(std::io::ErrorKind::UnexpectedEof.into()));
    }
    Ok(v1::Envelope::decode(payload.as_slice())?)
}

/// Two peers are compatible when their major versions are equal.
pub fn versions_compatible(local_major: u32, remote_major: u32) -> bool {
    local_major == remote_major
}

/// Hand-written `Debug`: never prints the clipboard text, only its length.
impl fmt::Debug for v1::Offer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id_hex: String = self.id.iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("Offer")
            .field("id", &id_hex)
            .field("clock", &self.clock)
            .field("text_len", &self.text.as_ref().map_or(0, |t| t.len()))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use v1::envelope::Body;
    use v1::{Envelope, Hello, Offer};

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
        };
        let d = format!("{o:?}");
        assert!(!d.contains("s3cret"));
        assert!(d.contains("text_len: 6"));
    }
    #[test]
    fn version_rule() {
        assert!(versions_compatible(1, 1));
        assert!(!versions_compatible(1, 2));
    }
}
