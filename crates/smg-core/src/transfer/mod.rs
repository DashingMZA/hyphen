//! Files, folders and large images sent on demand over dedicated QUIC
//! streams: the caps, the validated wire references and the failure kinds.

pub mod fetch;
pub mod manifest;
pub mod receive;
pub mod source;

use std::fmt;

use smg_proto::v1::ImageRef as WireImage;

use crate::clipboard::image::dimensions_allowed;

/// Largest transfer: the sum of the file sizes of one offer, or one image.
pub const MAX_TRANSFER_BYTES: u64 = 50 * 1024 * 1024;
/// Most entries (files and folders) in one manifest.
pub const MAX_ENTRIES: usize = 10_000;
/// Most components in one entry path.
pub const MAX_DEPTH: usize = 32;
/// Longest component, in UTF-16 units.
pub const MAX_NAME_UNITS: usize = 255;
/// Longest relative path, in UTF-16 units, components joined by `\`.
pub const MAX_REL_PATH_UNITS: usize = 160;
/// Length of a BLAKE3 hash.
pub const HASH_LEN: usize = 32;
const _: () = assert!(HASH_LEN == blake3::OUT_LEN);

/// On-demand image, validated (size 1..=MAX_TRANSFER_BYTES, dimensions_allowed, 32-byte hash).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImageRef {
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub hash: [u8; HASH_LEN],
}

impl ImageRef {
    /// `None` unless every field is within the rules above.
    pub fn from_proto(w: &WireImage) -> Option<ImageRef> {
        if !(1..=MAX_TRANSFER_BYTES).contains(&w.size) || !dimensions_allowed(w.width, w.height) {
            return None;
        }
        let hash: [u8; HASH_LEN] = w.blake3.as_slice().try_into().ok()?;
        Some(ImageRef {
            size: w.size,
            width: w.width,
            height: w.height,
            hash,
        })
    }

    pub fn to_proto(&self) -> WireImage {
        WireImage {
            size: self.size,
            width: self.width,
            height: self.height,
            blake3: self.hash.to_vec(),
        }
    }
}

impl fmt::Debug for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageRef")
            .field("size", &self.size)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

/// Why a download failed (receiver side). Copy, no payload, safe to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchFailure {
    /// The source no longer offers it (new copy, peer gone, not allowed).
    SourceGone,
    /// The source content changed since the offer.
    Changed,
    /// The source is serving too many transfers.
    Busy,
    /// The transfer did not finish in time.
    Timeout,
    /// Not enough free space on the receiving disk.
    NoSpace,
    /// The received bytes do not match the announced size or hash.
    Corrupt,
    /// Local or network I/O error.
    Io,
}
