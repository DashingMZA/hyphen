//! Files, folders and large images sent on demand over dedicated QUIC
//! streams: the caps, the validated wire references and the failure kinds.

#[cfg(windows)]
pub(crate) mod acl;
pub mod fetch;
#[cfg(windows)]
pub(crate) mod handle;
pub mod manifest;
pub mod receive;
pub mod source;
pub mod stream;

use std::fmt;
use std::time::Duration;

use hyphen_proto::v1::ImageRef as WireImage;

use crate::clipboard::image::dimensions_allowed;

/// Largest checked transfer: the sum of the file sizes of one offer whose files
/// carry hashes, or one image. A large manifest (no hashes) is not bound by it
/// (see [`manifest::FileManifest::is_large`]).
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

/// Longest a paste waits for a delayed format (the clipboard side of a render).
pub const RENDER_TIMEOUT: Duration = Duration::from_secs(10);
/// The node gives up a little before the clipboard does, so its notification is the one shown.
pub const DOWNLOAD_DEADLINE: Duration = Duration::from_millis(9_500);
/// Bound on a download in `immediat` mode, and on every serve but a large
/// file's (F10; see `LARGE_IDLE_TIMEOUT`).
pub const IMMEDIATE_DEADLINE: Duration = Duration::from_secs(60);
/// Large offers: longest a transfer may stand still, on both sides (they have no
/// total deadline).
pub const LARGE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// File offers pulled file by file (virtual files): how long after its last
/// serve of an offer ended a peer still counts as pulling it, so that a paste
/// under way (one request per file) can go on once the offer is replaced: the
/// gap Explorer may leave between two files of one paste (design §5.5).
pub const PULL_GRACE: Duration = Duration::from_secs(30);
/// How often old received folders are swept.
pub const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
/// Most serves under a total deadline (`fetch::ServeLimit::Total`: images, whole
/// offers, files of version 1 offers) running at once on a source. A cancelled
/// serve counts until its blocking file work has returned (see
/// `fetch::ServeSlot`). Large file serves are not counted here.
pub const MAX_SERVES: usize = 4;
/// Most of those serves running at once for one peer (counted the same way).
pub const MAX_SERVES_PER_PEER: usize = 2;
/// Most large file serves (`fetch::ServeLimit::Idle`, no total deadline) running
/// at once on a source, counted the same way, apart from `MAX_SERVES`: a long
/// paste never makes a v1 serve `Busy`.
pub const MAX_LARGE_SERVES: usize = 4;
/// Most large file serves running at once for one peer.
pub const MAX_LARGE_SERVES_PER_PEER: usize = 2;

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
