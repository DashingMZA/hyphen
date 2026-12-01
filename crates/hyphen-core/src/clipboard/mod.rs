//! Clipboard model types and the platform-independent `Clipboard` trait.
//!
//! The parts of a received offer that are not inline ([`OnDemand`]) are written
//! as files already on disk, as delayed formats that [`Render`] supplies on the
//! first paste, or as virtual files: only their list is on the clipboard, and
//! the pasting application reads each one through [`OpenFile`] and
//! [`FileStream`]. It may keep them and read them after the clipboard content
//! changed, so the clipboard content does not say what may still be read:
//! [`OpenFile`] does.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroize;

use crate::config::MAX_INLINE_BYTES;
use crate::transfer::manifest::FileManifest;
use crate::transfer::source::{scan_cancellable, FilesRefusal, LocalFiles, ScanLimits};
use crate::transfer::{FetchFailure, ImageRef, MAX_TRANSFER_BYTES};

#[cfg(any(test, feature = "test-util"))]
pub mod fake;
pub mod html;
pub mod image;
#[cfg(windows)]
mod virtual_files;
pub mod windows;

/// Identifier of an offer (16 random bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct OfferId(pub [u8; 16]);

/// Longest accepted `Html::source_url`, in bytes.
pub const MAX_SOURCE_URL_BYTES: usize = 2048;

/// HTML pivot: a UTF-8 document and the byte range of the copied fragment in it.
#[derive(Clone, PartialEq)]
pub struct Html {
    pub markup: String,
    pub fragment: std::ops::Range<usize>,
    pub source_url: Option<String>,
}

impl Html {
    /// Non-empty markup without NUL; `fragment.start <= fragment.end <= markup.len()`, both
    /// on char boundaries; `source_url` (if any) at most `MAX_SOURCE_URL_BYTES` bytes
    /// without control characters, `<` or U+FFFD (they would not survive the CF_HTML header).
    pub fn is_valid(&self) -> bool {
        let f = &self.fragment;
        !self.markup.is_empty()
            && !self.markup.contains('\0')
            && f.start <= f.end
            && f.end <= self.markup.len()
            && self.markup.is_char_boundary(f.start)
            && self.markup.is_char_boundary(f.end)
            && self
                .source_url
                .as_ref()
                .is_none_or(|u| source_url_is_valid(u))
    }
}

/// At most `MAX_SOURCE_URL_BYTES` bytes, no control character, no `<` and no U+FFFD.
pub(crate) fn source_url_is_valid(url: &str) -> bool {
    url.len() <= MAX_SOURCE_URL_BYTES
        && !url
            .chars()
            .any(|c| c.is_control() || c == '<' || c == '\u{fffd}')
}

impl fmt::Debug for Html {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Html")
            .field("markup_len", &self.markup.len())
            .field("fragment", &self.fragment)
            .field("has_source_url", &self.source_url.is_some())
            .finish()
    }
}

/// `{\rtf` prefix and no NUL byte (RTF content as the pivot stores it: no trailing NUL).
pub fn is_rtf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"{\\rtf") && !bytes.contains(&0)
}

/// Raw local image bytes as read from the clipboard, before normalization. Wiped on
/// drop (the variants cannot be moved out: borrow them).
#[derive(Clone, PartialEq)]
pub enum RawImage {
    Png(Vec<u8>),
    Dib(Vec<u8>),
}

impl RawImage {
    /// Zeroes and empties the bytes.
    pub fn wipe(&mut self) {
        match self {
            RawImage::Png(b) | RawImage::Dib(b) => b.zeroize(),
        }
    }
}

impl Drop for RawImage {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for RawImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, len) = match self {
            RawImage::Png(b) => ("Png", b.len()),
            RawImage::Dib(b) => ("Dib", b.len()),
        };
        f.debug_struct("RawImage")
            .field("kind", &kind)
            .field("len", &len)
            .finish()
    }
}

/// Clipboard content in pivot form. Never printed by `Debug` (lengths only); every part
/// is wiped on drop. Struct-update syntax is impossible (`Drop`): use the constructors.
#[derive(Clone, PartialEq, Default)]
pub struct ClipboardContent {
    pub text: Option<String>,
    pub html: Option<Html>,
    pub rtf: Option<Vec<u8>>,
    pub png: Option<Vec<u8>>,
}

impl ClipboardContent {
    pub fn from_text(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            html: None,
            rtf: None,
            png: None,
        }
    }

    /// Sum of text, markup, source_url, rtf and png byte lengths.
    pub fn inline_len(&self) -> usize {
        self.text.as_ref().map_or(0, |t| t.len())
            + self.html.as_ref().map_or(0, |h| {
                h.markup.len() + h.source_url.as_ref().map_or(0, |u| u.len())
            })
            + self.rtf.as_ref().map_or(0, |r| r.len())
            + self.png.as_ref().map_or(0, |p| p.len())
    }

    /// Text, HTML or RTF present.
    pub fn has_text_like(&self) -> bool {
        self.text.is_some() || self.html.is_some() || self.rtf.is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_none() && self.html.is_none() && self.rtf.is_none() && self.png.is_none()
    }

    /// Only the image part (what survives text expiry).
    pub fn image_only(&self) -> ClipboardContent {
        ClipboardContent {
            text: None,
            html: None,
            rtf: None,
            png: self.png.clone(),
        }
    }
}

impl fmt::Debug for ClipboardContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardContent")
            .field("text_len", &self.text.as_ref().map_or(0, |t| t.len()))
            .field("html", &self.html)
            .field("rtf_len", &self.rtf.as_ref().map_or(0, |r| r.len()))
            .field("png_len", &self.png.as_ref().map_or(0, |p| p.len()))
            .finish()
    }
}

impl Drop for ClipboardContent {
    fn drop(&mut self) {
        if let Some(text) = &mut self.text {
            text.zeroize();
        }
        if let Some(html) = &mut self.html {
            html.markup.zeroize();
            if let Some(url) = &mut html.source_url {
                url.zeroize();
            }
        }
        if let Some(rtf) = &mut self.rtf {
            rtf.zeroize();
        }
        if let Some(png) = &mut self.png {
            png.zeroize();
        }
    }
}

/// Privacy markers set by the application that owns the clipboard content.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Markers {
    pub exclude_monitor: bool,
    pub viewer_ignore: bool,
    pub history_disabled: bool,
    pub cloud_disabled: bool,
}

impl Markers {
    pub fn any(&self) -> bool {
        self.exclude_monitor || self.viewer_ignore || self.history_disabled || self.cloud_disabled
    }
}

/// Bytes that are zeroed when the last clone is dropped.
pub(crate) fn wiped_bytes(bytes: Vec<u8>) -> Bytes {
    struct Wiped(Vec<u8>);
    impl AsRef<[u8]> for Wiped {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    impl Drop for Wiped {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }
    Bytes::from_owner(Wiped(bytes))
}

/// Paths of a CF_HDROP list as read locally. Manual Debug: count and `truncated` only.
#[derive(Clone, PartialEq, Default)]
pub struct FileDrop {
    pub paths: Vec<PathBuf>,
    /// The list had more than `MAX_ENTRIES` paths (`paths` holds the first ones).
    pub truncated: bool,
}

impl fmt::Debug for FileDrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileDrop")
            .field("count", &self.paths.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Normalized PNG over the inline budget (at most `MAX_TRANSFER_BYTES`), sent on demand.
/// Its bytes are wiped when the last clone is dropped. Manual Debug: the `ImageRef`.
///
/// Memory: one buffer of at most `MAX_TRANSFER_BYTES` (50 MiB), shared by every clone
/// (`Bytes`), kept in memory for as long as the offer may be served. While it is
/// produced there are transiently two: the encoder's buffer and the larger one it
/// grows into (or the raw PNG and its trimmed copy); the raw image (up to
/// `MAX_DIB_BYTES`, one at a time, see [`ImageGate`]) and its decoded pixels are
/// alive too.
#[derive(Clone, PartialEq)]
pub struct LargePng {
    pub png: Bytes,
    pub image: ImageRef,
}

impl fmt::Debug for LargePng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LargePng")
            .field("image", &self.image)
            .finish()
    }
}

/// One observed clipboard change.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClipboardSnapshot {
    pub seq: u32,
    pub content: ClipboardContent,
    pub markers: Markers,
    /// Set when the content was written by us from a remote offer.
    pub origin: Option<OfferId>,
    pub owner_exe: Option<String>,
    /// The text is too large to be shared (it was not even decoded; `content.text`
    /// is then `None`). Independent of `markers`.
    pub oversized: bool,
    /// Local image not yet normalized (set by the Windows adapter, consumed by
    /// `normalize_image`); always `None` in snapshots of our own writes.
    pub image: Option<RawImage>,
    /// An image is present but too large to be shared inline.
    pub image_oversized: bool,
    /// An image is present but was not copied: another raw image was still alive (see
    /// [`ImageGate`]). The change is read again once that image is released, so the
    /// node drops this snapshot.
    pub image_deferred: bool,
    /// Local CF_HDROP list (set by the adapter, consumed by `prepare`).
    pub file_drop: Option<FileDrop>,
    /// The scan of `file_drop` (set by `prepare`).
    pub files: Option<Result<LocalFiles, FilesRefusal>>,
    /// Normalized image over `MAX_INLINE_BYTES` (set by `prepare`); `content.png` is
    /// then `None`.
    pub large_png: Option<LargePng>,
}

/// Source cap on raw local images, shared by an adapter and the node: at most one raw
/// image is alive between them (copied, queued or being normalized; up to
/// `MAX_DIB_BYTES` each). The adapter calls [`acquire_or_defer`](Self::acquire_or_defer)
/// before copying an image block; the node calls [`release`](Self::release) once that
/// raw image is gone. A change met while the gate is held is reported with
/// `image_deferred` and no image, and `reread` runs at the next release so the adapter
/// reads the clipboard again (its newest content then carries the image).
pub struct ImageGate {
    busy: AtomicBool,
    deferred: AtomicBool,
    reread: Box<dyn Fn() + Send + Sync>,
}

impl ImageGate {
    pub fn new(reread: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            busy: AtomicBool::new(false),
            deferred: AtomicBool::new(false),
            reread: Box::new(reread),
        }
    }

    /// True: the caller may copy an image block and holds the gate until
    /// [`release`](Self::release) (it releases at once if it ends up with no image).
    /// False: another raw image is alive; the change is deferred and re-read later.
    pub fn acquire_or_defer(&self) -> bool {
        loop {
            if self
                .busy
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return true;
            }
            self.deferred.store(true, Ordering::SeqCst);
            if self.busy.load(Ordering::SeqCst) {
                // The holder sees `deferred` when it releases.
                return false;
            }
            // Released meanwhile. Our flag still set: that release missed it, take it
            // back and try again. Gone: that release consumed it and re-reads.
            if !self.deferred.swap(false, Ordering::SeqCst) {
                return false;
            }
        }
    }

    /// The raw image is gone: frees the gate and, if a change was deferred meanwhile,
    /// asks the adapter to read the clipboard again.
    pub fn release(&self) {
        self.busy.store(false, Ordering::SeqCst);
        if self.deferred.swap(false, Ordering::SeqCst) {
            (self.reread)();
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook: makes the next normalizations on this thread panic.
    static PANIC_IN_NORMALIZE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl ClipboardSnapshot {
    /// A raw local image that may be shared (no origin tag, no privacy marker): it
    /// must be normalized to PNG. Other raw images are only dropped.
    pub fn needs_image_normalization(&self) -> bool {
        self.image.is_some() && self.origin.is_none() && !self.markers.any()
    }

    /// Local work `prepare` must do on the blocking pool: a raw image to normalize or a
    /// file list to scan, with no origin tag and no privacy marker. Otherwise `prepare`
    /// only drops them.
    pub fn needs_preparation(&self) -> bool {
        (self.image.is_some() || self.file_drop.is_some())
            && self.origin.is_none()
            && !self.markers.any()
    }

    /// `normalize_image`, then the file scan under [`ScanLimits::V1`]: `file_drop` ->
    /// `files` (`truncated` -> `Err(TooLarge)`). Tagged or marked snapshots are
    /// neither normalized nor scanned (the raw image and the file list are just
    /// dropped). Returns the image error, if any, for logging. Blocking: call it on
    /// the blocking pool.
    ///
    /// The node does not call it for shareable content: it runs the two halves itself,
    /// [`normalize_image_with`](Self::normalize_image_with) then
    /// [`scan_files_with`](Self::scan_files_with), so that the image gate is released
    /// before the scan and both stop on its cancel flag.
    pub fn prepare(&mut self) -> Result<(), image::ImageError> {
        let no_cancel = AtomicBool::new(false);
        let result = self.normalize_image_with(&no_cancel);
        self.scan_files_with(&no_cancel, ScanLimits::V1);
        result
    }

    /// [`prepare`](Self::prepare) that stops soon after `cancel` is set (tests only:
    /// the node runs the two halves itself).
    #[cfg(test)]
    pub fn prepare_with(&mut self, cancel: &AtomicBool) -> Result<(), image::ImageError> {
        let result = self.normalize_image_with(cancel);
        self.scan_files_with(cancel, ScanLimits::V1);
        result
    }

    /// The file part of [`prepare`](Self::prepare): `file_drop` -> `files`,
    /// scanned under `limits` (a truncated list is `Err(TooLarge)` whatever
    /// they say). Stops soon after `cancel` is set, leaving `files` at `None`.
    pub fn scan_files_with(&mut self, cancel: &AtomicBool, limits: ScanLimits) {
        let shareable = self.origin.is_none() && !self.markers.any();
        let Some(drop) = self.file_drop.take() else {
            return;
        };
        if !shareable {
            return;
        }
        self.files = if drop.truncated {
            Some(Err(FilesRefusal::TooLarge))
        } else {
            std::panic::catch_unwind(|| scan_cancellable(&drop.paths, limits, cancel))
                .unwrap_or_else(|_| {
                    tracing::error!("local file scan panicked; files not shared");
                    Some(Err(FilesRefusal::Unsupported))
                })
        };
    }

    /// Normalizes `image` (bounded by `MAX_TRANSFER_BYTES`): up to `MAX_INLINE_BYTES`
    /// into `content.png`, larger into `large_png` with its BLAKE3 hash and dimensions,
    /// beyond `MAX_TRANSFER_BYTES` sets `image_oversized`. Content tagged with an origin
    /// or carrying privacy markers is never normalized (the raw image is just dropped).
    /// Other errors drop the image and are returned for logging. A panic while
    /// normalizing drops only the image (`Invalid`): the other parts are still shared.
    pub fn normalize_image(&mut self) -> Result<(), image::ImageError> {
        self.normalize_image_with(&AtomicBool::new(false))
    }

    /// [`normalize_image`](Self::normalize_image) that stops with `Cancelled` (image
    /// dropped) soon after `cancel` is set.
    pub fn normalize_image_with(&mut self, cancel: &AtomicBool) -> Result<(), image::ImageError> {
        let needed = self.needs_image_normalization();
        let Some(raw) = self.image.take() else {
            return Ok(());
        };
        if !needed {
            return Ok(());
        }
        // `raw` moves into the closure: a panic drops (and wipes) it while unwinding.
        let normalized = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            #[cfg(test)]
            if PANIC_IN_NORMALIZE.with(std::cell::Cell::get) {
                panic!("normalization panic (test hook)");
            }
            image::normalize_cancellable(raw, MAX_TRANSFER_BYTES as usize, cancel)
        }))
        .unwrap_or_else(|_| {
            tracing::error!("local image normalization panicked; image dropped");
            Err(image::ImageError::Invalid)
        });
        match normalized {
            Ok(png) if png.len() <= MAX_INLINE_BYTES => {
                // A PNG already there (not expected from the adapter) is wiped first.
                if let Some(mut old) = self.content.png.replace(png) {
                    old.zeroize();
                }
                Ok(())
            }
            Ok(mut png) => {
                let Some((width, height)) = image::png_dimensions(&png) else {
                    png.zeroize();
                    return Err(image::ImageError::Invalid);
                };
                let image = ImageRef {
                    size: png.len() as u64,
                    width,
                    height,
                    hash: *blake3::hash(&png).as_bytes(),
                };
                self.large_png = Some(LargePng {
                    png: wiped_bytes(png),
                    image,
                });
                Ok(())
            }
            Err(image::ImageError::TooLarge) => {
                self.image_oversized = true;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

/// Which delayed format a paste asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderKind {
    Files,
    Image,
}

/// Content of a delayed format. Manual Debug: count / length only.
#[derive(Clone, PartialEq)]
pub enum Rendered {
    /// Top-level paths for CF_HDROP.
    Files(Vec<PathBuf>),
    /// PNG (also converted to CF_DIBV5 by the adapter).
    Png(Bytes),
}

impl fmt::Debug for Rendered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rendered::Files(p) => f.debug_struct("Files").field("count", &p.len()).finish(),
            Rendered::Png(b) => f.debug_struct("Png").field("len", &b.len()).finish(),
        }
    }
}

/// Supplies the content of delayed formats. Called on the clipboard thread; blocks at
/// most `RENDER_TIMEOUT` (the implementation enforces it).
pub trait Render: Send + Sync + 'static {
    fn render(&self, offer: OfferId, kind: RenderKind) -> Result<Rendered, FetchFailure>;
}

/// One file of a virtual-file offer, read on a paste (blocking: never read it on
/// a runtime thread). Dropping it abandons the file. Its `Drop` must not panic:
/// it runs inside COM's `Release` of the stream, where no panic may unwind
/// (there is no `catch_unwind` around a drop).
pub trait FileStream: Send {
    /// Next bytes; `Ok(0)` only once the whole file was received and checked.
    /// An error is final.
    ///
    /// `buf` must not be empty: since `Ok(0)` says that the file is complete, an
    /// empty read before that may fail the stream. A caller whose own callers may
    /// ask for nothing answers them itself.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure>;
}

/// Opens the files of a virtual-file offer (supplied by the node). Blocking, bounded.
///
/// A file may be opened any number of times, for as long as the virtual files are
/// held, which may be after the clipboard content changed: the implementation
/// says what may still be read. Its `Drop` must not panic: the last reference may
/// go inside COM's `Release` of the data object or of a stream.
pub trait OpenFile: Send + Sync + 'static {
    /// `index` counts files only, in manifest order (`FileManifest::files`).
    fn open(&self, offer: OfferId, index: usize) -> Result<Box<dyn FileStream>, FetchFailure>;
}

/// The on-demand parts of a received offer.
pub enum OnDemand {
    /// `immediat`: files already downloaded; top-level paths for CF_HDROP.
    Files(Vec<PathBuf>),
    /// `differe`: declare CF_HDROP (`files`) and/or PNG + CF_DIBV5 (`image`) with no data.
    Deferred {
        files: bool,
        image: bool,
        render: Arc<dyn Render>,
    },
    /// Virtual files: the clipboard holds the list in `manifest` (no path, no
    /// CF_HDROP), and the pasting application gets each file's bytes from `open`
    /// when it reads it.
    Virtual {
        manifest: FileManifest,
        open: Arc<dyn OpenFile>,
    },
}

impl fmt::Debug for OnDemand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OnDemand::Files(p) => f.debug_struct("Files").field("count", &p.len()).finish(),
            OnDemand::Deferred { files, image, .. } => f
                .debug_struct("Deferred")
                .field("files", files)
                .field("image", image)
                .finish_non_exhaustive(),
            // The manifest prints no name (counts and sizes only).
            OnDemand::Virtual { manifest, .. } => f
                .debug_struct("Virtual")
                .field("manifest", manifest)
                .finish_non_exhaustive(),
        }
    }
}

pub trait Clipboard: Send + Sync + 'static {
    /// Call once. Yields one snapshot per clipboard change.
    fn watch(&self) -> UnboundedReceiver<ClipboardSnapshot>;
    /// Writes received content, tagged with its origin. Returns the sequence number of
    /// that write, read before any other application may change the clipboard again:
    /// every later change has a greater number (the engine drops a local snapshot
    /// numbered at most this as read before the write). The echo snapshot of the write
    /// may carry a greater number; it is recognized by its origin.
    fn write_remote(&self, offer: OfferId, content: &ClipboardContent) -> io::Result<u32>;
    /// Removes the text-like parts (text, HTML, RTF) of received content if the clipboard
    /// still holds this offer. An image of the same offer is kept, re-tagged with the
    /// same origin and privacy markers; with nothing left, the clipboard is emptied.
    /// Returns false (and touches nothing) when the offer is not there or has no
    /// text-like part.
    fn expire_text_if_origin(&self, offer: OfferId) -> io::Result<bool>;
    /// Same for content we wrote from any offer (origin tag present, whatever its
    /// value); a malformed tag cannot be re-applied, so such content is emptied.
    fn expire_text_if_any_origin(&self) -> io::Result<bool>;
    /// Like `write_remote` (same tags and markers, one session), plus the on-demand parts;
    /// `content` may be empty. Also sets `Preferred DropEffect = DROPEFFECT_COPY` with
    /// CF_HDROP. Expiring such an offer (`expire_text_*`) removes its text-like parts
    /// only: the on-demand formats stay (rendered or still delayed) with the origin and
    /// markers; an offer with no text-like part is left untouched (`false`).
    ///
    /// With `OnDemand::Virtual`, `content` must be empty (a file offer carries nothing
    /// but files), so an expiry never touches it; otherwise `InvalidData`, and the
    /// clipboard is untouched. Writing opens no file.
    fn write_remote_on_demand(
        &self,
        offer: OfferId,
        content: &ClipboardContent,
        on_demand: OnDemand,
    ) -> io::Result<u32>;
    /// If the clipboard holds one of our offers with a delayed format still unrendered,
    /// or virtual files (never counted as rendered, even once read: their bytes only
    /// come through this process), empties it (never renders, opens no file). Returns
    /// whether it did.
    fn clear_unrendered(&self) -> io::Result<bool>;
    /// Like `clear_unrendered`, only if the clipboard still holds `offer` (a withdrawn
    /// received offer): another offer, or a local copy, is never touched.
    fn clear_unrendered_if_origin(&self, offer: OfferId) -> io::Result<bool>;
    /// The origin tag of the current content: the offer we wrote there, possibly in
    /// a previous run (its received files may still be pasted). `None` for anything
    /// else (a local copy, an empty clipboard, a malformed tag).
    fn current_origin(&self) -> io::Result<Option<OfferId>>;
    /// The source cap on raw images this adapter honours, if any: the node releases
    /// it once each raw image it received is gone.
    fn image_gate(&self) -> Option<Arc<ImageGate>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(
        text: Option<&str>,
        html: Option<Html>,
        rtf: Option<&[u8]>,
        png: Option<&[u8]>,
    ) -> ClipboardContent {
        ClipboardContent {
            text: text.map(Into::into),
            html,
            rtf: rtf.map(<[u8]>::to_vec),
            png: png.map(<[u8]>::to_vec),
        }
    }

    fn some_html() -> Html {
        Html {
            markup: "<i>m4rk</i>".into(),
            fragment: 3..7,
            source_url: Some("https://intra".into()),
        }
    }

    #[test]
    fn content_debug_prints_lengths_only() {
        let c = ClipboardContent {
            text: Some("s3cret".into()),
            html: Some(some_html()),
            rtf: Some(b"{\\rtf1 r1ch}".to_vec()),
            png: Some(vec![7; 5]),
        };
        let d = format!("{c:?}");
        for s in ["s3cret", "m4rk", "intra", "r1ch"] {
            assert!(!d.contains(s));
        }
        assert_eq!(c.inline_len(), 6 + 11 + 13 + 12 + 5);
        let raw = format!("{:?}", RawImage::Dib(vec![9; 3]));
        assert!(raw.contains("Dib") && raw.contains('3'));
    }

    #[test]
    fn text_like_and_image_only() {
        assert!(!ClipboardContent::default().has_text_like());
        assert!(!content(None, None, None, Some(b"png")).has_text_like());
        assert!(content(Some("t"), None, None, None).has_text_like());
        assert!(content(None, Some(some_html()), None, None).has_text_like());
        assert!(content(None, None, Some(b"{\\rtf1}"), None).has_text_like());

        let full = content(
            Some("t"),
            Some(some_html()),
            Some(b"{\\rtf1}"),
            Some(b"png"),
        );
        assert_eq!(full.image_only(), content(None, None, None, Some(b"png")));
        assert_eq!(
            content(Some("t"), None, None, None).image_only(),
            ClipboardContent::default()
        );

        assert!(ClipboardContent::default().is_empty());
        assert!(!ClipboardContent::from_text("t").is_empty());
        assert!(!content(None, None, None, Some(b"png")).is_empty());
        assert!(!content(None, None, Some(b"{\\rtf1}"), None).is_empty());
        assert!(!content(None, Some(some_html()), None, None).is_empty());
    }

    #[test]
    #[allow(clippy::reversed_empty_ranges)] // the reversed fragment is the case under test
    fn html_validity() {
        let h = |m: &str, f: std::ops::Range<usize>, u: Option<&str>| Html {
            markup: m.into(),
            fragment: f,
            source_url: u.map(Into::into),
        };
        assert!(h("<b>é</b>", 3..5, None).is_valid());
        assert!(!h("<b>é</b>", 3..4, None).is_valid()); // inside 'é'
        assert!(!h("<b>x</b>", 5..3, None).is_valid());
        assert!(!h("<b>x</b>", 0..99, None).is_valid());
        assert!(!h("", 0..0, None).is_valid());
        assert!(!h("<b>x</b>", 0..8, Some("a\r\nb")).is_valid());
        let long = "u".repeat(MAX_SOURCE_URL_BYTES + 1);
        assert!(!h("<b>x</b>", 0..8, Some(&long)).is_valid());
        let max = "u".repeat(MAX_SOURCE_URL_BYTES);
        assert!(h("<b>x</b>", 0..8, Some(&max)).is_valid());
        assert!(!h("<b>x\0</b>", 0..9, None).is_valid()); // NUL in markup
        assert!(!h("<b>x</b>", 0..8, Some("a<b")).is_valid());
        assert!(!h("<b>x</b>", 0..8, Some("a\u{fffd}b")).is_valid());
    }

    #[test]
    fn rtf_prefix() {
        assert!(is_rtf(b"{\\rtf1\\ansi x}"));
        assert!(!is_rtf(b"rtf"));
        assert!(!is_rtf(b""));
        assert!(!is_rtf(b"{\\rtf1 a\0b}"));
        assert!(!is_rtf(b"{\\rtf1 a}\0"));
    }

    #[test]
    fn needs_image_normalization_only_for_unmarked_local_images() {
        let with_image = || ClipboardSnapshot {
            image: Some(RawImage::Dib(vec![1, 2, 3])),
            ..Default::default()
        };
        assert!(with_image().needs_image_normalization());
        assert!(!ClipboardSnapshot::default().needs_image_normalization());
        let mut tagged = with_image();
        tagged.origin = Some(OfferId([1; 16]));
        assert!(!tagged.needs_image_normalization());
        let mut marked = with_image();
        marked.markers.cloud_disabled = true;
        assert!(!marked.needs_image_normalization());
    }

    #[test]
    fn panic_during_normalization_drops_only_the_image() {
        let mut snap = ClipboardSnapshot {
            content: ClipboardContent::from_text("t"),
            image: Some(RawImage::Dib(vec![1, 2, 3])),
            ..Default::default()
        };
        PANIC_IN_NORMALIZE.with(|p| p.set(true));
        let result = snap.normalize_image();
        PANIC_IN_NORMALIZE.with(|p| p.set(false));
        assert_eq!(result, Err(image::ImageError::Invalid));
        assert!(snap.image.is_none() && snap.content.png.is_none());
        assert_eq!(snap.content.text.as_deref(), Some("t"));
    }

    fn counting_gate() -> (ImageGate, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let rereads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let r = rereads.clone();
        let gate = ImageGate::new(move || {
            r.fetch_add(1, Ordering::SeqCst);
        });
        (gate, rereads)
    }

    #[test]
    fn image_gate_lets_one_image_through_and_rereads_a_deferred_change() {
        let (gate, rereads) = counting_gate();
        assert!(gate.acquire_or_defer());
        // A second image while the first is alive is deferred, not copied.
        assert!(!gate.acquire_or_defer());
        assert!(!gate.acquire_or_defer());
        assert_eq!(rereads.load(Ordering::SeqCst), 0);
        gate.release();
        // One re-read for the deferred changes, and the gate is free again.
        assert_eq!(rereads.load(Ordering::SeqCst), 1);
        assert!(gate.acquire_or_defer());
        gate.release();
        assert_eq!(rereads.load(Ordering::SeqCst), 1, "nothing was deferred");
        assert!(gate.acquire_or_defer());
    }

    #[test]
    fn image_gate_never_loses_a_deferral_under_contention() {
        // Adapter and node race: every deferred change is followed by a re-read
        // or by a successful acquire.
        let (gate, rereads) = counting_gate();
        let gate = std::sync::Arc::new(gate);
        let acquired = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let deferred_total = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let adapter = {
            let (gate, acquired, deferred_total) =
                (gate.clone(), acquired.clone(), deferred_total.clone());
            std::thread::spawn(move || {
                for _ in 0..20_000 {
                    if gate.acquire_or_defer() {
                        acquired.fetch_add(1, Ordering::SeqCst);
                    } else {
                        deferred_total.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        };
        let node = {
            let gate = gate.clone();
            std::thread::spawn(move || {
                for _ in 0..20_000 {
                    gate.release();
                }
            })
        };
        adapter.join().unwrap();
        node.join().unwrap();
        gate.release();
        // A pending deferral is always consumed by the last release.
        assert!(!gate.deferred.load(Ordering::SeqCst));
        if deferred_total.load(Ordering::SeqCst) > 0 {
            assert!(rereads.load(Ordering::SeqCst) > 0);
        }
        assert!(acquired.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn cancelled_normalization_drops_the_image() {
        let mut snap = ClipboardSnapshot {
            content: ClipboardContent::from_text("t"),
            image: Some(RawImage::Dib(vec![1, 2, 3])),
            ..Default::default()
        };
        let cancel = AtomicBool::new(true);
        assert_eq!(
            snap.normalize_image_with(&cancel),
            Err(image::ImageError::Cancelled)
        );
        assert!(snap.image.is_none() && snap.content.png.is_none() && !snap.image_oversized);
    }

    fn dropped(paths: Vec<PathBuf>, truncated: bool) -> ClipboardSnapshot {
        ClipboardSnapshot {
            file_drop: Some(FileDrop { paths, truncated }),
            ..Default::default()
        }
    }

    fn dib_noise(side: u32) -> RawImage {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut pixels = Vec::with_capacity((side * side * 4) as usize);
        for _ in 0..side * side {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let b = x.to_le_bytes();
            pixels.extend_from_slice(&[b[0], b[1], b[2], 255]);
        }
        RawImage::Dib(image::rgba_to_dibv5(&image::Rgba {
            width: side,
            height: side,
            pixels,
        }))
    }

    #[test]
    fn prepare_scans_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        std::fs::write(&file, b"hello").unwrap();

        let mut snap = dropped(vec![file.clone()], false);
        assert!(snap.needs_preparation());
        assert_eq!(snap.prepare(), Ok(()));
        assert!(snap.file_drop.is_none());
        let files = snap.files.clone().unwrap().unwrap();
        assert_eq!(files.sources.len(), 1);
        assert_eq!(files.manifest.total_bytes(), 5);

        let mut truncated = dropped(vec![file.clone()], true);
        assert_eq!(truncated.prepare(), Ok(()));
        assert_eq!(truncated.files, Some(Err(FilesRefusal::TooLarge)));

        let mut tagged = dropped(vec![file.clone()], false);
        tagged.origin = Some(OfferId([1; 16]));
        assert!(!tagged.needs_preparation());
        assert_eq!(tagged.prepare(), Ok(()));
        assert!(tagged.file_drop.is_none() && tagged.files.is_none());

        let mut marked = dropped(vec![file.clone()], false);
        marked.markers.history_disabled = true;
        assert!(marked.markers.any() && !marked.needs_preparation());
        assert_eq!(marked.prepare(), Ok(()));
        assert!(marked.file_drop.is_none() && marked.files.is_none());

        // Cancelled before the scan: nothing scanned.
        let mut cancelled = dropped(vec![file], false);
        assert_eq!(cancelled.prepare_with(&AtomicBool::new(true)), Ok(()));
        assert!(cancelled.file_drop.is_none() && cancelled.files.is_none());

        // Over the inline budget: an on-demand PNG with its hash and dimensions.
        let mut big = ClipboardSnapshot {
            image: Some(dib_noise(1500)),
            ..Default::default()
        };
        assert!(big.needs_preparation());
        assert_eq!(big.prepare(), Ok(()));
        assert!(big.content.png.is_none() && !big.image_oversized && big.image.is_none());
        let large = big.large_png.clone().unwrap();
        assert!(large.png.len() > MAX_INLINE_BYTES);
        assert_eq!(large.image.size, large.png.len() as u64);
        assert_eq!(large.image.hash, *blake3::hash(&large.png).as_bytes());
        assert_eq!((large.image.width, large.image.height), (1500, 1500));
        assert_eq!(
            image::png_dimensions(&large.png),
            Some((1500, 1500)),
            "a real PNG"
        );

        let mut small = ClipboardSnapshot {
            image: Some(dib_noise(1)),
            ..Default::default()
        };
        assert_eq!(small.prepare(), Ok(()));
        assert!(small.content.png.is_some() && small.large_png.is_none());
    }

    #[test]
    fn the_file_scan_follows_its_limits() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        std::fs::write(&file, b"hello").unwrap();
        let scanned = |large_allowed| {
            let mut snap = dropped(vec![file.clone()], false);
            let limits = ScanLimits {
                hash_up_to: 4,
                large_allowed,
            };
            snap.scan_files_with(&AtomicBool::new(false), limits);
            snap.files.unwrap()
        };
        assert_eq!(scanned(false), Err(FilesRefusal::TooLarge));
        assert!(scanned(true).unwrap().manifest.is_large());
    }

    #[test]
    fn new_snapshot_fields_never_print_paths() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("s3cret-name.txt");
        std::fs::write(&file, b"x").unwrap();
        let mut snap = dropped(vec![file.clone()], false);
        let before = format!("{snap:?}");
        snap.prepare().unwrap();
        snap.file_drop = Some(FileDrop {
            paths: vec![file],
            truncated: false,
        });
        snap.large_png = Some(LargePng {
            png: Bytes::from_static(b"\x89PNG"),
            image: ImageRef {
                size: 4,
                width: 1,
                height: 1,
                hash: [0xab; 32],
            },
        });
        let after = format!("{snap:?}");
        assert!(snap.files.as_ref().is_some_and(Result::is_ok));
        let tmp = dir.path().to_string_lossy().into_owned();
        for d in [&before, &after] {
            assert!(!d.contains("s3cret") && !d.contains(&tmp), "{d}");
            assert!(!d.contains("abab") && !d.contains("171"), "{d}");
        }
        // The virtual files: the manifest holds the name, the opener the path.
        struct Opener(PathBuf);
        impl OpenFile for Opener {
            fn open(&self, _: OfferId, _: usize) -> Result<Box<dyn FileStream>, FetchFailure> {
                std::fs::File::open(&self.0).map_err(|_| FetchFailure::Io)?;
                Err(FetchFailure::SourceGone)
            }
        }
        let Some(Ok(local)) = &snap.files else {
            panic!("not scanned")
        };
        let manifest = local.manifest.clone();
        assert!(format!("{:?}", manifest.files().next().unwrap().0).contains("s3cret"));
        let r = format!(
            "{:?} {:?} {:?}",
            Rendered::Files(vec![dir.path().join("s3cret")]),
            OnDemand::Files(vec![dir.path().join("s3cret")]),
            OnDemand::Virtual {
                manifest,
                open: Arc::new(Opener(dir.path().join("s3cret"))),
            }
        );
        assert!(!r.contains("s3cret") && !r.contains(&tmp), "{r}");
        assert!(r.contains("Virtual"), "{r}");
    }

    #[test]
    fn markers_any_reports_every_flag() {
        assert!(!Markers::default().any());
        assert!(Markers {
            exclude_monitor: true,
            ..Default::default()
        }
        .any());
        assert!(Markers {
            viewer_ignore: true,
            ..Default::default()
        }
        .any());
        assert!(Markers {
            history_disabled: true,
            ..Default::default()
        }
        .any());
        assert!(Markers {
            cloud_disabled: true,
            ..Default::default()
        }
        .any());
    }
}
