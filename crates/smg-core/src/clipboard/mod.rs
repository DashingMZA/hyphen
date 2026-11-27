//! Clipboard model types and the platform-independent `Clipboard` trait.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroize;

#[cfg(any(test, feature = "test-util"))]
pub mod fake;
pub mod html;
pub mod image;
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

    /// Moves `image` into `content.png` via `normalize`. Content tagged with an origin or
    /// carrying privacy markers is never normalized (the raw image is just dropped).
    /// `TooLarge` sets `image_oversized`; other errors drop the image and are returned
    /// for logging. A panic while normalizing drops only the image (`Invalid`): the
    /// other parts are still shared.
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
            image::normalize_cancellable(raw, cancel)
        }))
        .unwrap_or_else(|_| {
            tracing::error!("local image normalization panicked; image dropped");
            Err(image::ImageError::Invalid)
        });
        match normalized {
            Ok(png) => {
                // A PNG already there (not expected from the adapter) is wiped first.
                if let Some(mut old) = self.content.png.replace(png) {
                    old.zeroize();
                }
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

pub trait Clipboard: Send + Sync + 'static {
    /// Call once. Yields one snapshot per clipboard change.
    fn watch(&self) -> UnboundedReceiver<ClipboardSnapshot>;
    /// Writes received content, tagged with its origin. Returns the sequence number obtained.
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
