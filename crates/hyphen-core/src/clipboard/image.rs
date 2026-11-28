//! Bounded image codecs: PNG (the pivot) and the Windows DIB / DIBV5 clipboard blocks.
//!
//! Every input is untrusted: dimensions are checked before any pixel buffer is
//! allocated, all DIB arithmetic is checked, and PNG encoding aborts as soon as the
//! output passes its limit.

use std::fmt;
use std::io::{self, Cursor, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use png::{BitDepth, ColorType, Decoder, Encoder, Limits, Transformations};
use zeroize::{Zeroize, Zeroizing};

use super::RawImage;
use crate::config::MAX_INLINE_BYTES;

pub const MAX_IMAGE_DIMENSION: u32 = 16_384;
pub const MAX_IMAGE_PIXELS: u64 = 1 << 25; // 33 554 432
/// Largest local DIB block copied from the clipboard.
pub const MAX_DIB_BYTES: usize = 4 * (1 << 25) + 64 * 1024;

/// Decoder allocation budget: the RGBA output of a maximal image plus headroom for the
/// decoder's own buffers (`dimensions_allowed` is the real bound).
const PNG_DECODER_LIMIT: usize = 4 * MAX_IMAGE_PIXELS as usize + 4 * 1024 * 1024;
/// IDAT chunk size used by the streaming encoder.
const PNG_STREAM_CHUNK: usize = 4 * 1024;
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

const DIBV5_HEADER: usize = 124;
const MASK_R: u32 = 0x00FF_0000;
const MASK_G: u32 = 0x0000_FF00;
const MASK_B: u32 = 0x0000_00FF;
const MASK_A: u32 = 0xFF00_0000;
const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;
const BI_ALPHABITFIELDS: u32 = 6;
const LCS_SRGB: u32 = 0x7352_4742;
const LCS_GM_IMAGES: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    TooLarge,
    Unsupported,
    Invalid,
    /// Stopped because a newer clipboard change made the image obsolete.
    Cancelled,
}

/// 8-bit RGBA, straight alpha, rows top to bottom. Pixels are wiped on drop.
#[derive(Clone, PartialEq)]
pub struct Rgba {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

impl Rgba {
    /// Zeroes and empties the pixel buffer.
    pub fn wipe(&mut self) {
        self.pixels.zeroize();
    }
}

impl fmt::Debug for Rgba {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rgba")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

impl Drop for Rgba {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Both sides at least 1 and at most `MAX_IMAGE_DIMENSION`, at most `MAX_IMAGE_PIXELS`.
pub fn dimensions_allowed(width: u32, height: u32) -> bool {
    (1..=MAX_IMAGE_DIMENSION).contains(&width)
        && (1..=MAX_IMAGE_DIMENSION).contains(&height)
        && u64::from(width) * u64::from(height) <= MAX_IMAGE_PIXELS
}

/// `4 * width * height`, or `None` on overflow.
fn rgba_len(width: u32, height: u32) -> Option<usize> {
    4usize
        .checked_mul(usize::try_from(width).ok()?)?
        .checked_mul(usize::try_from(height).ok()?)
}

/// Dimensions allowed and pixel buffer of the exact size.
fn check_rgba(img: &Rgba) -> Result<(), ImageError> {
    if img.width == 0
        || img.height == 0
        || rgba_len(img.width, img.height) != Some(img.pixels.len())
    {
        return Err(ImageError::Invalid);
    }
    if !dimensions_allowed(img.width, img.height) {
        return Err(ImageError::TooLarge);
    }
    Ok(())
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

/// Signature + IHDR only (no decompression).
pub fn png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    if !png.starts_with(PNG_SIGNATURE) || be32(png, 8)? != 13 || png.get(12..16)? != b"IHDR" {
        return None;
    }
    Some((be32(png, 16)?, be32(png, 20)?))
}

/// The PNG up to and including IEND (walks chunk lengths, checked arithmetic); `None`
/// if the signature, a chunk length or IEND is missing.
pub fn trim_png(png: &[u8]) -> Option<&[u8]> {
    if !png.starts_with(PNG_SIGNATURE) {
        return None;
    }
    let mut at = PNG_SIGNATURE.len();
    loop {
        let len = be32(png, at)?;
        if len > 0x7FFF_FFFF {
            return None;
        }
        let kind = png.get(at.checked_add(4)?..at.checked_add(8)?)?;
        let end = at
            .checked_add(12)?
            .checked_add(usize::try_from(len).ok()?)?;
        if end > png.len() {
            return None;
        }
        if kind == b"IEND" {
            return Some(&png[..end]);
        }
        at = end;
    }
}

pub fn decode_png(png: &[u8]) -> Result<Rgba, ImageError> {
    let mut decoder = Decoder::new_with_limits(
        Cursor::new(png),
        Limits {
            bytes: PNG_DECODER_LIMIT,
        },
    );
    decoder.set_transformations(
        Transformations::EXPAND | Transformations::STRIP_16 | Transformations::ALPHA,
    );
    let (width, height) = decoder
        .read_header_info()
        .map_err(|_| ImageError::Invalid)?
        .size();
    if !dimensions_allowed(width, height) {
        return Err(ImageError::TooLarge);
    }
    let mut reader = decoder.read_info().map_err(|_| ImageError::Invalid)?;
    let (color, depth) = reader.output_color_type();
    let bytes_per_pixel = match (color, depth) {
        (ColorType::Rgba, BitDepth::Eight) => 4,
        (ColorType::GrayscaleAlpha, BitDepth::Eight) => 2,
        _ => return Err(ImageError::Invalid),
    };
    let size = reader.output_buffer_size().ok_or(ImageError::Invalid)?;
    let pixel_count = rgba_len(width, height).ok_or(ImageError::Invalid)? / 4;
    let needed = pixel_count * bytes_per_pixel;
    if size < needed {
        return Err(ImageError::Invalid);
    }
    let mut buf = Zeroizing::new(vec![0u8; size]);
    let frame = reader
        .next_frame(&mut buf)
        .map_err(|_| ImageError::Invalid)?;
    if (frame.width, frame.height) != (width, height) {
        return Err(ImageError::Invalid);
    }
    let pixels = if bytes_per_pixel == 4 {
        let mut p = std::mem::take(&mut *buf);
        p.truncate(needed);
        p
    } else {
        let mut p = Vec::with_capacity(pixel_count * 4);
        for ga in buf[..needed].as_chunks::<2>().0 {
            p.extend_from_slice(&[ga[0], ga[0], ga[0], ga[1]]);
        }
        p
    };
    Ok(Rgba {
        width,
        height,
        pixels,
    })
}

/// In-memory sink that refuses any write past `max` bytes (and every write after that),
/// and every write once `cancel` is set.
struct BoundedWriter<'c> {
    buf: Vec<u8>,
    max: usize,
    /// Bytes offered to the writer up to and including the first refused write.
    seen: usize,
    overflowed: bool,
    cancel: Option<&'c AtomicBool>,
}

impl<'c> BoundedWriter<'c> {
    fn new(max: usize, cancel: Option<&'c AtomicBool>) -> Self {
        Self {
            // Sized up front so growth does not leave unwiped copies behind (a larger
            // output can still reallocate once past the inline cap).
            buf: Vec::with_capacity(max.min(MAX_INLINE_BYTES)),
            max,
            seen: 0,
            overflowed: false,
            cancel,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Growths of a `BoundedWriter` buffer on this thread (tests only).
    static GROWTHS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl BoundedWriter<'_> {
    /// Moves the bytes to a buffer of at least `needed` bytes (doubling, capped at
    /// `max`) and wipes the old one before it is freed: no unwiped copy is left
    /// behind, unlike a `Vec` reallocation.
    fn grow(&mut self, needed: usize) {
        #[cfg(test)]
        GROWTHS.with(|g| g.set(g.get() + 1));
        let capacity = self
            .buf
            .capacity()
            .saturating_mul(2)
            .max(needed)
            .min(self.max);
        let mut bigger = Vec::with_capacity(capacity);
        bigger.extend_from_slice(&self.buf);
        let mut old = std::mem::replace(&mut self.buf, bigger);
        old.zeroize();
    }
}

fn is_set(flag: Option<&AtomicBool>) -> bool {
    flag.is_some_and(|f| f.load(Ordering::Relaxed))
}

impl Write for BoundedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.overflowed {
            return Err(io::Error::other("png output limit"));
        }
        if is_set(self.cancel) {
            return Err(io::Error::other("png encoding cancelled"));
        }
        self.seen = self.seen.saturating_add(data.len());
        if self
            .buf
            .len()
            .checked_add(data.len())
            .is_none_or(|n| n > self.max)
        {
            self.overflowed = true;
            return Err(io::Error::other("png output limit"));
        }
        let needed = self.buf.len() + data.len(); // <= max, checked above
        if needed > self.buf.capacity() {
            self.grow(needed);
        }
        self.buf.extend_from_slice(data); // within capacity: never reallocates
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for BoundedWriter<'_> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Encodes into `out`; `Cancelled` once its cancel flag is set (checked on every row
/// and every output write: a very compressible image writes little).
fn encode_png_into(img: &Rgba, out: &mut BoundedWriter) -> Result<(), ImageError> {
    check_rgba(img)?;
    let cancel = out.cancel;
    if is_set(cancel) {
        return Err(ImageError::Cancelled);
    }
    let opaque = img.pixels.as_chunks::<4>().0.iter().all(|p| p[3] == 255);
    let result = (|| -> Result<(), png::EncodingError> {
        let mut encoder = Encoder::new(&mut *out, img.width, img.height);
        encoder.set_color(if opaque {
            ColorType::Rgb
        } else {
            ColorType::Rgba
        });
        encoder.set_depth(BitDepth::Eight);
        let mut writer = encoder.write_header()?;
        {
            let mut stream = writer.stream_writer_with_size(PNG_STREAM_CHUNK)?;
            let row_len = img.width as usize * 4;
            let mut rgb = Zeroizing::new(Vec::with_capacity(img.width as usize * 3));
            for row in img.pixels.chunks_exact(row_len) {
                if is_set(cancel) {
                    return Err(png::EncodingError::from(io::Error::other("cancelled")));
                }
                if opaque {
                    rgb.clear();
                    for p in row.as_chunks::<4>().0 {
                        rgb.extend_from_slice(&p[..3]);
                    }
                    stream.write_all(&rgb)?;
                } else {
                    stream.write_all(row)?;
                }
            }
            stream.finish()?;
        }
        writer.finish()
    })();
    match result {
        Ok(()) => Ok(()),
        Err(_) if out.overflowed => Err(ImageError::TooLarge),
        Err(_) if is_set(cancel) => Err(ImageError::Cancelled),
        Err(_) => Err(ImageError::Invalid),
    }
}

/// `TooLarge` as soon as the output exceeds `max_len` (the encoder writes into a
/// bounded writer that fails past the limit). Opaque images are encoded as RGB.
pub fn encode_png(img: &Rgba, max_len: usize) -> Result<Vec<u8>, ImageError> {
    encode_png_cancellable(img, max_len, None)
}

fn encode_png_cancellable(
    img: &Rgba,
    max_len: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, ImageError> {
    let mut out = BoundedWriter::new(max_len, cancel);
    encode_png_into(img, &mut out)?;
    Ok(std::mem::take(&mut out.buf))
}

/// CF_DIB or CF_DIBV5 block to RGBA (see the module rules: 24/32 bpp, RGB masks only).
pub fn dib_to_rgba(dib: &[u8]) -> Result<Rgba, ImageError> {
    dib_to_rgba_cancellable(dib, None)
}

/// [`dib_to_rgba`], `Cancelled` once `cancel` is set (checked on every row).
fn dib_to_rgba_cancellable(dib: &[u8], cancel: Option<&AtomicBool>) -> Result<Rgba, ImageError> {
    use ImageError::{Invalid, TooLarge, Unsupported};

    let header = le32(dib, 0).ok_or(Invalid)?;
    if ![40, 52, 56, 108, 124].contains(&header) {
        return Err(Unsupported);
    }
    let header = header as usize;
    if dib.len() < header {
        return Err(Invalid);
    }
    let width = le32(dib, 4).ok_or(Invalid)? as i32;
    let height = le32(dib, 8).ok_or(Invalid)? as i32;
    if width <= 0 || height == 0 || height == i32::MIN {
        return Err(Invalid);
    }
    let (width, top_down, height) = (width as u32, height < 0, height.unsigned_abs());
    if !dimensions_allowed(width, height) {
        return Err(TooLarge);
    }
    let planes = le16(dib, 12).ok_or(Invalid)?;
    let bits = le16(dib, 14).ok_or(Invalid)?;
    if planes != 1 || (bits != 24 && bits != 32) {
        return Err(Unsupported);
    }
    let compression = le32(dib, 16).ok_or(Invalid)?;
    let bitfields = match compression {
        BI_RGB => false,
        BI_BITFIELDS | BI_ALPHABITFIELDS if bits == 32 => true,
        _ => return Err(Unsupported),
    };
    let mut trailing_masks = 0usize;
    let mut alpha_mask = 0u32;
    if bitfields {
        let (masks_at, alpha_at) = if header >= 52 {
            (40, (header >= 56).then_some(52))
        } else {
            trailing_masks = if compression == BI_ALPHABITFIELDS {
                16
            } else {
                12
            };
            (40, (compression == BI_ALPHABITFIELDS).then_some(52))
        };
        let r = le32(dib, masks_at).ok_or(Invalid)?;
        let g = le32(dib, masks_at + 4).ok_or(Invalid)?;
        let b = le32(dib, masks_at + 8).ok_or(Invalid)?;
        if let Some(at) = alpha_at {
            alpha_mask = le32(dib, at).ok_or(Invalid)?;
        }
        if (r, g, b) != (MASK_R, MASK_G, MASK_B) || (alpha_mask != 0 && alpha_mask != MASK_A) {
            return Err(Unsupported);
        }
    }
    let colors = le32(dib, 32).ok_or(Invalid)?;
    if colors > 256 {
        return Err(Invalid);
    }
    let offset = header + trailing_masks + colors as usize * 4;
    let stride = (u64::from(width) * u64::from(bits))
        .checked_add(31)
        .map(|n| n / 32 * 4)
        .ok_or(Invalid)?;
    let end = stride
        .checked_mul(u64::from(height))
        .and_then(|n| n.checked_add(offset as u64))
        .ok_or(Invalid)?;
    if end > dib.len() as u64 {
        return Err(Invalid);
    }
    let stride = stride as usize;
    let bytes_per_pixel = usize::from(bits / 8);

    let row_len = width as usize * 4;
    let mut pixels = vec![0u8; rgba_len(width, height).ok_or(Invalid)?];
    let mut cancelled = false;
    for (y, out) in pixels.chunks_exact_mut(row_len).enumerate() {
        if is_set(cancel) {
            cancelled = true;
            break;
        }
        let stored = if top_down { y } else { height as usize - 1 - y };
        let start = offset + stored * stride;
        let src = &dib[start..start + width as usize * bytes_per_pixel];
        for (o, s) in out
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(src.chunks_exact(bytes_per_pixel))
        {
            o[0] = s[2];
            o[1] = s[1];
            o[2] = s[0];
            o[3] = if bytes_per_pixel == 4 { s[3] } else { 255 };
        }
    }
    if cancelled {
        pixels.zeroize();
        return Err(ImageError::Cancelled);
    }
    // An all-zero alpha channel means opaque whatever the compression (screenshots).
    let opaque = bits == 24
        || (bitfields && alpha_mask == 0)
        || pixels.as_chunks::<4>().0.iter().all(|p| p[3] == 0);
    if opaque {
        pixels
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .for_each(|p| p[3] = 255);
    }
    Ok(Rgba {
        width,
        height,
        pixels,
    })
}

/// Bottom-up 32 bpp `BI_BITFIELDS` DIBV5 (sRGB). An invalid `img` (dimensions not
/// allowed, or `pixels.len() != 4 * width * height`) yields an empty `Vec`, never a
/// malformed DIB; callers treat an empty block as "nothing to write".
pub fn rgba_to_dibv5(img: &Rgba) -> Vec<u8> {
    if check_rgba(img).is_err() {
        return Vec::new();
    }
    let row_len = img.width as usize * 4;
    let image_len = img.pixels.len();
    let mut d = Vec::with_capacity(DIBV5_HEADER + image_len);
    let put = |d: &mut Vec<u8>, v: u32| d.extend_from_slice(&v.to_le_bytes());
    put(&mut d, DIBV5_HEADER as u32);
    put(&mut d, img.width);
    put(&mut d, img.height); // positive: bottom-up
    d.extend_from_slice(&1u16.to_le_bytes());
    d.extend_from_slice(&32u16.to_le_bytes());
    put(&mut d, BI_BITFIELDS);
    put(&mut d, u32::try_from(image_len).unwrap_or(u32::MAX));
    for _ in 0..4 {
        put(&mut d, 0); // pels per meter x/y, clr used/important
    }
    for mask in [MASK_R, MASK_G, MASK_B, MASK_A] {
        put(&mut d, mask);
    }
    put(&mut d, LCS_SRGB);
    d.resize(d.len() + 36 + 12, 0); // endpoints, gammas
    put(&mut d, LCS_GM_IMAGES);
    for _ in 0..3 {
        put(&mut d, 0); // profile data, profile size, reserved
    }
    debug_assert_eq!(d.len(), DIBV5_HEADER);
    for row in img.pixels.chunks_exact(row_len).rev() {
        for p in row.as_chunks::<4>().0 {
            d.extend_from_slice(&[p[2], p[1], p[0], p[3]]);
        }
    }
    d
}

/// PNG passes through trimmed (dimensions checked, not decoded); DIB is converted.
/// Result <= `max_len`, else TooLarge.
pub fn normalize(raw: RawImage, max_len: usize) -> Result<Vec<u8>, ImageError> {
    normalize_with(raw, max_len, None)
}

/// [`normalize`] that stops with `Cancelled` soon after `cancel` is set (a newer
/// clipboard change made this image obsolete).
pub fn normalize_cancellable(
    raw: RawImage,
    max_len: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, ImageError> {
    normalize_with(raw, max_len, Some(cancel))
}

fn normalize_with(
    raw: RawImage,
    max_len: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, ImageError> {
    if is_set(cancel) {
        return Err(ImageError::Cancelled);
    }
    // `raw` wipes its bytes when it goes out of scope.
    match &raw {
        RawImage::Png(bytes) => {
            let png = trim_png(bytes).ok_or(ImageError::Invalid)?;
            let (w, h) = png_dimensions(png).ok_or(ImageError::Invalid)?;
            if w == 0 || h == 0 {
                return Err(ImageError::Invalid);
            }
            if !dimensions_allowed(w, h) || png.len() > max_len {
                return Err(ImageError::TooLarge);
            }
            Ok(png.to_vec())
        }
        RawImage::Dib(bytes) => {
            if bytes.len() > MAX_DIB_BYTES {
                return Err(ImageError::TooLarge);
            }
            let img = dib_to_rgba_cancellable(bytes, cancel)?;
            encode_png_cancellable(&img, max_len, cancel)
        }
    }
}

pub fn png_to_dibv5(png: &[u8]) -> Result<Vec<u8>, ImageError> {
    let img = decode_png(png)?;
    Ok(rgba_to_dibv5(&img))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::{ClipboardContent, ClipboardSnapshot, Markers, OfferId, RawImage};
    use crate::config::MAX_INLINE_BYTES;
    use crate::transfer::MAX_TRANSFER_BYTES;

    // ---- helpers ----

    struct Rng(u64);

    fn xorshift(seed: u64) -> Rng {
        Rng(seed.max(1))
    }

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn random_rgba(rng: &mut Rng, max_side: u32) -> Rgba {
        let width = 1 + rng.below(u64::from(max_side)) as u32;
        let height = 1 + rng.below(u64::from(max_side)) as u32;
        let opaque = rng.below(3) == 0;
        let mut pixels: Vec<u8> = (0..width * height * 4).map(|_| rng.next() as u8).collect();
        if opaque {
            pixels
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .for_each(|p| p[3] = 255);
        }
        // An all-zero alpha channel reads back from a DIB as opaque: keep one non-zero.
        if pixels.as_chunks::<4>().0.iter().all(|p| p[3] == 0) {
            pixels[3] = 1;
        }
        Rgba {
            width,
            height,
            pixels,
        }
    }

    fn noise(side: u32, seed: u64) -> Rgba {
        let mut rng = xorshift(seed);
        Rgba {
            width: side,
            height: side,
            pixels: (0..side * side * 4).map(|_| rng.next() as u8).collect(),
        }
    }

    /// A `size`-byte BITMAPINFOHEADER-like header (fields past 40 bytes left zero).
    fn bmi(size: u32, w: i32, h: i32, bits: u16, compression: u32) -> Vec<u8> {
        let mut d = vec![0u8; size.max(16) as usize];
        d[0..4].copy_from_slice(&size.to_le_bytes());
        d[4..8].copy_from_slice(&w.to_le_bytes());
        d[8..12].copy_from_slice(&h.to_le_bytes());
        d[12..14].copy_from_slice(&1u16.to_le_bytes());
        d[14..16].copy_from_slice(&bits.to_le_bytes());
        if d.len() >= 20 {
            d[16..20].copy_from_slice(&compression.to_le_bytes());
        }
        d
    }

    /// 24 bpp BI_RGB DIB; `stored_rows` are BGR bytes in stored order, padded here.
    fn dib24(w: i32, h: i32, stored_rows: &[&[u8]]) -> Vec<u8> {
        let mut d = bmi(40, w, h, 24, 0);
        let stride = (w as usize * 24).div_ceil(32) * 4;
        for row in stored_rows {
            let mut r = row.to_vec();
            r.resize(stride, 0);
            d.extend_from_slice(&r);
        }
        d
    }

    /// 32 bpp DIB with a 40-byte header, `masks` right after it, then `bgra` as stored.
    fn dib32(w: i32, h: i32, compression: u32, masks: &[u32], bgra: &[u8]) -> Vec<u8> {
        let mut d = bmi(40, w, h, 32, compression);
        for m in masks {
            d.extend_from_slice(&m.to_le_bytes());
        }
        d.extend_from_slice(bgra);
        d
    }

    /// A valid 32 bpp BI_RGB header claiming `w` x `h`, with no pixels after it.
    fn dib32_header_only(w: u32, h: u32) -> Vec<u8> {
        bmi(40, w as i32, h as i32, 32, 0)
    }

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut c = (data.len() as u32).to_be_bytes().to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        let crc = crc32(&c[4..]);
        c.extend_from_slice(&crc.to_be_bytes());
        c
    }

    /// Signature + IHDR (8-bit RGBA) + IEND, no image data.
    fn png_with_ihdr(w: u32, h: u32) -> Vec<u8> {
        let mut ihdr = w.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        p.extend(chunk(b"IHDR", &ihdr));
        p.extend(chunk(b"IEND", &[]));
        p
    }

    fn valid_png() -> (Rgba, Vec<u8>) {
        let img = random_rgba(&mut xorshift(7), 8);
        let img = Rgba {
            width: 8,
            height: 8,
            pixels: img.pixels.iter().cycle().take(256).copied().collect(),
        };
        let png = encode_png(&img, usize::MAX).unwrap();
        (img, png)
    }

    /// A valid PNG padded with a tEXt chunk (before IEND) to exactly `total` bytes.
    fn padded_png(total: usize) -> Vec<u8> {
        let (_, png) = valid_png();
        let (body, iend) = png.split_at(png.len() - 12);
        let mut text = b"pad\0".to_vec();
        text.resize(total - png.len() - 12, b'x');
        let mut p = body.to_vec();
        p.extend(chunk(b"tEXt", &text));
        p.extend_from_slice(iend);
        assert_eq!(p.len(), total);
        p
    }

    fn check_ok(img: &Rgba) {
        assert!(dimensions_allowed(img.width, img.height));
        assert_eq!(
            img.pixels.len(),
            4 * img.width as usize * img.height as usize
        );
    }

    // ---- tests ----

    #[test]
    fn rgba_survives_png_and_dibv5_roundtrips() {
        let mut rng = xorshift(0x5eed);
        for _ in 0..300 {
            let img = random_rgba(&mut rng, 64);
            let png = encode_png(&img, usize::MAX).unwrap();
            assert_eq!(decode_png(&png).unwrap(), img);
            assert_eq!(dib_to_rgba(&rgba_to_dibv5(&img)).unwrap(), img);
            assert_eq!(dib_to_rgba(&png_to_dibv5(&png).unwrap()).unwrap(), img);
        }
    }

    #[test]
    fn dibv5_header_is_exact() {
        let d = rgba_to_dibv5(&Rgba {
            width: 2,
            height: 1,
            pixels: vec![1, 2, 3, 4, 5, 6, 7, 8],
        });
        assert_eq!(d.len(), 124 + 8);
        assert_eq!(&d[0..4], &124u32.to_le_bytes());
        assert_eq!(&d[4..8], &2i32.to_le_bytes());
        assert_eq!(&d[8..12], &1i32.to_le_bytes());
        assert_eq!(&d[12..14], &1u16.to_le_bytes());
        assert_eq!(&d[14..16], &32u16.to_le_bytes());
        assert_eq!(&d[16..20], &3u32.to_le_bytes());
        assert_eq!(&d[20..24], &8u32.to_le_bytes());
        assert_eq!(&d[40..44], &0x00FF_0000u32.to_le_bytes());
        assert_eq!(&d[44..48], &0x0000_FF00u32.to_le_bytes());
        assert_eq!(&d[48..52], &0x0000_00FFu32.to_le_bytes());
        assert_eq!(&d[52..56], &0xFF00_0000u32.to_le_bytes());
        assert_eq!(&d[56..60], &0x7352_4742u32.to_le_bytes());
        assert_eq!(&d[108..112], &4u32.to_le_bytes());
        assert!(d[24..40].iter().all(|&b| b == 0));
        assert!(d[60..108].iter().all(|&b| b == 0));
        assert!(d[112..124].iter().all(|&b| b == 0));
        assert_eq!(&d[124..], &[3, 2, 1, 4, 7, 6, 5, 8]);
    }

    #[test]
    fn bottom_up_and_top_down_dibs_give_the_same_image() {
        let top: &[u8] = &[1, 2, 3];
        let bottom: &[u8] = &[4, 5, 6];
        let up = dib_to_rgba(&dib24(1, 2, &[bottom, top])).unwrap();
        let down = dib_to_rgba(&dib24(1, -2, &[top, bottom])).unwrap();
        assert_eq!(up, down);
        assert_eq!(up.pixels, vec![3, 2, 1, 255, 6, 5, 4, 255]);
    }

    #[test]
    fn padded_24bpp_rows_are_read() {
        let r0: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9];
        let r1: &[u8] = &[10, 11, 12, 13, 14, 15, 16, 17, 18];
        let d = dib24(3, -2, &[r0, r1]);
        assert_eq!(d.len(), 40 + 2 * 12);
        let img = dib_to_rgba(&d).unwrap();
        assert_eq!((img.width, img.height), (3, 2));
        assert_eq!(
            img.pixels,
            vec![
                3, 2, 1, 255, 6, 5, 4, 255, 9, 8, 7, 255, 12, 11, 10, 255, 15, 14, 13, 255, 18, 17,
                16, 255
            ]
        );
    }

    #[test]
    fn zero_alpha_32bpp_is_opaque_and_real_alpha_is_kept() {
        let zero = dib_to_rgba(&dib32(2, 1, 0, &[], &[1, 2, 3, 0, 4, 5, 6, 0])).unwrap();
        assert_eq!(zero.pixels, vec![3, 2, 1, 255, 6, 5, 4, 255]);

        let real = dib_to_rgba(&dib32(2, 1, 0, &[], &[1, 2, 3, 0x80, 4, 5, 6, 0])).unwrap();
        assert_eq!(real.pixels, vec![3, 2, 1, 0x80, 6, 5, 4, 0]);

        let rgb_masks = [0x00FF_0000, 0x0000_FF00, 0x0000_00FF];
        let fields =
            dib_to_rgba(&dib32(2, 1, 3, &rgb_masks, &[1, 2, 3, 0x80, 4, 5, 6, 0])).unwrap();
        assert_eq!(fields.pixels, vec![3, 2, 1, 255, 6, 5, 4, 255]);

        let with_alpha = [0x00FF_0000, 0x0000_FF00, 0x0000_00FF, 0xFF00_0000];
        let alpha =
            dib_to_rgba(&dib32(2, 1, 6, &with_alpha, &[1, 2, 3, 0x80, 4, 5, 6, 0])).unwrap();
        assert_eq!(alpha.pixels, vec![3, 2, 1, 0x80, 6, 5, 4, 0]);

        // All-zero alpha is opaque for every compression, including a real alpha mask.
        let zero_px = [1, 2, 3, 0, 4, 5, 6, 0];
        let opaque = vec![3, 2, 1, 255, 6, 5, 4, 255];
        let alpha_fields = dib_to_rgba(&dib32(2, 1, 6, &with_alpha, &zero_px)).unwrap();
        assert_eq!(alpha_fields.pixels, opaque);
        let mut v5 = bmi(124, 2, 1, 32, 3);
        for (i, m) in with_alpha.iter().enumerate() {
            v5[40 + 4 * i..44 + 4 * i].copy_from_slice(&m.to_le_bytes());
        }
        v5.extend_from_slice(&zero_px);
        assert_eq!(dib_to_rgba(&v5).unwrap().pixels, opaque);
    }

    #[test]
    fn invalid_rgba_gives_no_dib() {
        let short = Rgba {
            width: 2,
            height: 2,
            pixels: vec![0; 15],
        };
        assert!(rgba_to_dibv5(&short).is_empty());
        let zero = Rgba {
            width: 0,
            height: 1,
            pixels: vec![],
        };
        assert!(rgba_to_dibv5(&zero).is_empty());
        let wide = Rgba {
            width: MAX_IMAGE_DIMENSION + 1,
            height: 1,
            pixels: vec![0; 4 * (MAX_IMAGE_DIMENSION as usize + 1)],
        };
        assert!(rgba_to_dibv5(&wide).is_empty());
        let huge = Rgba {
            width: u32::MAX,
            height: 1,
            pixels: vec![],
        };
        assert!(rgba_to_dibv5(&huge).is_empty());
        assert_eq!(encode_png(&short, usize::MAX), Err(ImageError::Invalid));
    }

    #[test]
    fn unsupported_dibs_are_reported() {
        let px = [0u8; 64];
        let with = |mut h: Vec<u8>| {
            h.extend_from_slice(&px);
            h
        };
        assert_eq!(
            dib_to_rgba(&with(bmi(40, 2, 2, 16, 0))),
            Err(ImageError::Unsupported)
        );
        assert_eq!(
            dib_to_rgba(&with(bmi(40, 2, 2, 8, 0))),
            Err(ImageError::Unsupported)
        );
        assert_eq!(
            dib_to_rgba(&with(bmi(40, 2, 2, 8, 1))),
            Err(ImageError::Unsupported)
        );
        assert_eq!(
            dib_to_rgba(&with(bmi(40, 2, 2, 32, 1))),
            Err(ImageError::Unsupported)
        );
        assert_eq!(
            dib_to_rgba(&dib32(2, 2, 3, &[0xF800, 0x07E0, 0x001F], &px)),
            Err(ImageError::Unsupported)
        );
        assert_eq!(
            dib_to_rgba(&with(bmi(12, 2, 2, 24, 0))),
            Err(ImageError::Unsupported)
        );
        // BI_BITFIELDS is only accepted at 32 bpp.
        assert_eq!(
            dib_to_rgba(&with(bmi(40, 2, 2, 24, 3))),
            Err(ImageError::Unsupported)
        );
    }

    #[test]
    fn oversized_dimensions_are_refused_before_decoding() {
        for (w, h) in [(16_385, 1), (1, 16_385), (8_192, 8_192)] {
            assert_eq!(png_dimensions(&png_with_ihdr(w, h)), Some((w, h)));
            assert_eq!(decode_png(&png_with_ihdr(w, h)), Err(ImageError::TooLarge));
            assert_eq!(
                dib_to_rgba(&dib32_header_only(w, h)),
                Err(ImageError::TooLarge)
            );
        }
        assert!(dimensions_allowed(16_384, 2_048) && !dimensions_allowed(0, 5));
        assert!(!dimensions_allowed(5, 0) && !dimensions_allowed(16_384, 2_049));
        // Allowed dimensions but no pixels behind the header.
        assert_eq!(
            dib_to_rgba(&dib32_header_only(16, 16)),
            Err(ImageError::Invalid)
        );
    }

    #[test]
    fn mutated_inputs_never_panic() {
        let (_, png) = valid_png();
        let dib = rgba_to_dibv5(&Rgba {
            width: 8,
            height: 8,
            pixels: (0..256u32).map(|i| i as u8).collect(),
        });
        let mut rng = xorshift(0xF022);
        for i in 0..2000 {
            let src = if i % 2 == 0 { &png } else { &dib };
            let mut m = src.clone();
            match rng.below(3) {
                0 => m.truncate(rng.below(m.len() as u64) as usize),
                1 => {
                    for _ in 0..1 + rng.below(4) {
                        let at = rng.below(m.len() as u64) as usize;
                        m[at] ^= 1 << rng.below(8);
                    }
                }
                _ => {
                    for _ in 0..1 + rng.below(3) {
                        let at = rng.below(m.len() as u64 - 3) as usize;
                        m[at..at + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                    }
                }
            }
            let _ = png_dimensions(&m);
            if let Some(t) = trim_png(&m) {
                assert!(t.len() <= m.len());
            }
            if let Ok(img) = decode_png(&m) {
                check_ok(&img);
            }
            if let Ok(img) = dib_to_rgba(&m) {
                check_ok(&img);
            }
        }
    }

    #[test]
    fn trim_png_drops_trailing_bytes_and_rejects_broken_chunks() {
        let (_, png) = valid_png();
        let mut padded = png.clone();
        padded.extend_from_slice(&[0; 13]);
        assert_eq!(trim_png(&padded), Some(&png[..]));
        assert_eq!(trim_png(&png), Some(&png[..]));
        assert_eq!(trim_png(&png[..png.len() - 12]), None); // missing IEND
        let mut long = png.clone();
        long[8..12].copy_from_slice(&0x7000_0000u32.to_be_bytes()); // IHDR length past the end
        assert_eq!(trim_png(&long), None);
        let mut huge = png.clone();
        huge[8..12].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        assert_eq!(trim_png(&huge), None);
        assert_eq!(trim_png(b"not a png at all"), None);
    }

    #[test]
    fn encoding_stops_once_output_exceeds_limit() {
        let img = noise(1024, 99);
        let limit = 64 * 1024;
        let mut out = BoundedWriter::new(limit, None);
        assert_eq!(encode_png_into(&img, &mut out), Err(ImageError::TooLarge));
        // The encoder stopped at the first refused write: at most one IDAT chunk
        // (stream buffer plus chunk framing) was offered past the limit.
        assert!(out.overflowed);
        assert!(
            out.seen <= limit + PNG_STREAM_CHUNK + 12,
            "seen {}",
            out.seen
        );
        assert_eq!(encode_png(&img, limit), Err(ImageError::TooLarge));

        let full = encode_png(&img, usize::MAX).unwrap();
        assert!(full.len() > limit);
    }

    fn flat(side: u32) -> Rgba {
        Rgba {
            width: side,
            height: side,
            pixels: [10u8, 20, 30, 255].repeat((side * side) as usize),
        }
    }

    #[test]
    fn a_cancelled_normalization_stops_with_cancelled() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let set = AtomicBool::new(true);
        let dib = rgba_to_dibv5(&flat(64));
        assert_eq!(
            normalize_cancellable(RawImage::Dib(dib.clone()), MAX_INLINE_BYTES, &set),
            Err(ImageError::Cancelled)
        );
        // The encoder's bounded writer refuses every write once cancelled.
        let mut out = BoundedWriter::new(usize::MAX, Some(&set));
        assert_eq!(
            encode_png_into(&flat(64), &mut out),
            Err(ImageError::Cancelled)
        );
        assert!(out.buf.is_empty());
        // Not cancelled: same result as `normalize`.
        let clear = AtomicBool::new(false);
        assert_eq!(
            normalize_cancellable(RawImage::Dib(dib.clone()), MAX_INLINE_BYTES, &clear),
            normalize(RawImage::Dib(dib), MAX_INLINE_BYTES)
        );

        // Cancelled while it runs (a large, very compressible image: little output,
        // so the per-row check is what stops it). The lag includes wiping the raw and
        // decoded buffers, slow unoptimized: the image stays moderate.
        // Timings are relative to a full run on the same machine (shared CI runners
        // are several times slower than a desktop): cancelled at a quarter of a full
        // run, it must stop well before the run would have ended.
        let big_dib = rgba_to_dibv5(&flat(2048));
        let started = std::time::Instant::now();
        let _ = normalize(RawImage::Dib(big_dib.clone()), MAX_INLINE_BYTES);
        let full = started.elapsed();
        let big = RawImage::Dib(big_dib);
        let flag = std::sync::Arc::new(AtomicBool::new(false));
        let setter = {
            let flag = flag.clone();
            std::thread::spawn(move || {
                std::thread::sleep(full / 4);
                flag.store(true, Ordering::SeqCst);
                std::time::Instant::now()
            })
        };
        let result = normalize_cancellable(big, MAX_INLINE_BYTES, &flag);
        let stopped = std::time::Instant::now();
        let set_at = setter.join().unwrap();
        assert_eq!(result, Err(ImageError::Cancelled), "full run {full:?}");
        let lag = stopped.saturating_duration_since(set_at);
        assert!(lag < full / 2, "lag {lag:?}, full run {full:?}");
    }

    #[test]
    fn opaque_images_are_encoded_as_rgb() {
        let opaque = Rgba {
            width: 2,
            height: 1,
            pixels: vec![1, 2, 3, 255, 4, 5, 6, 255],
        };
        let p = encode_png(&opaque, usize::MAX).unwrap();
        assert_eq!(&p[12..16], b"IHDR");
        assert_eq!(p[25], 2);
        assert_eq!(decode_png(&p).unwrap(), opaque);

        let translucent = Rgba {
            width: 1,
            height: 1,
            pixels: vec![1, 2, 3, 254],
        };
        assert_eq!(encode_png(&translucent, usize::MAX).unwrap()[25], 6);
    }

    #[test]
    fn normalize_passes_png_through_and_converts_dib() {
        let (_, png) = valid_png();
        let mut padded = png.clone();
        padded.extend_from_slice(&[0; 100]);
        assert_eq!(
            normalize(RawImage::Png(padded), MAX_INLINE_BYTES),
            Ok(png.clone())
        );

        let img = random_rgba(&mut xorshift(11), 40);
        let p = normalize(RawImage::Dib(rgba_to_dibv5(&img)), MAX_INLINE_BYTES).unwrap();
        assert_eq!(decode_png(&p).unwrap(), img);

        let big = padded_png(MAX_INLINE_BYTES + 1);
        assert_eq!(
            normalize(RawImage::Png(big), MAX_INLINE_BYTES),
            Err(ImageError::TooLarge)
        );
        let max = padded_png(MAX_INLINE_BYTES);
        assert_eq!(
            normalize(RawImage::Png(max.clone()), MAX_INLINE_BYTES),
            Ok(max)
        );

        assert_eq!(
            normalize(RawImage::Png(b"garbage".to_vec()), MAX_INLINE_BYTES),
            Err(ImageError::Invalid)
        );
        assert_eq!(
            normalize(RawImage::Png(png_with_ihdr(8_192, 8_192)), MAX_INLINE_BYTES),
            Err(ImageError::TooLarge)
        );
    }

    #[test]
    fn bounded_writer_grows_through_the_wiping_path() {
        let growths = || GROWTHS.with(std::cell::Cell::get);
        let max = 3 * MAX_INLINE_BYTES;
        let mut out = BoundedWriter::new(max, None);
        assert_eq!(out.buf.capacity(), MAX_INLINE_BYTES);
        let before = growths();
        let chunk = vec![0x5a; 64 * 1024];
        let mut written = 0;
        while written + chunk.len() <= MAX_INLINE_BYTES {
            written += out.write(&chunk).unwrap();
        }
        assert_eq!(growths(), before, "no growth within the initial capacity");
        written += out.write(&chunk).unwrap();
        assert_eq!(growths(), before + 1);
        assert!(out.buf.capacity() >= 2 * MAX_INLINE_BYTES && out.buf.capacity() <= max);
        while written + chunk.len() <= max {
            written += out.write(&chunk).unwrap();
        }
        assert_eq!(out.buf.len(), written);
        assert!(out.buf.iter().all(|&b| b == 0x5a));
        assert!(out.buf.capacity() <= max, "capped at max");
        assert!(out.write(&chunk).is_err());

        // A large image is encoded through it.
        let before = growths();
        let big = normalize(
            RawImage::Dib(rgba_to_dibv5(&noise(1024, 9))),
            MAX_TRANSFER_BYTES as usize,
        )
        .unwrap();
        assert!(big.len() > MAX_INLINE_BYTES);
        assert!(growths() > before);
    }

    #[test]
    fn normalize_honours_max_len() {
        let three_mib = padded_png(3 * 1024 * 1024);
        assert_eq!(
            normalize(RawImage::Png(three_mib.clone()), MAX_INLINE_BYTES),
            Err(ImageError::TooLarge)
        );
        assert_eq!(
            normalize(
                RawImage::Png(three_mib.clone()),
                MAX_TRANSFER_BYTES as usize
            ),
            Ok(three_mib)
        );
        // A DIB whose PNG is over the bound: the bounded encoder stops.
        let dib = rgba_to_dibv5(&noise(1024, 3));
        assert_eq!(
            normalize(RawImage::Dib(dib.clone()), MAX_INLINE_BYTES),
            Err(ImageError::TooLarge)
        );
        assert!(normalize(RawImage::Dib(dib), MAX_TRANSFER_BYTES as usize).is_ok());
    }

    #[test]
    fn normalize_image_skips_tagged_or_marked_snapshots() {
        let img = random_rgba(&mut xorshift(5), 16);
        let dib = rgba_to_dibv5(&img);
        let snap = |origin, markers| ClipboardSnapshot {
            origin,
            markers,
            image: Some(RawImage::Dib(dib.clone())),
            ..Default::default()
        };

        let mut tagged = snap(Some(OfferId([1; 16])), Markers::default());
        assert_eq!(tagged.normalize_image(), Ok(()));
        assert!(tagged.image.is_none() && tagged.content.png.is_none());

        let marked = Markers {
            exclude_monitor: true,
            ..Default::default()
        };
        let mut excluded = snap(None, marked);
        assert_eq!(excluded.normalize_image(), Ok(()));
        assert!(excluded.image.is_none() && excluded.content.png.is_none());

        let mut plain = snap(None, Markers::default());
        assert_eq!(plain.normalize_image(), Ok(()));
        assert!(plain.image.is_none());
        assert_eq!(
            decode_png(plain.content.png.as_ref().unwrap()).unwrap(),
            img
        );
        assert!(!plain.image_oversized);

        let mut big = ClipboardSnapshot {
            image: Some(RawImage::Dib(rgba_to_dibv5(&noise(1024, 1)))),
            ..Default::default()
        };
        assert_eq!(big.normalize_image(), Ok(()));
        // Over the inline budget but within MAX_TRANSFER_BYTES: sent on demand.
        assert!(!big.image_oversized && big.image.is_none() && big.content.png.is_none());
        assert!(big.large_png.is_some());

        // Beyond MAX_TRANSFER_BYTES: oversized.
        let mut huge = ClipboardSnapshot {
            image: Some(RawImage::Png(padded_png(MAX_TRANSFER_BYTES as usize + 1))),
            ..Default::default()
        };
        assert_eq!(huge.normalize_image(), Ok(()));
        assert!(huge.image_oversized && huge.content.png.is_none() && huge.large_png.is_none());

        let mut broken = ClipboardSnapshot {
            image: Some(RawImage::Dib(vec![1, 2, 3])),
            content: ClipboardContent::from_text("t"),
            ..Default::default()
        };
        assert_eq!(broken.normalize_image(), Err(ImageError::Invalid));
        assert!(broken.image.is_none() && broken.content.png.is_none());
        assert!(!broken.image_oversized);

        let mut none = ClipboardSnapshot::default();
        assert_eq!(none.normalize_image(), Ok(()));
    }

    #[test]
    fn raw_image_and_rgba_wipe_their_bytes() {
        let mut raw = RawImage::Png(vec![7; 32]);
        raw.wipe();
        assert!(matches!(&raw, RawImage::Png(b) if b.is_empty()));
        let mut raw = RawImage::Dib(vec![7; 32]);
        raw.wipe();
        assert!(matches!(&raw, RawImage::Dib(b) if b.is_empty()));

        let mut img = noise(4, 2);
        img.wipe();
        assert!(img.pixels.is_empty());
        let d = format!("{:?}", noise(3, 2));
        assert!(d.contains("width") && d.contains('3') && !d.contains("pixels"));
    }
}
