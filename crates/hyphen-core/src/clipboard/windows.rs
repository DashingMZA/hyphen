//! Real Windows clipboard adapter.
//!
//! One dedicated OS thread owns a message-only window (`HWND_MESSAGE`) registered with
//! `AddClipboardFormatListener`. Every clipboard read and write happens on that thread:
//! it will be the clipboard owner for delayed rendering later on. `write_remote` and
//! `expire_text_if_origin` send a request over a channel, wake the thread with a posted
//! `WM_APP` message and block until it answers.
//!
//! Clipboard text is never logged; temporary UTF-16 buffers are wiped after use.
//!
//! The thread is initialized for OLE (`OleInitialize`, a single-threaded apartment;
//! a failure fails `start`, `OleUninitialize` runs when it stops). Everything above
//! uses the Win32 clipboard API as before. Virtual files (`OnDemand::Virtual`) are the
//! one exception: their data object (`virtual_files.rs`) is built on this thread
//! from the Rust parts of the request and put with `OleSetClipboard`, which opens and
//! empties the clipboard itself (no `OpenClipboard` here) and calls our window
//! procedure back, so no lock is held across it, as for `EmptyClipboard`. The thread
//! keeps the object it put; `clear_unrendered*` and the end of the thread remove it
//! with `OleSetClipboard(NULL)` only while `OleIsCurrentClipboard` says it is still
//! there, checked again before each retry of a busy clipboard (`clear_while_current`:
//! another application's copy made between two attempts is not emptied; OLE offers no
//! compare-and-clear, so a copy made between the last check and the call itself, a gap of
//! microseconds that matters only when Hyphen is paused or quits, can still be emptied:
//! accepted), and never call
//! `OleFlushClipboard` (that would render, that is download,
//! every file). A later write, ours or another application's, replaces it on the
//! clipboard (OLE releases its reference); an application that already holds the
//! object may keep reading it. Formats served by OLE to Win32 clients run `GetData`
//! on this thread: they are immutable data, and a file stream is never read here.
//!
//! A busy clipboard is retried (`OpenClipboard`, `OleSetClipboard`), and the pause
//! between two attempts keeps answering the messages other threads send to this one
//! (`retry_pause`): the application holding the clipboard is often waiting for this
//! thread to serve a format, and would hold it through every attempt if the thread
//! slept. So messages are handled in the middle of an operation (our
//! `WM_RENDERFORMAT` and `WM_DESTROYCLIPBOARD`; OLE's `WM_RENDERFORMAT` for the
//! formats of our virtual files that Win32 clients read): no
//! lock is held while an attempt or a pause runs, and what was learnt about the
//! clipboard before an `OpenClipboard` is checked again once it is open. Posted
//! messages are not taken, so no request or clipboard change starts inside another.

use std::time::Duration;

/// Registered clipboard format holding the 16 bytes of the offer we wrote.
pub const ORIGIN_FORMAT: &str = "Hyphen.Origin";
/// Registered format names of the rich parts (`pub` consts; the rest of the adapter
/// is private).
pub const HTML_FORMAT: &str = "HTML Format";
pub const RTF_FORMAT: &str = "Rich Text Format";
pub const PNG_FORMAT: &str = "PNG";
/// Attempts at `OpenClipboard` before giving up on one operation.
pub const OPEN_RETRIES: u32 = 5;
/// Delay between two `OpenClipboard` attempts.
pub const OPEN_RETRY_DELAY: Duration = Duration::from_millis(20);
/// Longest wait for the clipboard thread to answer `write_remote` / `expire_text_if_origin`
/// (and the other requests): longer than a delayed render, which holds that thread for up
/// to `RENDER_TIMEOUT`, so a request queued behind a paste still gets its answer.
/// A request that also serves a render inside its own pauses on a busy clipboard
/// (`retry_pause`) can take longer, and then ends as `TimedOut`.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(RENDER_TIMEOUT.as_secs() + 2);

/// Decodes `CF_UNICODETEXT` bytes: UTF-16LE cut at the first NUL, lossy. Never reads
/// past `bytes` (an odd trailing byte is ignored). The temporary buffer is wiped.
#[cfg_attr(not(windows), allow(dead_code))]
fn decode_unicode_text(bytes: &[u8]) -> String {
    use zeroize::Zeroize;
    // Exact capacity up front: no reallocation can leave an unwiped copy behind.
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len() / 2);
    units.extend(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&u| u != 0),
    );
    let text = String::from_utf16_lossy(&units);
    units.zeroize();
    text
}

/// Encodes `text` as NUL-terminated UTF-16LE bytes for `CF_UNICODETEXT`.
/// The buffer has its exact final capacity, so no reallocation copies the text.
#[cfg_attr(not(windows), allow(dead_code))]
fn encode_unicode_text(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((text.encode_utf16().count() + 1) * 2);
    bytes.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    bytes
}

/// One clipboard format written by `write_remote`.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Origin,
    History,
    Cloud,
    /// `Preferred DropEffect` (a DWORD, with CF_HDROP).
    DropEffect,
    /// CF_HDROP (a DROPFILES block).
    Hdrop,
    Png,
    Dib,
    Rtf,
    Html,
    Text,
}

impl Slot {
    /// Text, HTML or RTF: buffers holding them are wiped after use.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn is_text_like(self) -> bool {
        matches!(self, Slot::Rtf | Slot::Html | Slot::Text)
    }
}

/// Encoded blocks for `content`, in write order Png, Dib, Rtf, Html, Text. A PNG that
/// `png_to_dibv5` rejects contributes neither Png nor Dib; an `Html` that
/// `encode_cf_html` rejects is skipped.
#[cfg_attr(not(windows), allow(dead_code))]
fn payloads(content: &super::ClipboardContent) -> Vec<(Slot, Vec<u8>)> {
    use super::html::{encode_cf_html, encode_rtf_block};
    use super::image::png_to_dibv5;
    let mut out = Vec::with_capacity(5);
    if let Some(png) = &content.png {
        if let Ok(dib) = png_to_dibv5(png) {
            if !dib.is_empty() {
                out.push((Slot::Png, png.clone()));
                out.push((Slot::Dib, dib));
            }
        }
    }
    if let Some(rtf) = &content.rtf {
        out.push((Slot::Rtf, encode_rtf_block(rtf)));
    }
    if let Some(block) = content.html.as_ref().and_then(encode_cf_html) {
        out.push((Slot::Html, block));
    }
    if let Some(text) = &content.text {
        out.push((Slot::Text, encode_unicode_text(text)));
    }
    out
}

/// Payloads whose text-like buffers are wiped when dropped (also when a queued request
/// is dropped unprocessed).
#[cfg_attr(not(windows), allow(dead_code))]
struct WipedPayloads(Vec<(Slot, Vec<u8>)>);

impl WipedPayloads {
    fn wipe_text_like(&mut self) {
        use zeroize::Zeroize;
        for (slot, bytes) in &mut self.0 {
            if slot.is_text_like() {
                bytes.zeroize();
            }
        }
    }
}

impl Drop for WipedPayloads {
    fn drop(&mut self) {
        self.wipe_text_like();
    }
}

/// Sets every format of a remote write, on an open and emptied clipboard.
///
/// The origin and both privacy markers go first, then `payloads` in order (text last).
/// If any `put` fails, `empty` is called before returning the error, so the clipboard
/// is never published with content but without its origin tag or its privacy markers.
#[cfg_attr(not(windows), allow(dead_code))]
fn write_formats(
    offer: &super::OfferId,
    payloads: &[(Slot, Vec<u8>)],
    put: &mut dyn FnMut(Slot, &[u8]) -> std::io::Result<()>,
    empty: &mut dyn FnMut(),
) -> std::io::Result<()> {
    let mut body = || -> std::io::Result<()> {
        put(Slot::Origin, &offer.0)?;
        put(Slot::History, &0u32.to_ne_bytes())?;
        put(Slot::Cloud, &0u32.to_ne_bytes())?;
        for (slot, bytes) in payloads {
            put(*slot, bytes)?;
        }
        Ok(())
    };
    let result = body();
    if result.is_err() {
        empty();
    }
    result
}

/// What an expiry does to the clipboard.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, PartialEq)]
enum ExpirePlan {
    /// Not our offer, or nothing text-like to remove.
    Nothing,
    /// Empty the clipboard.
    Empty,
    /// Empty it, then put the image back with the same origin and privacy markers.
    KeepImage,
}

/// `matches`: `should_clear` said yes; `text_like`: text, HTML or RTF available;
/// `image`: `kept_png` returned a copy.
#[cfg_attr(not(windows), allow(dead_code))]
fn expire_plan(matches: bool, text_like: bool, image: bool) -> ExpirePlan {
    match (matches && text_like, image) {
        (false, _) => ExpirePlan::Nothing,
        (true, false) => ExpirePlan::Empty,
        (true, true) => ExpirePlan::KeepImage,
    }
}

/// The PNG to keep on expiry, as an owned copy (trimmed after IEND): only when the
/// origin id parsed (so it can be re-applied) and the block holds a complete PNG. The
/// copy outlives the clipboard block, which `EmptyClipboard` frees.
#[cfg_attr(not(windows), allow(dead_code))]
fn kept_png(origin_parsed: bool, png_block: Option<&[u8]>) -> Option<Vec<u8>> {
    if !origin_parsed {
        return None;
    }
    png_block
        .and_then(super::image::trim_png)
        .map(<[u8]>::to_vec)
}

/// Largest "PNG" block that is read: `MAX_TRANSFER_BYTES` (a PNG over the inline budget
/// is offered on demand) plus room for `GlobalSize` rounding. The exact check applies to
/// the PNG once trimmed.
pub const MAX_PNG_BLOCK_BYTES: usize = crate::transfer::MAX_TRANSFER_BYTES as usize + 4096;

/// Registered format telling the paste target to copy (not move) the CF_HDROP files.
pub const DROP_EFFECT_FORMAT: &str = "Preferred DropEffect";
/// `DROPEFFECT_COPY`, the `Preferred DropEffect` DWORD we set with CF_HDROP.
#[cfg_attr(not(windows), allow(dead_code))]
const DROPEFFECT_COPY: u32 = 1;
/// Largest CF_HDROP block read.
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_HDROP_BYTES: usize = 16 * 1024 * 1024;
/// Size of the `DROPFILES` header.
const DROPFILES_HEADER: usize = 20;

// Longest a paste waits for a delayed format (spec §6.4: 10 s): the one value shared
// with the node's `Render`, which enforces it itself (`CALL_TIMEOUT` derives from it).
use crate::transfer::RENDER_TIMEOUT;
/// Extra time the clipboard thread grants a `Render` past `RENDER_TIMEOUT` before it
/// gives up on it (a render that does not honour its own bound).
#[cfg_attr(not(windows), allow(dead_code))]
const RENDER_GRACE: Duration = Duration::from_millis(500);

/// UTF-16 units of a path (no terminator).
fn path_units(path: &std::path::Path) -> Vec<u16> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str().encode_wide().collect()
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().encode_utf16().collect()
    }
}

/// A path from its UTF-16 units (unpaired surrogates kept on Windows).
fn path_from_units(units: &[u16]) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(units).into()
    }
    #[cfg(not(windows))]
    {
        String::from_utf16_lossy(units).into()
    }
}

/// DROPFILES (20-byte header, pFiles offset, fWide = 1) + NUL-separated UTF-16 paths +
/// final NUL. `None` when there is no path, or a path is empty or holds a NUL (it would
/// end the list early or split it).
#[cfg_attr(not(windows), allow(dead_code))]
fn encode_dropfiles(paths: &[std::path::PathBuf]) -> Option<Vec<u8>> {
    if paths.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(DROPFILES_HEADER + 2);
    out.extend_from_slice(&(DROPFILES_HEADER as u32).to_le_bytes()); // pFiles
    out.extend_from_slice(&[0; 8]); // pt
    out.extend_from_slice(&0u32.to_le_bytes()); // fNC
    out.extend_from_slice(&1u32.to_le_bytes()); // fWide
    for path in paths {
        let units = path_units(path);
        if units.is_empty() || units.contains(&0) {
            return None;
        }
        for unit in units.into_iter().chain([0]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out.extend_from_slice(&[0, 0]);
    Some(out)
}

/// Reverse of `encode_dropfiles`; `None` for ANSI lists (fWide = 0), a bad or misaligned
/// offset, no terminator or no path. More than `MAX_ENTRIES` paths -> the first
/// `MAX_ENTRIES` and `truncated = true`. Bytes after the terminator (`GlobalSize`
/// rounding) are ignored.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_dropfiles(block: &[u8]) -> Option<super::FileDrop> {
    use crate::transfer::MAX_ENTRIES;
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(block.get(at..at + 4)?.try_into().ok()?))
    };
    let start = word(0)? as usize;
    if word(16)? == 0 || start < DROPFILES_HEADER || start > block.len() || !start.is_multiple_of(2)
    {
        return None;
    }
    let mut drop = super::FileDrop::default();
    let mut current: Vec<u16> = Vec::new();
    for unit in block[start..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
    {
        if unit != 0 {
            current.push(unit);
            continue;
        }
        if current.is_empty() {
            // The final terminator.
            return (!drop.paths.is_empty()).then_some(drop);
        }
        if drop.paths.len() < MAX_ENTRIES {
            drop.paths.push(path_from_units(&current));
        } else {
            drop.truncated = true;
        }
        current.clear();
    }
    None
}

/// Outcome of reading a local "PNG" block.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, PartialEq)]
enum PngRead<'a> {
    /// The PNG, trimmed after IEND.
    Image(&'a [u8]),
    /// Too large to be shared, even on demand.
    Oversized,
    /// Not a complete PNG (the DIB is tried instead).
    Invalid,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn read_png_block(block: &[u8]) -> PngRead<'_> {
    if block.len() > MAX_PNG_BLOCK_BYTES {
        return PngRead::Oversized;
    }
    match super::image::trim_png(block) {
        Some(png) if png.len() as u64 > crate::transfer::MAX_TRANSFER_BYTES => PngRead::Oversized,
        Some(png) => PngRead::Image(png),
        None => PngRead::Invalid,
    }
}

/// HTML, RTF and images are read only for local content without privacy markers: our
/// own writes are never re-offered and marked content is dropped by the engine anyway.
#[cfg_attr(not(windows), allow(dead_code))]
fn read_rich(origin_present: bool, markers: &super::Markers) -> bool {
    !origin_present && !markers.any()
}

/// A block of `len` bytes is small enough to be copied and parsed.
#[cfg_attr(not(windows), allow(dead_code))]
fn block_fits(len: usize, cap: usize) -> bool {
    len <= cap
}

/// True when a `CF_DIBV5` block of `len` bytes is too large to be copied.
#[cfg_attr(not(windows), allow(dead_code))]
fn dib_block_oversized(len: usize) -> bool {
    len > super::image::MAX_DIB_BYTES
}

/// The origin format holds the 16 bytes of an offer id. `GlobalSize` may report a
/// block rounded up past what was allocated, so a longer block is accepted and its
/// first 16 bytes are used; a shorter one is malformed.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_origin(bytes: &[u8]) -> Option<super::OfferId> {
    bytes
        .get(..16)
        .and_then(|b| b.try_into().ok())
        .map(super::OfferId)
}

/// Waits at most `timeout` for `thread` to finish, then joins it. Returns `false`
/// (the thread is left detached) if it is still running: a hung thread must not
/// block the caller forever.
#[cfg_attr(not(windows), allow(dead_code))]
fn join_bounded(thread: std::thread::JoinHandle<()>, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while !thread.is_finished() {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = thread.join();
    true
}

/// Longest wait for the clipboard thread to stop when the adapter is dropped.
pub const DROP_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Whether a clear request applies. `present`: `None` when the clipboard has no
/// origin format, `Some(parsed)` when it has one (`parsed` is `None` if malformed).
/// A specific `wanted` offer must match exactly; `None` (any origin) clears as soon
/// as the format is there, even malformed.
#[cfg_attr(not(windows), allow(dead_code))]
fn should_clear(wanted: Option<super::OfferId>, present: Option<Option<super::OfferId>>) -> bool {
    match (wanted, present) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(w), Some(p)) => p == Some(w),
    }
}

/// How our virtual files leave the clipboard: `set_null` (`OleSetClipboard(NULL)`)
/// while `is_current` (`OleIsCurrentClipboard`) says our object is still there,
/// checked before EVERY attempt: another application may copy between two, and
/// `OleSetClipboard(NULL)` would empty its content. A busy clipboard (`busy`) is
/// retried, at most `OPEN_RETRIES` attempts with `pause` between two (about
/// 100 ms in all, well within the node's `FINAL_CLEAR_TIMEOUT`). `Ok(true)`:
/// cleared; `Ok(false)`: our object is no longer the clipboard's, nothing more
/// was attempted.
#[cfg_attr(not(windows), allow(dead_code))]
fn clear_while_current<E>(
    mut is_current: impl FnMut() -> bool,
    mut set_null: impl FnMut() -> Result<(), E>,
    busy: impl Fn(&E) -> bool,
    mut pause: impl FnMut(),
) -> Result<bool, E> {
    let mut attempt = 0;
    loop {
        if !is_current() {
            return Ok(false);
        }
        match set_null() {
            Ok(()) => return Ok(true),
            Err(e) if busy(&e) && attempt + 1 < OPEN_RETRIES => {
                attempt += 1;
                pause();
            }
            Err(e) => return Err(e),
        }
    }
}

/// The sequence number to report for an OLE write (`OleSetClipboard` closes the
/// clipboard before returning, so another application may copy before it is read):
/// the one read `after` the write if our object was still the clipboard's once it
/// was read (`still_ours` is asked after the read), else the one read `before` the
/// write, which covers the snapshots read earlier and no newer copy.
#[cfg_attr(not(windows), allow(dead_code))]
fn write_seq(before: u32, after: impl FnOnce() -> u32, still_ours: impl FnOnce() -> bool) -> u32 {
    let after = after();
    if still_ours() {
        after
    } else {
        before
    }
}

/// How our delayed formats leave the clipboard: nothing unless one is still
/// `unrendered`; else `open` the clipboard and, with it held, `empty_if_ours`.
/// `unrendered` is asked again once open: a pause while it was busy may have
/// rendered the last format (a paste), and nothing pasted is emptied. Returns
/// whether it was emptied.
#[cfg_attr(not(windows), allow(dead_code))]
fn empty_while_unrendered<G>(
    unrendered: impl Fn() -> bool,
    open: impl FnOnce() -> std::io::Result<G>,
    empty_if_ours: impl FnOnce() -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    if !unrendered() {
        return Ok(false);
    }
    let _open = open()?;
    if !unrendered() {
        return Ok(false);
    }
    empty_if_ours()
}

/// Largest `CF_UNICODETEXT` block that is decoded: 2 MiB of UTF-8 is at most 4 MiB of
/// UTF-16 (ASCII doubles), plus the terminating NUL. Larger text is reported as
/// oversized without being decoded.
pub const MAX_TEXT_BLOCK_BYTES: usize = 4 * 1024 * 1024 + 2;

/// True when a `CF_UNICODETEXT` block of `size` bytes is too large to be shared.
#[cfg_attr(not(windows), allow(dead_code))]
fn text_block_oversized(size: usize) -> bool {
    size > MAX_TEXT_BLOCK_BYTES
}

/// `CanIncludeInClipboardHistory` / `CanUploadToCloudClipboard`: a `DWORD` equal to 0
/// means "disallowed".
#[cfg_attr(not(windows), allow(dead_code))]
fn dword_is_zero(bytes: &[u8]) -> bool {
    bytes.get(..4) == Some(&[0, 0, 0, 0][..])
}

/// Whether a history/cloud marker disallows sharing, failing closed: when the format
/// is present (`available`) but its data is unreadable (`None`) or shorter than a
/// `DWORD`, the content is treated as marked.
#[cfg_attr(not(windows), allow(dead_code))]
fn dword_marker_set(available: bool, data: Option<&[u8]>) -> bool {
    if !available {
        return false;
    }
    match data {
        Some(bytes) if bytes.len() >= 4 => dword_is_zero(bytes),
        _ => true,
    }
}

#[cfg(windows)]
pub use imp::WindowsClipboard;

#[cfg(windows)]
mod imp {
    use std::cell::{Cell, OnceCell};
    use std::io;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::JoinHandle;
    use std::time::Instant;

    use ::windows::core::{w, HSTRING, PWSTR};
    use ::windows::Win32::Foundation::{
        CloseHandle, GlobalFree, SetLastError, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, WIN32_ERROR,
        WPARAM,
    };
    use ::windows::Win32::Foundation::{CLIPBRD_E_CANT_OPEN, S_OK};
    use ::windows::Win32::System::Com::IDataObject;
    use ::windows::Win32::System::DataExchange::{
        AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
        GetClipboardOwner, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW, RemoveClipboardFormatListener, SetClipboardData,
    };
    use ::windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use ::windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
    };
    use ::windows::Win32::System::Ole::{
        OleInitialize, OleSetClipboard, OleUninitialize, CF_DIBV5, CF_HDROP, CF_UNICODETEXT,
    };
    use ::windows::Win32::System::Threading::{
        GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use ::windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowThreadProcessId, MsgWaitForMultipleObjects, PeekMessageW, PostMessageW,
        PostQuitMessage, PostThreadMessageW, RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG,
        PM_NOREMOVE, PM_QS_SENDMESSAGE, QS_SENDMESSAGE, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP,
        WM_CLIPBOARDUPDATE, WM_CLOSE, WM_DESTROY, WM_DESTROYCLIPBOARD, WM_QUIT,
        WM_RENDERALLFORMATS, WM_RENDERFORMAT, WNDCLASSW,
    };
    use bytes::Bytes;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

    use super::{
        block_fits, decode_unicode_text, dib_block_oversized, dword_marker_set, encode_dropfiles,
        expire_plan, join_bounded, kept_png, parse_dropfiles, parse_origin, payloads,
        read_png_block, read_rich, should_clear, text_block_oversized, write_formats, ExpirePlan,
        PngRead, Slot, WipedPayloads, CALL_TIMEOUT, DROPEFFECT_COPY, DROP_EFFECT_FORMAT,
        DROP_JOIN_TIMEOUT, HTML_FORMAT, MAX_HDROP_BYTES, OPEN_RETRIES, OPEN_RETRY_DELAY,
        ORIGIN_FORMAT, PNG_FORMAT, RENDER_GRACE, RENDER_TIMEOUT, RTF_FORMAT,
    };
    use super::{clear_while_current, empty_while_unrendered, write_seq};
    use crate::clipboard::html::{
        parse_cf_html, parse_rtf_block, MAX_CF_HTML_BYTES, MAX_RTF_BLOCK_BYTES,
    };
    use crate::clipboard::virtual_files::{self, VirtualFormats};
    use crate::clipboard::{
        Clipboard, ClipboardContent, ClipboardSnapshot, FileDrop, Html, ImageGate, Markers,
        OfferId, OnDemand, OpenFile, RawImage, Render, RenderKind, Rendered,
    };
    use crate::transfer::manifest::FileManifest;
    use crate::transfer::FetchFailure;

    /// Posted to the window when a request is waiting in the channel.
    const WM_HYPHEN_REQUEST: u32 = WM_APP + 1;
    /// Posted by the image gate: a change was reported without its image (deferred),
    /// read the clipboard again.
    const WM_HYPHEN_REREAD: u32 = WM_APP + 2;

    type Sink = Arc<Mutex<Option<UnboundedSender<ClipboardSnapshot>>>>;
    /// The window the image gate's re-read hook posts to (0: none).
    type HookWindow = Arc<Mutex<isize>>;

    enum Request {
        /// `payloads` (encoded by the caller, see `write_remote`) and `delayed` are not
        /// both empty.
        Write {
            offer: OfferId,
            payloads: WipedPayloads,
            delayed: Option<DelayedSpec>,
            reply: mpsc::Sender<io::Result<u32>>,
        },
        /// Virtual files: the data object is built on the clipboard thread (it is not
        /// `Send`) from these parts.
        WriteVirtual {
            offer: OfferId,
            manifest: FileManifest,
            open: Arc<dyn OpenFile>,
            reply: mpsc::Sender<io::Result<u32>>,
        },
        /// `offer: None` clears whatever offer the origin format names.
        Clear {
            offer: Option<OfferId>,
            reply: mpsc::Sender<io::Result<bool>>,
        },
        /// `clear_unrendered` (`offer: None`) and `clear_unrendered_if_origin`.
        ClearUnrendered {
            offer: Option<OfferId>,
            reply: mpsc::Sender<io::Result<bool>>,
        },
        /// `current_origin`.
        Origin {
            reply: mpsc::Sender<io::Result<Option<OfferId>>>,
        },
    }

    /// The delayed formats a write declares (at least one kind).
    struct DelayedSpec {
        files: bool,
        image: bool,
        render: Arc<dyn Render>,
    }

    /// Delayed formats declared for our current offer. Set right after the write that
    /// declared them, dropped on `WM_DESTROYCLIPBOARD` (someone else, or our own next
    /// `EmptyClipboard`, replaced the content) and `WM_RENDERALLFORMATS`.
    #[derive(Clone)]
    struct Deferred {
        offer: OfferId,
        files: bool,
        image: bool,
        /// Declared formats already rendered (their data is on the clipboard).
        rendered: Vec<u32>,
        render: Arc<dyn Render>,
        /// The rendered PNG while one image format is still unrendered: the other one
        /// is derived from it instead of rendering again.
        png: Option<Bytes>,
    }

    impl Deferred {
        /// Keeps `png` (just rendered) only while an image format remains unrendered.
        fn remember_png(&mut self, png: Option<Bytes>, f: &Formats) {
            let image_pending = self.image
                && [f.png, CF_DIBV5.0 as u32]
                    .iter()
                    .any(|fmt| !self.rendered.contains(fmt));
            if !image_pending {
                self.png = None;
            } else if png.is_some() {
                self.png = png;
            }
        }
    }

    /// Formats to declare with NULL data, in order: CF_HDROP; PNG then CF_DIBV5.
    fn deferred_formats(files: bool, image: bool, f: &Formats) -> Vec<u32> {
        let mut out = Vec::with_capacity(3);
        if files {
            out.push(CF_HDROP.0 as u32);
        }
        if image {
            out.push(f.png);
            out.push(CF_DIBV5.0 as u32);
        }
        out
    }

    /// `WM_RENDERALLFORMATS` / `clear_unrendered`: empty only if something declared is
    /// unrendered.
    fn must_empty(d: Option<&Deferred>, formats: &Formats) -> bool {
        d.is_some_and(|d| {
            deferred_formats(d.files, d.image, formats)
                .iter()
                .any(|fmt| !d.rendered.contains(fmt))
        })
    }

    /// What `write_remote_on_demand` hands to the clipboard thread.
    enum Parts {
        /// Win32 writes: inline payloads and delayed formats.
        Win32(WipedPayloads, Option<DelayedSpec>),
        /// An OLE data object of virtual files.
        Virtual(FileManifest, Arc<dyn OpenFile>),
    }

    /// The inline payloads, plus `Preferred DropEffect` and CF_HDROP for immediate
    /// files (the drop effect alone for delayed files: CF_HDROP is declared), and the
    /// delayed kinds. A delayed image replaces any inline one. Nothing at all:
    /// `InvalidData`. Virtual files carry nothing else: with any content, `InvalidData`.
    fn on_demand_parts(content: &ClipboardContent, on_demand: OnDemand) -> io::Result<Parts> {
        let mut payloads = WipedPayloads(payloads(content));
        let drop_effect = || (Slot::DropEffect, DROPEFFECT_COPY.to_le_bytes().to_vec());
        let delayed = match on_demand {
            OnDemand::Files(paths) => {
                if !paths.is_empty() {
                    let Some(block) = encode_dropfiles(&paths) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "a received path cannot be put in a file list",
                        ));
                    };
                    payloads.0.push(drop_effect());
                    payloads.0.push((Slot::Hdrop, block));
                }
                None
            }
            OnDemand::Deferred {
                files,
                image,
                render,
            } => {
                if files {
                    payloads.0.push(drop_effect());
                }
                if image {
                    payloads
                        .0
                        .retain(|(s, _)| !matches!(s, Slot::Png | Slot::Dib));
                }
                (files || image).then_some(DelayedSpec {
                    files,
                    image,
                    render,
                })
            }
            OnDemand::Virtual { manifest, open } => {
                if !content.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "virtual files carry no other content",
                    ));
                }
                return Ok(Parts::Virtual(manifest, open));
            }
        };
        if payloads.0.is_empty() && delayed.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "nothing to write to the clipboard",
            ));
        }
        Ok(Parts::Win32(payloads, delayed))
    }

    /// The kind a delayed format renders from.
    fn render_kind(fmt: u32, f: &Formats) -> Option<RenderKind> {
        if fmt == CF_HDROP.0 as u32 {
            Some(RenderKind::Files)
        } else if fmt == f.png || fmt == CF_DIBV5.0 as u32 {
            Some(RenderKind::Image)
        } else {
            None
        }
    }

    #[derive(Clone, Copy)]
    struct Formats {
        origin: u32,
        exclude_monitor: u32,
        viewer_ignore: u32,
        history: u32,
        cloud: u32,
        html: u32,
        rtf: u32,
        png: u32,
        drop_effect: u32,
    }

    impl Formats {
        fn of(&self, slot: Slot) -> u32 {
            match slot {
                Slot::Origin => self.origin,
                Slot::History => self.history,
                Slot::Cloud => self.cloud,
                Slot::DropEffect => self.drop_effect,
                Slot::Hdrop => CF_HDROP.0 as u32,
                Slot::Png => self.png,
                Slot::Dib => CF_DIBV5.0 as u32,
                Slot::Rtf => self.rtf,
                Slot::Html => self.html,
                Slot::Text => CF_UNICODETEXT.0 as u32,
            }
        }

        fn register() -> io::Result<Self> {
            let reg = |name: &str| {
                // SAFETY: plain FFI call with a valid NUL-terminated string.
                let fmt = unsafe { RegisterClipboardFormatW(&HSTRING::from(name)) };
                if fmt == 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(fmt)
                }
            };
            Ok(Self {
                origin: reg(ORIGIN_FORMAT)?,
                exclude_monitor: reg("ExcludeClipboardContentFromMonitorProcessing")?,
                viewer_ignore: reg("Clipboard Viewer Ignore")?,
                history: reg("CanIncludeInClipboardHistory")?,
                cloud: reg("CanUploadToCloudClipboard")?,
                html: reg(HTML_FORMAT)?,
                rtf: reg(RTF_FORMAT)?,
                png: reg(PNG_FORMAT)?,
                drop_effect: reg(DROP_EFFECT_FORMAT)?,
            })
        }
    }

    /// State owned by the clipboard thread, reached from the window procedure.
    /// No `RefCell`: Win32 may re-enter the window procedure (e.g. `EmptyClipboard`
    /// sends `WM_DESTROYCLIPBOARD`), so nothing is mutably borrowed across calls.
    struct ThreadState {
        hwnd: HWND,
        formats: Formats,
        sink: Sink,
        requests: mpsc::Receiver<Request>,
        gate: Arc<ImageGate>,
        hook_window: HookWindow,
        /// Sequence number of the last change reported in full (not deferred): a
        /// re-read finding it again has nothing new to report.
        last_complete_seq: Cell<Option<u32>>,
        /// Never locked across a Win32 call (it may re-enter the window procedure,
        /// e.g. `EmptyClipboard` sends `WM_DESTROYCLIPBOARD`) nor across `render`.
        deferred: Mutex<Option<Deferred>>,
        virtual_formats: VirtualFormats,
        /// The virtual-file object we last put with `OleSetClipboard`, and its offer;
        /// possibly replaced on the clipboard since (checked with
        /// `OleIsCurrentClipboard`). A `Cell` (taken, then set back): nothing is
        /// borrowed across an OLE call, which may re-enter the window procedure.
        virtual_current: Cell<Option<(OfferId, IDataObject)>>,
    }

    impl ThreadState {
        fn deferred(&self) -> std::sync::MutexGuard<'_, Option<Deferred>> {
            self.deferred.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    thread_local! {
        static STATE: OnceCell<ThreadState> = const { OnceCell::new() };
    }

    /// Windows clipboard adapter. Dropping it closes the window and joins its thread,
    /// waiting at most [`DROP_JOIN_TIMEOUT`](super::DROP_JOIN_TIMEOUT) (then the thread
    /// is left detached and a warning logged).
    ///
    /// `watch()` may be called more than once: each call replaces the previous
    /// receiver, which then sees its channel closed. Changes observed before the
    /// first `watch()` are dropped.
    pub struct WindowsClipboard {
        hwnd: isize,
        thread_id: u32,
        sink: Sink,
        requests: Mutex<mpsc::Sender<Request>>,
        thread: Mutex<Option<JoinHandle<()>>>,
        gate: Arc<ImageGate>,
        #[cfg_attr(not(test), allow(dead_code))]
        hook_window: HookWindow,
    }

    impl WindowsClipboard {
        /// Spawns the clipboard thread and waits until its window listens for changes.
        pub fn start() -> io::Result<Arc<Self>> {
            let sink: Sink = Arc::new(Mutex::new(None));
            let (req_tx, req_rx) = mpsc::channel();
            let (init_tx, init_rx) = mpsc::channel::<io::Result<(isize, u32)>>();
            let thread_sink = sink.clone();
            // Set by the thread once its window listens, reset to 0 in WM_DESTROY. The
            // hook posts while holding the lock, so it never posts to a destroyed (and
            // possibly reused) handle.
            let hook_window: HookWindow = Arc::new(Mutex::new(0));
            let window = hook_window.clone();
            let gate = Arc::new(ImageGate::new(move || {
                // A poisoned lock still holds a valid value: never skip the reset or post
                // check because of it.
                let hwnd = window.lock().unwrap_or_else(PoisonError::into_inner);
                if *hwnd != 0 {
                    // SAFETY: posting to our live window (see above).
                    unsafe {
                        let _ = PostMessageW(
                            Some(HWND(*hwnd as *mut _)),
                            WM_HYPHEN_REREAD,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                }
            }));
            let thread_gate = gate.clone();
            let thread_window = hook_window.clone();
            let thread = std::thread::Builder::new()
                .name("hyphen-clipboard".into())
                .spawn(move || {
                    run_thread(thread_sink, req_rx, init_tx, thread_gate, thread_window)
                })?;
            let (hwnd, thread_id) = match init_rx.recv() {
                Ok(Ok(ids)) => ids,
                Ok(Err(e)) => {
                    let _ = thread.join();
                    return Err(e);
                }
                Err(_) => {
                    let _ = thread.join();
                    return Err(io::Error::other("clipboard thread exited during start"));
                }
            };
            Ok(Arc::new(Self {
                hwnd,
                thread_id,
                sink,
                requests: Mutex::new(req_tx),
                thread: Mutex::new(Some(thread)),
                gate,
                hook_window,
            }))
        }

        fn hwnd(&self) -> HWND {
            HWND(self.hwnd as *mut _)
        }

        /// Sends a request to the clipboard thread and waits for its answer, at most
        /// `CALL_TIMEOUT` (then `ErrorKind::TimedOut`), so a hung foreign clipboard owner
        /// cannot block the caller forever. After `TimedOut` the outcome is unknown: the
        /// request stays queued and may still be applied later (a write may land, a
        /// clear may empty the clipboard).
        fn call<T>(
            &self,
            make: impl FnOnce(mpsc::Sender<io::Result<T>>) -> Request,
        ) -> io::Result<T> {
            let gone = || io::Error::other("clipboard thread is gone");
            let (reply_tx, reply_rx) = mpsc::channel();
            self.requests
                .lock()
                .map_err(|_| gone())?
                .send(make(reply_tx))
                .map_err(|_| gone())?;
            // SAFETY: posting to a window owned by our thread; fails cleanly if destroyed.
            unsafe { PostMessageW(Some(self.hwnd()), WM_HYPHEN_REQUEST, WPARAM(0), LPARAM(0)) }
                .map_err(io::Error::from)?;
            match reply_rx.recv_timeout(CALL_TIMEOUT) {
                Ok(result) => result,
                Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "clipboard thread did not answer in time",
                )),
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(gone()),
            }
        }
    }

    impl Drop for WindowsClipboard {
        fn drop(&mut self) {
            // SAFETY: posting to our window, else to its thread; failures handled below.
            let posted = unsafe {
                PostMessageW(Some(self.hwnd()), WM_CLOSE, WPARAM(0), LPARAM(0)).is_ok()
                    || PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0)).is_ok()
            };
            let Some(thread) = self.thread.lock().ok().and_then(|mut t| t.take()) else {
                return;
            };
            if !posted && !thread.is_finished() {
                // Joining could hang forever: leave the thread detached.
                tracing::warn!("clipboard thread could not be told to stop; not joined");
            } else if !join_bounded(thread, DROP_JOIN_TIMEOUT) {
                // Stuck in a foreign clipboard call (e.g. a hung owner): detached.
                tracing::warn!(
                    timeout_ms = DROP_JOIN_TIMEOUT.as_millis() as u64,
                    "clipboard thread did not stop in time; detached"
                );
            }
        }
    }

    impl Clipboard for WindowsClipboard {
        fn watch(&self) -> UnboundedReceiver<ClipboardSnapshot> {
            let (tx, rx) = unbounded_channel();
            if let Ok(mut sink) = self.sink.lock() {
                *sink = Some(tx);
            }
            rx
        }

        /// Encodes every format here, on the calling thread, before the request is sent:
        /// PNG decoding never holds the clipboard open nor counts against `CALL_TIMEOUT`.
        /// Nothing encodable (`InvalidData`) leaves the clipboard untouched.
        fn write_remote(&self, offer: OfferId, content: &ClipboardContent) -> io::Result<u32> {
            let payloads = WipedPayloads(payloads(content));
            if payloads.0.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "nothing to write to the clipboard",
                ));
            }
            self.call(|reply| Request::Write {
                offer,
                payloads,
                delayed: None,
                reply,
            })
        }

        /// Removes the text-like parts if the clipboard still holds this offer: emptied,
        /// then its image and on-demand formats are put back with the same origin and
        /// privacy markers, in the same clipboard session (rendered ones with their data,
        /// still delayed ones declared again: nothing is rendered by an expiry). With
        /// nothing to keep the clipboard stays empty. Emptying is itself a clipboard
        /// change: watchers then get a snapshot of what is left.
        fn expire_text_if_origin(&self, offer: OfferId) -> io::Result<bool> {
            self.call(|reply| Request::Clear {
                offer: Some(offer),
                reply,
            })
        }

        /// Same for content carrying our origin format, whatever its value (a malformed
        /// tag cannot be re-applied: such content is emptied, image included).
        fn expire_text_if_any_origin(&self) -> io::Result<bool> {
            self.call(|reply| Request::Clear { offer: None, reply })
        }

        /// Like `write_remote` (inline payloads encoded here), plus a real CF_HDROP for
        /// `Files` or the delayed formats for `Deferred` (declared with no data; Windows
        /// asks for them with `WM_RENDERFORMAT` on the first paste), and
        /// `Preferred DropEffect = DROPEFFECT_COPY` whenever CF_HDROP is written or
        /// declared. `Virtual` is put as an OLE data object of virtual files (see the
        /// module header), never with CF_HDROP; it must come with no content. Nothing to
        /// write at all, or virtual files with content (`InvalidData`), leaves the
        /// clipboard untouched.
        fn write_remote_on_demand(
            &self,
            offer: OfferId,
            content: &ClipboardContent,
            on_demand: OnDemand,
        ) -> io::Result<u32> {
            match on_demand_parts(content, on_demand)? {
                Parts::Win32(payloads, delayed) => self.call(|reply| Request::Write {
                    offer,
                    payloads,
                    delayed,
                    reply,
                }),
                Parts::Virtual(manifest, open) => self.call(|reply| Request::WriteVirtual {
                    offer,
                    manifest,
                    open,
                    reply,
                }),
            }
        }

        /// Empties the clipboard if it holds our offer with a declared delayed format
        /// not rendered yet (and we still own it), or our virtual files (removed with
        /// `OleSetClipboard(NULL)`); never renders, opens no file.
        fn clear_unrendered(&self) -> io::Result<bool> {
            self.call(|reply| Request::ClearUnrendered { offer: None, reply })
        }

        /// Same, only if the delayed formats are those of `offer`.
        fn clear_unrendered_if_origin(&self, offer: OfferId) -> io::Result<bool> {
            self.call(|reply| Request::ClearUnrendered {
                offer: Some(offer),
                reply,
            })
        }

        /// Reads the origin format on the clipboard thread (opened, nothing changed).
        fn current_origin(&self) -> io::Result<Option<OfferId>> {
            self.call(|reply| Request::Origin { reply })
        }

        /// Held from the copy of an image block until the node releases that raw
        /// image: at most one (up to `MAX_DIB_BYTES`) is alive at a time.
        fn image_gate(&self) -> Option<Arc<ImageGate>> {
            Some(self.gate.clone())
        }
    }

    fn run_thread(
        sink: Sink,
        requests: mpsc::Receiver<Request>,
        init: mpsc::Sender<io::Result<(isize, u32)>>,
        gate: Arc<ImageGate>,
        hook_window: HookWindow,
    ) {
        // SAFETY: first call on this new thread, balanced by `OleGuard` on every path.
        if let Err(e) = unsafe { OleInitialize(None) } {
            let _ = init.send(Err(e.into()));
            return;
        }
        let _ole = OleGuard;
        virtual_files::mark_clipboard_thread();
        let hwnd = match create_window() {
            Ok(hwnd) => hwnd,
            Err(e) => {
                let _ = init.send(Err(e));
                return;
            }
        };
        let registered =
            Formats::register().and_then(|f| VirtualFormats::register().map(|v| (f, v)));
        let (formats, virtual_formats) = match registered {
            Ok(f) => f,
            Err(e) => {
                // SAFETY: window created on this thread.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                let _ = init.send(Err(e));
                return;
            }
        };
        STATE.with(|s| {
            let _ = s.set(ThreadState {
                hwnd,
                formats,
                sink,
                requests,
                gate,
                hook_window: hook_window.clone(),
                last_complete_seq: Cell::new(None),
                deferred: Mutex::new(None),
                virtual_formats,
                virtual_current: Cell::new(None),
            });
        });
        // SAFETY: window created on this thread.
        if let Err(e) = unsafe { AddClipboardFormatListener(hwnd) } {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            let _ = init.send(Err(e.into()));
            return;
        }
        // SAFETY: plain FFI query.
        let thread_id = unsafe { GetCurrentThreadId() };
        *hook_window.lock().unwrap_or_else(PoisonError::into_inner) = hwnd.0 as isize;
        let _ = init.send(Ok((hwnd.0 as isize, thread_id)));
        let mut msg = MSG::default();
        // SAFETY: standard message loop on the thread that owns the window.
        unsafe {
            // 0 is WM_QUIT and -1 an error: both end the loop (no spinning on -1).
            while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        // Normally already reset in WM_DESTROY (an error can also end the loop).
        *hook_window.lock().unwrap_or_else(PoisonError::into_inner) = 0;
        // Virtual files still on the clipboard are removed before OLE stops (never
        // flushed: that would download them). Our reference goes too, before
        // `OleUninitialize`.
        STATE.with(|s| {
            if let Some(state) = s.get() {
                if let Err(e) = clear_virtual(state, None) {
                    tracing::warn!(error = %e, "virtual files could not be cleared at shutdown");
                }
                drop(state.virtual_current.take());
            }
        });
        tracing::debug!("clipboard thread stopped");
    }

    /// `OleUninitialize` when the clipboard thread ends.
    struct OleGuard;

    impl Drop for OleGuard {
        fn drop(&mut self) {
            // SAFETY: balances the successful `OleInitialize` of this thread.
            unsafe { OleUninitialize() };
        }
    }

    /// `OleSetClipboard(obj)`, retried like `OpenClipboard` while the clipboard is
    /// busy. (Clearing, `OleSetClipboard(NULL)`, is `clear_virtual`'s.)
    fn ole_set_clipboard(obj: &IDataObject) -> io::Result<()> {
        let mut attempt = 0;
        loop {
            // SAFETY: called on the clipboard thread (OLE initialized); `obj` is a valid
            // data object, which OLE references for as long as it keeps it.
            let result = unsafe { OleSetClipboard(obj) };
            match result {
                Ok(()) => return Ok(()),
                Err(e) if e.code() == CLIPBRD_E_CANT_OPEN && attempt + 1 < OPEN_RETRIES => {
                    attempt += 1;
                    retry_pause();
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Whether `obj` is still the clipboard's data object. A raw call: the binding
    /// maps `S_FALSE` (not current) to `Ok` like `S_OK`.
    fn is_current_clipboard(obj: &IDataObject) -> bool {
        ::windows::core::link!("ole32.dll" "system" fn OleIsCurrentClipboard(pdataobj: *mut core::ffi::c_void) -> ::windows::core::HRESULT);
        // SAFETY: a valid interface pointer, only queried.
        unsafe { OleIsCurrentClipboard(::windows::core::Interface::as_raw(obj)) == S_OK }
    }

    /// Puts virtual files on the clipboard: their data object, built here, with
    /// `OleSetClipboard` (which opens and empties the clipboard itself; no lock is
    /// held across it). Returns the sequence number read just after (`write_seq`: the one
    /// read before, if another application copied in between); the echo is told by its
    /// origin format, as for Win32 writes.
    fn write_virtual(
        state: &ThreadState,
        offer: OfferId,
        manifest: &FileManifest,
        open: Arc<dyn OpenFile>,
    ) -> io::Result<u32> {
        let obj = virtual_files::data_object(offer, manifest, open, &state.virtual_formats);
        // SAFETY: plain FFI queries.
        let before = unsafe { GetClipboardSequenceNumber() };
        ole_set_clipboard(&obj)?;
        // The clipboard is closed again: another application may have copied since.
        let seq = write_seq(
            before,
            // SAFETY: plain FFI query.
            || unsafe { GetClipboardSequenceNumber() },
            || is_current_clipboard(&obj),
        );
        // The previous object (replaced by this one) is released outside the cell.
        drop(state.virtual_current.replace(Some((offer, obj))));
        tracing::debug!(
            seq,
            entries = manifest.entries().len(),
            files = manifest.files().count(),
            total_bytes = manifest.total_bytes(),
            "virtual files written to clipboard"
        );
        Ok(seq)
    }

    /// Removes our virtual files from the clipboard with `OleSetClipboard(NULL)` if they
    /// are still there (and are `offer`'s, when given). Returns whether it did. An object
    /// no longer on the clipboard is forgotten (an application may still hold it).
    fn clear_virtual(state: &ThreadState, offer: Option<OfferId>) -> io::Result<bool> {
        let Some((held, obj)) = state.virtual_current.take() else {
            return Ok(false);
        };
        if !is_current_clipboard(&obj) {
            return Ok(false);
        }
        if offer.is_some_and(|o| o != held) {
            state.virtual_current.set(Some((held, obj)));
            return Ok(false);
        }
        // Checked again before every attempt: another application may copy
        // between two, and its content must never be emptied.
        let cleared = clear_while_current(
            || is_current_clipboard(&obj),
            // SAFETY: called on the clipboard thread (OLE initialized).
            || unsafe { OleSetClipboard(None) },
            |e| e.code() == CLIPBRD_E_CANT_OPEN,
            retry_pause,
        );
        match cleared {
            Ok(true) => {
                tracing::debug!("virtual files cleared from the clipboard");
                Ok(true)
            }
            // Replaced meanwhile: forgotten, as above.
            Ok(false) => Ok(false),
            Err(e) => {
                state.virtual_current.set(Some((held, obj)));
                Err(e.into())
            }
        }
    }

    fn create_window() -> io::Result<HWND> {
        // SAFETY: FFI calls with valid arguments; class registration failing because the
        // class already exists (a second adapter) is harmless, `CreateWindowExW` reports
        // any real problem.
        unsafe {
            let instance = GetModuleHandleW(None)?;
            let class = w!("HyphenClipboard");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: instance.into(),
                lpszClassName: class,
                ..Default::default()
            };
            RegisterClassW(&wc);
            Ok(CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                w!("hyphen clipboard"),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(instance.into()),
                None,
            )?)
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_CLIPBOARDUPDATE => {
                STATE.with(|s| {
                    if let Some(state) = s.get() {
                        on_update(state);
                    }
                });
                LRESULT(0)
            }
            WM_HYPHEN_REREAD => {
                STATE.with(|s| {
                    if let Some(state) = s.get() {
                        // SAFETY: plain FFI query.
                        let seq = unsafe { GetClipboardSequenceNumber() };
                        if state.last_complete_seq.get() != Some(seq) {
                            on_update(state);
                        }
                    }
                });
                LRESULT(0)
            }
            WM_HYPHEN_REQUEST => {
                STATE.with(|s| {
                    if let Some(state) = s.get() {
                        while let Ok(req) = state.requests.try_recv() {
                            handle_request(state, req);
                        }
                    }
                });
                LRESULT(0)
            }
            WM_RENDERFORMAT => {
                // `try_with`: the window can be destroyed while thread-locals are torn down.
                let _ = STATE.try_with(|s| {
                    if let Some(state) = s.get() {
                        on_render_format(state, wparam.0 as u32);
                    }
                });
                LRESULT(0)
            }
            WM_RENDERALLFORMATS => {
                let _ = STATE.try_with(|s| {
                    if let Some(state) = s.get() {
                        if let Err(e) = empty_if_unrendered(state, None) {
                            tracing::warn!(error = %e, "unrendered offer could not be cleared");
                        }
                        *state.deferred() = None;
                    }
                });
                LRESULT(0)
            }
            WM_DESTROYCLIPBOARD => {
                let _ = STATE.try_with(|s| {
                    if let Some(state) = s.get() {
                        *state.deferred() = None;
                    }
                });
                LRESULT(0)
            }
            WM_DESTROY => {
                // From here the handle may die: the re-read hook stops posting to it
                // (it posts under this lock, so no post can be in progress after it).
                // `try_with`: WM_DESTROY can come while thread-locals are torn down.
                let _ = STATE.try_with(|s| {
                    if let Some(state) = s.get() {
                        *state
                            .hook_window
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = 0;
                    }
                });
                // SAFETY: our own window, on its thread.
                unsafe {
                    let _ = RemoveClipboardFormatListener(hwnd);
                    PostQuitMessage(0);
                }
                LRESULT(0)
            }
            // SAFETY: default processing (WM_CLOSE destroys the window).
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    /// The pause between two attempts at a busy clipboard: waits `OPEN_RETRY_DELAY`
    /// while answering the messages other threads SEND to this one, and only those.
    /// The application holding the clipboard may be waiting for such an answer
    /// (`WM_RENDERFORMAT`, ours or OLE's for our virtual files;
    /// `WM_DESTROYCLIPBOARD`): a sleeping thread never gives it, and every attempt
    /// fails. The window procedure may therefore run inside a pause, so the caller
    /// holds no lock across it, and a delayed render may run there, for as long as a
    /// render may take. Posted messages (requests, `WM_CLIPBOARDUPDATE`,
    /// `WM_CLOSE`) stay queued: no other operation starts inside this one.
    fn retry_pause() {
        let deadline = Instant::now() + OPEN_RETRY_DELAY;
        let mut msg = MSG::default();
        loop {
            // SAFETY: this thread's queue. With `PM_QS_SENDMESSAGE` and
            // `PM_NOREMOVE`, the pending sent messages are dispatched and nothing is
            // taken from the queue.
            unsafe {
                let _ = PeekMessageW(&mut msg, None, 0, 0, PM_NOREMOVE | PM_QS_SENDMESSAGE);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            // Woken early by the next sent message. A failed wait only makes this
            // loop spin until the deadline.
            // SAFETY: no handle is waited on.
            unsafe {
                MsgWaitForMultipleObjects(
                    None,
                    false,
                    (left.as_millis() as u32).max(1),
                    QS_SENDMESSAGE,
                );
            }
        }
    }

    /// Open clipboard; closed on drop.
    struct OpenGuard;

    impl OpenGuard {
        fn open(hwnd: HWND) -> io::Result<Self> {
            let mut last = None;
            for attempt in 0..OPEN_RETRIES {
                if attempt > 0 {
                    retry_pause();
                }
                // SAFETY: our window, on its thread.
                match unsafe { OpenClipboard(Some(hwnd)) } {
                    Ok(()) => return Ok(OpenGuard),
                    Err(e) => last = Some(e),
                }
            }
            Err(last.map_or_else(|| io::Error::other("OpenClipboard failed"), io::Error::from))
        }
    }

    impl Drop for OpenGuard {
        fn drop(&mut self) {
            // SAFETY: the clipboard was opened by this thread.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    /// Locked view of a clipboard global memory block; unlocked on drop.
    struct Locked {
        mem: HGLOBAL,
        ptr: *const u8,
        len: usize,
    }

    impl Locked {
        /// # Safety
        /// The clipboard must be open and `handle` come from `GetClipboardData`.
        unsafe fn new(handle: HANDLE) -> Option<Self> {
            let mem = HGLOBAL(handle.0);
            // SAFETY: handle from GetClipboardData while the clipboard is open.
            unsafe {
                let len = GlobalSize(mem);
                let ptr = GlobalLock(mem) as *const u8;
                if ptr.is_null() {
                    return None;
                }
                Some(Self { mem, ptr, len })
            }
        }

        fn bytes(&self) -> &[u8] {
            // SAFETY: GlobalLock returned a pointer to a block of GlobalSize bytes.
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    impl Drop for Locked {
        fn drop(&mut self) {
            // SAFETY: locked in `new`.
            unsafe {
                let _ = GlobalUnlock(self.mem);
            }
        }
    }

    /// Clipboard data of format `fmt`, locked. The clipboard must be open.
    fn data(fmt: u32) -> Option<Locked> {
        // SAFETY: called only while the clipboard is open by this thread.
        unsafe {
            let handle = GetClipboardData(fmt).ok()?;
            Locked::new(handle)
        }
    }

    fn available(fmt: u32) -> bool {
        // SAFETY: plain FFI query.
        unsafe { IsClipboardFormatAvailable(fmt).is_ok() }
    }

    /// True when the format disallows sharing (fails closed, see `dword_marker_set`).
    fn read_dword_marker(fmt: u32) -> bool {
        let locked = data(fmt);
        dword_marker_set(available(fmt), locked.as_ref().map(Locked::bytes))
    }

    /// The clipboard text and whether it was too large to decode.
    fn read_text() -> (Option<String>, bool) {
        match data(CF_UNICODETEXT.0 as u32) {
            Some(d) if text_block_oversized(d.len) => (None, true),
            Some(d) => (Some(decode_unicode_text(d.bytes())), false),
            None => (None, false),
        }
    }

    fn read_origin(fmt: u32) -> Option<OfferId> {
        data(fmt).and_then(|d| parse_origin(d.bytes()))
    }

    fn owner_exe() -> Option<String> {
        // SAFETY: FFI calls; every handle opened here is closed.
        unsafe {
            let owner = GetClipboardOwner().ok()?;
            let mut pid = 0u32;
            GetWindowThreadProcessId(owner, Some(&mut pid));
            if pid == 0 {
                return None;
            }
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let result = QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            );
            let _ = CloseHandle(process);
            result.ok()?;
            let path = String::from_utf16_lossy(buf.get(..len as usize)?);
            path.rsplit(['\\', '/']).next().map(str::to_owned)
        }
    }

    fn on_update(state: &ThreadState) {
        let Some(sink) = state.sink.lock().ok().and_then(|s| s.clone()) else {
            return; // nobody watches
        };
        let _guard = match OpenGuard::open(state.hwnd) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    attempts = OPEN_RETRIES,
                    "clipboard busy, change skipped"
                );
                return;
            }
        };
        let f = state.formats;
        // SAFETY: plain FFI query.
        let seq = unsafe { GetClipboardSequenceNumber() };
        let (text, oversized) = read_text();
        let markers = Markers {
            exclude_monitor: available(f.exclude_monitor),
            viewer_ignore: available(f.viewer_ignore),
            history_disabled: read_dword_marker(f.history),
            cloud_disabled: read_dword_marker(f.cloud),
        };
        // The origin format alone (even malformed) means our own write.
        let origin_present = available(f.origin);
        let rich = read_rich(origin_present, &markers);
        let (html, rtf) = if rich {
            (read_html(f.html), read_rtf(f.rtf))
        } else {
            (None, None)
        };
        // Our own writes (origin present) are never read past text and origin: their
        // delayed formats are never requested by us.
        let file_drop = if rich { read_file_drop() } else { None };
        // Source cap: while the node still holds the previous raw image, no other
        // block (up to `MAX_DIB_BYTES`) is copied; the change is re-read on release.
        // Files take precedence over an image in the offer: with a file list, the
        // image is not copied at all.
        let mut image_deferred = false;
        let (image, image_oversized) =
            if rich && file_drop.is_none() && (available(f.png) || available(CF_DIBV5.0 as u32)) {
                if state.gate.acquire_or_defer() {
                    let read = read_image(f.png);
                    if read.0.is_none() {
                        state.gate.release();
                    }
                    read
                } else {
                    image_deferred = true;
                    (None, false)
                }
            } else {
                (None, false)
            };
        let snapshot = ClipboardSnapshot {
            seq,
            content: ClipboardContent {
                text,
                html,
                rtf,
                png: None,
            },
            markers,
            origin: read_origin(f.origin),
            owner_exe: owner_exe(),
            oversized,
            image,
            image_oversized,
            image_deferred,
            file_drop,
            files: None,
            large_png: None,
        };
        drop(_guard);
        let c = &snapshot.content;
        let file_count = snapshot.file_drop.as_ref().map(|d| d.paths.len());
        tracing::debug!(
            seq,
            text_len = c.text.as_ref().map_or(0, |t| t.len()),
            html_len = c.html.as_ref().map_or(0, |h| h.markup.len()),
            rtf_len = c.rtf.as_ref().map_or(0, |r| r.len()),
            image = match &snapshot.image {
                Some(RawImage::Png(_)) => "png",
                Some(RawImage::Dib(_)) => "dib",
                None => "none",
            },
            image_len = snapshot.image.as_ref().map_or(0, |i| match i {
                RawImage::Png(b) | RawImage::Dib(b) => b.len(),
            }),
            image_oversized,
            image_deferred,
            files = file_count,
            files_truncated = snapshot.file_drop.as_ref().is_some_and(|d| d.truncated),
            remote = snapshot.origin.is_some(),
            "clipboard change"
        );
        if !image_deferred {
            state.last_complete_seq.set(Some(seq));
        }
        if let Err(unsent) = sink.send(snapshot) {
            // Nobody will release this image: free the gate here.
            if unsent.0.image.is_some() {
                drop(unsent);
                state.gate.release();
            }
        }
    }

    /// "HTML Format" block, if small enough and parsable. The clipboard must be open.
    fn read_html(fmt: u32) -> Option<Html> {
        let d = data(fmt)?;
        block_fits(d.len, MAX_CF_HTML_BYTES)
            .then(|| parse_cf_html(d.bytes()))
            .flatten()
    }

    /// "Rich Text Format" block, if small enough and valid (at most 2 MiB once cut at
    /// its NUL). The clipboard must be open.
    fn read_rtf(fmt: u32) -> Option<Vec<u8>> {
        let d = data(fmt)?;
        block_fits(d.len, MAX_RTF_BLOCK_BYTES)
            .then(|| parse_rtf_block(d.bytes()))
            .flatten()
    }

    /// The local CF_HDROP list, if any and parsable; a block over `MAX_HDROP_BYTES` is
    /// reported truncated with no path (the offer is refused as too large). The
    /// clipboard must be open.
    fn read_file_drop() -> Option<FileDrop> {
        if !available(CF_HDROP.0 as u32) {
            return None;
        }
        let d = data(CF_HDROP.0 as u32)?;
        if !block_fits(d.len, MAX_HDROP_BYTES) {
            return Some(FileDrop {
                paths: vec![],
                truncated: true,
            });
        }
        let parsed = parse_dropfiles(d.bytes());
        if parsed.is_none() {
            tracing::debug!(len = d.len, "unusable CF_HDROP block ignored");
        }
        parsed
    }

    /// The raw local image and whether it is too large: the "PNG" block first, else
    /// `CF_DIBV5` (synthesized by Windows from `CF_DIB` / `CF_BITMAP`). The clipboard
    /// must be open.
    ///
    /// A "PNG" block that is present but not a complete PNG (`PngRead::Invalid`) also
    /// falls back to `CF_DIBV5`: normalization would reject that PNG anyway, and the
    /// application usually offers a usable DIB alongside it.
    fn read_image(png_fmt: u32) -> (Option<RawImage>, bool) {
        if let Some(d) = data(png_fmt) {
            match read_png_block(d.bytes()) {
                PngRead::Image(png) => return (Some(RawImage::Png(png.to_vec())), false),
                PngRead::Oversized => return (None, true),
                PngRead::Invalid => {} // try the DIB
            }
        }
        match data(CF_DIBV5.0 as u32) {
            Some(d) if dib_block_oversized(d.len) => (None, true),
            Some(d) => (Some(RawImage::Dib(d.bytes().to_vec())), false),
            None => (None, false),
        }
    }

    fn handle_request(state: &ThreadState, req: Request) {
        match req {
            Request::Write {
                offer,
                payloads,
                delayed,
                reply,
            } => {
                let result = write_remote(state, offer, &payloads.0, delayed);
                drop(payloads); // wipes the text-like buffers before answering
                let _ = reply.send(result);
            }
            Request::WriteVirtual {
                offer,
                manifest,
                open,
                reply,
            } => {
                let _ = reply.send(write_virtual(state, offer, &manifest, open));
            }
            Request::Clear { offer, reply } => {
                let _ = reply.send(expire_if_origin(state, offer));
            }
            Request::ClearUnrendered { offer, reply } => {
                let _ = reply.send(empty_if_unrendered(state, offer));
            }
            Request::Origin { reply } => {
                let origin =
                    OpenGuard::open(state.hwnd).map(|_guard| read_origin(state.formats.origin));
                let _ = reply.send(origin);
            }
        }
    }

    /// Hands `bytes` to the clipboard under `fmt`. The clipboard must be open and emptied
    /// by this thread, or this thread must be answering `WM_RENDERFORMAT` (the clipboard
    /// is then open by the application that asked, and must not be opened here).
    fn put(fmt: u32, bytes: &[u8]) -> io::Result<()> {
        // SAFETY: allocation sized for `bytes`; ownership passes to the system on
        // success, otherwise the block is freed here.
        unsafe {
            let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1))?;
            let ptr = GlobalLock(mem) as *mut u8;
            if ptr.is_null() {
                let _ = GlobalFree(Some(mem));
                return Err(io::Error::last_os_error());
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            let _ = GlobalUnlock(mem);
            if let Err(e) = SetClipboardData(fmt, Some(HANDLE(mem.0))) {
                let _ = GlobalFree(Some(mem));
                return Err(e.into());
            }
        }
        Ok(())
    }

    /// Origin and privacy markers, then `payloads`, on the open and emptied clipboard;
    /// on any failure the clipboard is emptied again before the guard closes it, so
    /// content is never published untagged or without its markers.
    fn put_all(f: &Formats, offer: &OfferId, payloads: &[(Slot, Vec<u8>)]) -> io::Result<()> {
        write_formats(
            offer,
            payloads,
            &mut |slot, bytes| put(f.of(slot), bytes),
            // SAFETY: clipboard still open by this thread.
            &mut || unsafe {
                let _ = EmptyClipboard();
            },
        )
    }

    /// Declares `fmt` with no data (delayed rendering). The clipboard must be open and
    /// emptied by this thread.
    fn declare(fmt: u32) -> io::Result<()> {
        // SAFETY: plain FFI calls; a NULL handle declares the format. Success returns
        // NULL too, which the binding reports as an error carrying no error code.
        unsafe {
            SetLastError(WIN32_ERROR(0));
            match SetClipboardData(fmt, None) {
                Ok(_) => Ok(()),
                Err(e) if e.code().is_ok() => Ok(()),
                Err(e) => Err(e.into()),
            }
        }
    }

    /// Declares every format of `delayed` after `put_all`; on failure the clipboard is
    /// emptied (nothing half-declared is published).
    fn declare_all(delayed: &[u32]) -> io::Result<()> {
        for &fmt in delayed {
            if let Err(e) = declare(fmt) {
                // SAFETY: clipboard still open by this thread.
                unsafe {
                    let _ = EmptyClipboard();
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// One clipboard session: open, empty, origin and markers, every payload, the
    /// delayed formats (declared last), close. `EmptyClipboard` drops the previous
    /// `Deferred` (through `WM_DESTROYCLIPBOARD`); the new one is stored once declared.
    ///
    /// The sequence number returned is read while the clipboard is still open, after
    /// the last format is set: no other application can change the clipboard before
    /// it, so every later change (a copy right after `CloseClipboard`) has a greater
    /// number. Read after closing, it could already be that copy's, and the engine
    /// would drop the copy as older than our write. Windows still raises the number at
    /// `CloseClipboard` (synthesized formats), so the echo snapshot may report a
    /// greater one: the echo is told by its origin format, not by its number.
    fn write_remote(
        state: &ThreadState,
        offer: OfferId,
        payloads: &[(Slot, Vec<u8>)],
        delayed: Option<DelayedSpec>,
    ) -> io::Result<u32> {
        let f = state.formats;
        let declared = delayed
            .as_ref()
            .map_or_else(Vec::new, |d| deferred_formats(d.files, d.image, &f));
        let seq = {
            let _guard = OpenGuard::open(state.hwnd)?;
            // SAFETY: clipboard open by this thread; the deferred lock is not held.
            unsafe { EmptyClipboard()? };
            put_all(&f, &offer, payloads)?;
            declare_all(&declared)?;
            if let Some(d) = delayed {
                *state.deferred() = Some(Deferred {
                    offer,
                    files: d.files,
                    image: d.image,
                    rendered: Vec::new(),
                    render: d.render,
                    png: None,
                });
            }
            // SAFETY: plain FFI query, the clipboard still open by this thread.
            unsafe { GetClipboardSequenceNumber() }
        };
        // Our `EmptyClipboard` replaced any virtual files of ours (OLE released them).
        drop(state.virtual_current.take());
        tracing::debug!(
            seq,
            formats = payloads.len(),
            delayed = declared.len(),
            "remote content written to clipboard"
        );
        Ok(seq)
    }

    /// Answers `WM_RENDERFORMAT(fmt)` for our current offer: `render` outside the lock,
    /// bounded (see `render_bounded`), then the data set without opening the clipboard
    /// (the Win32 rule for this message). A failed render, an unexpected answer or a
    /// failed conversion sets nothing: the application gets no data (the node has
    /// notified the failure).
    fn on_render_format(state: &ThreadState, fmt: u32) {
        let f = state.formats;
        let Some(kind) = render_kind(fmt, &f) else {
            return;
        };
        let job = state
            .deferred()
            .as_ref()
            .filter(|d| {
                deferred_formats(d.files, d.image, &f).contains(&fmt) && !d.rendered.contains(&fmt)
            })
            .map(|d| (d.offer, render_source(d, kind)));
        let Some((offer, source)) = job else {
            tracing::debug!(?kind, "render asked for a format we do not hold; ignored");
            return;
        };
        let started = std::time::Instant::now();
        tracing::debug!(
            ?kind,
            cached = matches!(source, Source::Cached(_)),
            "render"
        );
        let (block, png) = produce_bounded(source, offer, kind, fmt, f.png);
        let set = match block {
            Ok(bytes) => put(fmt, &bytes).map_err(|e| e.to_string()),
            Err(BlockError::Failed(failure)) => {
                // The node has notified the user.
                tracing::debug!(?kind, ?failure, "render failed; format left empty");
                return;
            }
            Err(e) => Err(e.to_string()),
        };
        let elapsed_ms = started.elapsed().as_millis() as u64;
        match set {
            Ok(()) => {
                if let Some(d) = state.deferred().as_mut().filter(|d| d.offer == offer) {
                    if !d.rendered.contains(&fmt) {
                        d.rendered.push(fmt);
                    }
                    d.remember_png(png, &f);
                }
                tracing::debug!(?kind, elapsed_ms, "rendered");
            }
            Err(reason) => {
                tracing::warn!(?kind, elapsed_ms, %reason, "render not set; format left empty");
            }
        }
    }

    /// Where the data of a delayed format comes from.
    enum Source {
        /// The offer's PNG, already rendered for the other image format.
        Cached(Bytes),
        Render(Arc<dyn Render>),
    }

    /// An image format whose sibling already rendered reuses that PNG: one paste asking
    /// for PNG then CF_DIBV5 renders (downloads) once.
    fn render_source(d: &Deferred, kind: RenderKind) -> Source {
        match (&d.png, kind) {
            (Some(png), RenderKind::Image) => Source::Cached(png.clone()),
            _ => Source::Render(d.render.clone()),
        }
    }

    /// Why a delayed format was left empty.
    #[derive(Debug, PartialEq)]
    enum BlockError {
        Failed(FetchFailure),
        /// `Rendered::Files` with no path.
        NoFiles,
        /// A path that cannot go into a DROPFILES list (empty, or with a NUL).
        BadPath,
        WrongKind,
        Conversion,
    }

    impl std::fmt::Display for BlockError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                BlockError::Failed(failure) => write!(f, "render failed: {failure:?}"),
                BlockError::NoFiles => f.write_str("render answered with an empty file list"),
                BlockError::BadPath => f.write_str("render answered with an unusable path"),
                BlockError::WrongKind => f.write_str("render answered with another kind"),
                BlockError::Conversion => f.write_str("rendered PNG could not be converted"),
            }
        }
    }

    /// The clipboard block of `fmt` from a render answer; `png_fmt` is the registered
    /// PNG format (anything else of kind Image is CF_DIBV5, converted here).
    fn block_for(
        fmt: u32,
        png_fmt: u32,
        kind: RenderKind,
        rendered: Result<Rendered, FetchFailure>,
    ) -> Result<Bytes, BlockError> {
        match (rendered.map_err(BlockError::Failed)?, kind) {
            (Rendered::Files(paths), RenderKind::Files) if paths.is_empty() => {
                Err(BlockError::NoFiles)
            }
            (Rendered::Files(paths), RenderKind::Files) => encode_dropfiles(&paths)
                .map(Bytes::from)
                .ok_or(BlockError::BadPath),
            (Rendered::Png(png), RenderKind::Image) if fmt == png_fmt => Ok(png),
            (Rendered::Png(png), RenderKind::Image) => {
                match crate::clipboard::image::png_to_dibv5(&png) {
                    Ok(dib) if !dib.is_empty() => Ok(Bytes::from(dib)),
                    _ => Err(BlockError::Conversion),
                }
            }
            _ => Err(BlockError::WrongKind),
        }
    }

    /// Runs the render (unless cached) and the block encoding (`png_to_dibv5` included)
    /// on a helper thread and waits at most `RENDER_TIMEOUT` plus a grace: the window
    /// thread is never held longer, even by a render or a conversion that overruns (it
    /// then finishes, unheard, on its thread), and a panic cannot cross the window
    /// procedure. Also returns the rendered PNG, to be cached for the other image format.
    fn produce_bounded(
        source: Source,
        offer: OfferId,
        kind: RenderKind,
        fmt: u32,
        png_fmt: u32,
    ) -> (Result<Bytes, BlockError>, Option<Bytes>) {
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("hyphen-render".into())
            .spawn(move || {
                let rendered = match source {
                    Source::Cached(png) => Ok(Rendered::Png(png)),
                    Source::Render(render) => render.render(offer, kind),
                };
                let png = match &rendered {
                    Ok(Rendered::Png(png)) => Some(png.clone()),
                    _ => None,
                };
                let _ = tx.send((block_for(fmt, png_fmt, kind, rendered), png));
            });
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "render thread could not start");
            return (Err(BlockError::Failed(FetchFailure::Io)), None);
        }
        match rx.recv_timeout(RENDER_TIMEOUT + RENDER_GRACE) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                tracing::warn!(?kind, "render did not answer in time");
                (Err(BlockError::Failed(FetchFailure::Timeout)), None)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                (Err(BlockError::Failed(FetchFailure::SourceGone)), None)
            }
        }
    }

    /// `WM_RENDERALLFORMATS` / `clear_unrendered`: if our virtual files are still on
    /// the clipboard (never rendered: their bytes only come through this process),
    /// removes them; else, if a declared format of our offer is still unrendered and we
    /// still own the clipboard, empties it (never renders). With `offer`, only if the
    /// virtual files or the delayed formats are that offer's (the delayed formats are
    /// dropped whenever the clipboard content is replaced). Returns whether it did.
    fn empty_if_unrendered(state: &ThreadState, offer: Option<OfferId>) -> io::Result<bool> {
        if clear_virtual(state, offer)? {
            return Ok(true);
        }
        empty_while_unrendered(
            || {
                must_empty(
                    state
                        .deferred()
                        .as_ref()
                        .filter(|d| offer.is_none_or(|o| d.offer == o)),
                    &state.formats,
                )
            },
            || OpenGuard::open(state.hwnd),
            || {
                // SAFETY: plain FFI query, clipboard open by this thread.
                let owner = unsafe { GetClipboardOwner() }.ok();
                if owner != Some(state.hwnd) {
                    return Ok(false);
                }
                // SAFETY: clipboard open by this thread; the deferred lock is not
                // held (`WM_DESTROYCLIPBOARD` drops the `Deferred`).
                unsafe { EmptyClipboard()? };
                *state.deferred() = None;
                tracing::debug!("unrendered offer cleared from the clipboard");
                Ok(true)
            },
        )
    }

    /// Removes the text-like parts if the clipboard holds `offer` (or, with `None`, any
    /// origin), in one clipboard session; see `expire_plan`. A failure to put the image
    /// back leaves the clipboard empty and is returned.
    ///
    /// No `Locked` guard may be alive across `EmptyClipboard`, which frees the blocks:
    /// every block is copied in a scope that ends before it.
    fn expire_if_origin(state: &ThreadState, offer: Option<OfferId>) -> io::Result<bool> {
        let f = state.formats;
        let _guard = OpenGuard::open(state.hwnd)?;
        let parsed = {
            let block = data(f.origin);
            block.as_ref().and_then(|d| parse_origin(d.bytes()))
        };
        let present = available(f.origin).then_some(parsed);
        let matches = should_clear(offer, present);
        let text_like = available(CF_UNICODETEXT.0 as u32) || available(f.html) || available(f.rtf);
        if !(matches && text_like) {
            return Ok(false);
        }
        // Delayed formats of this very offer (we own the clipboard: a newer owner would
        // have dropped them through `WM_DESTROYCLIPBOARD`).
        let delayed: Option<Deferred> = state
            .deferred()
            .as_ref()
            .filter(|d| parsed == Some(d.offer))
            .cloned();
        let kept = match &delayed {
            Some(d) => kept_on_demand(&f, d),
            None => kept_inline(&f, parsed.is_some()),
        };
        let keep_any = !kept.data.is_empty() || !kept.redeclare.is_empty();
        match expire_plan(matches, text_like, keep_any) {
            ExpirePlan::Nothing => Ok(false),
            ExpirePlan::Empty => {
                // SAFETY: clipboard open by this thread; no block is locked.
                unsafe { EmptyClipboard()? };
                Ok(true)
            }
            ExpirePlan::KeepImage => {
                // SAFETY: clipboard open by this thread; no block is locked and the
                // deferred lock is not held (`WM_DESTROYCLIPBOARD` drops the `Deferred`).
                unsafe { EmptyClipboard()? };
                // KeepImage implies a parsed origin (`kept_png`, or `delayed` matched it).
                if let Some(origin) = parsed {
                    let put_back = put_all(&f, &origin, &kept.data)
                        .and_then(|()| declare_all(&kept.redeclare));
                    if let Err(e) = put_back {
                        tracing::warn!(
                            lost_formats = kept.data.len() + kept.redeclare.len(),
                            error = %e,
                            "received text expired but the image could not be put back"
                        );
                        return Err(e);
                    }
                    if let Some(d) = delayed {
                        let declared = deferred_formats(d.files, d.image, &f);
                        let rendered = kept
                            .data
                            .iter()
                            .map(|(slot, _)| f.of(*slot))
                            .filter(|fmt| declared.contains(fmt))
                            .collect();
                        let mut restored = Deferred { rendered, ..d };
                        restored.remember_png(None, &f);
                        *state.deferred() = Some(restored);
                    }
                }
                tracing::debug!(
                    formats = kept.data.len(),
                    delayed = kept.redeclare.len(),
                    "received text expired, image kept"
                );
                Ok(true)
            }
        }
    }

    /// What an expiry puts back after emptying: blocks copied out of the clipboard, and
    /// delayed formats to declare again.
    struct Kept {
        data: Vec<(Slot, Vec<u8>)>,
        redeclare: Vec<u32>,
    }

    /// Copies the block of `fmt`, at most `cap` bytes. The clipboard must be open; `fmt`
    /// must not be one of our unrendered delayed formats (reading it would render it).
    fn copy_block(fmt: u32, cap: usize) -> Option<Vec<u8>> {
        let block = data(fmt)?;
        block_fits(block.len, cap).then(|| block.bytes().to_vec())
    }

    /// Without delayed formats (plan 2's rule): a complete PNG of a parsed origin, with
    /// its CF_DIBV5; immediate CF_HDROP files with their drop effect.
    fn kept_inline(f: &Formats, origin_parsed: bool) -> Kept {
        let mut out = Vec::new();
        if origin_parsed && available(CF_HDROP.0 as u32) {
            if let Some(hdrop) = copy_block(CF_HDROP.0 as u32, MAX_HDROP_BYTES) {
                out.push((Slot::DropEffect, DROPEFFECT_COPY.to_le_bytes().to_vec()));
                out.push((Slot::Hdrop, hdrop));
            }
        }
        // A malformed origin cannot be re-applied: the PNG block is not even copied.
        let keep_png = if origin_parsed {
            let block = data(f.png);
            kept_png(true, block.as_ref().map(Locked::bytes))
        } else {
            None
        };
        if let Some(png) = keep_png {
            out.push((Slot::Png, png));
            let dib = copy_block(CF_DIBV5.0 as u32, crate::clipboard::image::MAX_DIB_BYTES);
            if let Some(dib) = dib {
                out.push((Slot::Dib, dib));
            }
        }
        Kept {
            data: out,
            redeclare: Vec::new(),
        }
    }

    /// With delayed formats: each declared one is copied when rendered, else declared
    /// again (nothing is rendered by an expiry); the drop effect goes with CF_HDROP.
    fn kept_on_demand(f: &Formats, d: &Deferred) -> Kept {
        let mut kept = Kept {
            data: Vec::new(),
            redeclare: Vec::new(),
        };
        if d.files {
            kept.data
                .push((Slot::DropEffect, DROPEFFECT_COPY.to_le_bytes().to_vec()));
        }
        for fmt in deferred_formats(d.files, d.image, f) {
            let (slot, cap) = if fmt == CF_HDROP.0 as u32 {
                (Slot::Hdrop, MAX_HDROP_BYTES)
            } else if fmt == f.png {
                (Slot::Png, super::MAX_PNG_BLOCK_BYTES)
            } else {
                (Slot::Dib, crate::clipboard::image::MAX_DIB_BYTES)
            };
            let copied = d
                .rendered
                .contains(&fmt)
                .then(|| copy_block(fmt, cap))
                .flatten();
            match copied {
                Some(bytes) => kept.data.push((slot, bytes)),
                None => kept.redeclare.push(fmt),
            }
        }
        kept
    }

    #[cfg(test)]
    mod deferred_tests {
        use super::*;
        use crate::clipboard::{RenderKind, Rendered};
        use crate::transfer::FetchFailure;

        struct Never;
        impl crate::clipboard::Render for Never {
            fn render(&self, _: OfferId, _: RenderKind) -> Result<Rendered, FetchFailure> {
                Err(FetchFailure::SourceGone)
            }
        }

        fn formats() -> Formats {
            Formats {
                origin: 0xC001,
                exclude_monitor: 0xC002,
                viewer_ignore: 0xC003,
                history: 0xC004,
                cloud: 0xC005,
                html: 0xC006,
                rtf: 0xC007,
                png: 0xC008,
                drop_effect: 0xC009,
            }
        }

        fn deferred(files: bool, image: bool, rendered: Vec<u32>) -> Deferred {
            Deferred {
                offer: OfferId([1; 16]),
                files,
                image,
                rendered,
                render: Arc::new(Never),
                png: None,
            }
        }

        #[test]
        fn deferred_formats_and_must_empty() {
            let f = formats();
            let (hdrop, dib) = (CF_HDROP.0 as u32, CF_DIBV5.0 as u32);
            assert_eq!(deferred_formats(true, false, &f), [hdrop]);
            assert_eq!(deferred_formats(false, true, &f), [f.png, dib]);
            assert_eq!(deferred_formats(true, true, &f), [hdrop, f.png, dib]);
            assert!(deferred_formats(false, false, &f).is_empty());

            assert!(!must_empty(None, &f));
            assert!(must_empty(Some(&deferred(true, false, vec![])), &f));
            assert!(!must_empty(Some(&deferred(true, false, vec![hdrop])), &f));
            assert!(!must_empty(
                Some(&deferred(true, true, vec![dib, hdrop, f.png])),
                &f
            ));
            assert!(must_empty(Some(&deferred(false, true, vec![dib])), &f));
            assert!(!must_empty(Some(&deferred(false, false, vec![])), &f));
        }

        /// The Win32 parts of `on_demand_parts`.
        fn win32_parts(
            content: &ClipboardContent,
            on_demand: OnDemand,
        ) -> io::Result<(WipedPayloads, Option<DelayedSpec>)> {
            match on_demand_parts(content, on_demand)? {
                Parts::Win32(p, d) => Ok((p, d)),
                Parts::Virtual(..) => panic!("Win32 parts expected"),
            }
        }

        #[test]
        fn on_demand_parts_add_the_drop_effect_with_cf_hdrop() {
            let on_demand_parts = win32_parts;
            let slots = |p: &WipedPayloads| p.0.iter().map(|(s, _)| *s).collect::<Vec<_>>();
            let deferred = |files, image| OnDemand::Deferred {
                files,
                image,
                render: Arc::new(Never),
            };
            let empty = ClipboardContent::default();
            let path = std::path::PathBuf::from(r"C:\x");

            let (p, d) = on_demand_parts(&empty, OnDemand::Files(vec![path.clone()])).unwrap();
            assert_eq!(slots(&p), [Slot::DropEffect, Slot::Hdrop]);
            assert_eq!(p.0[0].1, 1u32.to_le_bytes());
            assert_eq!(
                super::super::parse_dropfiles(&p.0[1].1).unwrap().paths,
                [path]
            );
            assert!(d.is_none());

            let (p, d) = on_demand_parts(&empty, deferred(true, false)).unwrap();
            assert_eq!(slots(&p), [Slot::DropEffect]);
            let d = d.unwrap();
            assert!(d.files && !d.image);

            let text = ClipboardContent::from_text("t");
            let (p, d) = on_demand_parts(&text, deferred(false, true)).unwrap();
            assert_eq!(slots(&p), [Slot::Text]);
            assert!(d.is_some_and(|d| d.image && !d.files));

            for nothing in [
                OnDemand::Files(vec![]),
                deferred(false, false),
                OnDemand::Files(vec![std::path::PathBuf::from("C:\\a\0b")]),
            ] {
                let err = on_demand_parts(&empty, nothing).err().unwrap();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            }
        }

        #[test]
        fn virtual_files_go_to_ole_and_carry_nothing_else() {
            use crate::clipboard::FileStream;
            use crate::transfer::manifest::{EntryKind, FileEntry};
            struct NoFile;
            impl OpenFile for NoFile {
                fn open(&self, _: OfferId, _: usize) -> Result<Box<dyn FileStream>, FetchFailure> {
                    Err(FetchFailure::SourceGone)
                }
            }
            let manifest = FileManifest::new(vec![FileEntry {
                path: vec!["a".into()],
                kind: EntryKind::File {
                    size: 1,
                    hash: None,
                },
            }])
            .unwrap();
            let files = || OnDemand::Virtual {
                manifest: manifest.clone(),
                open: Arc::new(NoFile),
            };
            match on_demand_parts(&ClipboardContent::default(), files()).unwrap() {
                Parts::Virtual(m, _) => assert_eq!(m, manifest),
                Parts::Win32(..) => panic!("virtual files are put by OLE"),
            }
            let err = on_demand_parts(&ClipboardContent::from_text("t"), files())
                .err()
                .unwrap();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        fn tiny_png() -> Bytes {
            use crate::clipboard::image::{encode_png, Rgba};
            let img = Rgba {
                width: 1,
                height: 1,
                pixels: vec![1, 2, 3, 255],
            };
            Bytes::from(encode_png(&img, 1 << 20).unwrap())
        }

        #[test]
        fn one_render_per_offer_image() {
            let f = formats();
            let dib = CF_DIBV5.0 as u32;
            let png = tiny_png();
            let mut d = deferred(false, true, vec![]);
            assert!(matches!(
                render_source(&d, RenderKind::Image),
                Source::Render(_)
            ));
            // PNG rendered first: cached for CF_DIBV5, which then needs no render.
            d.rendered.push(f.png);
            d.remember_png(Some(png.clone()), &f);
            match render_source(&d, RenderKind::Image) {
                Source::Cached(p) => assert_eq!(p, png),
                Source::Render(_) => panic!("the second image format must not render"),
            }
            // A file render never uses the image cache.
            assert!(matches!(
                render_source(&d, RenderKind::Files),
                Source::Render(_)
            ));
            // Both rendered: the cache is dropped.
            d.rendered.push(dib);
            d.remember_png(None, &f);
            assert!(d.png.is_none());
            // Without a declared image nothing is cached.
            let mut files = deferred(true, false, vec![CF_HDROP.0 as u32]);
            files.remember_png(Some(png), &f);
            assert!(files.png.is_none());
        }

        #[test]
        fn render_answers_become_blocks() {
            use std::path::PathBuf;
            let f = formats();
            let (hdrop, dib) = (CF_HDROP.0 as u32, CF_DIBV5.0 as u32);
            let png = tiny_png();
            let files = |p: Vec<PathBuf>| Ok(Rendered::Files(p));
            let block = block_for(hdrop, f.png, RenderKind::Files, files(vec![r"C:\a".into()]));
            assert_eq!(
                super::super::parse_dropfiles(&block.unwrap())
                    .unwrap()
                    .paths,
                [PathBuf::from(r"C:\a")]
            );
            assert_eq!(
                block_for(hdrop, f.png, RenderKind::Files, files(vec![])),
                Err(BlockError::NoFiles)
            );
            assert_eq!(
                block_for(hdrop, f.png, RenderKind::Files, files(vec![PathBuf::new()])),
                Err(BlockError::BadPath)
            );
            assert_ne!(
                BlockError::NoFiles.to_string(),
                BlockError::WrongKind.to_string()
            );
            let as_png = Ok(Rendered::Png(png.clone()));
            assert_eq!(
                block_for(f.png, f.png, RenderKind::Image, as_png.clone()),
                Ok(png.clone())
            );
            let dib_block = block_for(dib, f.png, RenderKind::Image, as_png.clone()).unwrap();
            let rgba = crate::clipboard::image::dib_to_rgba(&dib_block).unwrap();
            assert_eq!(rgba.pixels, [1, 2, 3, 255]);
            assert_eq!(
                block_for(
                    dib,
                    f.png,
                    RenderKind::Image,
                    Ok(Rendered::Png(Bytes::from_static(b"junk")))
                ),
                Err(BlockError::Conversion)
            );
            assert_eq!(
                block_for(hdrop, f.png, RenderKind::Files, as_png),
                Err(BlockError::WrongKind)
            );
            assert_eq!(
                block_for(f.png, f.png, RenderKind::Image, Err(FetchFailure::Timeout)),
                Err(BlockError::Failed(FetchFailure::Timeout))
            );
        }

        #[test]
        fn render_kinds_follow_the_format() {
            let f = formats();
            assert_eq!(render_kind(CF_HDROP.0 as u32, &f), Some(RenderKind::Files));
            assert_eq!(render_kind(f.png, &f), Some(RenderKind::Image));
            assert_eq!(render_kind(CF_DIBV5.0 as u32, &f), Some(RenderKind::Image));
            assert_eq!(render_kind(CF_UNICODETEXT.0 as u32, &f), None);
        }
    }

    /// No clipboard is touched: a window of the test's own thread stands in for the
    /// clipboard thread's.
    #[cfg(test)]
    mod retry_pause_tests {
        use super::*;
        use ::windows::Win32::UI::WindowsAndMessaging::{GetQueueStatus, SendMessageW, PM_REMOVE};

        const WM_ASK: u32 = WM_APP + 0x51;

        thread_local! {
            static ANSWERED: Cell<u32> = const { Cell::new(0) };
        }

        unsafe extern "system" fn counting_wnd_proc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            if msg == WM_ASK {
                ANSWERED.set(ANSWERED.get() + 1);
                return LRESULT(0);
            }
            // SAFETY: default processing.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }

        /// A message-only window of the calling thread that counts `WM_ASK`.
        fn counting_window() -> HWND {
            // SAFETY: FFI calls with valid arguments; registering the class twice is
            // harmless.
            unsafe {
                let instance = GetModuleHandleW(None).unwrap();
                let class = w!("HyphenRetryPauseTest");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(counting_wnd_proc),
                    hInstance: instance.into(),
                    lpszClassName: class,
                    ..Default::default()
                };
                RegisterClassW(&wc);
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class,
                    w!("retry pause test"),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    Some(instance.into()),
                    None,
                )
                .unwrap()
            }
        }

        /// The application holding a busy clipboard may be waiting for this thread
        /// to answer it: it lets go only once answered.
        #[test]
        fn a_retry_pause_answers_a_message_sent_to_this_thread() {
            let hwnd = counting_window();
            let target = hwnd.0 as isize;
            let holder = std::thread::spawn(move || {
                // SAFETY: returns once the window's thread has answered.
                unsafe { SendMessageW(HWND(target as *mut _), WM_ASK, None, None) };
            });
            // Until the message waits for us (this query answers nothing).
            let started = std::time::Instant::now();
            // SAFETY: plain FFI query.
            while unsafe { GetQueueStatus(QS_SENDMESSAGE) } >> 16 == 0 {
                // Generous: only a loaded machine starting the thread late.
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(10),
                    "nothing was sent"
                );
                std::thread::yield_now();
            }

            let paused = std::time::Instant::now();
            retry_pause();
            let waited = paused.elapsed();
            let answered = ANSWERED.get();

            // Whatever happened, let the sender return before judging.
            let mut msg = MSG::default();
            while !holder.is_finished() {
                // SAFETY: this thread's queue.
                unsafe {
                    while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                        DispatchMessageW(&msg);
                    }
                }
                std::thread::yield_now();
            }
            holder.join().unwrap();
            // SAFETY: window of this thread.
            unsafe { DestroyWindow(hwnd).unwrap() };
            assert_eq!(answered, 1, "the sender was left waiting through the pause");
            assert!(waited >= OPEN_RETRY_DELAY, "shortened pause: {waited:?}");
        }

        /// Only sent messages: a posted one (a request, `WM_CLIPBOARDUPDATE`,
        /// `WM_CLOSE`) would start another operation in the middle of this one.
        #[test]
        fn a_retry_pause_leaves_posted_messages_queued() {
            let hwnd = counting_window();
            // SAFETY: window of this thread.
            unsafe { PostMessageW(Some(hwnd), WM_ASK, WPARAM(0), LPARAM(0)).unwrap() };
            retry_pause();
            assert_eq!(ANSWERED.get(), 0, "a posted message ran during the pause");
            let mut msg = MSG::default();
            // SAFETY: this thread's queue and window.
            unsafe {
                assert!(PeekMessageW(&mut msg, Some(hwnd), WM_ASK, WM_ASK, PM_REMOVE).as_bool());
                DestroyWindow(hwnd).unwrap();
            }
        }
    }

    #[cfg(test)]
    mod hook_tests {
        use super::*;

        #[test]
        fn the_reread_hook_forgets_the_window_before_it_is_destroyed() {
            let cb = WindowsClipboard::start().unwrap();
            let hook = cb.hook_window.clone();
            assert_eq!(*hook.lock().unwrap(), cb.hwnd);
            let gate = cb.image_gate().unwrap();
            assert!(gate.acquire_or_defer());
            assert!(!gate.acquire_or_defer()); // deferred: the release re-reads
            drop(cb);
            // The window is gone (its handle may be reused): the late release must not
            // post to it.
            assert_eq!(*hook.lock().unwrap(), 0);
            gate.release();
        }

        #[test]
        fn a_poisoned_hook_lock_is_still_reset() {
            let cb = WindowsClipboard::start().unwrap();
            let hook = cb.hook_window.clone();
            let poisoner = hook.clone();
            let _ = std::thread::spawn(move || {
                let _held = poisoner.lock().unwrap();
                panic!("poison the hook lock (test)");
            })
            .join();
            assert!(hook.is_poisoned());
            drop(cb);
            assert_eq!(*hook.lock().unwrap_or_else(PoisonError::into_inner), 0);
            // The re-read hook still works (and posts nothing) on a poisoned lock.
            let gate = ImageGate::new(|| {});
            gate.release();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Markers;
    use super::*;

    fn le(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|u| u.to_le_bytes()).collect()
    }

    /// Item C: the clear of our virtual files checks that our object is still
    /// the clipboard's before every attempt, so another application's copy
    /// made between two attempts is never emptied.
    #[test]
    fn clearing_virtual_files_rechecks_before_every_attempt() {
        use std::cell::{Cell, RefCell};
        const BUSY: &str = "busy";
        // (current before each check, outcome of each attempt) -> result,
        // attempts made, pauses.
        let run = |current: Vec<bool>, attempts: Vec<Result<(), &'static str>>| {
            let checks = RefCell::new(current.into_iter());
            let outcomes = RefCell::new(attempts.into_iter());
            let (made, pauses) = (Cell::new(0), Cell::new(0));
            let got = clear_while_current(
                || checks.borrow_mut().next().expect("checked once too often"),
                || {
                    made.set(made.get() + 1);
                    outcomes.borrow_mut().next().expect("one attempt too many")
                },
                |e| *e == BUSY,
                || pauses.set(pauses.get() + 1),
            );
            (got, made.get(), pauses.get())
        };
        // Not ours from the start: nothing attempted.
        assert_eq!(run(vec![false], vec![]), (Ok(false), 0, 0));
        // Ours: cleared at once.
        assert_eq!(run(vec![true], vec![Ok(())]), (Ok(true), 1, 0));
        // Busy, then another application copied: no second attempt.
        assert_eq!(run(vec![true, false], vec![Err(BUSY)]), (Ok(false), 1, 1));
        // Busy, still ours: retried and cleared.
        assert_eq!(
            run(vec![true, true, true], vec![Err(BUSY), Err(BUSY), Ok(())]),
            (Ok(true), 3, 2)
        );
        // Busy every time: given up after `OPEN_RETRIES` attempts.
        let n = OPEN_RETRIES as usize;
        assert_eq!(
            run(vec![true; n], vec![Err(BUSY); n]),
            (Err(BUSY), n, n - 1)
        );
        // Another error: not retried.
        assert_eq!(run(vec![true], vec![Err("denied")]), (Err("denied"), 1, 0));
    }

    /// The sequence number reported for an OLE write is the one read after it only if
    /// our object was still the clipboard's once that number was read: another
    /// application copying in between would otherwise have its newer copy taken for
    /// our write and never shared. Else the number read before the write is reported:
    /// it covers what was read before the write and no later copy.
    #[test]
    fn a_write_replaced_before_its_sequence_is_read_reports_the_earlier_one() {
        use std::cell::RefCell;
        let run = |ours: bool| {
            let order = RefCell::new(Vec::new());
            let got = write_seq(
                10,
                || {
                    order.borrow_mut().push("read");
                    12
                },
                || {
                    order.borrow_mut().push("check");
                    ours
                },
            );
            (got, order.into_inner())
        };
        // The check comes after the read: a copy between the two is seen.
        assert_eq!(run(true), (12, vec!["read", "check"]));
        assert_eq!(run(false), (10, vec!["read", "check"]));
    }

    /// Waiting for a busy clipboard answers other programs, so the last unrendered
    /// format may be rendered (pasted) while it is being opened: nothing pasted is
    /// ever emptied.
    #[test]
    fn delayed_formats_rendered_while_opening_are_not_emptied() {
        use std::cell::Cell;
        // (unrendered before opening, unrendered once open) -> result, times emptied.
        let run = |before: bool, once_open: bool| {
            let (unrendered, emptied) = (Cell::new(before), Cell::new(0));
            let got = empty_while_unrendered(
                || unrendered.get(),
                || {
                    unrendered.set(once_open);
                    Ok(())
                },
                || {
                    emptied.set(emptied.get() + 1);
                    Ok(true)
                },
            );
            (got.unwrap(), emptied.get())
        };
        assert_eq!(run(true, true), (true, 1));
        assert_eq!(
            run(true, false),
            (false, 0),
            "pasted meanwhile, then emptied"
        );
        assert_eq!(run(false, false), (false, 0));
        // Nothing unrendered: the clipboard is not even opened.
        let opened = Cell::new(false);
        let got = empty_while_unrendered(
            || false,
            || {
                opened.set(true);
                Ok(())
            },
            || Ok(true),
        );
        assert!(!got.unwrap() && !opened.get());
    }

    #[test]
    fn text_is_cut_at_first_nul() {
        let bytes = le(&"ab\0cd".encode_utf16().chain([0]).collect::<Vec<_>>());
        assert_eq!(decode_unicode_text(&bytes), "ab");
    }

    #[test]
    fn lone_surrogate_is_replaced() {
        assert_eq!(decode_unicode_text(&le(&[0xD800, 0x41, 0])), "\u{FFFD}A");
    }

    #[test]
    fn text_without_nul_stops_at_buffer_end_and_odd_byte_is_ignored() {
        let mut bytes = le(&"héllo €".encode_utf16().collect::<Vec<_>>());
        bytes.push(0x41);
        assert_eq!(decode_unicode_text(&bytes), "héllo €");
        assert_eq!(decode_unicode_text(&[]), "");
    }

    #[test]
    fn origin_needs_at_least_16_bytes_and_uses_the_first_16() {
        use super::super::OfferId;
        assert_eq!(parse_origin(&[3; 16]), Some(OfferId([3; 16])));
        assert_eq!(parse_origin(&[3; 15]), None);
        assert_eq!(parse_origin(&[]), None);
        // GlobalSize may round the block up.
        let mut rounded = [3u8; 32];
        rounded[16..].fill(0xFF);
        assert_eq!(parse_origin(&rounded), Some(OfferId([3; 16])));
    }

    #[test]
    fn join_is_bounded_for_a_hung_thread() {
        let quick = std::thread::spawn(|| {});
        assert!(join_bounded(quick, Duration::from_secs(2)));
        let (_keep, hold) = std::sync::mpsc::channel::<()>();
        let hung = std::thread::spawn(move || {
            let _ = hold.recv_timeout(Duration::from_secs(10));
        });
        let start = std::time::Instant::now();
        assert!(!join_bounded(hung, Duration::from_millis(100)));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    fn tiny_png() -> Vec<u8> {
        use crate::clipboard::image::{encode_png, Rgba};
        let img = Rgba {
            width: 2,
            height: 2,
            pixels: vec![
                255, 0, 0, 255, 0, 255, 0, 255, //
                0, 0, 255, 255, 10, 20, 30, 255,
            ],
        };
        encode_png(&img, 1 << 20).unwrap()
    }

    fn full_content() -> ClipboardContent {
        ClipboardContent {
            text: Some("t".into()),
            html: Some(crate::clipboard::Html {
                markup: "<b>x</b>".into(),
                fragment: 0..8,
                source_url: None,
            }),
            rtf: Some(b"{\\rtf1 r}".to_vec()),
            png: Some(tiny_png()),
        }
    }

    fn slots(p: &[(Slot, Vec<u8>)]) -> Vec<Slot> {
        p.iter().map(|(s, _)| *s).collect()
    }

    use super::super::ClipboardContent;

    #[test]
    fn payloads_follow_content() {
        use super::super::html::parse_cf_html;
        assert_eq!(
            slots(&payloads(&ClipboardContent::from_text("t"))),
            [Slot::Text]
        );
        assert!(payloads(&ClipboardContent::default()).is_empty());

        let full = payloads(&full_content());
        assert_eq!(
            slots(&full),
            [Slot::Png, Slot::Dib, Slot::Rtf, Slot::Html, Slot::Text]
        );
        assert_eq!(full[0].1, tiny_png());
        let dib = crate::clipboard::image::dib_to_rgba(&full[1].1).unwrap();
        assert_eq!((dib.width, dib.height), (2, 2));
        assert_eq!(full[2].1, b"{\\rtf1 r}\0");
        let html = parse_cf_html(&full[3].1).unwrap();
        assert_eq!(&html.markup[html.fragment.clone()], "<b>x</b>");
        assert_eq!(full[4].1, encode_unicode_text("t"));

        let mut junk = ClipboardContent::from_text("t");
        junk.png = Some(b"junk".to_vec());
        assert_eq!(slots(&payloads(&junk)), [Slot::Text]);

        // An invalid Html pivot is skipped rather than written malformed.
        let mut bad_html = ClipboardContent::from_text("t");
        bad_html.html = Some(crate::clipboard::Html {
            markup: String::new(),
            fragment: 0..0,
            source_url: None,
        });
        assert_eq!(slots(&payloads(&bad_html)), [Slot::Text]);
    }

    /// Runs `write_formats` with the payloads of `full_content()` against a fake
    /// clipboard whose `fail_at`-th put (1-based) fails. Returns the slots successfully
    /// put and whether the clipboard was emptied.
    fn fake_write(fail_at: Option<usize>) -> (std::io::Result<()>, Vec<Slot>, bool) {
        let payloads = payloads(&full_content());
        let mut stored = Vec::new();
        let mut calls = 0;
        let mut emptied = false;
        let result = write_formats(
            &crate::clipboard::OfferId([3; 16]),
            &payloads,
            &mut |slot, _| {
                calls += 1;
                if Some(calls) == fail_at {
                    return Err(std::io::Error::other("injected"));
                }
                stored.push(slot);
                Ok(())
            },
            &mut || emptied = true,
        );
        (result, stored, emptied)
    }

    const TAGS: [Slot; 3] = [Slot::Origin, Slot::History, Slot::Cloud];

    #[test]
    fn remote_write_sets_tags_before_content_and_text_last() {
        let (result, stored, emptied) = fake_write(None);
        assert!(result.is_ok() && !emptied);
        assert_eq!(
            stored,
            [
                Slot::Origin,
                Slot::History,
                Slot::Cloud,
                Slot::Png,
                Slot::Dib,
                Slot::Rtf,
                Slot::Html,
                Slot::Text
            ]
        );
    }

    #[test]
    fn failed_remote_write_empties_the_clipboard() {
        for fail_at in 1..=8 {
            let (result, stored, emptied) = fake_write(Some(fail_at));
            assert!(result.is_err(), "put #{fail_at}");
            assert!(emptied, "put #{fail_at}: clipboard must be emptied");
            assert_eq!(stored.len(), fail_at - 1);
            // No content slot before all three tags.
            if let Some(first_content) = stored.iter().position(|s| !TAGS.contains(s)) {
                assert!(first_content >= 3, "put #{fail_at}: content before tags");
                assert_eq!(stored[..3], TAGS);
            }
        }
    }

    #[test]
    fn expire_plan_table() {
        use ExpirePlan::*;
        assert_eq!(expire_plan(false, true, true), Nothing);
        assert_eq!(expire_plan(true, false, true), Nothing);
        assert_eq!(expire_plan(true, true, false), Empty);
        assert_eq!(expire_plan(true, true, true), KeepImage);
        assert_eq!(expire_plan(false, false, false), Nothing);
        assert_eq!(expire_plan(true, false, false), Nothing);
    }

    #[test]
    fn keep_image_needs_parsed_origin_and_complete_png() {
        let png = tiny_png();
        assert_eq!(kept_png(true, Some(&png)), Some(png.clone()));
        assert_eq!(kept_png(false, Some(&png)), None, "malformed origin");
        assert_eq!(kept_png(true, None), None, "no PNG block");
        assert_eq!(
            kept_png(true, Some(&png[..png.len() - 1])),
            None,
            "cut IEND"
        );
        let mut rounded = png.clone();
        rounded.extend_from_slice(&[0; 13]);
        assert_eq!(
            kept_png(true, Some(&rounded)),
            Some(png.clone()),
            "GlobalSize rounding is trimmed off"
        );
    }

    #[test]
    fn expiry_decision_from_the_clipboard_state() {
        use ExpirePlan::*;
        let png = tiny_png();
        let cut = &png[..png.len() - 1];
        let plan = |matches, text_like, origin_parsed, block: Option<&[u8]>| {
            expire_plan(matches, text_like, kept_png(origin_parsed, block).is_some())
        };
        assert_eq!(plan(true, true, true, Some(&png)), KeepImage);
        assert_eq!(plan(true, true, true, Some(cut)), Empty, "truncated PNG");
        assert_eq!(plan(true, true, false, Some(&png)), Empty, "malformed tag");
        assert_eq!(plan(true, true, true, None), Empty);
        assert_eq!(plan(true, false, true, Some(&png)), Nothing, "image only");
        assert_eq!(plan(false, true, true, Some(&png)), Nothing, "other offer");
    }

    #[test]
    fn png_block_is_trimmed_then_checked_against_the_transfer_cap() {
        use crate::config::MAX_INLINE_BYTES;
        use crate::transfer::MAX_TRANSFER_BYTES;
        let cap = MAX_TRANSFER_BYTES as usize;
        let png = tiny_png();
        let mut rounded = png.clone();
        rounded.extend_from_slice(&[0; 7]);
        assert_eq!(read_png_block(&rounded), PngRead::Image(&png[..]));
        assert_eq!(read_png_block(b"junk"), PngRead::Invalid);
        // A whole block past the cap is oversized without being walked.
        assert_eq!(MAX_PNG_BLOCK_BYTES, cap + 4096);
        let huge = vec![0u8; MAX_PNG_BLOCK_BYTES + 1];
        assert_eq!(read_png_block(&huge), PngRead::Oversized);
        // Over the inline budget: still read (it is offered on demand).
        let large = png_with_padding(MAX_INLINE_BYTES + 1);
        assert_eq!(read_png_block(&large), PngRead::Image(&large[..]));
        // Within the block cap but the PNG itself is larger than the transfer cap.
        let big = png_with_padding(cap + 1);
        assert_eq!(big.len(), cap + 1);
        assert_eq!(read_png_block(&big), PngRead::Oversized);
        drop(big);
        let max = png_with_padding(cap);
        assert_eq!(read_png_block(&max), PngRead::Image(&max[..]));
    }

    /// `tiny_png()` with a padding chunk inserted before IEND so that the whole PNG is
    /// exactly `len` bytes (the CRC is not checked by `trim_png`).
    fn png_with_padding(len: usize) -> Vec<u8> {
        let png = tiny_png();
        let iend = png.len() - 12;
        let pad = len - png.len() - 12;
        let mut out = png[..iend].to_vec();
        out.extend_from_slice(&(pad as u32).to_be_bytes());
        out.extend_from_slice(b"tEXt");
        out.resize(out.len() + pad + 4, b'p');
        out.extend_from_slice(&png[iend..]);
        out
    }

    #[test]
    fn rich_blocks_are_read_only_for_unmarked_local_content() {
        let none = Markers::default();
        let marked = Markers {
            history_disabled: true,
            ..Default::default()
        };
        assert!(read_rich(false, &none));
        assert!(!read_rich(true, &none), "our own write");
        assert!(!read_rich(false, &marked), "privacy markers");
    }

    #[test]
    fn block_caps_include_global_size_headroom() {
        use super::super::html::{MAX_CF_HTML_BYTES, MAX_RTF_BLOCK_BYTES};
        assert!(block_fits(MAX_RTF_BLOCK_BYTES, MAX_RTF_BLOCK_BYTES));
        assert!(!block_fits(MAX_RTF_BLOCK_BYTES + 1, MAX_RTF_BLOCK_BYTES));
        assert!(block_fits(MAX_CF_HTML_BYTES, MAX_CF_HTML_BYTES));
        assert!(!dib_block_oversized(super::super::image::MAX_DIB_BYTES));
        assert!(dib_block_oversized(super::super::image::MAX_DIB_BYTES + 1));
    }

    #[test]
    /// Checks that `wipe_text_like` (what `Drop` calls) runs `zeroize` on exactly the
    /// text-like buffers: `Vec::zeroize` zeroes then clears, observed as empty buffers.
    /// The zeroing of the freed memory itself is zeroize's guarantee, not observed here.
    fn wipe_text_like_zeroizes_only_text_like_buffers() {
        let mut p = WipedPayloads(payloads(&full_content()));
        p.wipe_text_like();
        for (slot, bytes) in &p.0 {
            match slot {
                Slot::Rtf | Slot::Html | Slot::Text => assert!(bytes.is_empty(), "{slot:?}"),
                _ => assert!(!bytes.is_empty(), "{slot:?}"),
            }
        }
    }

    #[test]
    fn text_encoding_is_nul_terminated_and_exactly_sized() {
        let bytes = encode_unicode_text("é€");
        assert_eq!(bytes, [0xE9, 0, 0xAC, 0x20, 0, 0]);
        assert_eq!(bytes.capacity(), bytes.len());
        assert_eq!(decode_unicode_text(&bytes), "é€");
    }

    #[test]
    fn clear_rules() {
        use crate::clipboard::OfferId;
        let (x, y) = (OfferId([1; 16]), OfferId([2; 16]));
        assert!(!should_clear(Some(x), None));
        assert!(!should_clear(None, None), "no origin format: local content");
        assert!(should_clear(Some(x), Some(Some(x))));
        assert!(!should_clear(Some(x), Some(Some(y))));
        assert!(!should_clear(Some(x), Some(None)));
        assert!(should_clear(None, Some(Some(y))));
        assert!(
            should_clear(None, Some(None)),
            "malformed tag is still ours"
        );
    }

    #[test]
    fn markers_fail_closed() {
        let zero = 0u32.to_ne_bytes();
        let one = 1u32.to_ne_bytes();
        assert!(!dword_marker_set(false, None), "absent format: not marked");
        assert!(dword_marker_set(true, Some(&zero)));
        assert!(!dword_marker_set(true, Some(&one)));
        assert!(dword_marker_set(true, None), "present but unreadable");
        assert!(
            dword_marker_set(true, Some(&[1, 0])),
            "shorter than a DWORD"
        );
        assert!(dword_marker_set(true, Some(&[])));
    }

    #[test]
    fn text_above_4_mib_plus_nul_is_oversized() {
        assert!(!text_block_oversized(0));
        assert!(!text_block_oversized(4 * 1024 * 1024 + 2));
        assert!(text_block_oversized(4 * 1024 * 1024 + 3));
        // The largest shareable UTF-8 text (2 MiB of ASCII) fits.
        assert!(!text_block_oversized(
            encode_unicode_text(&"a".repeat(crate::config::MAX_INLINE_BYTES)).len()
        ));
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn dropfiles_roundtrip_and_layout() {
        use std::path::PathBuf;
        let paths = vec![PathBuf::from(r"C:\a\é.txt"), PathBuf::from(r"D:\b")];
        let bytes = encode_dropfiles(&paths).unwrap();
        assert_eq!(u32_at(&bytes, 0), 20, "pFiles");
        assert_eq!(u32_at(&bytes, 8), 0, "pt.y");
        assert_eq!(u32_at(&bytes, 12), 0, "fNC");
        assert_eq!(u32_at(&bytes, 16), 1, "fWide");
        assert!(bytes.ends_with(&[0, 0, 0, 0]));
        // Header + "C:\a\é.txt\0" + "D:\b\0" + "\0", in UTF-16.
        assert_eq!(bytes.len(), 20 + 2 * (11 + 5 + 1));
        assert_eq!(
            parse_dropfiles(&bytes),
            Some(crate::clipboard::FileDrop {
                paths: paths.clone(),
                truncated: false,
            })
        );
        // GlobalSize rounding: trailing bytes after the terminator are ignored.
        let mut rounded = bytes.clone();
        rounded.extend_from_slice(&[0xAB; 6]);
        assert_eq!(parse_dropfiles(&rounded).unwrap().paths, paths);
    }

    #[test]
    fn dropfiles_refuse_unlistable_paths() {
        use std::path::PathBuf;
        assert_eq!(encode_dropfiles(&[]), None, "no path");
        assert_eq!(
            encode_dropfiles(&[PathBuf::from(r"C:\a"), PathBuf::new()]),
            None,
            "empty path"
        );
        assert_eq!(
            encode_dropfiles(&[PathBuf::from("C:\\a\0b")]),
            None,
            "interior NUL"
        );
    }

    #[test]
    fn hostile_dropfiles_are_none() {
        use std::path::PathBuf;
        let valid = encode_dropfiles(&[PathBuf::from(r"C:\a"), PathBuf::from(r"C:\b")]).unwrap();
        let with = |at: usize, v: u32| {
            let mut b = valid.clone();
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            b
        };
        assert_eq!(
            parse_dropfiles(&with(0, valid.len() as u32 + 2)),
            None,
            "pFiles past the end"
        );
        assert_eq!(
            parse_dropfiles(&with(0, 4)),
            None,
            "pFiles inside the header"
        );
        assert_eq!(parse_dropfiles(&with(0, 21)), None, "pFiles misaligned");
        assert_eq!(parse_dropfiles(&with(16, 0)), None, "ANSI list (fWide = 0)");
        assert_eq!(
            parse_dropfiles(&valid[..valid.len() - 2]),
            None,
            "missing final terminator"
        );
        assert_eq!(
            parse_dropfiles(&valid[..valid.len() - 1]),
            None,
            "odd length cutting the final terminator"
        );
        // An odd length whose extra byte follows a complete terminator is GlobalSize
        // rounding: the list is read, the stray byte ignored.
        let mut odd = valid.clone();
        odd.push(0x5A);
        assert_eq!(odd.len() % 2, 1);
        assert_eq!(
            parse_dropfiles(&odd).map(|d| d.paths),
            Some(vec![PathBuf::from(r"C:\a"), PathBuf::from(r"C:\b")]),
            "odd length with its terminator"
        );
        assert_eq!(parse_dropfiles(&[]), None, "empty");
        assert_eq!(parse_dropfiles(&valid[..19]), None, "short header");
        let mut no_path = valid[..20].to_vec();
        no_path.extend_from_slice(&[0, 0]);
        assert_eq!(parse_dropfiles(&no_path), None, "no path");
        // Never panics on mutations of a valid block (bytes flipped, cut or extended).
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..2000 {
            let mut b = valid.clone();
            for _ in 0..1 + next() % 4 {
                let i = (next() as usize) % b.len();
                b[i] = next() as u8;
            }
            match next() % 3 {
                0 => b.truncate((next() as usize) % (b.len() + 1)),
                1 => {
                    let n = next() % 8;
                    for _ in 0..n {
                        b.push(next() as u8);
                    }
                }
                _ => {}
            }
            if let Some(drop) = parse_dropfiles(&b) {
                // A flipped unit can split a path: still bounded by the block.
                assert!(!drop.paths.is_empty() && drop.paths.len() <= b.len() / 4);
                assert!(drop.paths.iter().all(|p| !p.as_os_str().is_empty()));
            }
        }
    }

    #[test]
    fn more_than_max_entries_is_truncated() {
        use crate::transfer::MAX_ENTRIES;
        use std::path::PathBuf;
        let paths: Vec<PathBuf> = (0..MAX_ENTRIES + 1)
            .map(|i| PathBuf::from(format!(r"C:\{i}")))
            .collect();
        let drop = parse_dropfiles(&encode_dropfiles(&paths).unwrap()).unwrap();
        assert!(drop.truncated);
        assert_eq!(drop.paths.len(), MAX_ENTRIES);
        assert_eq!(drop.paths[..], paths[..MAX_ENTRIES]);
        let exact = parse_dropfiles(&encode_dropfiles(&paths[..MAX_ENTRIES]).unwrap()).unwrap();
        assert!(!exact.truncated && exact.paths.len() == MAX_ENTRIES);
    }

    mod properties {
        use super::super::{encode_dropfiles, parse_dropfiles};
        use crate::transfer::MAX_ENTRIES;
        use proptest::prelude::*;
        use std::path::PathBuf;

        fn config() -> proptest::test_runner::Config {
            proptest::test_runner::Config {
                cases: 256,
                failure_persistence: None,
                ..Default::default()
            }
        }

        /// A valid list of 1–4 paths, then overwrites, a cut and appended bytes.
        fn mutated_block() -> impl Strategy<Value = Vec<u8>> {
            (
                prop::collection::vec("[A-Za-z]:\\\\[a-z\u{e9}]{0,6}", 1..=4),
                prop::collection::vec((any::<usize>(), any::<u8>()), 0..=8),
                prop::option::of(any::<usize>()),
                prop::collection::vec(any::<u8>(), 0..8),
            )
                .prop_map(|(paths, overwrites, cut, tail)| {
                    let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
                    let mut b = encode_dropfiles(&paths).unwrap();
                    for (at, v) in overwrites {
                        let i = at % b.len();
                        b[i] = v;
                    }
                    if let Some(at) = cut {
                        b.truncate(at % (b.len() + 1));
                    }
                    b.extend_from_slice(&tail);
                    b
                })
        }

        /// A well-formed header and up to 12 000 one-unit paths: past `MAX_ENTRIES`.
        fn many_paths() -> impl Strategy<Value = Vec<u8>> {
            (9_990usize..12_000, any::<bool>()).prop_map(|(n, terminated)| {
                let mut b = encode_dropfiles(&[PathBuf::from("x")]).unwrap();
                b.truncate(20);
                for _ in 0..n {
                    b.extend_from_slice(&[b'x', 0, 0, 0]);
                }
                if terminated {
                    b.extend_from_slice(&[0, 0]);
                }
                b
            })
        }

        /// The generators of property 8 reach parsed lists, including truncated
        /// ones past `MAX_ENTRIES` (deterministic seed).
        #[test]
        fn dropfiles_generators_reach_parsed_lists() {
            use proptest::strategy::ValueTree;
            use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};
            let mut runner = TestRunner::new_with_rng(
                Default::default(),
                TestRng::deterministic_rng(RngAlgorithm::ChaCha),
            );
            let parsed = (0..200)
                .filter(|_| {
                    let b = mutated_block().new_tree(&mut runner).unwrap().current();
                    parse_dropfiles(&b).is_some()
                })
                .count();
            let truncated = (0..20)
                .filter(|_| {
                    let b = many_paths().new_tree(&mut runner).unwrap().current();
                    parse_dropfiles(&b).is_some_and(|d| d.truncated)
                })
                .count();
            assert!(parsed >= 20, "parsed {parsed}/200");
            assert!(truncated >= 2, "truncated {truncated}/20");
        }

        proptest! {
            #![proptest_config(config())]

            /// 8. No panic; a parsed list holds 1..=MAX_ENTRIES paths, none empty.
            #[test]
            fn parsed_drop_lists_are_bounded_and_have_no_empty_path(
                block in prop_oneof![
                    2 => prop::collection::vec(any::<u8>(), 0..256),
                    4 => mutated_block(),
                    1 => many_paths(),
                ],
            ) {
                if let Some(drop) = parse_dropfiles(&block) {
                    prop_assert!(!drop.paths.is_empty() && drop.paths.len() <= MAX_ENTRIES);
                    prop_assert!(drop.paths.iter().all(|p| !p.as_os_str().is_empty()));
                    // Truncation only ever drops paths beyond the cap.
                    prop_assert!(!drop.truncated || drop.paths.len() == MAX_ENTRIES);
                }
            }
        }
    }

    #[test]
    fn only_a_zero_dword_disables() {
        assert!(dword_is_zero(&0u32.to_ne_bytes()));
        assert!(!dword_is_zero(&1u32.to_ne_bytes()));
        assert!(!dword_is_zero(&[0, 0]));
    }
}
