//! Real Windows clipboard adapter.
//!
//! One dedicated OS thread owns a message-only window (`HWND_MESSAGE`) registered with
//! `AddClipboardFormatListener`. Every clipboard read and write happens on that thread:
//! it will be the clipboard owner for delayed rendering later on. `write_remote` and
//! `expire_text_if_origin` send a request over a channel, wake the thread with a posted
//! `WM_APP` message and block until it answers.
//!
//! Clipboard text is never logged; temporary UTF-16 buffers are wiped after use.

use std::time::Duration;

/// Registered clipboard format holding the 16 bytes of the offer we wrote.
pub const ORIGIN_FORMAT: &str = "ShareMyGlue.Origin";
/// Attempts at `OpenClipboard` before giving up on one operation.
pub const OPEN_RETRIES: u32 = 5;
/// Delay between two `OpenClipboard` attempts.
pub const OPEN_RETRY_DELAY: Duration = Duration::from_millis(20);
/// Longest wait for the clipboard thread to answer `write_remote` / `expire_text_if_origin`.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(5);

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
    Text,
}

/// Sets every format of a remote write, on an open and emptied clipboard.
///
/// The origin and both privacy markers go first and the text last. If any `put` fails,
/// `empty` is called before returning the error, so the clipboard is never published
/// with the text but without its origin tag or its privacy markers.
#[cfg_attr(not(windows), allow(dead_code))]
fn write_formats(
    offer: &super::OfferId,
    text: Option<&str>,
    put: &mut dyn FnMut(Slot, &[u8]) -> std::io::Result<()>,
    empty: &mut dyn FnMut(),
) -> std::io::Result<()> {
    use zeroize::Zeroize;
    let mut body = || -> std::io::Result<()> {
        put(Slot::Origin, &offer.0)?;
        put(Slot::History, &0u32.to_ne_bytes())?;
        put(Slot::Cloud, &0u32.to_ne_bytes())?;
        if let Some(text) = text {
            let mut bytes = encode_unicode_text(text);
            let result = put(Slot::Text, &bytes);
            bytes.zeroize();
            result?;
        }
        Ok(())
    };
    let result = body();
    if result.is_err() {
        empty();
    }
    result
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
    use std::cell::OnceCell;
    use std::io;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    use ::windows::core::{w, HSTRING, PWSTR};
    use ::windows::Win32::Foundation::{
        CloseHandle, GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, WPARAM,
    };
    use ::windows::Win32::System::DataExchange::{
        AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
        GetClipboardOwner, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW, RemoveClipboardFormatListener, SetClipboardData,
    };
    use ::windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use ::windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
    };
    use ::windows::Win32::System::Ole::CF_UNICODETEXT;
    use ::windows::Win32::System::Threading::{
        GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use ::windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowThreadProcessId, PostMessageW, PostQuitMessage, PostThreadMessageW,
        RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP,
        WM_CLIPBOARDUPDATE, WM_CLOSE, WM_DESTROY, WM_QUIT, WNDCLASSW,
    };
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

    use super::{
        decode_unicode_text, dword_marker_set, join_bounded, parse_origin, should_clear,
        text_block_oversized, write_formats, Slot, CALL_TIMEOUT, DROP_JOIN_TIMEOUT, OPEN_RETRIES,
        OPEN_RETRY_DELAY, ORIGIN_FORMAT,
    };
    use crate::clipboard::{Clipboard, ClipboardContent, ClipboardSnapshot, Markers, OfferId};

    /// Posted to the window when a request is waiting in the channel.
    const WM_SMG_REQUEST: u32 = WM_APP + 1;

    type Sink = Arc<Mutex<Option<UnboundedSender<ClipboardSnapshot>>>>;

    enum Request {
        Write {
            offer: OfferId,
            content: ClipboardContent,
            reply: mpsc::Sender<io::Result<u32>>,
        },
        /// `offer: None` clears whatever offer the origin format names.
        Clear {
            offer: Option<OfferId>,
            reply: mpsc::Sender<io::Result<bool>>,
        },
    }

    #[derive(Clone, Copy)]
    struct Formats {
        origin: u32,
        exclude_monitor: u32,
        viewer_ignore: u32,
        history: u32,
        cloud: u32,
    }

    impl Formats {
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
    }

    impl WindowsClipboard {
        /// Spawns the clipboard thread and waits until its window listens for changes.
        pub fn start() -> io::Result<Arc<Self>> {
            let sink: Sink = Arc::new(Mutex::new(None));
            let (req_tx, req_rx) = mpsc::channel();
            let (init_tx, init_rx) = mpsc::channel::<io::Result<(isize, u32)>>();
            let thread_sink = sink.clone();
            let thread = std::thread::Builder::new()
                .name("smg-clipboard".into())
                .spawn(move || run_thread(thread_sink, req_rx, init_tx))?;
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
            unsafe { PostMessageW(Some(self.hwnd()), WM_SMG_REQUEST, WPARAM(0), LPARAM(0)) }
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

        fn write_remote(&self, offer: OfferId, content: &ClipboardContent) -> io::Result<u32> {
            // The thread needs an owned copy (wiped on drop); plan 2 replaces it by
            // the encoded payloads, computed here.
            let content = content.clone();
            self.call(|reply| Request::Write {
                offer,
                content,
                reply,
            })
        }

        /// Empties the clipboard only if it still holds this offer. Emptying is itself a
        /// clipboard change: watchers then get a snapshot with `text: None` and
        /// `origin: None`.
        fn expire_text_if_origin(&self, offer: OfferId) -> io::Result<bool> {
            self.call(|reply| Request::Clear {
                offer: Some(offer),
                reply,
            })
        }

        /// Empties the clipboard if it carries our origin format, whatever its value.
        fn expire_text_if_any_origin(&self) -> io::Result<bool> {
            self.call(|reply| Request::Clear { offer: None, reply })
        }
    }

    fn run_thread(
        sink: Sink,
        requests: mpsc::Receiver<Request>,
        init: mpsc::Sender<io::Result<(isize, u32)>>,
    ) {
        let hwnd = match create_window() {
            Ok(hwnd) => hwnd,
            Err(e) => {
                let _ = init.send(Err(e));
                return;
            }
        };
        let formats = match Formats::register() {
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
        tracing::debug!("clipboard thread stopped");
    }

    fn create_window() -> io::Result<HWND> {
        // SAFETY: FFI calls with valid arguments; class registration failing because the
        // class already exists (a second adapter) is harmless, `CreateWindowExW` reports
        // any real problem.
        unsafe {
            let instance = GetModuleHandleW(None)?;
            let class = w!("ShareMyGlueClipboard");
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
                w!("share-my-glue clipboard"),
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
            WM_SMG_REQUEST => {
                STATE.with(|s| {
                    if let Some(state) = s.get() {
                        while let Ok(req) = state.requests.try_recv() {
                            handle_request(state, req);
                        }
                    }
                });
                LRESULT(0)
            }
            WM_DESTROY => {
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

    /// Open clipboard; closed on drop.
    struct OpenGuard;

    impl OpenGuard {
        fn open(hwnd: HWND) -> io::Result<Self> {
            let mut last = None;
            for attempt in 0..OPEN_RETRIES {
                if attempt > 0 {
                    std::thread::sleep(OPEN_RETRY_DELAY);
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
        let snapshot = ClipboardSnapshot {
            seq,
            content: ClipboardContent {
                text,
                html: None,
                rtf: None,
                png: None,
            },
            markers: Markers {
                exclude_monitor: available(f.exclude_monitor),
                viewer_ignore: available(f.viewer_ignore),
                history_disabled: read_dword_marker(f.history),
                cloud_disabled: read_dword_marker(f.cloud),
            },
            origin: read_origin(f.origin),
            owner_exe: owner_exe(),
            oversized,
            image: None,
            image_oversized: false,
        };
        drop(_guard);
        tracing::debug!(
            seq,
            text_len = snapshot.content.text.as_ref().map_or(0, |t| t.len()),
            remote = snapshot.origin.is_some(),
            "clipboard change"
        );
        let _ = sink.send(snapshot);
    }

    fn handle_request(state: &ThreadState, req: Request) {
        match req {
            Request::Write {
                offer,
                content,
                reply,
            } => {
                let _ = reply.send(write_remote(state, offer, &content));
            }
            Request::Clear { offer, reply } => {
                let _ = reply.send(clear_if_origin(state, offer));
            }
        }
    }

    /// Hands `bytes` to the clipboard under `fmt`. The clipboard must be open and emptied.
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

    fn write_remote(
        state: &ThreadState,
        offer: OfferId,
        content: &ClipboardContent,
    ) -> io::Result<u32> {
        let f = state.formats;
        {
            let _guard = OpenGuard::open(state.hwnd)?;
            // SAFETY: clipboard open by this thread.
            unsafe { EmptyClipboard()? };
            // Origin and privacy markers first, text last; on any failure the clipboard
            // is emptied again before the guard closes it, so text is never published
            // untagged or without its markers.
            write_formats(
                &offer,
                content.text.as_deref(),
                &mut |slot, bytes| {
                    let fmt = match slot {
                        Slot::Origin => f.origin,
                        Slot::History => f.history,
                        Slot::Cloud => f.cloud,
                        Slot::Text => CF_UNICODETEXT.0 as u32,
                    };
                    put(fmt, bytes)
                },
                // SAFETY: clipboard still open by this thread.
                &mut || unsafe {
                    let _ = EmptyClipboard();
                },
            )?;
        }
        // SAFETY: plain FFI query, right after CloseClipboard.
        let seq = unsafe { GetClipboardSequenceNumber() };
        tracing::debug!(seq, "remote content written to clipboard");
        Ok(seq)
    }

    /// Empties the clipboard if it holds `offer`, or (with `None`) if it carries the
    /// origin format at all.
    fn clear_if_origin(state: &ThreadState, offer: Option<OfferId>) -> io::Result<bool> {
        let _guard = OpenGuard::open(state.hwnd)?;
        let fmt = state.formats.origin;
        let present = available(fmt).then(|| data(fmt).and_then(|d| parse_origin(d.bytes())));
        if !should_clear(offer, present) {
            return Ok(false);
        }
        // SAFETY: clipboard open by this thread.
        unsafe { EmptyClipboard()? };
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|u| u.to_le_bytes()).collect()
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

    /// Runs `write_formats` against a fake clipboard whose `fail_at`-th put (1-based)
    /// fails. Returns the slots successfully put and whether the clipboard was emptied.
    fn fake_write(fail_at: Option<usize>) -> (std::io::Result<()>, Vec<Slot>, bool) {
        let mut stored = Vec::new();
        let mut calls = 0;
        let mut emptied = false;
        let result = write_formats(
            &crate::clipboard::OfferId([3; 16]),
            Some("secret"),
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

    #[test]
    fn remote_write_sets_tag_and_markers_before_text() {
        let (result, stored, emptied) = fake_write(None);
        assert!(result.is_ok() && !emptied);
        assert_eq!(
            stored,
            [Slot::Origin, Slot::History, Slot::Cloud, Slot::Text]
        );
    }

    #[test]
    fn failed_remote_write_empties_the_clipboard() {
        for fail_at in 1..=4 {
            let (result, stored, emptied) = fake_write(Some(fail_at));
            assert!(result.is_err(), "put #{fail_at}");
            assert!(emptied, "put #{fail_at}: clipboard must be emptied");
            // Text goes last: it was never put before the failure.
            assert!(!stored.contains(&Slot::Text), "put #{fail_at}: text put");
            assert_eq!(stored.len(), fail_at - 1);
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

    #[test]
    fn only_a_zero_dword_disables() {
        assert!(dword_is_zero(&0u32.to_ne_bytes()));
        assert!(!dword_is_zero(&1u32.to_ne_bytes()));
        assert!(!dword_is_zero(&[0, 0]));
    }
}
