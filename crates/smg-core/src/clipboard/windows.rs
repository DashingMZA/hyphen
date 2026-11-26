//! Real Windows clipboard adapter.
//!
//! One dedicated OS thread owns a message-only window (`HWND_MESSAGE`) registered with
//! `AddClipboardFormatListener`. Every clipboard read and write happens on that thread:
//! it will be the clipboard owner for delayed rendering later on. `write_remote` and
//! `clear_if_origin` send a request over a channel, wake the thread with a posted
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

/// Decodes `CF_UNICODETEXT` bytes: UTF-16LE cut at the first NUL, lossy. Never reads
/// past `bytes` (an odd trailing byte is ignored). The temporary buffer is wiped.
#[cfg_attr(not(windows), allow(dead_code))]
fn decode_unicode_text(bytes: &[u8]) -> String {
    use zeroize::Zeroize;
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    let text = String::from_utf16_lossy(&units);
    units.zeroize();
    text
}

/// The origin format must hold exactly the 16 bytes of an offer id.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_origin(bytes: &[u8]) -> Option<super::OfferId> {
    bytes.try_into().ok().map(super::OfferId)
}

/// `CanIncludeInClipboardHistory` / `CanUploadToCloudClipboard`: a `DWORD` equal to 0
/// means "disallowed".
#[cfg_attr(not(windows), allow(dead_code))]
fn dword_is_zero(bytes: &[u8]) -> bool {
    bytes.get(..4) == Some(&[0, 0, 0, 0][..])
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
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use ::windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowThreadProcessId, PostMessageW, PostQuitMessage, RegisterClassW, TranslateMessage,
        HWND_MESSAGE, MSG, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLIPBOARDUPDATE, WM_CLOSE,
        WM_DESTROY, WNDCLASSW,
    };
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
    use zeroize::Zeroize;

    use super::{
        decode_unicode_text, dword_is_zero, parse_origin, OPEN_RETRIES, OPEN_RETRY_DELAY,
        ORIGIN_FORMAT,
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
        Clear {
            offer: OfferId,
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

    /// Windows clipboard adapter. Dropping it closes the window and joins its thread.
    ///
    /// `watch()` may be called more than once: each call replaces the previous
    /// receiver, which then sees its channel closed. Changes observed before the
    /// first `watch()` are dropped.
    pub struct WindowsClipboard {
        hwnd: isize,
        sink: Sink,
        requests: Mutex<mpsc::Sender<Request>>,
        thread: Mutex<Option<JoinHandle<()>>>,
    }

    impl WindowsClipboard {
        /// Spawns the clipboard thread and waits until its window listens for changes.
        pub fn start() -> io::Result<Arc<Self>> {
            let sink: Sink = Arc::new(Mutex::new(None));
            let (req_tx, req_rx) = mpsc::channel();
            let (init_tx, init_rx) = mpsc::channel::<io::Result<isize>>();
            let thread_sink = sink.clone();
            let thread = std::thread::Builder::new()
                .name("smg-clipboard".into())
                .spawn(move || run_thread(thread_sink, req_rx, init_tx))?;
            let hwnd = match init_rx.recv() {
                Ok(Ok(hwnd)) => hwnd,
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
                sink,
                requests: Mutex::new(req_tx),
                thread: Mutex::new(Some(thread)),
            }))
        }

        fn hwnd(&self) -> HWND {
            HWND(self.hwnd as *mut _)
        }

        /// Sends a request to the clipboard thread and waits for its answer.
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
            reply_rx.recv().map_err(|_| gone())?
        }
    }

    impl Drop for WindowsClipboard {
        fn drop(&mut self) {
            // SAFETY: the window may already be gone; the error is then ignored.
            unsafe {
                let _ = PostMessageW(Some(self.hwnd()), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            if let Some(thread) = self.thread.lock().ok().and_then(|mut t| t.take()) {
                let _ = thread.join();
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
            let content = content.clone();
            self.call(|reply| Request::Write {
                offer,
                content,
                reply,
            })
        }

        fn clear_if_origin(&self, offer: OfferId) -> io::Result<bool> {
            self.call(|reply| Request::Clear { offer, reply })
        }
    }

    fn run_thread(
        sink: Sink,
        requests: mpsc::Receiver<Request>,
        init: mpsc::Sender<io::Result<isize>>,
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
        let _ = init.send(Ok(hwnd.0 as isize));
        let mut msg = MSG::default();
        // SAFETY: standard message loop on the thread that owns the window.
        unsafe {
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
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

    /// True when the format holds a `DWORD` whose value is 0.
    fn read_dword_is_zero(fmt: u32) -> bool {
        data(fmt).is_some_and(|d| dword_is_zero(d.bytes()))
    }

    fn read_text() -> Option<String> {
        data(CF_UNICODETEXT.0 as u32).map(|d| decode_unicode_text(d.bytes()))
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
        let snapshot = ClipboardSnapshot {
            seq,
            content: ClipboardContent { text: read_text() },
            markers: Markers {
                exclude_monitor: available(f.exclude_monitor),
                viewer_ignore: available(f.viewer_ignore),
                history_disabled: read_dword_is_zero(f.history),
                cloud_disabled: read_dword_is_zero(f.cloud),
            },
            origin: read_origin(f.origin),
            owner_exe: owner_exe(),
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
            if let Some(text) = &content.text {
                let mut bytes: Vec<u8> = text
                    .encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect();
                let result = put(CF_UNICODETEXT.0 as u32, &bytes);
                bytes.zeroize();
                result?;
            }
            put(f.origin, &offer.0)?;
            put(f.history, &0u32.to_ne_bytes())?;
            put(f.cloud, &0u32.to_ne_bytes())?;
        }
        // SAFETY: plain FFI query, right after CloseClipboard.
        let seq = unsafe { GetClipboardSequenceNumber() };
        tracing::debug!(seq, "remote content written to clipboard");
        Ok(seq)
    }

    fn clear_if_origin(state: &ThreadState, offer: OfferId) -> io::Result<bool> {
        let _guard = OpenGuard::open(state.hwnd)?;
        if read_origin(state.formats.origin) != Some(offer) {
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
    fn origin_needs_exactly_16_bytes() {
        assert_eq!(parse_origin(&[3; 16]), Some(super::super::OfferId([3; 16])));
        assert_eq!(parse_origin(&[3; 15]), None);
        assert_eq!(parse_origin(&[3; 17]), None);
    }

    #[test]
    fn only_a_zero_dword_disables() {
        assert!(dword_is_zero(&0u32.to_ne_bytes()));
        assert!(!dword_is_zero(&1u32.to_ne_bytes()));
        assert!(!dword_is_zero(&[0, 0]));
    }
}
