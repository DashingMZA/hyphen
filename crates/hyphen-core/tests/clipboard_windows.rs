//! Tests against the real Windows clipboard. They overwrite this machine's clipboard,
//! so they are all `#[ignore]`: run with
//! `cargo test -p hyphen-core --test clipboard_windows -- --ignored --test-threads=1`.
#![cfg(windows)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hyphen_core::clipboard::html::{encode_cf_html, encode_rtf_block, parse_cf_html};
use hyphen_core::clipboard::image::{decode_png, dib_to_rgba, encode_png, trim_png, Rgba};
use hyphen_core::clipboard::windows::{
    WindowsClipboard, DROP_EFFECT_FORMAT, HTML_FORMAT, ORIGIN_FORMAT, PNG_FORMAT, RTF_FORMAT,
};
use hyphen_core::clipboard::{
    Clipboard, ClipboardContent, ClipboardSnapshot, FileStream, Html, Markers, OfferId, OnDemand,
    OpenFile, RawImage, Render, RenderKind, Rendered,
};
use hyphen_core::transfer::manifest::{EntryKind, FileEntry, FileManifest};
use hyphen_core::transfer::FetchFailure;
use tokio::sync::mpsc::UnboundedReceiver;
use windows::core::{w, HSTRING};
use windows::Win32::Foundation::{HANDLE, HGLOBAL, HWND, S_OK};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
use windows::Win32::System::Com::{
    IDataObject, IStream, DATADIR_GET, DVASPECT_CONTENT, FORMATETC, TYMED, TYMED_HGLOBAL,
    TYMED_ISTREAM,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows::Win32::System::Ole::{
    OleGetClipboard, OleInitialize, OleUninitialize, ReleaseStgMedium,
};
use windows::Win32::System::Ole::{CF_DIB, CF_DIBV5, CF_HDROP, CF_UNICODETEXT};
use windows::Win32::UI::Shell::FILEDESCRIPTORW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassW, HWND_MESSAGE, WINDOW_EX_STYLE,
    WINDOW_STYLE, WNDCLASSW,
};

/// Waits for the next snapshot, at most 2 s.
async fn next(rx: &mut UnboundedReceiver<ClipboardSnapshot>) -> ClipboardSnapshot {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("no snapshot within 2 s")
        .expect("snapshot channel closed")
}

unsafe extern "system" fn helper_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: windows::Win32::Foundation::WPARAM,
    lparam: windows::Win32::Foundation::LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

unsafe fn global(bytes: &[u8]) -> HANDLE {
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)).unwrap();
        let ptr = GlobalLock(mem) as *mut u8;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        let _ = GlobalUnlock(mem);
        HANDLE(mem.0)
    }
}

/// A clipboard format: a registered name or a standard id (`CF_*`).
#[derive(Clone, Debug)]
enum Format {
    Named(String),
    Std(u32),
}

impl Format {
    fn named(name: &str) -> Self {
        Format::Named(name.to_string())
    }

    fn id(&self) -> u32 {
        match self {
            Format::Named(name) => {
                // SAFETY: plain FFI call with a valid string.
                let fmt = unsafe { RegisterClipboardFormatW(&HSTRING::from(name.as_str())) };
                assert_ne!(fmt, 0, "RegisterClipboardFormatW({name})");
                fmt
            }
            Format::Std(id) => *id,
        }
    }
}

/// Runs `f` on a separate thread that owns its own message-only window.
fn on_helper_window<T: Send + 'static>(f: impl FnOnce(HWND) -> T + Send + 'static) -> T {
    std::thread::spawn(move || unsafe {
        let instance = GetModuleHandleW(None).unwrap();
        let class = w!("HyphenClipboardTestHelper");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(helper_wnd_proc),
            hInstance: instance.into(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("helper"),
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
        .unwrap();
        let result = f(hwnd);
        let _ = DestroyWindow(hwnd);
        result
    })
    .join()
    .unwrap()
}

/// Opens the clipboard for `hwnd`, retrying for up to 1 s.
fn open_clipboard(hwnd: HWND) {
    for _ in 0..100 {
        // SAFETY: window owned by the calling thread.
        if unsafe { OpenClipboard(Some(hwnd)) }.is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("test helper could not open the clipboard");
}

/// Writes raw UTF-16 (`units`, a NUL is appended; `None` = no text at all) plus extra
/// formats through Win32 directly, from a separate thread owning its own message
/// window. After closing, keeps the clipboard open again for `hold` (when non-zero).
fn set_raw(units: Option<Vec<u16>>, extra: Vec<(Format, Vec<u8>)>, hold: Duration) {
    on_helper_window(move |hwnd| unsafe {
        open_clipboard(hwnd);
        EmptyClipboard().unwrap();
        if let Some(units) = units {
            let mut bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
            bytes.extend_from_slice(&[0, 0]);
            SetClipboardData(CF_UNICODETEXT.0 as u32, Some(global(&bytes))).unwrap();
        }
        for (format, value) in &extra {
            SetClipboardData(format.id(), Some(global(value))).unwrap();
        }
        CloseClipboard().unwrap();
        if !hold.is_zero() {
            OpenClipboard(Some(hwnd)).unwrap();
            std::thread::sleep(hold);
            CloseClipboard().unwrap();
        }
    });
}

/// Copies the clipboard block of `format` (`GlobalSize` bytes, possibly rounded up),
/// `None` when the format is absent.
fn read_raw(format: Format) -> Option<Vec<u8>> {
    on_helper_window(move |hwnd| unsafe {
        let fmt = format.id();
        open_clipboard(hwnd);
        let bytes = GetClipboardData(fmt).ok().map(|handle| {
            let mem = HGLOBAL(handle.0);
            let len = GlobalSize(mem);
            let ptr = GlobalLock(mem) as *const u8;
            assert!(!ptr.is_null(), "GlobalLock");
            let bytes = std::slice::from_raw_parts(ptr, len).to_vec();
            let _ = GlobalUnlock(mem);
            bytes
        });
        CloseClipboard().unwrap();
        bytes
    })
}

fn set_text_raw(text: &str, extra_formats: &[(&str, &[u8])]) {
    let extra = extra_formats
        .iter()
        .map(|(n, v)| (Format::named(n), v.to_vec()))
        .collect();
    set_raw(Some(text.encode_utf16().collect()), extra, Duration::ZERO);
}

fn seq() -> u32 {
    // SAFETY: plain FFI query.
    unsafe { GetClipboardSequenceNumber() }
}

/// 2x2 RGBA, opaque, all pixels distinct.
fn tiny_rgba() -> Rgba {
    Rgba {
        width: 2,
        height: 2,
        pixels: vec![
            255, 0, 0, 255, 0, 255, 0, 255, //
            0, 0, 255, 255, 10, 20, 30, 255,
        ],
    }
}

fn tiny_png() -> Vec<u8> {
    encode_png(&tiny_rgba(), 1 << 20).unwrap()
}

fn bold_x() -> Html {
    Html {
        markup: "<b>x</b>".into(),
        fragment: 0..8,
        source_url: None,
    }
}

const RTF: &[u8] = b"{\\rtf1\\ansi x}";

fn rich_content() -> ClipboardContent {
    ClipboardContent {
        text: Some("x".into()),
        html: Some(bold_x()),
        rtf: Some(RTF.to_vec()),
        png: Some(tiny_png()),
    }
}

fn image_content(text: Option<&str>) -> ClipboardContent {
    ClipboardContent {
        text: text.map(Into::into),
        html: None,
        rtf: None,
        png: Some(tiny_png()),
    }
}

fn dword_zero(format: &str) -> bool {
    read_raw(Format::named(format)).is_some_and(|b| b.get(..4) == Some(&[0, 0, 0, 0][..]))
}

/// Does not touch the clipboard content: only starts and stops adapters.
#[test]
fn start_and_drop_join_the_clipboard_thread() {
    for _ in 0..3 {
        let cb = WindowsClipboard::start().unwrap();
        let rx = cb.watch();
        drop(cb);
        // The thread is joined and the sink dropped: the receiver is closed.
        let mut rx = rx;
        assert!(rx.try_recv().is_err());
        assert!(rx.is_closed());
    }
}

#[tokio::test]
#[ignore]
async fn local_copy_produces_a_snapshot() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    set_text_raw("héllo €", &[]);
    let s = next(&mut rx).await;
    assert_eq!(s.content.text.as_deref(), Some("héllo €"));
    assert_eq!(s.origin, None);
    assert!(!s.markers.any());
    assert!(
        s.owner_exe.is_some(),
        "owner of the helper window is this test process"
    );
}

#[tokio::test]
#[ignore]
async fn password_manager_markers_are_detected() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    let zero = 0u32.to_ne_bytes();
    let cases: [(&str, Markers); 4] = [
        (
            "ExcludeClipboardContentFromMonitorProcessing",
            Markers {
                exclude_monitor: true,
                ..Default::default()
            },
        ),
        (
            "Clipboard Viewer Ignore",
            Markers {
                viewer_ignore: true,
                ..Default::default()
            },
        ),
        (
            "CanIncludeInClipboardHistory",
            Markers {
                history_disabled: true,
                ..Default::default()
            },
        ),
        (
            "CanUploadToCloudClipboard",
            Markers {
                cloud_disabled: true,
                ..Default::default()
            },
        ),
    ];
    for (name, expected) in cases {
        set_text_raw("secret", &[(name, &zero)]);
        let s = next(&mut rx).await;
        assert_eq!(s.markers, expected, "format {name}");
    }
    // A DWORD value of 1 means "allowed": not a marker.
    let one = 1u32.to_ne_bytes();
    set_text_raw(
        "public",
        &[
            ("CanIncludeInClipboardHistory", &one),
            ("CanUploadToCloudClipboard", &one),
        ],
    );
    assert!(!next(&mut rx).await.markers.any());
}

#[tokio::test]
#[ignore]
async fn remote_write_is_tagged_and_excluded_from_history() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    let seq = cb
        .write_remote(OfferId([3; 16]), &ClipboardContent::from_text("from-b"))
        .unwrap();
    let s = next(&mut rx).await;
    assert_eq!(s.origin, Some(OfferId([3; 16])));
    // Read in the write's session; Windows raises it again when closing (see below).
    assert!(s.seq >= seq, "echo {} < reported {seq}", s.seq);
    assert!(s.markers.history_disabled && s.markers.cloud_disabled);
    assert_eq!(s.content.text.as_deref(), Some("from-b"));
    // What a later run reads at start.
    assert_eq!(cb.current_origin().unwrap(), Some(OfferId([3; 16])));
    set_text_raw("local", &[]);
    let _ = next(&mut rx).await;
    assert_eq!(cb.current_origin().unwrap(), None);
}

/// The sequence number `write_remote` reports is read while Hyphen still holds the
/// clipboard, so it can never be that of a copy made by another application right
/// after `CloseClipboard` (the engine would drop that copy as older than its write).
/// The race itself cannot be forced from outside the adapter; what is checked is that
/// the number predates the close. `reported < echo.seq` relies on behaviour observed
/// on Windows 11, not documented: the number rises again when a session that set
/// CF_UNICODETEXT closes (by 3, presumably CF_TEXT / CF_OEMTEXT / CF_LOCALE being
/// synthesized), so a number read after closing equals the echo's and one read in
/// the session is below it. That assertion is what fails on a read after closing;
/// the last one (a foreign copy numbered above the report) holds either way and does
/// not prove the fix alone.
#[tokio::test]
#[ignore]
async fn remote_write_reports_a_sequence_read_before_closing() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    let reported = cb
        .write_remote(OfferId([5; 16]), &ClipboardContent::from_text("from-b"))
        .unwrap();
    let echo = next(&mut rx).await;
    assert_eq!(echo.origin, Some(OfferId([5; 16])));
    assert!(
        reported < echo.seq,
        "reported {reported} not read before closing (echo {})",
        echo.seq
    );
    set_text_raw("mine", &[]);
    let local = next(&mut rx).await;
    assert_eq!(local.origin, None);
    assert!(local.seq > reported);
}

#[tokio::test]
#[ignore]
async fn expire_text_if_origin_respects_newer_content() {
    let cb = WindowsClipboard::start().unwrap();
    cb.write_remote(OfferId([3; 16]), &ClipboardContent::from_text("a"))
        .unwrap();
    assert!(!cb.expire_text_if_origin(OfferId([4; 16])).unwrap());
    assert!(cb.expire_text_if_origin(OfferId([3; 16])).unwrap());
    set_text_raw("mine", &[]);
    assert!(!cb.expire_text_if_origin(OfferId([3; 16])).unwrap());
}

#[tokio::test]
#[ignore]
async fn origin_of_wrong_length_is_ignored() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    set_text_raw("x", &[(ORIGIN_FORMAT, &[3u8; 15])]);
    assert_eq!(next(&mut rx).await.origin, None);
}

#[tokio::test]
#[ignore]
async fn locked_clipboard_is_retried_then_skipped() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    // Held 50 ms: within the retry budget, the snapshot still arrives.
    set_raw(
        Some("held-short".encode_utf16().collect()),
        vec![],
        Duration::from_millis(50),
    );
    assert_eq!(
        next(&mut rx).await.content.text.as_deref(),
        Some("held-short")
    );
    // Held 500 ms: retries exhausted, the update is skipped. The helper closes the
    // clipboard (which notifies us) and then re-opens it: if our thread reads in
    // between, it wins the race and the change is seen; retry a few times so the
    // test checks the locked case instead of failing on that race.
    let mut skipped = false;
    for attempt in 0..5 {
        let text: Vec<u16> = format!("held-long-{attempt}").encode_utf16().collect();
        let holder =
            std::thread::spawn(move || set_raw(Some(text), vec![], Duration::from_millis(500)));
        let seen = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
        holder.join().unwrap();
        if seen.is_err() {
            skipped = true;
            break;
        }
        // Lost the race; nothing else may be pending before the next attempt.
        while rx.try_recv().is_ok() {}
    }
    assert!(
        skipped,
        "a change made while the clipboard is held must be skipped"
    );
    // The next change is observed normally.
    set_text_raw("after", &[]);
    assert_eq!(next(&mut rx).await.content.text.as_deref(), Some("after"));
}

#[tokio::test]
#[ignore]
async fn embedded_nul_and_lone_surrogate_do_not_panic() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    set_raw(
        Some("ab\0cd".encode_utf16().collect()),
        vec![],
        Duration::ZERO,
    );
    assert_eq!(next(&mut rx).await.content.text.as_deref(), Some("ab"));
    set_raw(Some(vec![0xD800, 0x0041]), vec![], Duration::ZERO);
    assert_eq!(
        next(&mut rx).await.content.text.as_deref(),
        Some("\u{FFFD}A")
    );
}

#[tokio::test]
#[ignore]
async fn expire_text_if_any_origin_clears_only_tagged_content() {
    let cb = WindowsClipboard::start().unwrap();
    set_text_raw("mine", &[]);
    assert!(!cb.expire_text_if_any_origin().unwrap());
    // Tagged by a previous run, even with a malformed tag.
    set_text_raw("left over", &[(ORIGIN_FORMAT, &[5u8; 16])]);
    assert!(cb.expire_text_if_any_origin().unwrap());
    set_text_raw("left over", &[(ORIGIN_FORMAT, &[5u8; 3])]);
    assert!(cb.expire_text_if_any_origin().unwrap());
}

#[tokio::test]
#[ignore]
async fn short_history_marker_fails_closed() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    set_text_raw("secret", &[("CanIncludeInClipboardHistory", &[1u8, 0])]);
    assert!(next(&mut rx).await.markers.history_disabled);
}

#[tokio::test]
#[ignore]
async fn text_above_4_mib_is_reported_oversized_without_decoding() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    set_raw(
        Some(vec![u16::from(b'a'); 2 * 1024 * 1024 + 8]),
        vec![],
        Duration::ZERO,
    );
    let s = next(&mut rx).await;
    assert!(s.oversized);
    assert_eq!(s.content.text, None);
}

#[tokio::test]
#[ignore]
async fn local_html_rtf_and_png_are_read() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    set_raw(
        Some("x".encode_utf16().collect()),
        vec![
            (
                Format::named(HTML_FORMAT),
                encode_cf_html(&bold_x()).unwrap(),
            ),
            (Format::named(RTF_FORMAT), encode_rtf_block(RTF)),
            (Format::named(PNG_FORMAT), tiny_png()),
        ],
        Duration::ZERO,
    );
    let s = next(&mut rx).await;
    assert_eq!(s.content.text.as_deref(), Some("x"));
    let html = s.content.html.as_ref().expect("html read");
    assert_eq!(&html.markup[html.fragment.clone()], "<b>x</b>");
    assert_eq!(s.content.rtf.as_deref(), Some(RTF), "rtf without its NUL");
    match &s.image {
        Some(RawImage::Png(p)) => assert_eq!(trim_png(p), Some(&tiny_png()[..])),
        other => panic!("expected a PNG image, got {other:?}"),
    }
    assert!(!s.image_oversized);
}

#[tokio::test]
#[ignore]
async fn local_dib_is_read_when_there_is_no_png() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    // 2x2, 24 bpp, bottom-up, rows padded to 8 bytes.
    let mut dib = Vec::new();
    for v in [40u32, 2, 2] {
        dib.extend_from_slice(&v.to_le_bytes());
    }
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&24u16.to_le_bytes());
    dib.resize(40, 0); // BI_RGB, no palette
    let img = tiny_rgba();
    let px = &img.pixels;
    for row in [1usize, 0] {
        for p in px[row * 8..row * 8 + 8].as_chunks::<4>().0 {
            dib.extend_from_slice(&[p[2], p[1], p[0]]);
        }
        dib.extend_from_slice(&[0, 0]);
    }
    set_raw(
        None,
        vec![(Format::Std(CF_DIB.0 as u32), dib)],
        Duration::ZERO,
    );
    let s = next(&mut rx).await;
    assert_eq!(s.content.text, None);
    match &s.image {
        Some(RawImage::Dib(d)) => {
            let img = dib_to_rgba(d).unwrap();
            assert_eq!((img.width, img.height), (2, 2));
            assert_eq!(img.pixels, tiny_rgba().pixels);
        }
        other => panic!("expected a DIB image, got {other:?}"),
    }
}

#[tokio::test]
#[ignore]
async fn marked_local_content_skips_rich_formats() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    set_raw(
        Some("x".encode_utf16().collect()),
        vec![
            (
                Format::named(HTML_FORMAT),
                encode_cf_html(&bold_x()).unwrap(),
            ),
            (Format::named(PNG_FORMAT), tiny_png()),
            (
                Format::named("CanIncludeInClipboardHistory"),
                0u32.to_ne_bytes().to_vec(),
            ),
        ],
        Duration::ZERO,
    );
    let s = next(&mut rx).await;
    assert!(s.markers.history_disabled);
    assert!(s.content.html.is_none() && s.image.is_none());
}

#[tokio::test]
#[ignore]
async fn remote_rich_write_sets_every_format() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    let o = OfferId([7; 16]);
    cb.write_remote(o, &rich_content()).unwrap();
    // Our own write: nothing but the text is read back.
    let s = next(&mut rx).await;
    assert_eq!(s.origin, Some(o));
    assert!(s.content.html.is_none() && s.content.rtf.is_none() && s.image.is_none());

    let text = read_raw(Format::Std(CF_UNICODETEXT.0 as u32)).expect("text");
    assert!(text.starts_with(&[b'x', 0, 0, 0]));
    let html = parse_cf_html(&read_raw(Format::named(HTML_FORMAT)).expect("html")).unwrap();
    assert_eq!(&html.markup[html.fragment.clone()], "<b>x</b>");
    let rtf = read_raw(Format::named(RTF_FORMAT)).expect("rtf");
    assert!(rtf.starts_with(&encode_rtf_block(RTF)));
    let png = read_raw(Format::named(PNG_FORMAT)).expect("png");
    assert_eq!(trim_png(&png), Some(&tiny_png()[..]));
    let dib = read_raw(Format::Std(CF_DIBV5.0 as u32)).expect("dibv5");
    assert_eq!(
        dib_to_rgba(&dib).unwrap().pixels,
        decode_png(&tiny_png()).unwrap().pixels
    );
    let origin = read_raw(Format::named(ORIGIN_FORMAT)).expect("origin");
    assert_eq!(origin[..16], o.0);
    assert!(dword_zero("CanIncludeInClipboardHistory"));
    assert!(dword_zero("CanUploadToCloudClipboard"));
}

#[tokio::test]
#[ignore]
async fn expiry_keeps_received_image() {
    let cb = WindowsClipboard::start().unwrap();
    let o = OfferId([8; 16]);
    cb.write_remote(o, &image_content(Some("t"))).unwrap();
    assert!(cb.expire_text_if_origin(o).unwrap());
    assert_eq!(read_raw(Format::Std(CF_UNICODETEXT.0 as u32)), None);
    assert_eq!(read_raw(Format::named(HTML_FORMAT)), None);
    let png = read_raw(Format::named(PNG_FORMAT)).expect("png kept");
    assert_eq!(trim_png(&png), Some(&tiny_png()[..]));
    assert!(
        read_raw(Format::Std(CF_DIBV5.0 as u32)).is_some(),
        "dibv5 kept"
    );
    let origin = read_raw(Format::named(ORIGIN_FORMAT)).expect("origin kept");
    assert_eq!(origin[..16], o.0);
    assert!(dword_zero("CanIncludeInClipboardHistory"));
    assert!(dword_zero("CanUploadToCloudClipboard"));
    // Nothing text-like is left: a second expiry touches nothing.
    assert!(!cb.expire_text_if_origin(o).unwrap());
}

#[tokio::test]
#[ignore]
async fn expiry_of_image_only_content_touches_nothing() {
    let cb = WindowsClipboard::start().unwrap();
    let o = OfferId([9; 16]);
    cb.write_remote(o, &image_content(None)).unwrap();
    let before = seq();
    assert!(!cb.expire_text_if_origin(o).unwrap());
    assert!(!cb.expire_text_if_any_origin().unwrap());
    assert_eq!(seq(), before);
}

#[tokio::test]
#[ignore]
async fn nothing_encodable_is_refused_without_touching_the_clipboard() {
    let cb = WindowsClipboard::start().unwrap();
    set_text_raw("mine", &[]);
    let before = seq();
    let junk = ClipboardContent {
        text: None,
        html: None,
        rtf: None,
        png: Some(b"junk".to_vec()),
    };
    let err = cb.write_remote(OfferId([1; 16]), &junk).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(seq(), before);
}

/// Review fix: a present but truncated PNG cannot be kept, so the clipboard is emptied
/// (and no locked block survives the `EmptyClipboard`).
#[tokio::test]
#[ignore]
async fn expiry_with_truncated_png_empties_the_clipboard() {
    let cb = WindowsClipboard::start().unwrap();
    let png = tiny_png();
    let cut = &png[..png.len() - 1];
    set_text_raw("t", &[(ORIGIN_FORMAT, &[5u8; 16]), (PNG_FORMAT, cut)]);
    assert!(cb.expire_text_if_any_origin().unwrap());
    assert_eq!(read_raw(Format::Std(CF_UNICODETEXT.0 as u32)), None);
    assert_eq!(read_raw(Format::named(PNG_FORMAT)), None);
    assert_eq!(read_raw(Format::named(ORIGIN_FORMAT)), None);
    assert_eq!(read_raw(Format::Std(CF_DIBV5.0 as u32)), None);
}

// ---- Files and delayed rendering (plan 3) ----

/// DROPFILES block (a copy of the adapter's private encoder): 20-byte header with
/// pFiles = 20 and fWide = 1, NUL-separated UTF-16 paths, final NUL.
fn dropfiles(paths: &[PathBuf]) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    let mut out = Vec::new();
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&[0; 12]);
    out.extend_from_slice(&1u32.to_le_bytes());
    for path in paths {
        for unit in path.as_os_str().encode_wide().chain([0]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Paths of a DROPFILES block (wide only, as the adapter writes it).
fn parse_drop(block: &[u8]) -> Vec<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    assert_eq!(block[16..20], 1u32.to_le_bytes(), "fWide");
    let start = u32::from_le_bytes(block[..4].try_into().unwrap()) as usize;
    let units: Vec<u16> = block[start..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    units
        .split(|&u| u == 0)
        .take_while(|p| !p.is_empty())
        .map(|p| std::ffi::OsString::from_wide(p).into())
        .collect()
}

fn hdrop() -> Format {
    Format::Std(CF_HDROP.0 as u32)
}

/// A `Render` that returns a fixed answer and counts its calls.
struct CountingRender {
    answer: Result<Rendered, FetchFailure>,
    calls: AtomicUsize,
}

impl CountingRender {
    fn new(answer: Result<Rendered, FetchFailure>) -> Arc<Self> {
        Arc::new(Self {
            answer,
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Render for CountingRender {
    fn render(&self, _offer: OfferId, _kind: RenderKind) -> Result<Rendered, FetchFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.answer.clone()
    }
}

fn deferred(files: bool, image: bool, render: &Arc<CountingRender>) -> OnDemand {
    OnDemand::Deferred {
        files,
        image,
        render: render.clone(),
    }
}

/// Two temporary files (kept alive by the returned directory).
fn two_files() -> (tempfile::TempDir, Vec<PathBuf>) {
    let dir = tempfile::tempdir().unwrap();
    let paths: Vec<PathBuf> = ["a.txt", "b é.txt"]
        .iter()
        .map(|n| dir.path().join(n))
        .collect();
    for p in &paths {
        std::fs::write(p, b"x").unwrap();
    }
    (dir, paths)
}

fn origin_is(o: OfferId) -> bool {
    read_raw(Format::named(ORIGIN_FORMAT)).is_some_and(|b| b[..16] == o.0)
}

#[tokio::test]
#[ignore]
async fn local_file_drop_is_read() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    let (_dir, paths) = two_files();
    set_raw(None, vec![(hdrop(), dropfiles(&paths))], Duration::ZERO);
    let s = next(&mut rx).await;
    let drop = s.file_drop.clone().expect("file drop read");
    assert_eq!(drop.paths, paths);
    assert!(!drop.truncated);
    assert_eq!(s.origin, None);
}

#[tokio::test]
#[ignore]
async fn immediate_files_write_hdrop_and_copy_effect() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    let (_dir, paths) = two_files();
    let o = OfferId([0x21; 16]);
    cb.write_remote_on_demand(
        o,
        &ClipboardContent::default(),
        OnDemand::Files(vec![paths[0].clone()]),
    )
    .unwrap();
    // Our own write: the file list is not read back.
    let s = next(&mut rx).await;
    assert_eq!(s.origin, Some(o));
    assert!(s.file_drop.is_none());
    assert_eq!(
        parse_drop(&read_raw(hdrop()).expect("CF_HDROP")),
        [paths[0].clone()]
    );
    let effect = read_raw(Format::named(DROP_EFFECT_FORMAT)).expect("drop effect");
    assert_eq!(effect[..4], 1u32.to_le_bytes(), "DROPEFFECT_COPY");
    assert!(origin_is(o));
    assert!(dword_zero("CanIncludeInClipboardHistory"));
    assert!(dword_zero("CanUploadToCloudClipboard"));
    // An offer with files carries no text: nothing to expire.
    assert!(!cb.expire_text_if_origin(o).unwrap());
}

#[tokio::test]
#[ignore]
async fn deferred_files_render_on_first_read_only() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    let (_dir, paths) = two_files();
    let render = CountingRender::new(Ok(Rendered::Files(paths.clone())));
    let o = OfferId([0x22; 16]);
    cb.write_remote_on_demand(
        o,
        &ClipboardContent::default(),
        deferred(true, false, &render),
    )
    .unwrap();
    let s = next(&mut rx).await;
    assert_eq!(s.origin, Some(o));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        render.calls(),
        0,
        "the listener never renders our own offer"
    );
    let effect = read_raw(Format::named(DROP_EFFECT_FORMAT)).expect("drop effect");
    assert_eq!(effect[..4], 1u32.to_le_bytes());
    assert_eq!(parse_drop(&read_raw(hdrop()).expect("rendered")), paths);
    assert_eq!(render.calls(), 1);
    assert_eq!(parse_drop(&read_raw(hdrop()).expect("kept")), paths);
    assert_eq!(render.calls(), 1, "rendered once");
    // Fully rendered: nothing to clear.
    assert!(!cb.clear_unrendered().unwrap());
    assert!(origin_is(o));
}

#[tokio::test]
#[ignore]
async fn deferred_image_renders_png_and_dibv5() {
    let cb = WindowsClipboard::start().unwrap();
    let png = encode_png(
        &Rgba {
            width: 3,
            height: 3,
            pixels: (0..36u8)
                .map(|i| if i % 4 == 3 { 255 } else { i * 7 })
                .collect(),
        },
        1 << 20,
    )
    .unwrap();
    let render = CountingRender::new(Ok(Rendered::Png(Bytes::from(png.clone()))));
    let o = OfferId([0x23; 16]);
    cb.write_remote_on_demand(
        o,
        &ClipboardContent::default(),
        deferred(false, true, &render),
    )
    .unwrap();
    assert_eq!(render.calls(), 0);
    let got = read_raw(Format::named(PNG_FORMAT)).expect("png rendered");
    assert_eq!(trim_png(&got), Some(&png[..]));
    let dib = read_raw(Format::Std(CF_DIBV5.0 as u32)).expect("dibv5 rendered");
    assert_eq!(
        dib_to_rgba(&dib).unwrap().pixels,
        decode_png(&png).unwrap().pixels
    );
    assert_eq!(
        render.calls(),
        1,
        "one render per offer image: CF_DIBV5 reuses the PNG"
    );
    assert!(read_raw(hdrop()).is_none(), "no files declared");
}

#[tokio::test]
#[ignore]
async fn failed_render_leaves_no_data() {
    let cb = WindowsClipboard::start().unwrap();
    let render = CountingRender::new(Err(FetchFailure::SourceGone));
    let o = OfferId([0x24; 16]);
    cb.write_remote_on_demand(
        o,
        &ClipboardContent::default(),
        deferred(true, false, &render),
    )
    .unwrap();
    assert_eq!(read_raw(hdrop()), None);
    assert_eq!(render.calls(), 1);
    // The offer stays tagged and still unrendered.
    assert!(origin_is(o));
    assert!(cb.clear_unrendered().unwrap());
}

#[tokio::test]
#[ignore]
async fn clear_unrendered_and_closing_never_render() {
    let (_dir, paths) = two_files();
    let render = CountingRender::new(Ok(Rendered::Files(paths.clone())));
    let o = OfferId([0x25; 16]);
    let files = || deferred(true, false, &render);

    let cb = WindowsClipboard::start().unwrap();
    cb.write_remote_on_demand(o, &ClipboardContent::default(), files())
        .unwrap();
    assert!(cb.clear_unrendered().unwrap());
    assert!(read_raw(Format::named(ORIGIN_FORMAT)).is_none(), "emptied");
    assert!(read_raw(hdrop()).is_none());
    assert_eq!(render.calls(), 0);
    assert!(!cb.clear_unrendered().unwrap(), "nothing left to clear");

    // Closing with an unrendered offer (WM_RENDERALLFORMATS) empties it too.
    cb.write_remote_on_demand(o, &ClipboardContent::default(), files())
        .unwrap();
    drop(cb);
    assert!(
        read_raw(Format::named(ORIGIN_FORMAT)).is_none(),
        "emptied on close"
    );
    assert!(read_raw(hdrop()).is_none());
    assert_eq!(render.calls(), 0);

    // A fully rendered offer is left as it is, also on close.
    let cb = WindowsClipboard::start().unwrap();
    cb.write_remote_on_demand(o, &ClipboardContent::default(), files())
        .unwrap();
    assert_eq!(parse_drop(&read_raw(hdrop()).unwrap()), paths);
    assert_eq!(render.calls(), 1);
    assert!(!cb.clear_unrendered().unwrap());
    assert_eq!(parse_drop(&read_raw(hdrop()).unwrap()), paths);
    drop(cb);
    assert_eq!(
        parse_drop(&read_raw(hdrop()).expect("kept on close")),
        paths
    );
    assert_eq!(render.calls(), 1);
}

/// F4: the text of an offer with an on-demand image still expires; the delayed image
/// stays declared (the expiry renders nothing) with the origin and markers.
#[tokio::test]
#[ignore]
async fn expiry_keeps_a_delayed_image_unrendered() {
    let cb = WindowsClipboard::start().unwrap();
    let render = CountingRender::new(Ok(Rendered::Png(Bytes::from(tiny_png()))));
    let o = OfferId([0x26; 16]);
    cb.write_remote_on_demand(
        o,
        &ClipboardContent::from_text("t"),
        deferred(false, true, &render),
    )
    .unwrap();
    assert!(cb.expire_text_if_origin(o).unwrap());
    assert_eq!(render.calls(), 0, "the expiry renders nothing");
    assert_eq!(read_raw(Format::Std(CF_UNICODETEXT.0 as u32)), None);
    assert!(origin_is(o));
    assert!(dword_zero("CanIncludeInClipboardHistory"));
    assert!(dword_zero("CanUploadToCloudClipboard"));
    let png = read_raw(Format::named(PNG_FORMAT)).expect("still delayed, rendered now");
    assert_eq!(trim_png(&png), Some(&tiny_png()[..]));
    assert_eq!(render.calls(), 1);
    // Nothing text-like is left.
    assert!(!cb.expire_text_if_origin(o).unwrap());
    // The PNG is rendered, CF_DIBV5 is not: still unrendered.
    assert!(cb.clear_unrendered().unwrap());
}

// ---- Virtual files (plan 5) ----
//
// The data object itself (descriptor, streams, formats) is tested in memory by the
// unit tests of `clipboard/virtual_files.rs`; these check it through the real
// clipboard (`OleGetClipboard`, Win32 readers) and the adapter's handling of it.

/// Byte `o` of virtual file `index`.
fn virtual_byte(index: usize, o: usize) -> u8 {
    ((o % 251) as u8) ^ ((o / 4096) as u8) ^ (index as u8).wrapping_mul(37)
}

/// Sizes of the files of `virtual_manifest()`, in file order (one empty).
const VIRTUAL_SIZES: [usize; 3] = [300_000, 0, 1000];

fn virtual_content(index: usize) -> Vec<u8> {
    (0..VIRTUAL_SIZES[index])
        .map(|o| virtual_byte(index, o))
        .collect()
}

/// A folder holding two files (one empty), then a root file.
fn virtual_manifest() -> FileManifest {
    let file = |path: &[&str], size: usize| FileEntry {
        path: path.iter().map(|s| s.to_string()).collect(),
        kind: EntryKind::File {
            size: size as u64,
            hash: None,
        },
    };
    FileManifest::new(vec![
        FileEntry {
            path: vec!["Dossier".into()],
            kind: EntryKind::Dir,
        },
        file(&["Dossier", "a é.bin"], VIRTUAL_SIZES[0]),
        file(&["Dossier", "vide.txt"], VIRTUAL_SIZES[1]),
        file(&["racine.txt"], VIRTUAL_SIZES[2]),
    ])
    .unwrap()
}

/// Serves `virtual_content` and counts the files opened.
struct VirtualSource {
    opened: AtomicUsize,
}

struct VirtualReader {
    bytes: Vec<u8>,
    at: usize,
}

impl FileStream for VirtualReader {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure> {
        if buf.is_empty() {
            return Err(FetchFailure::Io);
        }
        let n = buf.len().min(self.bytes.len() - self.at);
        buf[..n].copy_from_slice(&self.bytes[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl OpenFile for VirtualSource {
    fn open(&self, _offer: OfferId, index: usize) -> Result<Box<dyn FileStream>, FetchFailure> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(VirtualReader {
            bytes: virtual_content(index),
            at: 0,
        }))
    }
}

fn virtual_files(source: &Arc<VirtualSource>) -> OnDemand {
    OnDemand::Virtual {
        manifest: virtual_manifest(),
        open: source.clone(),
    }
}

fn virtual_source() -> Arc<VirtualSource> {
    Arc::new(VirtualSource {
        opened: AtomicUsize::new(0),
    })
}

/// `OleGetClipboard`, retrying for up to 1 s like `open_clipboard`: clipboard
/// watchers (Explorer, remote desktop, input tools) hold it open right after a change.
/// The calling thread must have initialized OLE.
unsafe fn ole_clipboard() -> IDataObject {
    for _ in 0..100 {
        // SAFETY: OLE is initialized on this thread (caller's contract).
        if let Ok(obj) = unsafe { OleGetClipboard() } {
            return obj;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("test helper could not get the clipboard's data object");
}

/// Runs `f` with the clipboard's data object (`OleGetClipboard`) on a separate OLE
/// thread, as a pasting application would.
fn with_ole_clipboard<T: Send + 'static>(f: impl FnOnce(&IDataObject) -> T + Send + 'static) -> T {
    std::thread::spawn(move || unsafe {
        OleInitialize(None).unwrap();
        let result = {
            let obj = ole_clipboard();
            f(&obj)
        };
        OleUninitialize();
        result
    })
    .join()
    .unwrap()
}

fn ole_format(name: &str) -> u16 {
    Format::named(name).id() as u16
}

fn formatetc(cf: u16, tymed: TYMED, lindex: i32) -> FORMATETC {
    FORMATETC {
        cfFormat: cf,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT.0,
        lindex,
        tymed: tymed.0 as u32,
    }
}

/// An HGLOBAL format of `obj` (`GlobalSize` bytes); the medium is released.
unsafe fn ole_bytes(obj: &IDataObject, cf: u16) -> Option<Vec<u8>> {
    unsafe {
        let mut m = obj.GetData(&formatetc(cf, TYMED_HGLOBAL, -1)).ok()?;
        let mem: HGLOBAL = m.u.hGlobal;
        let len = GlobalSize(mem);
        let ptr = GlobalLock(mem) as *const u8;
        assert!(!ptr.is_null());
        let bytes = std::slice::from_raw_parts(ptr, len).to_vec();
        let _ = GlobalUnlock(mem);
        ReleaseStgMedium(&mut m);
        Some(bytes)
    }
}

/// The whole content of descriptor entry `lindex`, read through its stream.
unsafe fn ole_file(obj: &IDataObject, lindex: i32) -> Vec<u8> {
    unsafe {
        let cf = ole_format("FileContents");
        let mut m = obj.GetData(&formatetc(cf, TYMED_ISTREAM, lindex)).unwrap();
        let stream: IStream = (*m.u.pstm).clone().unwrap();
        ReleaseStgMedium(&mut m);
        let mut out = Vec::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let mut n = 0u32;
            let hr = stream.Read(buf.as_mut_ptr().cast(), buf.len() as u32, Some(&mut n));
            assert!(hr.is_ok(), "{hr:?}");
            if n == 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
    }
}

/// (name, size, folder) of every descriptor entry.
fn parse_descriptor(bytes: &[u8]) -> Vec<(String, u64, bool)> {
    let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    let size = std::mem::size_of::<FILEDESCRIPTORW>();
    (0..count)
        .map(|i| {
            // SAFETY: packed plain data, in bounds (asserted by the slice).
            let d = unsafe {
                (bytes[4 + i * size..4 + (i + 1) * size].as_ptr() as *const FILEDESCRIPTORW)
                    .read_unaligned()
            };
            let name = d.cFileName;
            let len = name.iter().position(|&u| u == 0).unwrap();
            let (high, low, attributes) = (d.nFileSizeHigh, d.nFileSizeLow, d.dwFileAttributes);
            (
                String::from_utf16(&name[..len]).unwrap(),
                (u64::from(high) << 32) | u64::from(low),
                attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
            )
        })
        .collect()
}

#[tokio::test]
#[ignore]
async fn virtual_offer_serves_descriptor_and_contents() {
    let cb = WindowsClipboard::start().unwrap();
    let mut rx = cb.watch();
    let source = virtual_source();
    let o = OfferId([0x31; 16]);
    let seq = cb
        .write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    // The echo is told by its origin; it carries no text, no file list.
    let s = next(&mut rx).await;
    assert_eq!(s.origin, Some(o));
    assert!(s.seq >= seq);
    assert!(s.file_drop.is_none() && s.content.is_empty());
    assert!(s.markers.history_disabled && s.markers.cloud_disabled);
    assert_eq!(cb.current_origin().unwrap(), Some(o));
    assert_eq!(source.opened.load(Ordering::SeqCst), 0, "nothing read yet");

    let (entries, files) = with_ole_clipboard(|obj| unsafe {
        let descriptor = ole_bytes(obj, ole_format("FileGroupDescriptorW")).unwrap();
        let files: Vec<Vec<u8>> = (1..=3).map(|lindex| ole_file(obj, lindex)).collect();
        (parse_descriptor(&descriptor), files)
    });
    assert_eq!(
        entries,
        [
            ("Dossier".to_string(), 0, true),
            (
                "Dossier\\a é.bin".to_string(),
                VIRTUAL_SIZES[0] as u64,
                false
            ),
            ("Dossier\\vide.txt".to_string(), 0, false),
            ("racine.txt".to_string(), VIRTUAL_SIZES[2] as u64, false),
        ]
    );
    for (index, bytes) in files.iter().enumerate() {
        assert_eq!(*bytes, virtual_content(index), "file {index}");
    }
    assert_eq!(source.opened.load(Ordering::SeqCst), 3);
    // Win32 readers see the small formats, served by OLE on the clipboard thread.
    assert!(origin_is(o));
    assert!(dword_zero("CanIncludeInClipboardHistory"));
    assert!(dword_zero("CanUploadToCloudClipboard"));
    let zone = read_raw(Format::named("ZoneIdentifier")).expect("zone");
    assert_eq!(zone[..4], 3u32.to_le_bytes());
    let effect = read_raw(Format::named(DROP_EFFECT_FORMAT)).expect("drop effect");
    assert_eq!(effect[..4], 1u32.to_le_bytes());
    // An offer of files only: nothing to expire.
    assert!(!cb.expire_text_if_origin(o).unwrap());
    assert!(cb.clear_unrendered().unwrap());
}

#[tokio::test]
#[ignore]
async fn virtual_offer_never_offers_hdrop() {
    let cb = WindowsClipboard::start().unwrap();
    let source = virtual_source();
    let o = OfferId([0x32; 16]);
    cb.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    assert_eq!(read_raw(hdrop()), None);
    // A Win32 reader never gets file contents (that would download on the clipboard
    // thread).
    assert_eq!(read_raw(Format::named("FileContents")), None);
    let (hdrop_query, enumerated) = with_ole_clipboard(|obj| unsafe {
        let hdrop_query = obj.QueryGetData(&formatetc(CF_HDROP.0, TYMED_HGLOBAL, -1));
        let e = obj.EnumFormatEtc(DATADIR_GET.0 as u32).unwrap();
        let mut formats = Vec::new();
        loop {
            let mut one = [FORMATETC::default()];
            let mut n = 0u32;
            if e.Next(&mut one, Some(&mut n)).is_err() || n == 0 {
                break;
            }
            formats.push(one[0].cfFormat);
        }
        (hdrop_query, formats)
    });
    assert_ne!(hdrop_query, S_OK);
    assert!(!enumerated.contains(&CF_HDROP.0), "{enumerated:?}");
    assert!(enumerated.contains(&ole_format("FileGroupDescriptorW")));
    assert_eq!(source.opened.load(Ordering::SeqCst), 0);
    assert!(cb.clear_unrendered_if_origin(o).unwrap());
}

#[tokio::test]
#[ignore]
async fn clear_unrendered_empties_a_virtual_offer() {
    let source = virtual_source();
    let o = OfferId([0x33; 16]);
    let cb = WindowsClipboard::start().unwrap();
    cb.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    // Another offer is never touched.
    assert!(!cb.clear_unrendered_if_origin(OfferId([0x34; 16])).unwrap());
    assert!(origin_is(o));
    assert!(cb.clear_unrendered_if_origin(o).unwrap());
    assert!(read_raw(Format::named(ORIGIN_FORMAT)).is_none(), "emptied");
    assert!(read_raw(Format::named("FileGroupDescriptorW")).is_none());
    assert!(!cb.clear_unrendered().unwrap(), "nothing left to clear");
    assert_eq!(cb.current_origin().unwrap(), None);

    // Closing the adapter removes virtual files still on the clipboard.
    cb.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    assert!(origin_is(o));
    drop(cb);
    assert!(
        read_raw(Format::named(ORIGIN_FORMAT)).is_none(),
        "emptied on close"
    );
    assert!(read_raw(Format::named("FileGroupDescriptorW")).is_none());
    assert_eq!(source.opened.load(Ordering::SeqCst), 0, "nothing rendered");
}

#[tokio::test]
#[ignore]
async fn a_later_write_replaces_the_virtual_offer() {
    let cb = WindowsClipboard::start().unwrap();
    let source = virtual_source();
    let o = OfferId([0x35; 16]);
    cb.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    // Our own Win32 write replaces it.
    let newer = OfferId([0x36; 16]);
    cb.write_remote(newer, &ClipboardContent::from_text("newer"))
        .unwrap();
    assert!(origin_is(newer));
    assert!(read_raw(Format::named("FileGroupDescriptorW")).is_none());
    assert!(
        !cb.clear_unrendered().unwrap(),
        "the newer text is left alone"
    );
    assert!(origin_is(newer));

    // Virtual files again, then a local copy by another application.
    cb.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    set_text_raw("local", &[]);
    assert_eq!(cb.current_origin().unwrap(), None);
    assert!(!cb.clear_unrendered().unwrap());
    assert!(!cb.clear_unrendered_if_origin(o).unwrap());
    let text = read_raw(Format::Std(CF_UNICODETEXT.0 as u32)).expect("local copy kept");
    assert!(text.starts_with(&[b'l', 0]));
    // Virtual files replacing virtual files.
    cb.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    let third = OfferId([0x37; 16]);
    cb.write_remote_on_demand(third, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    assert!(origin_is(third));
    assert!(!cb.clear_unrendered_if_origin(o).unwrap());
    assert!(cb.clear_unrendered_if_origin(third).unwrap());
    assert_eq!(source.opened.load(Ordering::SeqCst), 0);
}

#[tokio::test]
#[ignore]
async fn virtual_files_with_content_are_refused_without_touching_the_clipboard() {
    let cb = WindowsClipboard::start().unwrap();
    set_text_raw("mine", &[]);
    let before = seq();
    let err = cb
        .write_remote_on_demand(
            OfferId([0x38; 16]),
            &ClipboardContent::from_text("t"),
            virtual_files(&virtual_source()),
        )
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(seq(), before);
}

/// An application that got the data object (`OleGetClipboard`) keeps reading it,
/// descriptor and the next files, after the adapter wrote text over it, and after
/// another application emptied the clipboard with a Win32 write (design §5.3:
/// a paste under way survives a newer copy on the receiver).
#[tokio::test]
#[ignore]
async fn a_held_virtual_object_stays_readable_after_newer_writes() {
    use std::sync::mpsc::channel;
    let cb = WindowsClipboard::start().unwrap();
    let source = virtual_source();
    let o = OfferId([0x39; 16]);
    cb.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
        .unwrap();
    // The pasting application: reads, waits for each newer write, reads on.
    let (go_tx, go_rx) = channel::<()>();
    let (read_tx, read_rx) = channel::<(usize, Vec<u8>)>();
    let reader = std::thread::spawn(move || unsafe {
        OleInitialize(None).unwrap();
        {
            let obj = ole_clipboard();
            let descriptor = || ole_bytes(&obj, ole_format("FileGroupDescriptorW")).unwrap();
            let first = parse_descriptor(&descriptor());
            read_tx.send((0, ole_file(&obj, 1))).unwrap();
            for (index, lindex) in [(1, 2), (2, 3)] {
                go_rx.recv().unwrap();
                assert_eq!(parse_descriptor(&descriptor()), first, "descriptor changed");
                read_tx.send((index, ole_file(&obj, lindex))).unwrap();
            }
        }
        OleUninitialize();
    });
    let (index, bytes) = read_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!((index, bytes == virtual_content(0)), (0, true));

    // The adapter writes text over it.
    let newer = OfferId([0x3a; 16]);
    cb.write_remote(newer, &ClipboardContent::from_text("newer"))
        .unwrap();
    assert!(origin_is(newer));
    go_tx.send(()).unwrap();
    let (index, bytes) = read_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!((index, bytes == virtual_content(1)), (1, true));

    // Another application empties the clipboard and writes its own text.
    set_text_raw("foreign", &[]);
    assert_eq!(cb.current_origin().unwrap(), None);
    go_tx.send(()).unwrap();
    let (index, bytes) = read_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!((index, bytes == virtual_content(2)), (2, true));
    reader.join().unwrap();
    assert_eq!(source.opened.load(Ordering::SeqCst), 3);
    // The foreign text was left alone.
    let text = read_raw(Format::Std(CF_UNICODETEXT.0 as u32)).expect("foreign copy kept");
    assert!(text.starts_with(&[b'f', 0]));
}

/// The clipboard thread never reads a file: a Win32 read of `FileContents`
/// (which OLE would serve on that thread) gets nothing and opens nothing, also
/// when descriptor entry 0 is a file (a folder there would be refused anyway).
#[tokio::test]
#[ignore]
async fn a_win32_read_of_file_contents_opens_nothing_when_entry_0_is_a_file() {
    let cb = WindowsClipboard::start().unwrap();
    let source = virtual_source();
    let manifest = FileManifest::new(vec![FileEntry {
        path: vec!["seul.bin".into()],
        kind: EntryKind::File {
            size: VIRTUAL_SIZES[0] as u64,
            hash: None,
        },
    }])
    .unwrap();
    let o = OfferId([0x3b; 16]);
    let open: Arc<dyn OpenFile> = source.clone();
    cb.write_remote_on_demand(
        o,
        &ClipboardContent::default(),
        OnDemand::Virtual { manifest, open },
    )
    .unwrap();
    assert!(origin_is(o));
    assert_eq!(read_raw(Format::named("FileContents")), None);
    assert_eq!(source.opened.load(Ordering::SeqCst), 0, "a file was opened");
    // Through OLE, on another thread, the file reads as usual.
    let bytes = with_ole_clipboard(|obj| unsafe { ole_file(obj, 0) });
    assert!(bytes == virtual_content(0));
    assert!(cb.clear_unrendered_if_origin(o).unwrap());
}

/// F4, rendered case: a PNG rendered before the expiry is put back with its data.
#[tokio::test]
#[ignore]
async fn expiry_keeps_a_rendered_image() {
    let cb = WindowsClipboard::start().unwrap();
    let render = CountingRender::new(Ok(Rendered::Png(Bytes::from(tiny_png()))));
    let o = OfferId([0x27; 16]);
    cb.write_remote_on_demand(
        o,
        &ClipboardContent::from_text("t"),
        deferred(false, true, &render),
    )
    .unwrap();
    assert!(read_raw(Format::named(PNG_FORMAT)).is_some());
    assert_eq!(render.calls(), 1);
    assert!(cb.expire_text_if_origin(o).unwrap());
    assert_eq!(read_raw(Format::Std(CF_UNICODETEXT.0 as u32)), None);
    let png = read_raw(Format::named(PNG_FORMAT)).expect("kept");
    assert_eq!(trim_png(&png), Some(&tiny_png()[..]));
    assert_eq!(render.calls(), 1, "kept with its data, not rendered again");
    assert!(origin_is(o));
}
