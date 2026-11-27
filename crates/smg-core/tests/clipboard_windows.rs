//! Tests against the real Windows clipboard. They overwrite this machine's clipboard,
//! so they are all `#[ignore]`: run with
//! `cargo test -p smg-core --test clipboard_windows -- --ignored --test-threads=1`.
#![cfg(windows)]

use std::time::Duration;

use smg_core::clipboard::windows::{WindowsClipboard, ORIGIN_FORMAT};
use smg_core::clipboard::{Clipboard, ClipboardContent, ClipboardSnapshot, Markers, OfferId};
use tokio::sync::mpsc::UnboundedReceiver;
use windows::core::{w, HSTRING};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Ole::CF_UNICODETEXT;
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

/// Writes raw UTF-16 (`units`, a NUL is appended) plus extra registered formats
/// through Win32 directly, from a separate thread owning its own message window.
/// After closing, keeps the clipboard open again for `hold` (when non-zero).
fn set_raw(units: Vec<u16>, extra: Vec<(String, Vec<u8>)>, hold: Duration) {
    std::thread::spawn(move || unsafe {
        let instance = GetModuleHandleW(None).unwrap();
        let class = w!("SmgClipboardTestHelper");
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
        let mut opened = false;
        for _ in 0..100 {
            if OpenClipboard(Some(hwnd)).is_ok() {
                opened = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(opened, "test helper could not open the clipboard");
        EmptyClipboard().unwrap();
        let mut bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
        bytes.extend_from_slice(&[0, 0]);
        SetClipboardData(CF_UNICODETEXT.0 as u32, Some(global(&bytes))).unwrap();
        for (name, value) in &extra {
            let fmt = RegisterClipboardFormatW(&HSTRING::from(name.as_str()));
            assert_ne!(fmt, 0);
            SetClipboardData(fmt, Some(global(value))).unwrap();
        }
        CloseClipboard().unwrap();
        if !hold.is_zero() {
            OpenClipboard(Some(hwnd)).unwrap();
            std::thread::sleep(hold);
            CloseClipboard().unwrap();
        }
        let _ = DestroyWindow(hwnd);
    })
    .join()
    .unwrap();
}

fn set_text_raw(text: &str, extra_formats: &[(&str, &[u8])]) {
    let extra = extra_formats
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_vec()))
        .collect();
    set_raw(text.encode_utf16().collect(), extra, Duration::ZERO);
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
        .write_remote(
            OfferId([3; 16]),
            &ClipboardContent {
                text: Some("from-b".into()),
            },
        )
        .unwrap();
    let s = next(&mut rx).await;
    assert_eq!((s.seq, s.origin), (seq, Some(OfferId([3; 16]))));
    assert!(s.markers.history_disabled && s.markers.cloud_disabled);
    assert_eq!(s.content.text.as_deref(), Some("from-b"));
}

#[tokio::test]
#[ignore]
async fn clear_if_origin_respects_newer_content() {
    let cb = WindowsClipboard::start().unwrap();
    cb.write_remote(
        OfferId([3; 16]),
        &ClipboardContent {
            text: Some("a".into()),
        },
    )
    .unwrap();
    assert!(!cb.clear_if_origin(OfferId([4; 16])).unwrap());
    assert!(cb.clear_if_origin(OfferId([3; 16])).unwrap());
    set_text_raw("mine", &[]);
    assert!(!cb.clear_if_origin(OfferId([3; 16])).unwrap());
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
        "held-short".encode_utf16().collect(),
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
        let holder = std::thread::spawn(move || set_raw(text, vec![], Duration::from_millis(500)));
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
    set_raw("ab\0cd".encode_utf16().collect(), vec![], Duration::ZERO);
    assert_eq!(next(&mut rx).await.content.text.as_deref(), Some("ab"));
    set_raw(vec![0xD800, 0x0041], vec![], Duration::ZERO);
    assert_eq!(
        next(&mut rx).await.content.text.as_deref(),
        Some("\u{FFFD}A")
    );
}

#[tokio::test]
#[ignore]
async fn clear_if_any_origin_clears_only_tagged_content() {
    let cb = WindowsClipboard::start().unwrap();
    set_text_raw("mine", &[]);
    assert!(!cb.clear_if_any_origin().unwrap());
    // Tagged by a previous run, even with a malformed tag.
    set_text_raw("left over", &[(ORIGIN_FORMAT, &[5u8; 16])]);
    assert!(cb.clear_if_any_origin().unwrap());
    set_text_raw("left over", &[(ORIGIN_FORMAT, &[5u8; 3])]);
    assert!(cb.clear_if_any_origin().unwrap());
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
        vec![u16::from(b'a'); 2 * 1024 * 1024 + 8],
        vec![],
        Duration::ZERO,
    );
    let s = next(&mut rx).await;
    assert!(s.oversized);
    assert_eq!(s.content.text, None);
}
