//! Spike jetable : rendu différé de CF_HDROP.
//!
//! Usage : delayed-render --delay-ms <n> --file <chemin>
//!
//! Pose CF_HDROP en rendu différé (SetClipboardData avec un handle nul), puis
//! journalise chaque demande de rendu avec l'heure et le processus au premier plan.
//! Ctrl+C ferme proprement la fenêtre (provoque WM_RENDERALLFORMATS / WM_DESTROYCLIPBOARD).
//!
//! À savoir :
//! - Le mode « Édition rapide » de la console est désactivé au démarrage : sinon un
//!   clic dans la fenêtre suspend les `println!` et donc le rendu (le collage se fige).
//! - WM_RENDERALLFORMATS ne rend rien : en quittant, l'offre en attente est perdue
//!   (CF_HDROP disparaît du presse-papiers au lieu d'être rendu).
//! - OpenClipboard est retenté quelques fois (le presse-papiers peut être occupé).

use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Duration;

use windows::Win32::Foundation::*;
use windows::Win32::System::Console::{CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::Win32::System::DataExchange::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::*;
use windows::Win32::System::Ole::CF_HDROP;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Shell::DROPFILES;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, PWSTR, w};

struct Config {
    delay: Duration,
    file: PathBuf,
}

static CONFIG: OnceLock<Config> = OnceLock::new();
static HWND_RAW: AtomicIsize = AtomicIsize::new(0);

fn main() -> windows::core::Result<()> {
    let config = parse_args();
    println!(
        "delay = {} ms, file = {}",
        config.delay.as_millis(),
        config.file.display()
    );
    CONFIG.set(config).ok();
    disable_quick_edit();

    unsafe {
        let instance = GetModuleHandleW(None)?;
        let class = w!("DelayedRenderSpike");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: instance.into(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("delayed-render"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            Some(instance.into()),
            None,
        )?;
        HWND_RAW.store(hwnd.0 as isize, Ordering::SeqCst);
        SetConsoleCtrlHandler(Some(ctrl_handler), true)?;

        offer_files(hwnd)?;
        println!("{} offre posée, en attente (Ctrl+C pour quitter)", now());

        let mut msg = MSG::default();
        loop {
            // 0 : WM_QUIT ; -1 : erreur (ne pas boucler dessus indéfiniment).
            match GetMessageW(&mut msg, None, 0, 0).0 {
                0 => break,
                -1 => {
                    println!("{} GetMessageW a échoué : {}", now(), windows::core::Error::from_thread());
                    break;
                }
                _ => {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
    }
    Ok(())
}

/// Désactive l'« Édition rapide » de la console (une sélection à la souris y
/// bloque toute écriture, donc le rendu). Sans console, ne fait rien.
fn disable_quick_edit() {
    use windows::Win32::System::Console::{
        ENABLE_EXTENDED_FLAGS, ENABLE_QUICK_EDIT_MODE, GetConsoleMode, GetStdHandle,
        STD_INPUT_HANDLE, SetConsoleMode,
    };
    unsafe {
        let Ok(input) = GetStdHandle(STD_INPUT_HANDLE) else {
            return;
        };
        let mut mode = Default::default();
        if GetConsoleMode(input, &mut mode).is_err() {
            return;
        }
        let mode = (mode & !ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS;
        if SetConsoleMode(input, mode).is_err() {
            println!("impossible de désactiver l'édition rapide de la console");
        }
    }
}

/// OpenClipboard, retenté jusqu'à 10 fois à 50 ms d'intervalle.
unsafe fn open_clipboard_retry(hwnd: HWND) -> windows::core::Result<()> {
    let mut last = None;
    for attempt in 0..10 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
        match unsafe { OpenClipboard(Some(hwnd)) } {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("au moins une tentative"))
}

fn parse_args() -> Config {
    let mut delay_ms = 500u64;
    let mut file = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--delay-ms" => {
                delay_ms = args.next().and_then(|v| v.parse().ok()).expect("--delay-ms <n>")
            }
            "--file" => file = args.next().map(PathBuf::from),
            other => panic!("argument inconnu : {other}"),
        }
    }
    let file = file.expect("--file <chemin> requis");
    let file = std::path::absolute(file).expect("chemin invalide");
    Config { delay: Duration::from_millis(delay_ms), file }
}

/// Ouvre le presse-papiers, le vide, annonce CF_HDROP sans données et pose les formats d'exclusion.
unsafe fn offer_files(hwnd: HWND) -> windows::core::Result<()> {
    unsafe {
        open_clipboard_retry(hwnd)?;
        EmptyClipboard()?;
        // Rendu différé : handle nul, Windows enverra WM_RENDERFORMAT au moment du collage.
        // Pour un rendu différé, SetClipboardData renvoie un handle nul en cas de succès :
        // la crate windows le traduit en erreur, on ignore donc ce résultat.
        let _ = SetClipboardData(CF_HDROP.0 as u32, None);
        for name in [
            w!("CanIncludeInClipboardHistory"),
            w!("CanUploadToCloudClipboard"),
            w!("ExcludeClipboardContentFromMonitorProcessing"),
        ] {
            let format = RegisterClipboardFormatW(name);
            // Valeur DWORD 0 (pour le dernier format, seule son existence compte).
            let mem = alloc_global(&0u32.to_ne_bytes())?;
            SetClipboardData(format, Some(HANDLE(mem.0)))?;
        }
        CloseClipboard()?;
    }
    Ok(())
}

unsafe fn alloc_global(bytes: &[u8]) -> windows::core::Result<HGLOBAL> {
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len())?;
        let ptr = GlobalLock(mem) as *mut u8;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        let _ = GlobalUnlock(mem);
        Ok(mem)
    }
}

/// Construit un DROPFILES (chemins UTF-16, double nul final) pour un seul fichier.
fn build_dropfiles(file: &std::path::Path) -> Vec<u8> {
    let header = DROPFILES {
        pFiles: std::mem::size_of::<DROPFILES>() as u32,
        pt: POINT::default(),
        fNC: false.into(),
        fWide: true.into(),
    };
    let mut bytes = Vec::new();
    // SAFETY: DROPFILES est un struct #[repr(C)] de types plain-old-data.
    bytes.extend_from_slice(unsafe {
        std::slice::from_raw_parts(
            &header as *const _ as *const u8,
            std::mem::size_of::<DROPFILES>(),
        )
    });
    let path = file.to_string_lossy();
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    for unit in path.encode_utf16().chain([0, 0]) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_RENDERFORMAT => {
            let format = wparam.0 as u32;
            println!(
                "{} WM_RENDERFORMAT format={format}, premier plan : {}",
                now(),
                foreground_process()
            );
            let config = CONFIG.get().expect("config");
            std::thread::sleep(config.delay);
            let bytes = build_dropfiles(&config.file);
            unsafe {
                // Pendant WM_RENDERFORMAT, ne pas ouvrir le presse-papiers : il l'est déjà.
                match alloc_global(&bytes)
                    .and_then(|mem| SetClipboardData(format, Some(HANDLE(mem.0))))
                {
                    Ok(_) => println!("{} rendu fourni après {} ms", now(), config.delay.as_millis()),
                    Err(e) => println!("{} échec du rendu : {e}", now()),
                }
            }
            LRESULT(0)
        }
        WM_RENDERALLFORMATS => {
            println!("{} WM_RENDERALLFORMATS", now());
            // Les données ne sont pas rendues : on laisse le presse-papiers sans CF_HDROP
            // (l'offre en attente est perdue à la fermeture).
            LRESULT(0)
        }
        WM_DESTROYCLIPBOARD => {
            println!("{} WM_DESTROYCLIPBOARD (offre remplacée ou vidée)", now());
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Appelé sur un thread dédié : demande la fermeture propre de la fenêtre.
unsafe extern "system" fn ctrl_handler(ctrl_type: u32) -> BOOL {
    if ctrl_type == CTRL_C_EVENT {
        let hwnd = HWND(HWND_RAW.load(Ordering::SeqCst) as *mut _);
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        return true.into();
    }
    false.into()
}

fn foreground_process() -> String {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return "<aucune>".into();
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return format!("pid {pid} (inaccessible)");
        };
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let result = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(process);
        match result {
            Ok(()) => {
                let path = String::from_utf16_lossy(&buf[..len as usize]);
                let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
                format!("{name} (pid {pid})")
            }
            Err(_) => format!("pid {pid}"),
        }
    }
}

fn now() -> String {
    let t = unsafe { GetLocalTime() };
    format!("[{:02}:{:02}:{:02}.{:03}]", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds)
}
