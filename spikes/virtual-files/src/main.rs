//! Spike jetable : fichiers virtuels (FileGroupDescriptorW / FileContents) servis par
//! un IDataObject OLE, à côté de CF_HDROP en rendu à la demande.
//!
//! Usage :
//!   virtual-files [--formats both|virtual|hdrop] [--order virtual-first|hdrop-first]
//!                 [--stream sta|mta] [--async] [--size-mb N] [--rate-mbps N] [--folder]
//!   virtual-files verify <fichier>     (vérifie le contenu d'un fichier collé)
//!
//! Questions tranchées :
//! 1. Quel format l'Explorateur (et chaque autre application) choisit quand les deux
//!    sont proposés, et si l'ordre d'énumération y change quelque chose.
//! 2. Sur quel fil et dans quel appartement arrivent les lectures du flux ; si le fil
//!    STA (celui qui possède le presse-papiers) se fige pendant un collage
//!    (battement toutes les 500 ms, signalé au-delà de 1 s de retard).
//! 3. Comment se voit l'annulation (flux libéré avant la fin).
//! 4. Ce que fait IDataObjectAsyncCapability (--async).
//!
//! Ctrl+C : si l'offre est toujours sur le presse-papiers, il est vidé par
//! OleSetClipboard(NULL), sans OleFlushClipboard (rien n'est rendu à la sortie).

use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::*;
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
use windows::Win32::System::Com::Marshal::CoMarshalInterThreadInterfaceInStream;
use windows::Win32::System::Com::StructuredStorage::CoGetInterfaceAndReleaseStream;
use windows::Win32::System::Com::*;
use windows::Win32::System::Console::{CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::Win32::System::DataExchange::GetClipboardFormatNameW;
use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
use windows::Win32::System::Memory::*;
use windows::Win32::System::Ole::*;
use windows::Win32::System::Rpc::I_RpcBindingInqLocalClientPID;
use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemTimeAsFileTime};
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, HRESULT, Interface, PWSTR, Ref, implement};

// ---------------------------------------------------------------------------
// Configuration

#[derive(Clone, Copy, PartialEq, Debug)]
enum Formats {
    Both,
    Virtual,
    Hdrop,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum StreamApt {
    Sta,
    Mta,
}

#[derive(Debug)]
struct Config {
    formats: Formats,
    hdrop_first: bool,
    stream: StreamApt,
    async_capable: bool,
    size: u64,
    /// Octets par seconde.
    rate: f64,
    folder: bool,
    mixed: bool,
    /// Refuse CF_HDROP quand l'appelant (appel COM entrant) est explorer.exe.
    hdrop_not_for_explorer: bool,
    /// Contenu du format `ZoneIdentifier` (absent : format non proposé).
    zone: Option<Vec<u8>>,
}

static CONFIG: OnceLock<Config> = OnceLock::new();
fn cfg() -> &'static Config {
    CONFIG.get().expect("config")
}

fn parse_args() -> Config {
    let mut c = Config {
        formats: Formats::Both,
        hdrop_first: false,
        stream: StreamApt::Sta,
        async_capable: false,
        size: 500 * 1024 * 1024,
        rate: 200.0 * 1_000_000.0 / 8.0,
        folder: false,
        mixed: false,
        hdrop_not_for_explorer: false,
        zone: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| panic!("{arg} attend une valeur"));
        match arg.as_str() {
            "--formats" => {
                c.formats = match val().as_str() {
                    "both" => Formats::Both,
                    "virtual" => Formats::Virtual,
                    "hdrop" => Formats::Hdrop,
                    v => panic!("--formats both|virtual|hdrop, pas {v}"),
                }
            }
            "--order" => {
                c.hdrop_first = match val().as_str() {
                    "virtual-first" => false,
                    "hdrop-first" => true,
                    v => panic!("--order virtual-first|hdrop-first, pas {v}"),
                }
            }
            "--stream" => {
                c.stream = match val().as_str() {
                    "sta" => StreamApt::Sta,
                    "mta" => StreamApt::Mta,
                    v => panic!("--stream sta|mta, pas {v}"),
                }
            }
            "--async" => c.async_capable = true,
            "--size-mb" => c.size = val().parse::<u64>().expect("--size-mb <n>") * 1024 * 1024,
            "--rate-mbps" => c.rate = val().parse::<f64>().expect("--rate-mbps <n>") * 1_000_000.0 / 8.0,
            "--folder" => c.folder = true,
            // Un fichier à la racine et un dossier qui contient un fichier.
            "--mixed" => c.mixed = true,
            "--hdrop-not-for-explorer" => c.hdrop_not_for_explorer = true,
            // dword:<n> | text:<n> (ANSI) | utf16:<n> : contenu du format ZoneIdentifier.
            "--zone" => {
                let v = val();
                let (kind, n) = v.split_once(':').expect("--zone dword|text|utf16:<n>");
                let n: u32 = n.parse().expect("--zone kind:<n>");
                let text = format!("[ZoneTransfer]\r\nZoneId={n}\r\n");
                c.zone = Some(match kind {
                    "dword" => n.to_ne_bytes().to_vec(),
                    "text" => text.into_bytes().into_iter().chain([0]).collect(),
                    "utf16" => text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
                    k => panic!("--zone {k}:<n> inconnu"),
                });
            }
            other => panic!("argument inconnu : {other}"),
        }
    }
    c
}

// ---------------------------------------------------------------------------
// Contenu offert

#[derive(Clone, Debug)]
struct Item {
    /// Chemin relatif, séparateur `\`.
    rel: String,
    dir: bool,
    size: u64,
}

fn items() -> Vec<Item> {
    let c = cfg();
    let mb = c.size / (1024 * 1024);
    if c.mixed {
        vec![
            Item { rel: "racine.txt".into(), dir: false, size: 1024 },
            Item { rel: "HyphenSpike".into(), dir: true, size: 0 },
            Item { rel: r"HyphenSpike\dedans.txt".into(), dir: false, size: 1024 },
        ]
    } else if c.folder {
        vec![
            Item { rel: "HyphenSpike".into(), dir: true, size: 0 },
            Item { rel: r"HyphenSpike\petit.txt".into(), dir: false, size: 1024 },
            Item { rel: r"HyphenSpike\sous-dossier".into(), dir: true, size: 0 },
            Item { rel: format!(r"HyphenSpike\sous-dossier\gros-{mb}Mo.bin"), dir: false, size: c.size },
        ]
    } else {
        vec![Item { rel: format!("hyphen-spike-{mb}Mo.bin"), dir: false, size: c.size }]
    }
}

/// Octet attendu à la position `o` (vérifiable par `verify`).
fn pattern(o: u64) -> u8 {
    ((o % 251) as u8) ^ ((o / 4096) as u8)
}

fn fill(buf: &mut [u8], start: u64) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = pattern(start + i as u64);
    }
}

/// Attend que `done` octets « soient arrivés » au débit configuré depuis `started`.
fn throttle(started: Instant, done: u64) {
    let due = started + Duration::from_secs_f64(done as f64 / cfg().rate);
    let now = Instant::now();
    if due > now {
        std::thread::sleep(due - now);
    }
}

// ---------------------------------------------------------------------------
// Formats

struct Ids {
    descriptor: u16,
    contents: u16,
    preferred_effect: u16,
    history: u16,
    cloud: u16,
    zone: u16,
}

static IDS: OnceLock<Ids> = OnceLock::new();
fn ids() -> &'static Ids {
    IDS.get().expect("ids")
}

fn register(name: windows::core::PCWSTR) -> u16 {
    unsafe { RegisterClipboardFormatW(name) as u16 }
}

fn fmt(cf: u16, tymed: TYMED) -> FORMATETC {
    FORMATETC {
        cfFormat: cf,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT.0,
        lindex: -1,
        tymed: tymed.0 as u32,
    }
}

fn offered_formats() -> Vec<FORMATETC> {
    let c = cfg();
    let i = ids();
    let virt = [fmt(i.descriptor, TYMED_HGLOBAL), fmt(i.contents, TYMED_ISTREAM)];
    let hdrop = [fmt(CF_HDROP.0, TYMED_HGLOBAL)];
    let mut v = Vec::new();
    match (c.formats, c.hdrop_first) {
        (Formats::Virtual, _) => v.extend(virt),
        (Formats::Hdrop, _) => v.extend(hdrop),
        (Formats::Both, false) => {
            v.extend(virt);
            v.extend(hdrop);
        }
        (Formats::Both, true) => {
            v.extend(hdrop);
            v.extend(virt);
        }
    }
    v.push(fmt(i.preferred_effect, TYMED_HGLOBAL));
    v.push(fmt(i.history, TYMED_HGLOBAL));
    v.push(fmt(i.cloud, TYMED_HGLOBAL));
    if c.zone.is_some() {
        v.push(fmt(i.zone, TYMED_HGLOBAL));
    }
    v
}

fn format_name(cf: u16) -> String {
    match cf {
        1 => "CF_TEXT".into(),
        13 => "CF_UNICODETEXT".into(),
        15 => "CF_HDROP".into(),
        _ => {
            let mut buf = [0u16; 128];
            let n = unsafe { GetClipboardFormatNameW(cf as u32, &mut buf) };
            if n > 0 {
                String::from_utf16_lossy(&buf[..n as usize])
            } else {
                format!("#{cf}")
            }
        }
    }
}

fn describe(f: &FORMATETC) -> String {
    format!("{} (tymed={}, lindex={})", format_name(f.cfFormat), f.tymed, f.lindex)
}

// ---------------------------------------------------------------------------
// IDataObject

#[implement(IDataObject, IDataObjectAsyncCapability)]
struct DataObject {
    formats: Vec<FORMATETC>,
    items: Vec<Item>,
    /// Chemins de premier niveau, rendus une seule fois pour CF_HDROP.
    hdrop: Mutex<Option<Vec<PathBuf>>>,
    async_mode: AtomicBool,
    in_operation: AtomicBool,
}

impl DataObject {
    fn find(&self, f: &FORMATETC) -> Result<&FORMATETC, HRESULT> {
        let ours = self.formats.iter().find(|o| o.cfFormat == f.cfFormat).ok_or(DV_E_FORMATETC)?;
        if f.cfFormat == CF_HDROP.0 && cfg().hdrop_not_for_explorer && caller_exe().as_deref() == Some("explorer.exe") {
            return Err(DV_E_FORMATETC);
        }
        if f.tymed & ours.tymed == 0 {
            return Err(DV_E_TYMED);
        }
        if f.dwAspect != DVASPECT_CONTENT.0 {
            return Err(DV_E_FORMATETC);
        }
        Ok(ours)
    }

    fn descriptor(&self) -> Vec<u8> {
        let now = unsafe { GetSystemTimeAsFileTime() };
        let mut bytes = (self.items.len() as u32).to_ne_bytes().to_vec();
        for item in &self.items {
            let mut d = FILEDESCRIPTORW::default();
            d.dwFlags = (FD_ATTRIBUTES.0 | FD_FILESIZE.0 | FD_WRITESTIME.0 | FD_PROGRESSUI.0 | FD_UNICODE.0) as u32;
            d.dwFileAttributes = if item.dir { FILE_ATTRIBUTE_DIRECTORY.0 } else { FILE_ATTRIBUTE_NORMAL.0 };
            d.ftLastWriteTime = now;
            d.nFileSizeHigh = (item.size >> 32) as u32;
            d.nFileSizeLow = item.size as u32;
            let mut name = [0u16; 260];
            for (slot, unit) in name.iter_mut().zip(item.rel.encode_utf16()) {
                *slot = unit;
            }
            d.cFileName = name;
            // SAFETY: FILEDESCRIPTORW est packed(1), données simples.
            bytes.extend_from_slice(unsafe {
                std::slice::from_raw_parts(&d as *const _ as *const u8, size_of::<FILEDESCRIPTORW>())
            });
        }
        bytes
    }

    fn render_hdrop(&self) -> windows::core::Result<Vec<PathBuf>> {
        let mut cached = self.hdrop.lock().unwrap();
        if let Some(paths) = cached.as_ref() {
            println!("{} CF_HDROP déjà rendu, chemins réutilisés", now());
            return Ok(paths.clone());
        }
        let root = std::env::temp_dir().join("hyphen-spike").join(format!("hdrop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).map_err(io_err)?;
        let total: u64 = self.items.iter().map(|i| i.size).sum();
        println!("{} rendu CF_HDROP : écriture de {} Mo dans {} (bloquant, au débit simulé)…", now(), total / (1024 * 1024), root.display());
        let started = Instant::now();
        let mut done = 0u64;
        for item in &self.items {
            let path = root.join(&item.rel);
            if item.dir {
                std::fs::create_dir_all(&path).map_err(io_err)?;
                continue;
            }
            use std::io::Write;
            let mut f = std::io::BufWriter::new(std::fs::File::create(&path).map_err(io_err)?);
            let mut buf = vec![0u8; 1024 * 1024];
            let mut pos = 0u64;
            while pos < item.size {
                let n = (item.size - pos).min(buf.len() as u64) as usize;
                fill(&mut buf[..n], pos);
                f.write_all(&buf[..n]).map_err(io_err)?;
                pos += n as u64;
                done += n as u64;
                throttle(started, done);
            }
        }
        println!("{} rendu CF_HDROP terminé en {:.1} s", now(), started.elapsed().as_secs_f64());
        let top: Vec<PathBuf> = self
            .items
            .iter()
            .filter(|i| !i.rel.contains('\\'))
            .map(|i| root.join(&i.rel))
            .collect();
        *cached = Some(top.clone());
        Ok(top)
    }

    fn stream_for(&self, index: usize) -> windows::core::Result<IStream> {
        let item = self.items.get(index).filter(|i| !i.dir).ok_or(windows::core::Error::from(DV_E_LINDEX))?.clone();
        match cfg().stream {
            StreamApt::Sta => Ok(VirtualStream::new(item).into()),
            StreamApt::Mta => mta_stream(item),
        }
    }
}

impl Drop for DataObject {
    fn drop(&mut self) {
        println!("{} IDataObject libéré", now());
    }
}

impl IDataObject_Impl for DataObject_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> windows::core::Result<STGMEDIUM> {
        let f = unsafe { &*pformatetcin };
        println!("{} GetData {} — {}", now(), describe(f), call_context());
        if let Err(hr) = self.find(f) {
            println!("{}   refusé {hr}", now());
            return Err(hr.into());
        }
        let i = ids();
        let medium = |hglobal: HGLOBAL| STGMEDIUM {
            tymed: TYMED_HGLOBAL.0 as u32,
            u: STGMEDIUM_0 { hGlobal: hglobal },
            pUnkForRelease: ManuallyDrop::new(None),
        };
        let cf = f.cfFormat;
        let result = if cf == i.descriptor {
            alloc_global(&self.descriptor()).map(medium)
        } else if cf == i.contents {
            let index = usize::try_from(f.lindex).map_err(|_| windows::core::Error::from(DV_E_LINDEX))?;
            self.stream_for(index).map(|s| STGMEDIUM {
                tymed: TYMED_ISTREAM.0 as u32,
                u: STGMEDIUM_0 { pstm: ManuallyDrop::new(Some(s)) },
                pUnkForRelease: ManuallyDrop::new(None),
            })
        } else if cf == CF_HDROP.0 {
            self.render_hdrop().and_then(|paths| alloc_global(&build_dropfiles(&paths))).map(medium)
        } else if cf == i.preferred_effect {
            alloc_global(&DROPEFFECT_COPY.0.to_ne_bytes()).map(medium)
        } else if cf == i.zone {
            alloc_global(cfg().zone.as_deref().unwrap_or_default()).map(medium)
        } else {
            // CanIncludeInClipboardHistory / CanUploadToCloudClipboard : DWORD 0.
            alloc_global(&0u32.to_ne_bytes()).map(medium)
        };
        if let Err(e) = &result {
            println!("{}   échec : {e}", now());
        }
        result
    }

    fn GetDataHere(&self, pformatetc: *const FORMATETC, _pmedium: *mut STGMEDIUM) -> windows::core::Result<()> {
        println!("{} GetDataHere {} (non pris en charge)", now(), describe(unsafe { &*pformatetc }));
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
        let f = unsafe { &*pformatetc };
        let hr = match self.find(f) {
            Ok(_) => S_OK,
            Err(hr) => hr,
        };
        println!("{} QueryGetData {} → {}", now(), describe(f), if hr == S_OK { "oui".to_string() } else { format!("non {hr}") });
        hr
    }

    fn GetCanonicalFormatEtc(&self, _in: *const FORMATETC, pformatetcout: *mut FORMATETC) -> HRESULT {
        if !pformatetcout.is_null() {
            unsafe { (*pformatetcout).ptd = std::ptr::null_mut() };
        }
        E_NOTIMPL
    }

    fn SetData(&self, pformatetc: *const FORMATETC, pmedium: *const STGMEDIUM, frelease: BOOL) -> windows::core::Result<()> {
        let f = unsafe { &*pformatetc };
        let mut value = String::new();
        unsafe {
            let m = &*pmedium;
            if m.tymed == TYMED_HGLOBAL.0 as u32 {
                let h = m.u.hGlobal;
                if GlobalSize(h) >= 4 {
                    let p = GlobalLock(h) as *const u32;
                    if !p.is_null() {
                        value = format!(" = {}", p.read_unaligned());
                        let _ = GlobalUnlock(h);
                    }
                }
            }
        }
        println!("{} SetData {}{value} — {}", now(), describe(f), call_context());
        if frelease.as_bool() {
            unsafe { ReleaseStgMedium(pmedium as *mut STGMEDIUM) };
        }
        Ok(())
    }

    fn EnumFormatEtc(&self, dwdirection: u32) -> windows::core::Result<IEnumFORMATETC> {
        println!("{} EnumFormatEtc (direction {dwdirection}) — {}", now(), call_context());
        if dwdirection != DATADIR_GET.0 as u32 {
            return Err(E_NOTIMPL.into());
        }
        unsafe { SHCreateStdEnumFmtEtc(&self.formats) }
    }

    fn DAdvise(&self, _: *const FORMATETC, _: u32, _: Ref<IAdviseSink>) -> windows::core::Result<u32> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn DUnadvise(&self, _: u32) -> windows::core::Result<()> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn EnumDAdvise(&self) -> windows::core::Result<IEnumSTATDATA> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }
}

impl IDataObjectAsyncCapability_Impl for DataObject_Impl {
    fn SetAsyncMode(&self, fdoopasync: BOOL) -> windows::core::Result<()> {
        println!("{} SetAsyncMode({})", now(), fdoopasync.as_bool());
        self.async_mode.store(fdoopasync.as_bool(), Ordering::SeqCst);
        Ok(())
    }

    fn GetAsyncMode(&self) -> windows::core::Result<BOOL> {
        let mode = self.async_mode.load(Ordering::SeqCst);
        println!("{} GetAsyncMode → {mode} — {}", now(), call_context());
        Ok(mode.into())
    }

    fn StartOperation(&self, _: Ref<IBindCtx>) -> windows::core::Result<()> {
        println!("{} StartOperation — {}", now(), call_context());
        self.in_operation.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn InOperation(&self) -> windows::core::Result<BOOL> {
        Ok(self.in_operation.load(Ordering::SeqCst).into())
    }

    fn EndOperation(&self, hresult: HRESULT, _: Ref<IBindCtx>, dweffects: u32) -> windows::core::Result<()> {
        println!("{} EndOperation(hr={hresult}, effets={dweffects}) — {}", now(), call_context());
        self.in_operation.store(false, Ordering::SeqCst);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// IStream du contenu d'un fichier virtuel

static STREAM_SEQ: AtomicU32 = AtomicU32::new(1);

struct StreamState {
    pos: u64,
    started: Option<Instant>,
    served: u64,
    next_report: u64,
}

#[implement(IStream)]
struct VirtualStream {
    id: u32,
    item: Item,
    state: Mutex<StreamState>,
}

impl VirtualStream {
    fn new(item: Item) -> Self {
        let id = STREAM_SEQ.fetch_add(1, Ordering::SeqCst);
        println!("{} flux #{id} créé pour {} ({} octets) — {}", now(), item.rel, item.size, thread_info());
        VirtualStream {
            id,
            item,
            state: Mutex::new(StreamState { pos: 0, started: None, served: 0, next_report: 0 }),
        }
    }
}

impl Drop for VirtualStream {
    fn drop(&mut self) {
        let s = self.state.get_mut().unwrap();
        let verdict = if s.served >= self.item.size { "complet" } else { "ABANDONNÉ (annulation ?)" };
        let secs = s.started.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
        println!(
            "{} flux #{} libéré, {} octets servis sur {} après {:.1} s : {verdict} — {}",
            now(),
            self.id,
            s.served,
            self.item.size,
            secs,
            thread_info()
        );
    }
}

impl ISequentialStream_Impl for VirtualStream_Impl {
    fn Read(&self, pv: *mut c_void, cb: u32, pcbread: *mut u32) -> HRESULT {
        let mut s = self.state.lock().unwrap();
        let started = *s.started.get_or_insert_with(Instant::now);
        let n = (self.item.size.saturating_sub(s.pos)).min(cb as u64) as usize;
        if s.served == 0 {
            println!("{} flux #{} première lecture (cb={cb}) — {}", now(), self.id, call_context());
        }
        let buf = unsafe { std::slice::from_raw_parts_mut(pv as *mut u8, n) };
        fill(buf, s.pos);
        s.pos += n as u64;
        s.served += n as u64;
        let served = s.served;
        if s.pos >= s.next_report || n == 0 {
            let pct = if self.item.size == 0 { 100 } else { s.pos * 100 / self.item.size };
            println!("{} flux #{} {pct} % ({} octets, lecture cb={cb}) — {}", now(), self.id, s.pos, thread_info());
            s.next_report = s.pos + self.item.size / 10 + 1;
        }
        drop(s);
        throttle(started, served);
        if !pcbread.is_null() {
            unsafe { *pcbread = n as u32 };
        }
        S_OK
    }

    fn Write(&self, _: *const c_void, _: u32, _: *mut u32) -> HRESULT {
        STG_E_ACCESSDENIED
    }
}

impl IStream_Impl for VirtualStream_Impl {
    fn Seek(&self, dlibmove: i64, dworigin: STREAM_SEEK, plibnewposition: *mut u64) -> windows::core::Result<()> {
        let mut s = self.state.lock().unwrap();
        let base = match dworigin {
            STREAM_SEEK_SET => 0i128,
            STREAM_SEEK_CUR => s.pos as i128,
            STREAM_SEEK_END => self.item.size as i128,
            _ => return Err(STG_E_INVALIDFUNCTION.into()),
        };
        let target = base + dlibmove as i128;
        if target < 0 {
            return Err(STG_E_INVALIDFUNCTION.into());
        }
        if !(dworigin == STREAM_SEEK_CUR && dlibmove == 0) {
            println!("{} flux #{} Seek(origine={}, {dlibmove}) → {target}", now(), self.id, dworigin.0);
        }
        s.pos = target as u64;
        if !plibnewposition.is_null() {
            unsafe { *plibnewposition = s.pos };
        }
        Ok(())
    }

    fn SetSize(&self, _: u64) -> windows::core::Result<()> {
        Err(STG_E_ACCESSDENIED.into())
    }

    fn CopyTo(&self, _: Ref<IStream>, cb: u64, _: *mut u64, _: *mut u64) -> windows::core::Result<()> {
        println!("{} flux #{} CopyTo({cb}) appelé (non pris en charge)", now(), self.id);
        Err(E_NOTIMPL.into())
    }

    fn Commit(&self, _: &STGC) -> windows::core::Result<()> {
        Ok(())
    }

    fn Revert(&self) -> windows::core::Result<()> {
        Ok(())
    }

    fn LockRegion(&self, _: u64, _: u64, _: &LOCKTYPE) -> windows::core::Result<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn UnlockRegion(&self, _: u64, _: u64, _: u32) -> windows::core::Result<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn Stat(&self, pstatstg: *mut STATSTG, grfstatflag: &STATFLAG) -> windows::core::Result<()> {
        println!("{} flux #{} Stat(flag={}) — {}", now(), self.id, grfstatflag.0, call_context());
        let mut st = STATSTG {
            r#type: STGTY_STREAM.0 as u32,
            cbSize: self.item.size,
            mtime: unsafe { GetSystemTimeAsFileTime() },
            ..Default::default()
        };
        if grfstatflag.0 & STATFLAG_NONAME.0 == 0 {
            let name: Vec<u16> = self.item.rel.rsplit('\\').next().unwrap().encode_utf16().chain([0]).collect();
            unsafe {
                let p = CoTaskMemAlloc(name.len() * 2) as *mut u16;
                if !p.is_null() {
                    std::ptr::copy_nonoverlapping(name.as_ptr(), p, name.len());
                    st.pwcsName = PWSTR(p);
                }
            }
        }
        unsafe { pstatstg.write(st) };
        Ok(())
    }

    fn Clone(&self) -> windows::core::Result<IStream> {
        println!("{} flux #{} Clone appelé (non pris en charge)", now(), self.id);
        Err(E_NOTIMPL.into())
    }
}

// ---------------------------------------------------------------------------
// Flux créés dans le MTA (--stream mta)

struct SendPtr(*mut c_void);
// SAFETY: le pointeur est un IStream de marshaling, fait pour changer de fil.
unsafe impl Send for SendPtr {}

struct StreamRequest {
    item: Item,
    reply: mpsc::Sender<windows::core::Result<SendPtr>>,
}

static MTA: OnceLock<Mutex<mpsc::Sender<StreamRequest>>> = OnceLock::new();

fn start_mta_thread() {
    let (tx, rx) = mpsc::channel::<StreamRequest>();
    MTA.set(Mutex::new(tx)).ok();
    std::thread::spawn(move || unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().expect("MTA");
        println!("{} fil MTA prêt — {}", now(), thread_info());
        for req in rx {
            let result = (|| {
                let stream: IStream = VirtualStream::new(req.item).into();
                let marshal = CoMarshalInterThreadInterfaceInStream(&IStream::IID, &stream)?;
                Ok(SendPtr(marshal.into_raw()))
            })();
            let _ = req.reply.send(result);
        }
    });
}

/// Crée le flux sur le fil MTA et renvoie un proxy utilisable dans le STA. Quand
/// l'Explorateur reçoit ce proxy, ses appels vont directement au MTA (pas par le STA).
fn mta_stream(item: Item) -> windows::core::Result<IStream> {
    let (reply, rx) = mpsc::channel();
    MTA.get().unwrap().lock().unwrap().send(StreamRequest { item, reply }).expect("fil MTA");
    let ptr = rx.recv().expect("fil MTA")?;
    unsafe {
        // CoGetInterfaceAndReleaseStream libère lui-même le flux de marshaling.
        let marshal = ManuallyDrop::new(IStream::from_raw(ptr.0));
        CoGetInterfaceAndReleaseStream(&*marshal)
    }
}

// ---------------------------------------------------------------------------
// main

static MAIN_TID: AtomicU32 = AtomicU32::new(0);

#[link(name = "ole32")]
unsafe extern "system" {
    // La version de la crate windows confond S_FALSE (pas propriétaire) et S_OK.
    fn OleIsCurrentClipboard(pdataobj: *mut c_void) -> HRESULT;
}

fn main() -> windows::core::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("verify") {
        verify(Path::new(args.get(2).expect("verify <fichier>")));
        return Ok(());
    }
    CONFIG.set(parse_args()).ok();
    disable_quick_edit();
    let c = cfg();
    println!(
        "{} formats={:?} ordre={} flux={:?} async={} taille={} Mo débit={:.0} Mb/s dossier={}",
        now(),
        c.formats,
        if c.hdrop_first { "hdrop-first" } else { "virtual-first" },
        c.stream,
        c.async_capable,
        c.size / (1024 * 1024),
        c.rate * 8.0 / 1_000_000.0,
        c.folder
    );
    if c.hdrop_not_for_explorer {
        println!("{} CF_HDROP refusé à explorer.exe", now());
    }

    unsafe {
        OleInitialize(None)?;
        IDS.set(Ids {
            descriptor: register(CFSTR_FILEDESCRIPTORW),
            contents: register(CFSTR_FILECONTENTS),
            preferred_effect: register(CFSTR_PREFERREDDROPEFFECT),
            history: register(windows::core::w!("CanIncludeInClipboardHistory")),
            cloud: register(windows::core::w!("CanUploadToCloudClipboard")),
            zone: register(windows::core::w!("ZoneIdentifier")),
        })
        .ok();
        if c.stream == StreamApt::Mta {
            start_mta_thread();
        }
        MAIN_TID.store(GetCurrentThreadId(), Ordering::SeqCst);
        SetConsoleCtrlHandler(Some(ctrl_handler), true)?;

        let object: IDataObject = DataObject {
            formats: offered_formats(),
            items: items(),
            hdrop: Mutex::new(None),
            async_mode: AtomicBool::new(c.async_capable),
            in_operation: AtomicBool::new(false),
        }
        .into();
        OleSetClipboard(&object)?;
        println!("{} offre posée ({} formats) — fil STA {} ; Ctrl+C pour quitter", now(), offered_formats().len(), thread_info());

        // Battement du STA : un WM_TIMER toutes les 500 ms ; un retard > 1 s veut dire
        // que le fil n'a pas pompé ses messages (presse-papiers figé pour tout le monde).
        SetTimer(None, 1, 500, None);
        let mut last = Instant::now();
        let mut msg = MSG::default();
        loop {
            match GetMessageW(&mut msg, None, 0, 0).0 {
                0 => break,
                -1 => {
                    println!("{} GetMessageW a échoué : {}", now(), windows::core::Error::from_thread());
                    break;
                }
                _ => {
                    if msg.message == WM_TIMER && msg.hwnd.0.is_null() {
                        let gap = last.elapsed();
                        if gap > Duration::from_millis(1000) {
                            println!("{} !!! STA figé pendant {:.1} s", now(), gap.as_secs_f64());
                        }
                        last = Instant::now();
                        continue;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }

        if OleIsCurrentClipboard(object.as_raw()) == S_OK {
            OleSetClipboard(None)?;
            println!("{} offre encore présente : presse-papiers vidé (sans rendu)", now());
        } else {
            println!("{} l'offre n'était plus sur le presse-papiers", now());
        }
        drop(object);
        OleUninitialize();
    }
    Ok(())
}

unsafe extern "system" fn ctrl_handler(ctrl_type: u32) -> BOOL {
    if ctrl_type == CTRL_C_EVENT {
        unsafe {
            let _ = PostThreadMessageW(MAIN_TID.load(Ordering::SeqCst), WM_QUIT, WPARAM(0), LPARAM(0));
        }
        return true.into();
    }
    false.into()
}

// ---------------------------------------------------------------------------
// Vérification d'un fichier collé

fn verify(path: &Path) {
    use std::io::Read;
    let mut f = std::fs::File::open(path).expect("ouverture");
    let mut buf = vec![0u8; 1024 * 1024];
    let mut pos = 0u64;
    loop {
        let n = f.read(&mut buf).expect("lecture");
        if n == 0 {
            break;
        }
        for (i, &b) in buf[..n].iter().enumerate() {
            let o = pos + i as u64;
            if b != pattern(o) {
                println!("ÉCHEC : octet {o} = {b}, attendu {}", pattern(o));
                std::process::exit(1);
            }
        }
        pos += n as u64;
    }
    println!("OK : {pos} octets conformes");
}

// ---------------------------------------------------------------------------
// Utilitaires

fn io_err(e: std::io::Error) -> windows::core::Error {
    windows::core::Error::new(E_FAIL, e.to_string())
}

fn alloc_global(bytes: &[u8]) -> windows::core::Result<HGLOBAL> {
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len())?;
        let ptr = GlobalLock(mem) as *mut u8;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        let _ = GlobalUnlock(mem);
        Ok(mem)
    }
}

/// DROPFILES (chemins UTF-16, double nul final).
fn build_dropfiles(paths: &[PathBuf]) -> Vec<u8> {
    let header = DROPFILES {
        pFiles: size_of::<DROPFILES>() as u32,
        pt: POINT::default(),
        fNC: false.into(),
        fWide: true.into(),
    };
    let mut bytes = unsafe {
        std::slice::from_raw_parts(&header as *const _ as *const u8, size_of::<DROPFILES>()).to_vec()
    };
    for path in paths {
        let path = path.to_string_lossy();
        let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
        for unit in path.encode_utf16().chain([0]) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn thread_info() -> String {
    let tid = unsafe { GetCurrentThreadId() };
    let mut apt = APTTYPE::default();
    let mut qual = APTTYPEQUALIFIER::default();
    let apt = match unsafe { CoGetApartmentType(&mut apt, &mut qual) } {
        Ok(()) => match apt.0 {
            0 => "STA",
            1 => "MTA",
            2 => "NA",
            3 => "STA principal",
            _ => "?",
        },
        Err(_) => "hors COM",
    };
    format!("fil {tid} {apt}")
}

/// Processus appelant (appel COM entrant) et fil courant.
/// Nom de l'exécutable appelant (appel COM entrant d'un autre processus), en minuscules.
fn caller_exe() -> Option<String> {
    let mut pid = 0u32;
    let status = unsafe { I_RpcBindingInqLocalClientPID(std::ptr::null_mut(), &mut pid) };
    if status.0 != 0 {
        return None;
    }
    let name = process_name(pid);
    Some(name.split(" (pid").next().unwrap_or(&name).to_lowercase())
}

fn call_context() -> String {
    let mut pid = 0u32;
    let status = unsafe { I_RpcBindingInqLocalClientPID(std::ptr::null_mut(), &mut pid) };
    let caller = if status.0 == 0 {
        process_name(pid)
    } else {
        format!("appel local ; premier plan {}", foreground_process())
    };
    format!("appelant {caller} ; {}", thread_info())
}

fn foreground_process() -> String {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return "<aucune>".into();
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        process_name(pid)
    }
}

fn process_name(pid: u32) -> String {
    unsafe {
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return format!("pid {pid} (inaccessible)");
        };
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let result = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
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

fn disable_quick_edit() {
    use windows::Win32::System::Console::{
        ENABLE_EXTENDED_FLAGS, ENABLE_QUICK_EDIT_MODE, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
    };
    unsafe {
        let Ok(input) = GetStdHandle(STD_INPUT_HANDLE) else {
            return;
        };
        let mut mode = Default::default();
        if GetConsoleMode(input, &mut mode).is_err() {
            return;
        }
        let _ = SetConsoleMode(input, (mode & !ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS);
    }
}

fn now() -> String {
    let t = unsafe { GetLocalTime() };
    format!("[{:02}:{:02}:{:02}.{:03}]", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds)
}
