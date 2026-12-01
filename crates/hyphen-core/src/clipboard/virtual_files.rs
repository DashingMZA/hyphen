//! Virtual files on the Windows clipboard: the OLE data object of a large-file offer
//! (design v1.1 §5.3 and §5.4).
//!
//! # Formats
//!
//! [`data_object`] builds an `IDataObject` (with `IDataObjectAsyncCapability`) that
//! the clipboard thread hands to `OleSetClipboard`. It serves exactly:
//!
//! - `FileGroupDescriptorW` (HGLOBAL): one `FILEDESCRIPTORW` per manifest entry, in
//!   manifest order, the relative path joined by `\`, flags `FD_ATTRIBUTES |
//!   FD_FILESIZE | FD_WRITESTIME | FD_PROGRESSUI | FD_UNICODE`, a folder marked
//!   `FILE_ATTRIBUTE_DIRECTORY`, the write time being when the object was built (the
//!   protocol does not carry the source's);
//! - `FileContents` (`TYMED_ISTREAM` only, enumerated with `lindex` -1): `lindex` is the
//!   descriptor entry, mapped to the file index of [`OpenFile::open`]; a folder, a
//!   negative or an out-of-range index is `DV_E_LINDEX`. Asked without
//!   `TYMED_ISTREAM` it is `DV_E_TYMED`: OLE's Win32 path (`GetClipboardData`) would
//!   read the whole stream into an HGLOBAL on the clipboard thread, that is download
//!   the file with no paste;
//! - `Preferred DropEffect` = `DROPEFFECT_COPY`, `ZoneIdentifier` = DWORD 3
//!   (`URLZONE_INTERNET`: Explorer marks the files pasted at the root with the
//!   Mark-of-the-Web, not those inside a pasted folder), `Hyphen.Origin` (the offer
//!   id), `CanIncludeInClipboardHistory` = 0 and `CanUploadToCloudClipboard` = 0.
//!
//! Anything else is `DV_E_FORMATETC`; CF_HDROP is never offered (Explorer would
//! render it, downloading everything on the clipboard thread). `SetData` is
//! accepted and dropped (`Performed DropEffect` is logged as the end of a paste, as is
//! `EndOperation`); the async mode is offered (`GetAsyncMode` = true).
//!
//! # Threads, and what may block where
//!
//! The objects are agile (`#[implement]`): another process's calls (Explorer's)
//! reach them through COM on threads of the neutral apartment of OUR process (COM's
//! RPC threads, not Explorer's own threads), possibly in parallel, and one stream's
//! reads may move between threads; a call from our own process runs on its
//! caller's thread. Both are `Send + Sync`. Every format but `FileContents` is
//! immutable data computed once when the object is built: `GetData` takes no lock and
//! never touches the network, because it also runs on the clipboard thread (Win32
//! clients served by OLE, our own `on_update` and `current_origin`), which must never
//! wait. The only mutable state of the data object is the async-operation flags
//! (atomics).
//!
//! A stream (`FileContents`) keeps its own state behind its own mutex, never shared
//! with the data object or another stream. It opens the file ([`OpenFile::open`]) on
//! its first `Read` (Explorer may create a stream and never read it), then fills each
//! `Read` buffer by calling [`FileStream::read`] until it is full, the file ends or it
//! fails (a short `Read` may be taken for the end of the file). Those calls block the
//! caller's thread on the network; they are refused on the clipboard thread
//! ([`mark_clipboard_thread`]) and never run on a tokio runtime thread (COM's
//! threads are not the runtime's). An empty `Read` is answered here (the node's stream fails on
//! an empty buffer). `Seek` only goes to the current position or back to 0: back to 0
//! mid-file drops the file stream at once and the next `Read` opens the file again
//! (after the end, nothing is reopened unless read again). `Stat` gives the size and
//! the leaf name. Dropping the stream drops its file stream, which abandons the
//! transfer.
//!
//! # COM safety
//!
//! - No panic crosses `extern "system"`: every method that runs more than trivial code
//!   is wrapped in `catch_unwind` (a panic becomes `E_UNEXPECTED`, a poisoned stream
//!   mutex `E_FAIL`).
//! - Caller pointers are checked for null before use. (`GetData`'s out `STGMEDIUM`
//!   is written by the windows-rs shim, not by this module.)
//! - Ownership: a `GetData` HGLOBAL is a fresh `GlobalAlloc` block handed to the
//!   caller (`pUnkForRelease` NULL: the caller frees it with `ReleaseStgMedium`), freed
//!   here if it cannot be filled; a stream medium carries the one reference of a new
//!   stream. `SetData` takes the medium over (and releases it) only when it
//!   succeeds with `fRelease` set; a failed `SetData` leaves it to the caller.
//!   `Stat`'s name is a `CoTaskMemAlloc` block owned by the caller.
//!
//! Nothing here logs a file name, a path or file content: only counts, sizes, file
//! indices, format ids and failure kinds.

use std::ffi::c_void;
use std::io;
use std::mem::ManuallyDrop;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ::windows::core::{implement, Ref, BOOL, HRESULT, HSTRING, PWSTR};
use ::windows::Win32::Foundation::{
    GlobalFree, DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED, E_FAIL, E_INVALIDARG, E_NOTIMPL,
    E_OUTOFMEMORY, E_UNEXPECTED, FILETIME, HGLOBAL, OLE_E_ADVISENOTSUPPORTED, STG_E_ACCESSDENIED,
    STG_E_INSUFFICIENTMEMORY, STG_E_INVALIDFUNCTION, STG_E_INVALIDPOINTER, S_OK,
};
use ::windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
use ::windows::Win32::System::Com::{
    CoTaskMemAlloc, IAdviseSink, IBindCtx, IDataObject, IDataObject_Impl, IEnumFORMATETC,
    IEnumSTATDATA, ISequentialStream_Impl, IStream, IStream_Impl, DATADIR_GET, DVASPECT_CONTENT,
    FORMATETC, LOCKTYPE, STATFLAG, STATFLAG_NONAME, STATSTG, STGC, STGMEDIUM, STGMEDIUM_0,
    STGTY_STREAM, STREAM_SEEK, STREAM_SEEK_CUR, STREAM_SEEK_END, STREAM_SEEK_SET, TYMED,
    TYMED_HGLOBAL, TYMED_ISTREAM,
};
use ::windows::Win32::System::DataExchange::RegisterClipboardFormatW;
use ::windows::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use ::windows::Win32::System::Ole::{ReleaseStgMedium, DROPEFFECT_COPY};
use ::windows::Win32::UI::Shell::{
    IDataObjectAsyncCapability, IDataObjectAsyncCapability_Impl, SHCreateStdEnumFmtEtc,
    FD_ATTRIBUTES, FD_FILESIZE, FD_PROGRESSUI, FD_UNICODE, FD_WRITESTIME, FILEDESCRIPTORW,
};

use super::{FileStream, OfferId, OpenFile};
use crate::transfer::manifest::{EntryKind, FileManifest};

/// `ZoneIdentifier` clipboard format: a DWORD zone, which Explorer turns into the
/// Mark-of-the-Web of the files pasted at the root of the paste.
pub const ZONE_IDENTIFIER_FORMAT: &str = "ZoneIdentifier";
/// `URLZONE_INTERNET`.
pub const URLZONE_INTERNET: u32 = 3;

/// Registered ids of the formats a virtual-file object serves or receives.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VirtualFormats {
    pub descriptor: u16,
    pub contents: u16,
    pub drop_effect: u16,
    pub performed_effect: u16,
    pub zone: u16,
    pub origin: u16,
    pub history: u16,
    pub cloud: u16,
}

impl VirtualFormats {
    pub(crate) fn register() -> io::Result<Self> {
        let reg = |name: &str| -> io::Result<u16> {
            // SAFETY: plain FFI call with a valid NUL-terminated string.
            let fmt = unsafe { RegisterClipboardFormatW(&HSTRING::from(name)) };
            u16::try_from(fmt)
                .ok()
                .filter(|&f| f != 0)
                .ok_or_else(io::Error::last_os_error)
        };
        Ok(Self {
            descriptor: reg("FileGroupDescriptorW")?,
            contents: reg("FileContents")?,
            drop_effect: reg(super::windows::DROP_EFFECT_FORMAT)?,
            performed_effect: reg("Performed DropEffect")?,
            zone: reg(ZONE_IDENTIFIER_FORMAT)?,
            origin: reg(super::windows::ORIGIN_FORMAT)?,
            history: reg("CanIncludeInClipboardHistory")?,
            cloud: reg("CanUploadToCloudClipboard")?,
        })
    }
}

thread_local! {
    static CLIPBOARD_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Marks the calling thread as the clipboard thread: a stream is never read there
/// (a read blocks on the network, and that thread must keep pumping messages).
pub(crate) fn mark_clipboard_thread() {
    CLIPBOARD_THREAD.with(|c| c.set(true));
}

fn on_clipboard_thread() -> bool {
    CLIPBOARD_THREAD
        .try_with(std::cell::Cell::get)
        .unwrap_or(false)
}

/// The flags of every descriptor entry.
const DESCRIPTOR_FLAGS: u32 =
    (FD_ATTRIBUTES.0 | FD_FILESIZE.0 | FD_WRITESTIME.0 | FD_PROGRESSUI.0 | FD_UNICODE.0) as u32;

/// Now as a `FILETIME` (100 ns units since 1601-01-01 UTC); 0 if the clock is before 1970.
fn now_filetime() -> u64 {
    const SECS_1601_TO_1970: u64 = 11_644_473_600;
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| {
            (d.as_secs() + SECS_1601_TO_1970) * 10_000_000 + u64::from(d.subsec_nanos() / 100)
        })
}

fn filetime(t: u64) -> FILETIME {
    FILETIME {
        dwLowDateTime: t as u32,
        dwHighDateTime: (t >> 32) as u32,
    }
}

/// One file of the offer, as a stream needs it.
struct FileInfo {
    /// Index among the files only (`OpenFile::open`).
    index: usize,
    size: u64,
    /// Leaf name, NUL-terminated UTF-16 (for `Stat`).
    name: Arc<[u16]>,
}

/// `FILEGROUPDESCRIPTORW` bytes: the item count, then one packed `FILEDESCRIPTORW` per
/// entry. A manifest path is at most `MAX_REL_PATH_UNITS` (160) units, so it always
/// fits `cFileName` (260 with its NUL); a longer one would be cut, never overrun.
fn descriptor(manifest: &FileManifest, placed: u64) -> Vec<u8> {
    let entries = manifest.entries();
    let size = std::mem::size_of::<FILEDESCRIPTORW>();
    let mut out = Vec::with_capacity(4 + entries.len() * size);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        let (attributes, bytes) = match e.kind {
            EntryKind::Dir => (FILE_ATTRIBUTE_DIRECTORY.0, 0),
            EntryKind::File { size, .. } => (FILE_ATTRIBUTE_NORMAL.0, size),
        };
        let mut name = [0u16; 260];
        for (slot, unit) in name[..259].iter_mut().zip(e.path.join("\\").encode_utf16()) {
            *slot = unit;
        }
        let d = FILEDESCRIPTORW {
            dwFlags: DESCRIPTOR_FLAGS,
            dwFileAttributes: attributes,
            ftLastWriteTime: filetime(placed),
            nFileSizeHigh: (bytes >> 32) as u32,
            nFileSizeLow: bytes as u32,
            cFileName: name,
            ..Default::default()
        };
        // SAFETY: FILEDESCRIPTORW is `repr(C, packed(1))` plain data: its `size` bytes
        // are initialized (no padding) and readable for the lifetime of `d`.
        out.extend_from_slice(unsafe {
            std::slice::from_raw_parts(&d as *const FILEDESCRIPTORW as *const u8, size)
        });
    }
    out
}

/// Runs a COM method body, turning a panic into `E_UNEXPECTED`.
fn guarded<T>(body: impl FnOnce() -> ::windows::core::Result<T>) -> ::windows::core::Result<T> {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|_| {
        tracing::error!("panic in a virtual-file COM method");
        Err(E_UNEXPECTED.into())
    })
}

/// Same, for a method answering an `HRESULT`.
fn guarded_hr(body: impl FnOnce() -> HRESULT) -> HRESULT {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|_| {
        tracing::error!("panic in a virtual-file COM method");
        E_UNEXPECTED
    })
}

/// A fresh movable block holding `bytes`, owned by the caller.
fn global_copy(bytes: &[u8]) -> ::windows::core::Result<HGLOBAL> {
    // SAFETY: the block is allocated with room for `bytes`, filled while locked, and
    // freed here if it cannot be locked: on success its single owner is the caller.
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1))?;
        let ptr = GlobalLock(mem) as *mut u8;
        if ptr.is_null() {
            let _ = GlobalFree(Some(mem));
            return Err(E_OUTOFMEMORY.into());
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        let _ = GlobalUnlock(mem);
        Ok(mem)
    }
}

/// What a valid `FORMATETC` asks for.
enum Served<'a> {
    Global(&'a [u8]),
    /// Descriptor entry `lindex` (`None`: lindex -1, only for `QueryGetData`).
    Contents(Option<usize>),
}

/// The data object of one virtual-file offer (see the module header).
#[implement(IDataObject, IDataObjectAsyncCapability)]
pub(crate) struct VirtualFiles {
    offer: OfferId,
    formats: VirtualFormats,
    /// `FileGroupDescriptorW`.
    descriptor: Vec<u8>,
    /// Per descriptor entry: the file, `None` for a folder.
    entries: Vec<Option<FileInfo>>,
    /// When the object was built (`FILETIME`).
    placed: u64,
    open: Arc<dyn OpenFile>,
    async_mode: AtomicBool,
    in_operation: AtomicBool,
}

const DWORD_ZERO: [u8; 4] = 0u32.to_le_bytes();
const DROP_EFFECT: [u8; 4] = DROPEFFECT_COPY.0.to_le_bytes();
const ZONE: [u8; 4] = URLZONE_INTERNET.to_le_bytes();

/// Builds the data object of `offer` (see the module header). Called on the clipboard
/// thread; formats are computed here, once; nothing is opened.
pub(crate) fn data_object(
    offer: OfferId,
    manifest: &FileManifest,
    open: Arc<dyn OpenFile>,
    formats: &VirtualFormats,
) -> IDataObject {
    let placed = now_filetime();
    let mut index = 0;
    let entries = manifest
        .entries()
        .iter()
        .map(|e| match e.kind {
            EntryKind::Dir => None,
            EntryKind::File { size, .. } => {
                let leaf = e.path.last().map_or("", String::as_str);
                let name: Arc<[u16]> = leaf.encode_utf16().chain([0]).collect();
                index += 1;
                Some(FileInfo {
                    index: index - 1,
                    size,
                    name,
                })
            }
        })
        .collect();
    VirtualFiles {
        offer,
        formats: *formats,
        descriptor: descriptor(manifest, placed),
        entries,
        placed,
        open,
        async_mode: AtomicBool::new(true),
        in_operation: AtomicBool::new(false),
    }
    .into()
}

impl VirtualFiles {
    /// The formats offered, in enumeration order.
    fn offered(&self) -> [(u16, TYMED); 7] {
        let f = &self.formats;
        [
            (f.descriptor, TYMED_HGLOBAL),
            (f.contents, TYMED_ISTREAM),
            (f.drop_effect, TYMED_HGLOBAL),
            (f.zone, TYMED_HGLOBAL),
            (f.origin, TYMED_HGLOBAL),
            (f.history, TYMED_HGLOBAL),
            (f.cloud, TYMED_HGLOBAL),
        ]
    }

    /// The bytes of an HGLOBAL format, `None` for anything else.
    fn global(&self, cf: u16) -> Option<&[u8]> {
        let f = &self.formats;
        if cf == 0 {
            None
        } else if cf == f.descriptor {
            Some(&self.descriptor)
        } else if cf == f.drop_effect {
            Some(&DROP_EFFECT)
        } else if cf == f.zone {
            Some(&ZONE)
        } else if cf == f.origin {
            Some(&self.offer.0)
        } else if cf == f.history || cf == f.cloud {
            Some(&DWORD_ZERO)
        } else {
            None
        }
    }

    /// Checks a request. `lindex` -1 on `FileContents` is accepted only when
    /// `any_lindex` (a query for the format itself).
    fn lookup(&self, f: *const FORMATETC, any_lindex: bool) -> Result<Served<'_>, HRESULT> {
        // SAFETY: checked for null; the caller passes a valid FORMATETC otherwise.
        let f = unsafe { f.as_ref() }.ok_or(E_INVALIDARG)?;
        let cf = f.cfFormat;
        let known = cf != 0 && (cf == self.formats.contents || self.global(cf).is_some());
        if !known || f.dwAspect != DVASPECT_CONTENT.0 {
            return Err(DV_E_FORMATETC);
        }
        if cf == self.formats.contents {
            if f.tymed & TYMED_ISTREAM.0 as u32 == 0 {
                return Err(DV_E_TYMED);
            }
            if any_lindex && f.lindex == -1 {
                return Ok(Served::Contents(None));
            }
            let entry = usize::try_from(f.lindex).map_err(|_| DV_E_LINDEX)?;
            return match self.entries.get(entry) {
                Some(Some(_)) => Ok(Served::Contents(Some(entry))),
                _ => Err(DV_E_LINDEX),
            };
        }
        if f.tymed & TYMED_HGLOBAL.0 as u32 == 0 {
            return Err(DV_E_TYMED);
        }
        self.global(cf).map(Served::Global).ok_or(DV_E_FORMATETC)
    }

    fn stream(&self, entry: usize) -> ::windows::core::Result<IStream> {
        let file = self
            .entries
            .get(entry)
            .and_then(Option::as_ref)
            .ok_or(DV_E_LINDEX)?;
        Ok(FileContents {
            offer: self.offer,
            index: file.index,
            size: file.size,
            name: file.name.clone(),
            placed: self.placed,
            open: self.open.clone(),
            state: Mutex::new(ReadState::default()),
        }
        .into())
    }
}

impl IDataObject_Impl for VirtualFiles_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> ::windows::core::Result<STGMEDIUM> {
        guarded(|| match self.lookup(pformatetcin, false)? {
            Served::Global(bytes) => Ok(STGMEDIUM {
                tymed: TYMED_HGLOBAL.0 as u32,
                u: STGMEDIUM_0 {
                    hGlobal: global_copy(bytes)?,
                },
                pUnkForRelease: ManuallyDrop::new(None),
            }),
            Served::Contents(entry) => {
                let stream = self.stream(entry.ok_or(DV_E_LINDEX)?)?;
                Ok(STGMEDIUM {
                    tymed: TYMED_ISTREAM.0 as u32,
                    u: STGMEDIUM_0 {
                        pstm: ManuallyDrop::new(Some(stream)),
                    },
                    pUnkForRelease: ManuallyDrop::new(None),
                })
            }
        })
    }

    fn GetDataHere(
        &self,
        _pformatetc: *const FORMATETC,
        _pmedium: *mut STGMEDIUM,
    ) -> ::windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
        guarded_hr(|| match self.lookup(pformatetc, true) {
            Ok(_) => S_OK,
            Err(hr) => hr,
        })
    }

    fn GetCanonicalFormatEtc(
        &self,
        _pformatectin: *const FORMATETC,
        pformatetcout: *mut FORMATETC,
    ) -> HRESULT {
        // SAFETY: checked for null; only the `ptd` field is written, as required.
        if let Some(out) = unsafe { pformatetcout.as_mut() } {
            out.ptd = std::ptr::null_mut();
        }
        E_NOTIMPL
    }

    fn SetData(
        &self,
        pformatetc: *const FORMATETC,
        pmedium: *const STGMEDIUM,
        frelease: BOOL,
    ) -> ::windows::core::Result<()> {
        let result = guarded(|| {
            // SAFETY: checked for null; valid otherwise (the caller's contract).
            let (Some(f), Some(m)) = (unsafe { pformatetc.as_ref() }, unsafe { pmedium.as_ref() })
            else {
                return Err(E_INVALIDARG.into());
            };
            if f.cfFormat == self.formats.performed_effect && f.tymed == TYMED_HGLOBAL.0 as u32 {
                let effect = (m.tymed == TYMED_HGLOBAL.0 as u32)
                    // SAFETY: the medium holds an HGLOBAL (its tymed says so).
                    .then(|| unsafe { read_dword(m.u.hGlobal) })
                    .flatten();
                tracing::debug!(?effect, "virtual-file paste performed");
            } else {
                tracing::debug!(
                    format = f.cfFormat,
                    "clipboard data set on virtual files; ignored"
                );
            }
            Ok(())
        });
        // Ownership passes only on success: a failed `SetData` leaves the medium
        // to the caller, who frees it (releasing it here too would free it twice).
        if result.is_ok() && frelease.as_bool() && !pmedium.is_null() {
            // SAFETY: with fRelease and S_OK the medium is ours to release, exactly once.
            unsafe { ReleaseStgMedium(pmedium as *mut STGMEDIUM) };
        }
        result
    }

    fn EnumFormatEtc(&self, dwdirection: u32) -> ::windows::core::Result<IEnumFORMATETC> {
        guarded(|| {
            if dwdirection != DATADIR_GET.0 as u32 {
                return Err(E_NOTIMPL.into());
            }
            let formats = self.offered().map(|(cf, tymed)| FORMATETC {
                cfFormat: cf,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: tymed.0 as u32,
            });
            // SAFETY: the enumerator copies the array.
            unsafe { SHCreateStdEnumFmtEtc(&formats) }
        })
    }

    fn DAdvise(
        &self,
        _pformatetc: *const FORMATETC,
        _advf: u32,
        _padvsink: Ref<IAdviseSink>,
    ) -> ::windows::core::Result<u32> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn DUnadvise(&self, _dwconnection: u32) -> ::windows::core::Result<()> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn EnumDAdvise(&self) -> ::windows::core::Result<IEnumSTATDATA> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }
}

/// The first DWORD of a global block, if it holds one.
///
/// # Safety
/// `mem` must be a valid global memory handle.
unsafe fn read_dword(mem: HGLOBAL) -> Option<u32> {
    // SAFETY: `mem` is valid (the caller's contract); the block is read only while
    // locked and only when it holds at least 4 bytes.
    unsafe {
        if GlobalSize(mem) < 4 {
            return None;
        }
        let ptr = GlobalLock(mem) as *const u32;
        if ptr.is_null() {
            return None;
        }
        let value = ptr.read_unaligned();
        let _ = GlobalUnlock(mem);
        Some(value)
    }
}

impl IDataObjectAsyncCapability_Impl for VirtualFiles_Impl {
    fn SetAsyncMode(&self, fdoopasync: BOOL) -> ::windows::core::Result<()> {
        self.async_mode
            .store(fdoopasync.as_bool(), Ordering::SeqCst);
        Ok(())
    }

    fn GetAsyncMode(&self) -> ::windows::core::Result<BOOL> {
        Ok(self.async_mode.load(Ordering::SeqCst).into())
    }

    fn StartOperation(&self, _pbcreserved: Ref<IBindCtx>) -> ::windows::core::Result<()> {
        self.in_operation.store(true, Ordering::SeqCst);
        tracing::debug!("virtual-file paste started");
        Ok(())
    }

    fn InOperation(&self) -> ::windows::core::Result<BOOL> {
        Ok(self.in_operation.load(Ordering::SeqCst).into())
    }

    fn EndOperation(
        &self,
        hresult: HRESULT,
        _pbcreserved: Ref<IBindCtx>,
        dweffects: u32,
    ) -> ::windows::core::Result<()> {
        self.in_operation.store(false, Ordering::SeqCst);
        tracing::debug!(
            hr = hresult.0,
            effects = dweffects,
            "virtual-file paste ended"
        );
        Ok(())
    }
}

/// What a stream knows of its file between calls.
#[derive(Default)]
struct ReadState {
    /// Open from the first `Read` until the end, an error or a seek back to 0.
    file: Option<Box<dyn FileStream>>,
    /// Bytes returned so far.
    pos: u64,
    /// The file stream returned `Ok(0)`: complete and checked.
    finished: bool,
    /// Opening or reading failed: every `Read` fails until a seek back to 0.
    failed: bool,
    /// When the file was last opened (for the duration logged at its end).
    opened_at: Option<std::time::Instant>,
}

impl ReadState {
    /// Milliseconds since the file was last opened (0 if it never was).
    fn elapsed_ms(&self) -> u128 {
        self.opened_at.map_or(0, |t| t.elapsed().as_millis())
    }
}

/// The `FileContents` stream of one file (see the module header).
#[implement(IStream)]
pub(crate) struct FileContents {
    offer: OfferId,
    index: usize,
    size: u64,
    name: Arc<[u16]>,
    placed: u64,
    open: Arc<dyn OpenFile>,
    state: Mutex<ReadState>,
}

impl FileContents {
    /// Fills `buf` from the file (opened here if needed): until full, the end or an
    /// error. Returns the bytes written to `buf`.
    fn fill(&self, st: &mut ReadState, buf: &mut [u8]) -> Result<usize, HRESULT> {
        if st.failed {
            return Err(E_FAIL);
        }
        if st.finished {
            return Ok(0);
        }
        let mut file = match st.file.take() {
            Some(file) => file,
            None => match self.open.open(self.offer, self.index) {
                Ok(file) => {
                    st.opened_at = Some(std::time::Instant::now());
                    file
                }
                Err(failure) => {
                    st.failed = true;
                    tracing::debug!(
                        index = self.index,
                        ?failure,
                        "virtual file could not be opened"
                    );
                    return Err(E_FAIL);
                }
            },
        };
        let mut filled = 0;
        while filled < buf.len() {
            let room = buf.len() - filled;
            match file.read(&mut buf[filled..]) {
                Ok(0) => {
                    st.finished = true;
                    tracing::debug!(
                        index = self.index,
                        bytes = st.pos + filled as u64,
                        elapsed_ms = st.elapsed_ms(),
                        "virtual file read to its end"
                    );
                    st.pos += filled as u64;
                    return Ok(filled);
                }
                Ok(n) if n <= room => filled += n,
                Ok(_) => {
                    st.failed = true;
                    tracing::warn!(index = self.index, "file stream returned more than asked");
                    return Err(E_FAIL);
                }
                Err(failure) => {
                    st.failed = true;
                    tracing::debug!(
                        index = self.index,
                        ?failure,
                        bytes = st.pos + filled as u64,
                        elapsed_ms = st.elapsed_ms(),
                        "virtual file read failed"
                    );
                    return Err(E_FAIL);
                }
            }
        }
        st.file = Some(file);
        st.pos += filled as u64;
        Ok(filled)
    }
}

impl ISequentialStream_Impl for FileContents_Impl {
    fn Read(&self, pv: *mut c_void, cb: u32, pcbread: *mut u32) -> HRESULT {
        guarded_hr(|| {
            if !pcbread.is_null() {
                // SAFETY: non-null out pointer from the caller.
                unsafe { *pcbread = 0 };
            }
            if cb == 0 {
                return S_OK;
            }
            if pv.is_null() {
                return STG_E_INVALIDPOINTER;
            }
            if on_clipboard_thread() {
                tracing::warn!("virtual file read refused on the clipboard thread");
                return E_FAIL;
            }
            let Ok(mut st) = self.state.lock() else {
                return E_FAIL;
            };
            // SAFETY: the caller's buffer holds `cb` bytes; it is initialized here
            // before a slice is formed over it.
            let buf = unsafe {
                std::ptr::write_bytes(pv as *mut u8, 0, cb as usize);
                std::slice::from_raw_parts_mut(pv as *mut u8, cb as usize)
            };
            match self.fill(&mut st, buf) {
                Ok(n) => {
                    if !pcbread.is_null() {
                        // SAFETY: non-null out pointer from the caller.
                        unsafe { *pcbread = n as u32 };
                    }
                    S_OK
                }
                Err(hr) => hr,
            }
        })
    }

    fn Write(&self, _pv: *const c_void, _cb: u32, _pcbwritten: *mut u32) -> HRESULT {
        STG_E_ACCESSDENIED
    }
}

impl IStream_Impl for FileContents_Impl {
    fn Seek(
        &self,
        dlibmove: i64,
        dworigin: STREAM_SEEK,
        plibnewposition: *mut u64,
    ) -> ::windows::core::Result<()> {
        guarded(|| {
            let mut st = self.state.lock().map_err(|_| E_FAIL)?;
            let base = match dworigin {
                STREAM_SEEK_SET => 0,
                STREAM_SEEK_CUR => i128::from(st.pos),
                STREAM_SEEK_END => i128::from(self.size),
                _ => return Err(STG_E_INVALIDFUNCTION.into()),
            };
            let target = base + i128::from(dlibmove);
            if target == 0 && (st.pos != 0 || st.failed) {
                // Back to the start: the file is read again from its first byte by a
                // new file stream, opened on the next `Read` (the old one is dropped
                // now, which abandons its transfer).
                let dropped = std::mem::take(&mut *st);
                drop(st);
                drop(dropped);
            } else if target != i128::from(st.pos) {
                return Err(STG_E_INVALIDFUNCTION.into());
            } else {
                drop(st);
            }
            if !plibnewposition.is_null() {
                let pos = target as u64; // 0 or the current position
                                         // SAFETY: non-null out pointer from the caller.
                unsafe { *plibnewposition = pos };
            }
            Ok(())
        })
    }

    fn SetSize(&self, _libnewsize: u64) -> ::windows::core::Result<()> {
        Err(STG_E_ACCESSDENIED.into())
    }

    fn CopyTo(
        &self,
        _pstm: Ref<IStream>,
        _cb: u64,
        _pcbread: *mut u64,
        _pcbwritten: *mut u64,
    ) -> ::windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    /// A read-only direct-mode stream: nothing to commit (S_OK, as documented).
    fn Commit(&self, _grfcommitflags: &STGC) -> ::windows::core::Result<()> {
        Ok(())
    }

    /// Nothing to revert (S_OK, as documented for a direct-mode stream).
    fn Revert(&self) -> ::windows::core::Result<()> {
        Ok(())
    }

    fn LockRegion(
        &self,
        _liboffset: u64,
        _cb: u64,
        _dwlocktype: &LOCKTYPE,
    ) -> ::windows::core::Result<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn UnlockRegion(
        &self,
        _liboffset: u64,
        _cb: u64,
        _dwlocktype: u32,
    ) -> ::windows::core::Result<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn Stat(&self, pstatstg: *mut STATSTG, grfstatflag: &STATFLAG) -> ::windows::core::Result<()> {
        guarded(|| {
            if pstatstg.is_null() {
                return Err(STG_E_INVALIDPOINTER.into());
            }
            let mut st = STATSTG {
                r#type: STGTY_STREAM.0 as u32,
                cbSize: self.size,
                mtime: filetime(self.placed),
                ctime: filetime(self.placed),
                atime: filetime(self.placed),
                ..Default::default()
            };
            if grfstatflag.0 & STATFLAG_NONAME.0 == 0 {
                let bytes = self.name.len() * 2;
                // SAFETY: a block of `bytes` bytes, filled with the NUL-terminated name;
                // its owner is the caller (CoTaskMemFree), as `Stat` requires.
                unsafe {
                    let p = CoTaskMemAlloc(bytes) as *mut u16;
                    if p.is_null() {
                        return Err(STG_E_INSUFFICIENTMEMORY.into());
                    }
                    std::ptr::copy_nonoverlapping(self.name.as_ptr(), p, self.name.len());
                    st.pwcsName = PWSTR(p);
                }
            }
            // SAFETY: non-null out pointer; written whole, the old content is not read.
            unsafe { pstatstg.write(st) };
            Ok(())
        })
    }

    fn Clone(&self) -> ::windows::core::Result<IStream> {
        Err(E_NOTIMPL.into())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::sync::Mutex;

    use ::windows::core::{Interface, HRESULT, PWSTR};
    use ::windows::Win32::Foundation::{
        DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED, HGLOBAL, STG_E_INVALIDFUNCTION,
        STG_E_INVALIDPOINTER, S_OK,
    };
    use ::windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
    use ::windows::Win32::System::Com::{
        CoInitializeEx, CoTaskMemFree, CoUninitialize, IStream, COINIT_MULTITHREADED, DATADIR_GET,
        DATADIR_SET, DVASPECT_CONTENT, DVASPECT_ICON, FORMATETC, STATFLAG_DEFAULT, STATFLAG_NONAME,
        STATSTG, STGMEDIUM, STREAM_SEEK, STREAM_SEEK_CUR, STREAM_SEEK_END, STREAM_SEEK_SET, TYMED,
        TYMED_HGLOBAL, TYMED_ISTREAM,
    };
    use ::windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use ::windows::Win32::System::Ole::{ReleaseStgMedium, CF_HDROP, CF_UNICODETEXT};
    use ::windows::Win32::UI::Shell::{
        IDataObjectAsyncCapability, FD_ATTRIBUTES, FD_FILESIZE, FD_PROGRESSUI, FD_UNICODE,
        FD_WRITESTIME, FILEDESCRIPTORW,
    };

    use super::*;
    use crate::clipboard::FileStream;
    use crate::transfer::manifest::{EntryKind, FileEntry};
    use crate::transfer::FetchFailure;

    /// COM initialized on the test thread for the duration of a test.
    struct Com;

    impl Com {
        fn init() -> Self {
            // SAFETY: plain FFI call; balanced by `Drop`.
            unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap() };
            Com
        }
    }

    impl Drop for Com {
        fn drop(&mut self) {
            // SAFETY: balances `init` on the same thread.
            unsafe { CoUninitialize() };
        }
    }

    const OFFER: OfferId = OfferId([0x5A; 16]);

    /// Byte `o` of file `index`.
    fn pattern(index: usize, o: usize) -> u8 {
        ((o % 251) as u8) ^ ((o / 4096) as u8) ^ (index as u8).wrapping_mul(37)
    }

    fn content(index: usize, len: usize) -> Vec<u8> {
        (0..len).map(|o| pattern(index, o)).collect()
    }

    /// File sizes; descriptor order: a folder, its two files (one empty), a root file.
    const SIZES: [usize; 3] = [300_000, 0, 1000];

    fn entry(path: &[&str], kind: EntryKind) -> FileEntry {
        FileEntry {
            path: path.iter().map(|s| s.to_string()).collect(),
            kind,
        }
    }

    fn file(path: &[&str], size: usize) -> FileEntry {
        entry(
            path,
            EntryKind::File {
                size: size as u64,
                hash: None,
            },
        )
    }

    fn manifest() -> FileManifest {
        FileManifest::new(vec![
            entry(&["Dossier"], EntryKind::Dir),
            file(&["Dossier", "a é.bin"], SIZES[0]),
            file(&["Dossier", "vide.txt"], SIZES[1]),
            file(&["racine.txt"], SIZES[2]),
        ])
        .unwrap()
    }

    /// How the fake file streams behave.
    #[derive(Clone, Copy, Default)]
    struct Behaviour {
        /// Largest piece one `read` returns (0: as much as fits).
        piece: usize,
        /// `open` fails.
        open_fails: bool,
        /// `open` panics.
        open_panics: bool,
        /// `read` fails (Corrupt) once this many bytes were returned.
        fail_at: Option<usize>,
    }

    struct Source {
        behaviour: Behaviour,
        opened: Mutex<Vec<(OfferId, usize)>>,
    }

    impl Source {
        fn new(behaviour: Behaviour) -> Arc<Self> {
            Arc::new(Self {
                behaviour,
                opened: Mutex::new(Vec::new()),
            })
        }

        fn opened(&self) -> usize {
            self.opened.lock().unwrap().len()
        }
    }

    impl OpenFile for Source {
        fn open(&self, offer: OfferId, index: usize) -> Result<Box<dyn FileStream>, FetchFailure> {
            if self.behaviour.open_panics {
                panic!("open panics (test)");
            }
            self.opened.lock().unwrap().push((offer, index));
            if self.behaviour.open_fails {
                return Err(FetchFailure::SourceGone);
            }
            Ok(Box::new(Reader {
                bytes: content(index, SIZES[index]),
                at: 0,
                behaviour: self.behaviour,
                over: false,
            }))
        }
    }

    struct Reader {
        bytes: Vec<u8>,
        at: usize,
        behaviour: Behaviour,
        /// Returned `Ok(0)` or an error.
        over: bool,
    }

    impl FileStream for Reader {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure> {
            assert!(!self.over, "read after the end or an error");
            // As the node's stream: an empty buffer before the end fails it.
            if buf.is_empty() {
                self.over = true;
                return Err(FetchFailure::Io);
            }
            let mut n = buf.len().min(self.bytes.len() - self.at);
            if self.behaviour.piece > 0 {
                n = n.min(self.behaviour.piece);
            }
            if let Some(at) = self.behaviour.fail_at {
                if self.at >= at {
                    self.over = true;
                    return Err(FetchFailure::Corrupt);
                }
                n = n.min(at - self.at);
            }
            buf[..n].copy_from_slice(&self.bytes[self.at..self.at + n]);
            self.at += n;
            self.over = n == 0;
            Ok(n)
        }
    }

    fn object(behaviour: Behaviour) -> (IDataObject, Arc<Source>, VirtualFormats) {
        let source = Source::new(behaviour);
        let formats = VirtualFormats::register().unwrap();
        let obj = data_object(OFFER, &manifest(), source.clone(), &formats);
        (obj, source, formats)
    }

    fn etc(cf: u16, tymed: TYMED, lindex: i32) -> FORMATETC {
        FORMATETC {
            cfFormat: cf,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex,
            tymed: tymed.0 as u32,
        }
    }

    fn get(obj: &IDataObject, f: FORMATETC) -> ::windows::core::Result<STGMEDIUM> {
        // SAFETY: valid FORMATETC.
        unsafe { obj.GetData(&f) }
    }

    fn query(obj: &IDataObject, f: FORMATETC) -> HRESULT {
        // SAFETY: valid FORMATETC.
        unsafe { obj.QueryGetData(&f) }
    }

    fn code<T>(r: ::windows::core::Result<T>) -> HRESULT {
        match r {
            Ok(_) => S_OK,
            Err(e) => e.code(),
        }
    }

    /// Copies an HGLOBAL format (`GlobalSize` bytes) and releases the medium.
    fn global_bytes(obj: &IDataObject, cf: u16) -> Vec<u8> {
        let mut m = get(obj, etc(cf, TYMED_HGLOBAL, -1)).unwrap();
        assert_eq!(m.tymed, TYMED_HGLOBAL.0 as u32);
        assert!(m.pUnkForRelease.is_none(), "the receiver frees the block");
        // SAFETY: an HGLOBAL medium we own, released once below.
        unsafe {
            let mem: HGLOBAL = m.u.hGlobal;
            let len = GlobalSize(mem);
            let ptr = GlobalLock(mem) as *const u8;
            assert!(!ptr.is_null());
            let bytes = std::slice::from_raw_parts(ptr, len).to_vec();
            let _ = GlobalUnlock(mem);
            ReleaseStgMedium(&mut m);
            bytes
        }
    }

    /// The stream of descriptor entry `lindex` (the medium is released).
    fn stream(obj: &IDataObject, lindex: i32) -> IStream {
        let contents = VirtualFormats::register().unwrap().contents;
        let mut m = get(obj, etc(contents, TYMED_ISTREAM, lindex)).unwrap();
        assert_eq!(m.tymed, TYMED_ISTREAM.0 as u32);
        assert!(m.pUnkForRelease.is_none());
        // SAFETY: an IStream medium we own: one reference taken, then the medium released.
        unsafe {
            let s = (*m.u.pstm).clone().unwrap();
            ReleaseStgMedium(&mut m);
            s
        }
    }

    /// One `Read` of up to `cb` bytes: its HRESULT and the bytes read.
    fn read(s: &IStream, cb: usize) -> (HRESULT, Vec<u8>) {
        let mut buf = vec![0xEEu8; cb];
        let mut n = u32::MAX;
        // SAFETY: `buf` holds `cb` bytes.
        let hr = unsafe { s.Read(buf.as_mut_ptr() as *mut c_void, cb as u32, Some(&mut n)) };
        assert!(n as usize <= cb, "cbRead set");
        buf.truncate(n as usize);
        (hr, buf)
    }

    fn read_all(s: &IStream, chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let (hr, bytes) = read(s, chunk);
            assert_eq!(hr, S_OK);
            if bytes.is_empty() {
                return out;
            }
            out.extend_from_slice(&bytes);
        }
    }

    fn seek(s: &IStream, by: i64, origin: STREAM_SEEK) -> ::windows::core::Result<u64> {
        let mut pos = u64::MAX;
        // SAFETY: valid out pointer.
        unsafe { s.Seek(by, origin, Some(&mut pos)) }.map(|()| pos)
    }

    fn descriptors(bytes: &[u8]) -> Vec<FILEDESCRIPTORW> {
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let size = std::mem::size_of::<FILEDESCRIPTORW>();
        assert_eq!(size, 592);
        assert!(bytes.len() >= 4 + count * size);
        (0..count)
            .map(|i| {
                // SAFETY: in bounds (checked above); packed plain data.
                unsafe {
                    (bytes[4 + i * size..].as_ptr() as *const FILEDESCRIPTORW).read_unaligned()
                }
            })
            .collect()
    }

    fn name_of(d: &FILEDESCRIPTORW) -> String {
        let name = d.cFileName;
        let len = name.iter().position(|&u| u == 0).unwrap();
        String::from_utf16(&name[..len]).unwrap()
    }

    #[test]
    fn the_descriptor_lists_every_entry_in_manifest_order() {
        let _com = Com::init();
        let (obj, source, f) = object(Behaviour::default());
        let now = now_filetime();
        let all = descriptors(&global_bytes(&obj, f.descriptor));
        assert_eq!(all.len(), 4);
        let expected = [
            ("Dossier", true, 0u64),
            ("Dossier\\a é.bin", false, SIZES[0] as u64),
            ("Dossier\\vide.txt", false, 0),
            ("racine.txt", false, SIZES[2] as u64),
        ];
        let flags =
            (FD_ATTRIBUTES.0 | FD_FILESIZE.0 | FD_WRITESTIME.0 | FD_PROGRESSUI.0 | FD_UNICODE.0)
                as u32;
        for (d, (name, dir, size)) in all.iter().zip(expected) {
            let (got_flags, attributes) = (d.dwFlags, d.dwFileAttributes);
            assert_eq!(got_flags, flags);
            assert_eq!(name_of(d), name);
            let attr = if dir {
                FILE_ATTRIBUTE_DIRECTORY.0
            } else {
                FILE_ATTRIBUTE_NORMAL.0
            };
            assert_eq!(attributes, attr, "{name}");
            let (high, low) = (d.nFileSizeHigh, d.nFileSizeLow);
            assert_eq!((u64::from(high) << 32) | u64::from(low), size, "{name}");
            let t = d.ftLastWriteTime;
            let t = (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
            // Placed just before: within a minute of now (100 ns units).
            assert!(t <= now && now - t < 600_000_000, "{name}");
        }
        assert_eq!(source.opened(), 0, "describing opens nothing");
    }

    #[test]
    fn a_size_above_4_gib_is_split_in_the_descriptor() {
        let _com = Com::init();
        let big = (5u64 << 32) + 7;
        let m = FileManifest::new(vec![entry(
            &["big.bin"],
            EntryKind::File {
                size: big,
                hash: None,
            },
        )])
        .unwrap();
        let f = VirtualFormats::register().unwrap();
        let obj = data_object(OFFER, &m, Source::new(Behaviour::default()), &f);
        let d = descriptors(&global_bytes(&obj, f.descriptor))[0];
        let (high, low) = (d.nFileSizeHigh, d.nFileSizeLow);
        assert_eq!((high, low), (5, 7));
    }

    #[test]
    fn file_contents_are_served_byte_for_byte_per_lindex() {
        let _com = Com::init();
        let (obj, source, f) = object(Behaviour::default());
        // Entry index -> file index: 1 -> 0, 2 -> 1 (empty), 3 -> 2.
        for (lindex, index) in [(1, 0), (2, 1), (3, 2)] {
            let s = stream(&obj, lindex);
            assert_eq!(read_all(&s, 256 * 1024), content(index, SIZES[index]));
        }
        assert_eq!(
            *source.opened.lock().unwrap(),
            [(OFFER, 0), (OFFER, 1), (OFFER, 2)]
        );
        // Both tymeds asked at once: the stream is chosen.
        let both = TYMED(TYMED_HGLOBAL.0 | TYMED_ISTREAM.0);
        let mut m = get(&obj, etc(f.contents, both, 3)).unwrap();
        assert_eq!(m.tymed, TYMED_ISTREAM.0 as u32);
        // SAFETY: a medium we own.
        unsafe { ReleaseStgMedium(&mut m) };
    }

    #[test]
    fn contents_refuse_hglobal_folders_and_bad_indices() {
        let _com = Com::init();
        let (obj, source, f) = object(Behaviour::default());
        let c = f.contents;
        assert_eq!(code(get(&obj, etc(c, TYMED_HGLOBAL, 1))), DV_E_TYMED);
        assert_eq!(query(&obj, etc(c, TYMED_HGLOBAL, 1)), DV_E_TYMED);
        // 0 is the folder; 4 is past the end.
        for lindex in [-1, -2, i32::MIN, 0, 4, i32::MAX] {
            let got = code(get(&obj, etc(c, TYMED_ISTREAM, lindex)));
            assert_eq!(got, DV_E_LINDEX, "{lindex}");
        }
        for lindex in [-2, 0, 4] {
            let got = query(&obj, etc(c, TYMED_ISTREAM, lindex));
            assert_eq!(got, DV_E_LINDEX, "{lindex}");
        }
        // Enumerated with lindex -1: a query for the format itself succeeds.
        assert_eq!(query(&obj, etc(c, TYMED_ISTREAM, -1)), S_OK);
        assert_eq!(query(&obj, etc(c, TYMED_ISTREAM, 1)), S_OK);
        assert_eq!(source.opened(), 0);
    }

    fn enumerated(obj: &IDataObject) -> Vec<(u16, u32, i32, u32)> {
        // SAFETY: plain COM calls; `Next` fills at most the slice.
        unsafe {
            let e = obj.EnumFormatEtc(DATADIR_GET.0 as u32).unwrap();
            let mut out = Vec::new();
            loop {
                let mut one = [FORMATETC::default()];
                let mut n = 0u32;
                if e.Next(&mut one, Some(&mut n)) != S_OK || n == 0 {
                    return out;
                }
                let f = one[0];
                assert!(f.ptd.is_null());
                out.push((f.cfFormat, f.tymed, f.lindex, f.dwAspect));
            }
        }
    }

    #[test]
    fn exactly_the_virtual_formats_are_offered_and_never_cf_hdrop() {
        let _com = Com::init();
        let (obj, _, f) = object(Behaviour::default());
        let (hg, st) = (TYMED_HGLOBAL.0 as u32, TYMED_ISTREAM.0 as u32);
        let content = DVASPECT_CONTENT.0;
        let mut got = enumerated(&obj);
        got.sort_unstable();
        let mut expected = vec![
            (f.descriptor, hg, -1, content),
            (f.contents, st, -1, content),
            (f.drop_effect, hg, -1, content),
            (f.zone, hg, -1, content),
            (f.origin, hg, -1, content),
            (f.history, hg, -1, content),
            (f.cloud, hg, -1, content),
        ];
        expected.sort_unstable();
        assert_eq!(got, expected);
        let hdrop = CF_HDROP.0;
        assert!(got.iter().all(|e| e.0 != hdrop));
        for cf in [hdrop, CF_UNICODETEXT.0, f.performed_effect, 0, 0xFFFF] {
            assert_eq!(
                query(&obj, etc(cf, TYMED_HGLOBAL, -1)),
                DV_E_FORMATETC,
                "{cf}"
            );
            let got = code(get(&obj, etc(cf, TYMED_HGLOBAL, -1)));
            assert_eq!(got, DV_E_FORMATETC, "{cf}");
        }
        // Another aspect, or an HGLOBAL format asked as a stream.
        let mut icon = etc(f.descriptor, TYMED_HGLOBAL, -1);
        icon.dwAspect = DVASPECT_ICON.0;
        assert_eq!(code(get(&obj, icon)), DV_E_FORMATETC);
        assert_eq!(query(&obj, icon), DV_E_FORMATETC);
        let as_stream = etc(f.descriptor, TYMED_ISTREAM, -1);
        assert_eq!(code(get(&obj, as_stream)), DV_E_TYMED);
        // SAFETY: plain COM calls; the object checks the null pointers.
        unsafe {
            assert!(obj.EnumFormatEtc(DATADIR_SET.0 as u32).is_err());
            assert!(obj.GetData(std::ptr::null()).is_err());
            assert_ne!(obj.QueryGetData(std::ptr::null()), S_OK);
        }
    }

    #[test]
    fn the_small_formats_hold_their_exact_bytes() {
        let _com = Com::init();
        let (obj, source, f) = object(Behaviour::default());
        let exact = |cf: u16, want: &[u8]| {
            let got = global_bytes(&obj, cf);
            // `GlobalSize` may round the block up.
            assert!(got.len() >= want.len());
            assert_eq!(&got[..want.len()], want, "format {cf}");
        };
        exact(f.drop_effect, &1u32.to_le_bytes()); // DROPEFFECT_COPY
        exact(f.zone, &3u32.to_le_bytes()); // URLZONE_INTERNET
        exact(f.origin, &OFFER.0);
        exact(f.history, &0u32.to_le_bytes());
        exact(f.cloud, &0u32.to_le_bytes());
        assert_eq!(source.opened(), 0);
    }

    #[test]
    fn a_stream_opens_on_its_first_read_and_again_after_a_seek_to_zero() {
        let _com = Com::init();
        let (obj, source, _) = object(Behaviour::default());
        let s = stream(&obj, 1);
        assert_eq!(source.opened(), 0, "a stream may be created and never read");
        let whole = content(0, SIZES[0]);
        let (hr, first) = read(&s, 10);
        assert_eq!((hr, &first[..]), (S_OK, &whole[..10]));
        assert_eq!(source.opened(), 1);
        assert_eq!(seek(&s, 0, STREAM_SEEK_CUR), Ok(10));
        assert_eq!(code(seek(&s, 5, STREAM_SEEK_SET)), STG_E_INVALIDFUNCTION);
        assert_eq!(code(seek(&s, 1, STREAM_SEEK_CUR)), STG_E_INVALIDFUNCTION);
        assert_eq!(source.opened(), 1);
        // Back to the start mid-file: the next read starts the file again.
        assert_eq!(seek(&s, 0, STREAM_SEEK_SET), Ok(0));
        assert_eq!(source.opened(), 1, "reopened on the next read only");
        assert_eq!(read_all(&s, 64 * 1024), whole);
        assert_eq!(source.opened(), 2);
        assert_eq!(seek(&s, 0, STREAM_SEEK_END), Ok(SIZES[0] as u64));
        // Back to 0 after the end (Explorer does it before releasing): nothing opens.
        assert_eq!(seek(&s, -(SIZES[0] as i64), STREAM_SEEK_END), Ok(0));
        drop(s);
        assert_eq!(source.opened(), 2);
    }

    #[test]
    fn a_read_fills_the_buffer_from_tiny_pieces() {
        let _com = Com::init();
        let (obj, _, _) = object(Behaviour {
            piece: 7,
            ..Default::default()
        });
        let s = stream(&obj, 1);
        let whole = content(0, SIZES[0]);
        let mut got = Vec::new();
        loop {
            let (hr, bytes) = read(&s, 1000);
            assert_eq!(hr, S_OK);
            // Short only at the end: a short read may be taken for the end of the file.
            assert_eq!(bytes.len(), (whole.len() - got.len()).min(1000));
            if bytes.is_empty() {
                break;
            }
            got.extend_from_slice(&bytes);
        }
        assert_eq!(got, whole);
    }

    #[test]
    fn a_failed_file_stream_makes_read_fail() {
        let _com = Com::init();
        let (obj, _, _) = object(Behaviour {
            fail_at: Some(5000),
            piece: 1000,
            ..Default::default()
        });
        let s = stream(&obj, 1);
        assert_eq!(read(&s, 4000).0, S_OK);
        let (hr, bytes) = read(&s, 4000);
        assert!(hr.is_err(), "{hr:?}");
        assert!(bytes.is_empty(), "a failed read reports no byte");
        // An error is final.
        assert!(read(&s, 4000).0.is_err());

        let (obj, source, _) = object(Behaviour {
            open_fails: true,
            ..Default::default()
        });
        let s = stream(&obj, 3);
        assert!(read(&s, 10).0.is_err());
        assert_eq!(source.opened(), 1);
    }

    #[test]
    fn an_empty_read_is_answered_without_the_file_stream() {
        let _com = Com::init();
        let (obj, source, _) = object(Behaviour::default());
        let s = stream(&obj, 3);
        let (hr, bytes) = read(&s, 0);
        assert_eq!((hr, bytes.len()), (S_OK, 0));
        assert_eq!(source.opened(), 0);
        let (hr, bytes) = read(&s, 10);
        assert_eq!((hr, &bytes[..]), (S_OK, &content(2, 10)[..]));
        // Mid-file, an empty read still never reaches the stream (it would fail it).
        assert_eq!(read(&s, 0).0, S_OK);
        assert_eq!(read_all(&s, 100), content(2, SIZES[2])[10..]);
        // A null buffer with a size is refused.
        let s = stream(&obj, 1);
        // SAFETY: the stream checks the pointer.
        let hr = unsafe { s.Read(std::ptr::null_mut(), 4, None) };
        assert_eq!(hr, STG_E_INVALIDPOINTER);
    }

    #[test]
    fn stat_reports_the_size_and_the_leaf_name() {
        let _com = Com::init();
        let (obj, source, _) = object(Behaviour::default());
        let s = stream(&obj, 1);
        let mut st = STATSTG::default();
        // SAFETY: valid out pointers; the name is freed with CoTaskMemFree.
        unsafe {
            s.Stat(&mut st, STATFLAG_DEFAULT).unwrap();
            assert_eq!(st.cbSize, SIZES[0] as u64);
            assert_eq!(st.pwcsName.to_string().unwrap(), "a é.bin");
            CoTaskMemFree(Some(st.pwcsName.0 as *const c_void));
            let mut st = STATSTG {
                pwcsName: PWSTR(std::ptr::dangling_mut()),
                ..Default::default()
            };
            s.Stat(&mut st, STATFLAG_NONAME).unwrap();
            assert!(st.pwcsName.is_null());
            assert_eq!(st.cbSize, SIZES[0] as u64);
            assert!(s.Stat(std::ptr::null_mut(), STATFLAG_NONAME).is_err());
        }
        assert_eq!(source.opened(), 0);
    }

    #[test]
    fn a_panic_in_the_source_does_not_cross_the_com_boundary() {
        let _com = Com::init();
        let (obj, _, _) = object(Behaviour {
            open_panics: true,
            ..Default::default()
        });
        let s = stream(&obj, 1);
        assert!(read(&s, 10).0.is_err());
        // Still an object that answers (it only fails).
        assert!(read(&s, 10).0.is_err());
        let _ = seek(&s, 0, STREAM_SEEK_SET);
    }

    #[test]
    fn a_stream_is_never_read_on_the_clipboard_thread() {
        std::thread::spawn(|| {
            let _com = Com::init();
            mark_clipboard_thread();
            let (obj, source, f) = object(Behaviour::default());
            let s = stream(&obj, 1);
            assert!(read(&s, 10).0.is_err());
            assert_eq!(source.opened(), 0, "nothing opened on the clipboard thread");
            // The descriptor and the other formats are still served there.
            assert!(!global_bytes(&obj, f.descriptor).is_empty());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn async_mode_and_the_end_of_a_paste_are_accepted() {
        let _com = Com::init();
        let (obj, _, f) = object(Behaviour::default());
        let a: IDataObjectAsyncCapability = obj.cast().unwrap();
        // SAFETY: plain COM calls on valid media.
        unsafe {
            assert!(a.GetAsyncMode().unwrap().as_bool());
            a.StartOperation(None).unwrap();
            assert!(a.InOperation().unwrap().as_bool());
            a.EndOperation(S_OK, None, 1).unwrap();
            assert!(!a.InOperation().unwrap().as_bool());
            // `Performed DropEffect` handed over (fRelease): the object releases it.
            let given = get(&obj, etc(f.drop_effect, TYMED_HGLOBAL, -1)).unwrap();
            let performed = etc(f.performed_effect, TYMED_HGLOBAL, -1);
            obj.SetData(&performed, &given, true).unwrap();
            // Lent only (no fRelease): released here.
            let mut lent = get(&obj, etc(f.zone, TYMED_HGLOBAL, -1)).unwrap();
            obj.SetData(&etc(0xC123, TYMED_HGLOBAL, -1), &lent, false)
                .unwrap();
            ReleaseStgMedium(&mut lent);
            // Null pointers are refused, not dereferenced.
            assert!(obj
                .SetData(std::ptr::null(), std::ptr::null(), false)
                .is_err());
            // Item E: a failed `SetData` takes nothing over, even with fRelease:
            // the medium is still the caller's (here: still allocated).
            let mut kept = get(&obj, etc(f.zone, TYMED_HGLOBAL, -1)).unwrap();
            assert!(obj.SetData(std::ptr::null(), &kept, true).is_err());
            assert_eq!(GlobalSize(kept.u.hGlobal), 4, "released on a failure");
            ReleaseStgMedium(&mut kept);
        }
        // The formats are unchanged.
        assert_eq!(global_bytes(&obj, f.zone)[..4], 3u32.to_le_bytes());
    }

    #[test]
    fn the_objects_are_safe_between_threads() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<VirtualFiles>();
        send_sync::<FileContents>();
    }
}
