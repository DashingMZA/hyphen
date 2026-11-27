//! Source side of a file transfer: walks and hashes what the user copied,
//! never following a link or junction, and checks before serving that a file
//! has not changed since the copy. Windows only.
#![cfg(windows)]

#[cfg(test)]
use std::cell::Cell;
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use ::windows::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, HANDLE};
use ::windows::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_TAG_INFO, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS,
};

use super::manifest::{name_allowed, EntryKind, FileEntry, FileManifest, ManifestError};
use super::{MAX_DEPTH, MAX_ENTRIES, MAX_REL_PATH_UNITS, MAX_TRANSFER_BYTES};

/// Size of the read buffer used for hashing.
const HASH_BUF: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesRefusal {
    /// More than `MAX_ENTRIES` entries or `MAX_TRANSFER_BYTES` in all.
    TooLarge,
    /// A link or junction, a bad name, a cloud-only file, an unreadable or
    /// changing file: anything that cannot be shared as it is.
    Unsupported,
}

/// Which file on which volume (volume serial number and file id): a
/// different file renamed into place is a different identity.
///
/// Best-effort off NTFS and ReFS: on FAT and exFAT the index can be reused
/// by a new file and times are coarse (2 s for FAT), so a swap there can go
/// unseen. Integrity then rests on the receiver's BLAKE3 check of every file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    volume: u64,
    id: [u8; 16],
}

impl fmt::Debug for FileIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileIdentity(..)")
    }
}

/// Source file captured at copy time, aligned with `manifest.files()`.
#[derive(Clone, PartialEq)]
pub struct SourceFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified: SystemTime,
    pub identity: FileIdentity,
}

impl fmt::Debug for SourceFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceFile")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub struct LocalFiles {
    pub manifest: FileManifest,
    pub sources: Vec<SourceFile>,
}

impl fmt::Debug for LocalFiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalFiles")
            .field("entries", &self.manifest.entries().len())
            .field("files", &self.sources.len())
            .field("total_bytes", &self.manifest.total_bytes())
            .finish()
    }
}

/// Walks the dropped paths (CF_HDROP order), refuses what cannot be shared, then hashes.
/// Blocking: call it on the blocking pool.
///
/// Links and junctions are refused wherever they are, never followed. Folders
/// are walked depth-first, entries sorted by name. Every entry is counted,
/// and every file size added, as soon as it is listed, across the whole
/// walk: it stops with `TooLarge` the moment a cap is passed, before any
/// hashing. Empty folders, hidden and system files are kept, as Explorer
/// copies them.
pub fn scan(paths: &[PathBuf]) -> Result<LocalFiles, FilesRefusal> {
    scan_cancellable(paths, &AtomicBool::new(false))
        .expect("a scan without a set cancel flag always ends")
}

/// [`scan`] that stops soon after `cancel` is set (checked before each listed
/// entry and each hashed chunk): `None`, nothing kept.
pub fn scan_cancellable(
    paths: &[PathBuf],
    cancel: &AtomicBool,
) -> Option<Result<LocalFiles, FilesRefusal>> {
    match scan_with(paths, cancel) {
        Ok(files) => Some(Ok(files)),
        Err(Halt::Refused(r)) => Some(Err(r)),
        Err(Halt::Cancelled) => None,
    }
}

/// Why a scan stopped early.
#[derive(Debug, PartialEq)]
enum Halt {
    Refused(FilesRefusal),
    Cancelled,
}

impl From<FilesRefusal> for Halt {
    fn from(r: FilesRefusal) -> Self {
        Halt::Refused(r)
    }
}

fn check(cancel: &AtomicBool) -> Result<(), Halt> {
    if cancel.load(Ordering::Relaxed) {
        Err(Halt::Cancelled)
    } else {
        Ok(())
    }
}

/// Test hook: a scan reaching an entry with this name waits until it is
/// cancelled (at most 10 s, then goes on).
#[cfg(test)]
pub(crate) const BLOCKING_NAME: &str = "__smg_scan_blocks_until_cancelled__";

/// Blocking entries a scan has reached (tests run in parallel: each test
/// waits for its own path).
#[cfg(test)]
static BLOCKED_AT: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// A scan has reached the blocking entry `path` (see [`BLOCKING_NAME`]).
#[cfg(test)]
pub(crate) fn scan_blocked_at(path: &Path) -> bool {
    BLOCKED_AT.lock().unwrap().iter().any(|p| p == path)
}

#[cfg(test)]
fn test_block(abs: &Path, name: &str, cancel: &AtomicBool) {
    if name != BLOCKING_NAME {
        return;
    }
    BLOCKED_AT.lock().unwrap().push(abs.to_path_buf());
    let start = std::time::Instant::now();
    while !cancel.load(Ordering::Relaxed) && start.elapsed() < std::time::Duration::from_secs(10) {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

fn scan_with(paths: &[PathBuf], cancel: &AtomicBool) -> Result<LocalFiles, Halt> {
    let mut walk = Walk {
        cancel,
        entries: Vec::new(),
        files: Vec::new(),
        listed: 0,
        total: 0,
    };
    let mut top_names = HashSet::with_capacity(paths.len());
    let mut top = Vec::with_capacity(paths.len());
    for path in paths {
        check(cancel)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(FilesRefusal::Unsupported)?
            .to_owned();
        if !top_names.insert(name.to_uppercase()) {
            return Err(FilesRefusal::Unsupported.into());
        }
        let meta = fs::symlink_metadata(path).map_err(|_| FilesRefusal::Unsupported)?;
        walk.admit(&meta)?;
        top.push((path, meta, name));
    }
    for (path, meta, name) in top {
        walk.visit(path.clone(), &meta, &[], 0, name)?;
    }

    // The handle sizes are authoritative: the caps are checked again on them.
    let mut buf = vec![0u8; HASH_BUF];
    let mut sources = Vec::with_capacity(walk.files.len());
    let mut hashes = Vec::with_capacity(walk.files.len());
    let mut total = 0u64;
    for path in walk.files {
        // `total <= MAX_TRANSFER_BYTES` always holds here.
        let (hash, opened) = hash_file(&path, MAX_TRANSFER_BYTES - total, &mut buf, cancel)?;
        total += opened.size;
        hashes.push(hash);
        sources.push(SourceFile {
            path,
            size: opened.size,
            modified: opened.modified,
            identity: opened.identity,
        });
    }
    let entries = walk
        .entries
        .into_iter()
        .map(|(path, file)| FileEntry {
            path,
            kind: match file {
                None => EntryKind::Dir,
                Some(i) => EntryKind::File {
                    size: sources[i].size,
                    hash: hashes[i],
                },
            },
        })
        .collect();
    let manifest = FileManifest::new(entries).map_err(|e| match e {
        ManifestError::TooLarge => FilesRefusal::TooLarge,
        ManifestError::Invalid => FilesRefusal::Unsupported,
    })?;
    Ok(LocalFiles { manifest, sources })
}

/// Opens a source file for serving; `None` if its size, modification time or
/// identity changed. Blocking: call it on the blocking pool.
///
/// The path is opened without following a link (`FILE_FLAG_OPEN_REPARSE_POINT`);
/// a link, junction, unknown reparse point, non-file or cloud-only file is
/// `None` (see [`handle_ok`]). Size, time and identity come from the opened
/// handle. Serve at most `src.size` bytes from it. The identity check is
/// best-effort off NTFS/ReFS (see [`FileIdentity`]); the receiver's BLAKE3
/// check is what guarantees integrity.
pub fn open_unchanged(src: &SourceFile) -> io::Result<Option<File>> {
    let Some(o) = open_plain(&src.path)? else {
        return Ok(None);
    };
    if o.size != src.size || o.modified != src.modified || o.identity != src.identity {
        return Ok(None);
    }
    Ok(Some(o.file))
}

/// `open_unchanged` for every file, without keeping them open (pre-check before streaming).
/// Blocking: call it on the blocking pool.
pub fn all_unchanged(files: &LocalFiles) -> bool {
    files
        .sources
        .iter()
        .all(|s| matches!(open_unchanged(s), Ok(Some(_))))
}

#[cfg(test)]
thread_local! {
    /// Directory entries listed by `read_dir` on this thread (tests only).
    static LISTED: Cell<usize> = const { Cell::new(0) };
}

/// Entries in manifest order (`Some(i)`: file `i` of `files`), the files,
/// and the walk-wide count of listed entries and sum of listed file sizes.
struct Walk<'c> {
    cancel: &'c AtomicBool,
    entries: Vec<(Vec<String>, Option<usize>)>,
    files: Vec<PathBuf>,
    listed: usize,
    total: u64,
}

impl Walk<'_> {
    /// Counts one listed entry (and its size for a file) against the caps.
    fn admit(&mut self, meta: &Metadata) -> Result<(), FilesRefusal> {
        self.listed += 1;
        if self.listed > MAX_ENTRIES {
            return Err(FilesRefusal::TooLarge);
        }
        if meta.is_file() {
            self.total = self
                .total
                .checked_add(meta.len())
                .filter(|&t| t <= MAX_TRANSFER_BYTES)
                .ok_or(FilesRefusal::TooLarge)?;
        }
        Ok(())
    }

    /// Adds `abs` (named `name`, below `parent` whose joined length is
    /// `parent_units`, already admitted) and, for a folder, everything below it.
    fn visit(
        &mut self,
        abs: PathBuf,
        meta: &Metadata,
        parent: &[String],
        parent_units: usize,
        name: String,
    ) -> Result<(), Halt> {
        #[cfg(test)]
        test_block(&abs, &name, self.cancel);
        check(self.cancel)?;
        let ft = meta.file_type();
        // Rust reports symbolic links and junctions both as `is_symlink`.
        if ft.is_symlink() || !name_allowed(&name) {
            return Err(FilesRefusal::Unsupported.into());
        }
        let units = if parent.is_empty() {
            name.encode_utf16().count()
        } else {
            parent_units + 1 + name.encode_utf16().count()
        };
        if parent.len() + 1 > MAX_DEPTH || units > MAX_REL_PATH_UNITS {
            return Err(FilesRefusal::Unsupported.into());
        }
        let mut path = Vec::with_capacity(parent.len() + 1);
        path.extend_from_slice(parent);
        path.push(name);

        if ft.is_dir() {
            if not_on_disk(meta) || (is_reparse_point(meta) && !dir_handle_ok(&abs)) {
                return Err(FilesRefusal::Unsupported.into());
            }
            self.entries.push((path.clone(), None));
            let mut children = Vec::new();
            for e in fs::read_dir(&abs).map_err(|_| FilesRefusal::Unsupported)? {
                check(self.cancel)?;
                #[cfg(test)]
                LISTED.with(|c| c.set(c.get() + 1));
                let e = e.map_err(|_| FilesRefusal::Unsupported)?;
                let child_name = e
                    .file_name()
                    .into_string()
                    .map_err(|_| FilesRefusal::Unsupported)?;
                // On Windows this comes from the directory listing: no link is followed.
                let child_meta = e.metadata().map_err(|_| FilesRefusal::Unsupported)?;
                self.admit(&child_meta)?;
                children.push((child_name, child_meta));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));
            for (child_name, child_meta) in children {
                let child_abs = abs.join(&child_name);
                self.visit(child_abs, &child_meta, &path, units, child_name)?;
            }
            Ok(())
        } else if ft.is_file() {
            if not_on_disk(meta) {
                return Err(FilesRefusal::Unsupported.into());
            }
            self.entries.push((path, Some(self.files.len())));
            self.files.push(abs);
            Ok(())
        } else {
            Err(FilesRefusal::Unsupported.into())
        }
    }
}

/// Hashes the file at `path`; returns its hash and what the opened handle
/// says of it (size, time, identity). A handle size over `budget` (the bytes
/// left under `MAX_TRANSFER_BYTES`: the file grew since it was listed) is
/// `TooLarge`, before anything is read. A change during the read is `Unsupported`.
fn hash_file(
    path: &Path,
    budget: u64,
    buf: &mut [u8],
    cancel: &AtomicBool,
) -> Result<([u8; blake3::OUT_LEN], Opened), Halt> {
    let unsupported = |_| FilesRefusal::Unsupported;
    let opened = open_plain(path)
        .map_err(unsupported)?
        .ok_or(FilesRefusal::Unsupported)?;
    let size = opened.size;
    if size > budget {
        return Err(FilesRefusal::TooLarge.into());
    }
    let mut hasher = blake3::Hasher::new();
    // One byte more than expected is enough to see that the file grew.
    let mut reader = (&opened.file).take(size.saturating_add(1));
    let mut count = 0u64;
    loop {
        check(cancel)?;
        let n = match reader.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(FilesRefusal::Unsupported.into()),
        };
        hasher.update(&buf[..n]);
        count += n as u64;
    }
    let after = opened.file.metadata().map_err(unsupported)?;
    if count != size
        || after.len() != size
        || after.modified().map_err(unsupported)? != opened.modified
    {
        return Err(FilesRefusal::Unsupported.into());
    }
    Ok((*hasher.finalize().as_bytes(), opened))
}

/// A file opened by [`open_plain`], with what its handle says of it.
struct Opened {
    file: File,
    size: u64,
    modified: SystemTime,
    identity: FileIdentity,
}

/// Opens `path` for reading without following a link. `None` when the opened
/// object is not a file or fails [`handle_ok`] (a redirecting or unknown
/// reparse point, or data not on the disk). Attributes, reparse tag, size,
/// time and identity all come from the opened handle, so nothing can be
/// swapped in between.
///
/// A kept reparse point (WOF, dedup, cloud file: see [`handle_ok`]) is read
/// through a second handle opened WITHOUT `FILE_FLAG_OPEN_REPARSE_POINT`
/// ([`needs_data_handle`]): the no-follow handle bypasses the filter that
/// rebuilds the data, and would read the raw (possibly sparse, all-zero)
/// stream at its logical size. That handle must be the same file (identity),
/// still a plain file with its data on the disk and the same size; else `None`.
fn open_plain(path: &Path) -> io::Result<Option<Opened>> {
    let file = open_no_follow(path)?;
    let meta = file.metadata()?;
    let tag = attribute_tag(&file)?;
    if !meta.is_file() || !handle_ok(tag.FileAttributes, tag.ReparseTag) {
        return Ok(None);
    }
    let identity = identity(&file)?;
    let file = if needs_data_handle(tag.FileAttributes) {
        match open_data(path, identity, meta.len())? {
            Some(data) => data,
            None => return Ok(None),
        }
    } else {
        file
    };
    Ok(Some(Opened {
        size: meta.len(),
        modified: meta.modified()?,
        identity,
        file,
    }))
}

/// A checked handle whose attributes are these needs a separate data handle:
/// only a (kept) reparse point. A plain file is read from the checked handle.
fn needs_data_handle(attributes: u32) -> bool {
    attributes & attrs::FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Opens `path` normally (the filters apply) and keeps it only if it is the
/// file `identity` already checked, a plain file of `size` bytes whose data is
/// on the disk. A swap in between (even to a link, now followed) changes the
/// identity: `None`.
///
/// Residual window: the attribute checks (here and in `open_plain`) and the reads
/// that follow are not atomic. A cloud file dehydrated meanwhile (it turns
/// `RECALL_ON_DATA_ACCESS` / `RECALL_ON_OPEN`) may be recalled, i.e. downloaded, by
/// the read itself, or the read may fail. Either way integrity holds: the bytes
/// read are hashed at the scan, re-checked (size, time, identity) before serving,
/// and verified against the BLAKE3 hash by the receiver.
fn open_data(path: &Path, identity_checked: FileIdentity, size: u64) -> io::Result<Option<File>> {
    let data = fs::OpenOptions::new().read(true).open(path)?;
    let meta = data.metadata()?;
    let same = meta.is_file()
        && meta.len() == size
        && meta.file_attributes() & attrs::NOT_ON_DISK == 0
        && identity(&data)? == identity_checked;
    Ok(same.then_some(data))
}

/// A folder that is a reparse point (seen in its listing): opened without
/// following it, and kept only if [`handle_ok`] (e.g. a OneDrive folder).
fn dir_handle_ok(path: &Path) -> bool {
    let Ok(file) = open_no_follow(path) else {
        return false;
    };
    matches!(file.metadata(), Ok(m) if m.is_dir())
        && matches!(attribute_tag(&file), Ok(t) if handle_ok(t.FileAttributes, t.ReparseTag))
}

/// Pure rule for an opened file or folder, from its attributes and reparse
/// tag (the tag counts only with `FILE_ATTRIBUTE_REPARSE_POINT`):
/// - data not on the disk (`RECALL_ON_DATA_ACCESS`, `RECALL_ON_OPEN`,
///   `OFFLINE`): refused, reading it would download it first (F12);
/// - not a reparse point: kept;
/// - a name-surrogate tag (symbolic link, junction / mount point, any other
///   redirect): refused, it points elsewhere;
/// - a cloud files tag (`IO_REPARSE_TAG_CLOUD`, `CLOUD_1..F`): kept, it is a
///   OneDrive (or similar) file whose data is on the disk;
/// - `IO_REPARSE_TAG_WOF` (compressed system files) and
///   `IO_REPARSE_TAG_DEDUP`: kept, transparent and data-local;
/// - any other tag: refused, its meaning is unknown.
fn handle_ok(attributes: u32, tag: u32) -> bool {
    if attributes & attrs::NOT_ON_DISK != 0 {
        return false;
    }
    if attributes & attrs::FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return true;
    }
    if tag & attrs::NAME_SURROGATE_BIT != 0 {
        return false;
    }
    tag & attrs::CLOUD_TAG_MASK == attrs::IO_REPARSE_TAG_CLOUD
        || tag == attrs::IO_REPARSE_TAG_WOF
        || tag == attrs::IO_REPARSE_TAG_DEDUP
}

mod attrs {
    use ::windows::Win32::Storage::FileSystem as fs;

    pub const FILE_ATTRIBUTE_OFFLINE: u32 = fs::FILE_ATTRIBUTE_OFFLINE.0;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = fs::FILE_ATTRIBUTE_REPARSE_POINT.0;
    pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = fs::FILE_ATTRIBUTE_RECALL_ON_OPEN.0;
    pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 =
        fs::FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;
    /// Data that would be downloaded (or recalled) before it can be read.
    pub const NOT_ON_DISK: u32 = FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_OFFLINE;
    pub const OPEN_FLAGS: u32 =
        fs::FILE_FLAG_OPEN_REPARSE_POINT.0 | fs::FILE_FLAG_BACKUP_SEMANTICS.0;

    // Reparse tags (WinNT.h). They live in the `Win32_System_SystemServices`
    // feature of `windows`, a large module not otherwise needed; and
    // `IsReparseTagNameSurrogate` is a macro, absent from the bindings.
    /// `IsReparseTagNameSurrogate`: the tag redirects to another name.
    pub const NAME_SURROGATE_BIT: u32 = 0x2000_0000;
    /// `IO_REPARSE_TAG_CLOUD`; `CLOUD_1..CLOUD_F` set the nibble `0x0000_F000`.
    pub const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
    pub const CLOUD_TAG_MASK: u32 = 0xFFFF_0FFF;
    pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
    pub const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;
}

/// `GetFileInformationByHandleEx` for a fixed-size information class.
///
/// # Safety
/// `T` must be the structure Windows writes for `class` (for example
/// `FILE_ATTRIBUTE_TAG_INFO` for `FileAttributeTagInfo`), with no
/// variable-length tail. Use the typed wrappers below.
unsafe fn query<T: Default>(file: &File, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
    let mut info = T::default();
    // SAFETY: the handle is open for the lifetime of `file`; `info` is a
    // writable `T` of the size passed, and by the caller's contract the
    // structure of `class`.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            class,
            (&mut info as *mut T).cast(),
            std::mem::size_of::<T>() as u32,
        )
    }
    .map_err(win_error)?;
    Ok(info)
}

/// Attributes and reparse tag of the opened handle.
fn attribute_tag(file: &File) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    // SAFETY: `FILE_ATTRIBUTE_TAG_INFO` is the structure of `FileAttributeTagInfo`.
    unsafe { query(file, FileAttributeTagInfo) }
}

/// Volume serial number and 128-bit id of the opened handle.
fn file_id_info(file: &File) -> io::Result<FILE_ID_INFO> {
    // SAFETY: `FILE_ID_INFO` is the structure of `FileIdInfo`.
    unsafe { query(file, FileIdInfo) }
}

/// A `windows` error as an `io::Error` carrying the Win32 code (so that
/// `kind()` and `raw_os_error()` mean what they do for std errors).
fn win_error(e: ::windows::core::Error) -> io::Error {
    let hr = e.code().0 as u32;
    // HRESULT_FROM_WIN32: 0x8007_xxxx carries the Win32 code in the low word.
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((hr & 0xFFFF) as i32)
    } else {
        io::Error::from(e)
    }
}

/// The file system does not support the `FileIdInfo` class.
fn class_unsupported(code: i32) -> bool {
    code == ERROR_INVALID_PARAMETER.0 as i32 || code == ERROR_NOT_SUPPORTED.0 as i32
}

/// Volume serial number and 128-bit file id (`FileIdInfo`). A file system
/// that does not support that class (FAT, exFAT: `ERROR_INVALID_PARAMETER`
/// or `ERROR_NOT_SUPPORTED`) falls back to the 64-bit index of
/// `GetFileInformationByHandle`; any other error is returned.
fn identity(file: &File) -> io::Result<FileIdentity> {
    match file_id_info(file) {
        Ok(info) => {
            return Ok(FileIdentity {
                volume: info.VolumeSerialNumber,
                id: info.FileId.Identifier,
            })
        }
        Err(e) if e.raw_os_error().is_some_and(class_unsupported) => {}
        Err(e) => return Err(e),
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open for the lifetime of `file`; `info` is writable.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(win_error)?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&index.to_le_bytes());
    Ok(FileIdentity {
        volume: u64::from(info.dwVolumeSerialNumber),
        id,
    })
}

fn open_no_follow(path: &Path) -> io::Result<File> {
    // BACKUP_SEMANTICS opens a directory (a junction put in place of the
    // file) so that it can be inspected and refused rather than fail the open.
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(attrs::OPEN_FLAGS)
        .open(path)
}

fn is_reparse_point(meta: &Metadata) -> bool {
    meta.file_attributes() & attrs::FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Cloud-only or offline: reading it would download it first (F12).
fn not_on_disk(meta: &Metadata) -> bool {
    meta.file_attributes() & attrs::NOT_ON_DISK != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::{MAX_ENTRIES, MAX_TRANSFER_BYTES};
    use std::fs;
    use std::io::Write as _;
    use std::path::Path;
    use std::time::Duration;

    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

    fn paths(m: &LocalFiles) -> Vec<Vec<String>> {
        m.manifest
            .entries()
            .iter()
            .map(|e| e.path.clone())
            .collect()
    }

    fn p(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    /// Compresses `path` with WOF (`compact /c /exe:xpress4k`, no admin needed on
    /// user files); `false` when that is not possible here.
    fn wof_compress(path: &Path) -> bool {
        let done = std::process::Command::new("compact")
            .arg("/c")
            .arg("/exe:xpress4k")
            .arg(path)
            .output()
            .is_ok_and(|o| o.status.success());
        // Whether the no-follow handle sees the WOF tag depends on the filter
        // (Windows 11 hides it): either way the content must come out right.
        done
    }

    #[test]
    fn only_kept_reparse_points_are_read_through_a_data_handle() {
        let rp = attrs::FILE_ATTRIBUTE_REPARSE_POINT;
        assert!(!needs_data_handle(0x20)); // archive: plain file, one handle
        assert!(needs_data_handle(rp | 0x20));
        // Every tag `handle_ok` keeps on a reparse point gets the data handle.
        for tag in [
            attrs::IO_REPARSE_TAG_WOF,
            attrs::IO_REPARSE_TAG_DEDUP,
            attrs::IO_REPARSE_TAG_CLOUD,
            attrs::IO_REPARSE_TAG_CLOUD | 0x3000,
        ] {
            assert!(handle_ok(rp, tag) && needs_data_handle(rp), "{tag:#x}");
        }
    }

    #[test]
    fn a_data_handle_of_another_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::write(&a, b"aaaa").unwrap();
        fs::write(&b, b"bbbb").unwrap();
        let id_a = identity(&File::open(&a).unwrap()).unwrap();
        assert!(open_data(&a, id_a, 4).unwrap().is_some());
        assert!(open_data(&b, id_a, 4).unwrap().is_none(), "another file");
        assert!(open_data(&a, id_a, 5).unwrap().is_none(), "another size");
    }

    #[test]
    fn wof_compressed_files_are_hashed_and_served_as_their_content() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("packed.txt");
        let content = b"share my glue, compressed ".repeat(40_000);
        fs::write(&path, &content).unwrap();
        assert!(wof_compress(&path), "compact /c /exe failed");
        let got = scan(std::slice::from_ref(&path)).unwrap();
        let (_, size, hash) = got.manifest.files().next().unwrap();
        assert_eq!(size, content.len() as u64);
        assert_eq!(
            hash,
            blake3::hash(&content).as_bytes(),
            "hashed raw WOF data"
        );
        let mut served = Vec::new();
        open_unchanged(&got.sources[0])
            .unwrap()
            .expect("unchanged")
            .read_to_end(&mut served)
            .unwrap();
        assert!(served == content, "served raw WOF data");
    }

    #[test]
    fn tree_is_scanned_in_preorder_with_hashes() {
        let tmp = tempfile::tempdir().unwrap();
        let photos = tmp.path().join("Photos");
        fs::create_dir(&photos).unwrap();
        fs::write(photos.join("b.txt"), "bb").unwrap();
        fs::write(photos.join("a.txt"), "a").unwrap();
        fs::create_dir(photos.join("empty")).unwrap();
        let note = tmp.path().join("note.txt");
        fs::write(&note, "n").unwrap();

        let got = scan(&[photos.clone(), note.clone()]).unwrap();
        assert_eq!(
            paths(&got),
            vec![
                p(&["Photos"]),
                p(&["Photos", "a.txt"]),
                p(&["Photos", "b.txt"]),
                p(&["Photos", "empty"]),
                p(&["note.txt"]),
            ]
        );
        let files: Vec<_> = got.manifest.files().collect();
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].0, p(&["Photos", "a.txt"]).as_slice());
        assert_eq!(files[0].1, 1);
        assert_eq!(files[0].2, blake3::hash(b"a").as_bytes());
        assert_eq!(files[1].2, blake3::hash(b"bb").as_bytes());
        assert_eq!(files[2].2, blake3::hash(b"n").as_bytes());
        assert_eq!(
            got.sources
                .iter()
                .map(|s| s.path.clone())
                .collect::<Vec<_>>(),
            vec![photos.join("a.txt"), photos.join("b.txt"), note.clone()]
        );
        assert_eq!(
            got.sources.iter().map(|s| s.size).collect::<Vec<_>>(),
            vec![1, 2, 1]
        );
        assert_eq!(got.manifest.total_bytes(), 4);
    }

    #[test]
    fn junction_and_symlink_inside_tree_are_unsupported() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("d");
        fs::create_dir(&d).unwrap();
        fs::write(d.join("f.txt"), "f").unwrap();
        // A junction looping onto its own parent: following it would never end.
        junction::create(&d, d.join("loop")).unwrap();
        assert_eq!(
            scan(std::slice::from_ref(&d)),
            Err(FilesRefusal::Unsupported)
        );

        // A junction dropped at the top level.
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("t.txt"), "t").unwrap();
        let top = tmp.path().join("top");
        junction::create(&target, &top).unwrap();
        assert_eq!(scan(&[top]), Err(FilesRefusal::Unsupported));
        assert!(scan(std::slice::from_ref(&target)).is_ok());

        // A file symlink (needs SeCreateSymbolicLinkPrivilege or developer mode).
        let link = target.join("link.txt");
        match std::os::windows::fs::symlink_file(target.join("t.txt"), &link) {
            Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
                eprintln!("skipped the file symlink case: symlinks need a privilege here");
            }
            r => {
                r.unwrap();
                assert_eq!(
                    scan(std::slice::from_ref(&target)),
                    Err(FilesRefusal::Unsupported)
                );
                assert_eq!(scan(&[link]), Err(FilesRefusal::Unsupported));
            }
        }
    }

    #[test]
    fn caps_stop_the_walk_early() {
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.bin");
        let f = fs::File::create(&big).unwrap();
        f.set_len(MAX_TRANSFER_BYTES + 1).unwrap();
        drop(f);
        assert_eq!(
            scan(std::slice::from_ref(&big)),
            Err(FilesRefusal::TooLarge)
        );
        fs::OpenOptions::new()
            .write(true)
            .open(&big)
            .unwrap()
            .set_len(MAX_TRANSFER_BYTES)
            .unwrap();
        let ok = scan(std::slice::from_ref(&big)).unwrap();
        assert_eq!(ok.manifest.total_bytes(), MAX_TRANSFER_BYTES);
        fs::remove_file(&big).unwrap();

        // F19: the folder itself counts as an entry.
        let many = tmp.path().join("many");
        fs::create_dir(&many).unwrap();
        let mut files = Vec::with_capacity(MAX_ENTRIES + 1);
        for i in 0..MAX_ENTRIES {
            let f = many.join(format!("{i:05}"));
            fs::File::create(&f).unwrap();
            files.push(f);
        }
        assert_eq!(
            scan(std::slice::from_ref(&many)),
            Err(FilesRefusal::TooLarge)
        );
        let ok = scan(&files).unwrap();
        assert_eq!(ok.sources.len(), MAX_ENTRIES);
        let extra = tmp.path().join("extra");
        fs::File::create(&extra).unwrap();
        files.push(extra);
        assert_eq!(scan(&files), Err(FilesRefusal::TooLarge));
    }

    fn listed_by(paths: &[PathBuf]) -> (Result<LocalFiles, FilesRefusal>, usize) {
        LISTED.with(|c| c.set(0));
        let r = scan(paths);
        (r, LISTED.with(|c| c.get()))
    }

    #[test]
    fn caps_are_walk_wide() {
        // Each level: a folder `a` (listed first, walked first) and 3 000
        // files. Per-folder caps would list all 12 000; walk-wide ones stop
        // in the fourth listing, right after entry MAX_ENTRIES + 1.
        const PER_LEVEL: usize = 3_000;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("deep");
        let mut level = root.clone();
        for _ in 0..4 {
            fs::create_dir(&level).unwrap();
            for i in 0..PER_LEVEL - 1 {
                fs::File::create(level.join(format!("f{i:04}"))).unwrap();
            }
            level = level.join("a");
        }
        fs::create_dir(&level).unwrap();
        let (r, listed) = listed_by(std::slice::from_ref(&root));
        assert_eq!(r, Err(FilesRefusal::TooLarge));
        // The root is counted before any listing.
        assert_eq!(listed, MAX_ENTRIES);

        // A big sibling file is seen when its folder is listed, before the
        // walk descends into the folder listed next to it.
        let top = tmp.path().join("top");
        fs::create_dir_all(top.join("a").join("inner")).unwrap();
        fs::File::create(top.join("a").join("x")).unwrap();
        fs::File::create(top.join("z.bin"))
            .unwrap()
            .set_len(MAX_TRANSFER_BYTES)
            .unwrap();
        fs::File::create(top.join("y.bin"))
            .unwrap()
            .set_len(1)
            .unwrap();
        let (r, listed) = listed_by(std::slice::from_ref(&top));
        assert_eq!(r, Err(FilesRefusal::TooLarge));
        assert_eq!(listed, 3, "only `top` was listed");

        // The same across dropped paths: all are counted before any is walked.
        let (r, listed) = listed_by(&[top.join("a"), top.join("z.bin"), top.join("y.bin")]);
        assert_eq!(r, Err(FilesRefusal::TooLarge));
        assert_eq!(listed, 0);
    }

    #[test]
    fn bad_names_and_duplicates_are_unsupported() {
        let tmp = tempfile::tempdir().unwrap();
        // Win32 strips a trailing dot; the `\\?\` form keeps it.
        let verbatim = format!(r"\\?\{}\x.", tmp.path().display());
        fs::write(&verbatim, "x").unwrap();
        assert_eq!(
            scan(&[PathBuf::from(&verbatim)]),
            Err(FilesRefusal::Unsupported)
        );
        // Inside a folder too.
        let dir = tmp.path().join("dir");
        fs::create_dir(&dir).unwrap();
        fs::write(format!(r"\\?\{}\y.", dir.display()), "y").unwrap();
        assert_eq!(scan(&[dir]), Err(FilesRefusal::Unsupported));
        fs::remove_file(&verbatim).unwrap();

        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        fs::write(a.join("Same.txt"), "1").unwrap();
        fs::write(b.join("same.txt"), "2").unwrap();
        assert_eq!(
            scan(&[a.join("Same.txt"), b.join("same.txt")]),
            Err(FilesRefusal::Unsupported)
        );
        assert!(scan(&[a.join("Same.txt")]).is_ok());
    }

    fn one_file(tmp: &Path, content: &[u8]) -> (PathBuf, LocalFiles) {
        let f = tmp.join("f.txt");
        fs::write(&f, content).unwrap();
        let scanned = scan(std::slice::from_ref(&f)).unwrap();
        (f, scanned)
    }

    #[test]
    fn changed_files_are_detected() {
        let tmp = tempfile::tempdir().unwrap();
        let (f, scanned) = one_file(tmp.path(), b"abc");
        let src = &scanned.sources[0];
        assert!(open_unchanged(src).unwrap().is_some());
        assert!(all_unchanged(&scanned));

        fs::OpenOptions::new()
            .append(true)
            .open(&f)
            .unwrap()
            .write_all(b"d")
            .unwrap();
        assert!(open_unchanged(src).unwrap().is_none());
        assert!(!all_unchanged(&scanned));

        // Same length, later modification time.
        let (f, scanned) = one_file(tmp.path(), b"abc");
        let src = &scanned.sources[0];
        let w = fs::OpenOptions::new().write(true).open(&f).unwrap();
        (&w).write_all(b"xyz").unwrap();
        w.set_modified(src.modified + Duration::from_secs(10))
            .unwrap();
        drop(w);
        assert_eq!(fs::metadata(&f).unwrap().len(), 3);
        assert!(open_unchanged(src).unwrap().is_none());
        assert!(!all_unchanged(&scanned));

        // A different file with the same size and time renamed into place.
        let (f, scanned) = one_file(tmp.path(), b"abc");
        let src = &scanned.sources[0];
        let other = tmp.path().join("other.txt");
        fs::write(&other, b"xyz").unwrap();
        fs::File::options()
            .write(true)
            .open(&other)
            .unwrap()
            .set_modified(src.modified)
            .unwrap();
        fs::rename(&other, &f).unwrap();
        let m = fs::metadata(&f).unwrap();
        assert_eq!((m.len(), m.modified().unwrap()), (src.size, src.modified));
        assert!(open_unchanged(src).unwrap().is_none());
        assert!(!all_unchanged(&scanned));

        let (f, scanned) = one_file(tmp.path(), b"abc");
        fs::remove_file(&f).unwrap();
        assert_eq!(
            open_unchanged(&scanned.sources[0]).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!all_unchanged(&scanned));
    }

    #[test]
    fn source_replaced_by_link_is_changed() {
        // F11: a path swapped for a link after the copy is never followed.
        let tmp = tempfile::tempdir().unwrap();
        let (f, scanned) = one_file(tmp.path(), b"abc");
        let src = &scanned.sources[0];
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::remove_file(&f).unwrap();
        junction::create(&elsewhere, &f).unwrap();
        assert!(open_unchanged(src).unwrap().is_none());
        assert!(!all_unchanged(&scanned));
        fs::remove_dir(&f).unwrap();

        // A file symlink to a file of the same size and time (needs a privilege).
        let twin = tmp.path().join("twin.txt");
        fs::write(&twin, b"abc").unwrap();
        fs::File::options()
            .write(true)
            .open(&twin)
            .unwrap()
            .set_modified(src.modified)
            .unwrap();
        match std::os::windows::fs::symlink_file(&twin, &f) {
            Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
                eprintln!("skipped the file symlink case: symlinks need a privilege here");
            }
            r => {
                r.unwrap();
                assert!(open_unchanged(src).unwrap().is_none());
                assert!(!all_unchanged(&scanned));
            }
        }
    }

    #[test]
    fn offline_files_are_unsupported() {
        // F12: a file whose data is not on the disk is never hydrated by a scan.
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("cloud.txt");
        fs::write(&f, "c").unwrap();
        use ::windows::core::HSTRING;
        use ::windows::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_OFFLINE};
        // SAFETY: a valid, NUL-terminated wide path.
        unsafe { SetFileAttributesW(&HSTRING::from(f.as_os_str()), FILE_ATTRIBUTE_OFFLINE) }
            .unwrap();
        assert!(fs::metadata(&f).unwrap().file_attributes() & attrs::FILE_ATTRIBUTE_OFFLINE != 0);
        assert_eq!(
            scan(std::slice::from_ref(&f)),
            Err(FilesRefusal::Unsupported)
        );
        let dir = tmp.path().to_path_buf();
        let d = dir.join("d");
        fs::create_dir(&d).unwrap();
        fs::rename(&f, d.join("cloud.txt")).unwrap();
        assert_eq!(scan(&[d]), Err(FilesRefusal::Unsupported));
    }

    #[test]
    fn reparse_tags_are_classified() {
        const RP: u32 = attrs::FILE_ATTRIBUTE_REPARSE_POINT;
        const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        const IO_REPARSE_TAG_CLOUD_3: u32 = 0x9000_301A;
        const IO_REPARSE_TAG_HSM: u32 = 0xC000_0004;
        const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;
        const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
        let recall = attrs::FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

        assert!(handle_ok(FILE_ATTRIBUTE_ARCHIVE, 0));
        // The tag means nothing without the reparse attribute.
        assert!(handle_ok(0, IO_REPARSE_TAG_SYMLINK));
        assert!(!handle_ok(RP, IO_REPARSE_TAG_SYMLINK));
        assert!(!handle_ok(RP, IO_REPARSE_TAG_MOUNT_POINT));
        // Any other name surrogate, even with a cloud-looking low part.
        assert!(!handle_ok(RP, 0x2000_001A | 0x9000_0000));
        // OneDrive files present on the disk are shared ...
        assert!(handle_ok(RP, attrs::IO_REPARSE_TAG_CLOUD));
        assert!(handle_ok(
            RP | FILE_ATTRIBUTE_ARCHIVE,
            IO_REPARSE_TAG_CLOUD_3
        ));
        assert!(handle_ok(RP, 0x9000_F01A));
        // ... cloud-only ones are not (F12), nor offline ones, nor unlisted folders.
        assert!(!handle_ok(RP | recall, attrs::IO_REPARSE_TAG_CLOUD));
        assert!(!handle_ok(
            RP | attrs::FILE_ATTRIBUTE_OFFLINE,
            IO_REPARSE_TAG_CLOUD_3
        ));
        assert!(!handle_ok(
            RP | attrs::FILE_ATTRIBUTE_RECALL_ON_OPEN,
            attrs::IO_REPARSE_TAG_CLOUD
        ));
        assert!(!handle_ok(recall, 0));
        // Transparent, data-local tags: compressed system files, deduplication.
        assert!(handle_ok(RP, 0x8000_0017));
        assert!(handle_ok(RP, 0x8000_0013));
        assert!(!handle_ok(RP | recall, 0x8000_0017));
        // Unknown, non-surrogate tags.
        assert!(!handle_ok(RP, IO_REPARSE_TAG_HSM));
        assert!(!handle_ok(RP, IO_REPARSE_TAG_APPEXECLINK));
        assert!(!handle_ok(RP, 0x9000_0019));
    }

    #[test]
    fn hash_budget_is_checked_on_the_handle_before_reading() {
        // A file that grew past the cap between the listing and the open.
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("grown.bin");
        fs::write(&f, [7u8; 10]).unwrap();
        // An empty buffer reads nothing: had the read come first, the short
        // count would give `Unsupported`, not `TooLarge`.
        let go = AtomicBool::new(false);
        assert_eq!(
            hash_file(&f, 9, &mut [], &go).err(),
            Some(Halt::Refused(FilesRefusal::TooLarge))
        );
        let mut buf = vec![0u8; HASH_BUF];
        let (hash, opened) = hash_file(&f, 10, &mut buf, &go).unwrap();
        assert_eq!(&hash, blake3::hash(&[7u8; 10]).as_bytes());
        assert_eq!(opened.size, 10);
    }

    #[test]
    fn identity_fallback_is_narrow() {
        use ::windows::core::{Error, HRESULT};
        let not_found = win_error(Error::from(HRESULT::from_win32(2)));
        assert_eq!(not_found.kind(), io::ErrorKind::NotFound);
        assert_eq!(not_found.raw_os_error(), Some(2));
        for code in [87, 50] {
            let e = win_error(Error::from(HRESULT::from_win32(code)));
            assert!(e.raw_os_error().is_some_and(class_unsupported));
        }
        // Access denied, sharing violation, not found: not a reason to fall back.
        for code in [5, 32, 2] {
            let e = win_error(Error::from(HRESULT::from_win32(code)));
            assert!(!e.raw_os_error().is_some_and(class_unsupported));
        }
        // On NTFS the 128-bit id is used and differs between two files.
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::write(&a, "a").unwrap();
        fs::write(&b, "b").unwrap();
        let ia = identity(&File::open(&a).unwrap()).unwrap();
        let ib = identity(&File::open(&b).unwrap()).unwrap();
        assert_ne!(ia, ib);
        assert_eq!(ia, identity(&File::open(&a).unwrap()).unwrap());
    }

    #[test]
    fn debug_prints_no_path() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, scanned) = one_file(tmp.path(), b"abc");
        let dbg = format!("{scanned:?} {:?}", scanned.sources[0]);
        let tmp_name = tmp.path().file_name().unwrap().to_str().unwrap();
        assert!(!dbg.contains(tmp_name), "{dbg}");
        assert!(!dbg.contains("f.txt"), "{dbg}");
        assert!(dbg.contains('3'), "{dbg}");
    }

    #[test]
    fn a_cancelled_scan_stops_promptly() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("f.txt");
        fs::write(&f, vec![7u8; 3 * HASH_BUF]).unwrap();
        let set = AtomicBool::new(true);
        assert!(scan_cancellable(std::slice::from_ref(&f), &set).is_none());
        let clear = AtomicBool::new(false);
        assert_eq!(
            scan_cancellable(std::slice::from_ref(&f), &clear),
            Some(scan(std::slice::from_ref(&f)))
        );

        // Cancelled while it runs (blocked in the test hook).
        let blocked = tmp.path().join(BLOCKING_NAME);
        fs::create_dir(&blocked).unwrap();
        let flag = std::sync::Arc::new(AtomicBool::new(false));
        let setter = {
            let (flag, blocked) = (flag.clone(), blocked.clone());
            std::thread::spawn(move || {
                // Cancelled once the scan is actually blocked.
                while !scan_blocked_at(&blocked) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                flag.store(true, Ordering::SeqCst);
                std::time::Instant::now()
            })
        };
        let result = scan_cancellable(&[blocked], &flag);
        let stopped = std::time::Instant::now();
        let set_at = setter.join().unwrap();
        assert!(result.is_none());
        let lag = stopped.saturating_duration_since(set_at);
        assert!(lag < Duration::from_millis(300), "{lag:?}");
    }
}
