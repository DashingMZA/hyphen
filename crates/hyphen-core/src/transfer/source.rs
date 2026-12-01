//! Source side of a file transfer: walks what the user copied, never
//! following a link or junction, and checks before serving that a file has
//! not changed since the copy. Windows only.
//!
//! What the scan reads is set by its [`ScanLimits`], on the total size of the
//! files once the whole walk is done. Up to `hash_up_to` bytes, every file is
//! hashed. Over it, a large copy (`large_allowed`) is listed without reading
//! any file: size, time and identity are recorded from each opened handle, as
//! when hashing, and the manifest carries no hash. Otherwise the copy is
//! refused (`TooLarge`) without reading anything. The walk is bounded by
//! `MAX_ENTRIES`; unless large copies are allowed, it also stops as soon as
//! the listed sizes pass `MAX_TRANSFER_BYTES` (else their sum only has to fit
//! a `u64`).
//!
//! Handle-relative: the parent folder of each copied item (its *anchor*) is
//! opened by path (following a redirected folder is fine: its identity is
//! recorded); everything below is opened relative to the handle of the folder
//! that holds it ([`Dir`]), one component at a time and without following.
//! A folder is listed through its own handle and its children are opened
//! through that same handle, so on a local volume neither the walk nor the
//! serve ever resolves a path component twice: a folder renamed or replaced
//! by a junction after it was opened cannot redirect what is read through it.
//! The serve re-walks from the anchor and checks the identity of every folder
//! on the way. On a network share (SMB) the redirector rebuilds full paths
//! from relative opens, so there the guarantee rests on the identity checks
//! (folders and files) and, in the end, on the receiver's BLAKE3 check (for a
//! file the scan hashed).
//!
//! Open handles: during a scan, the anchor of each copied item, the handle a
//! copied file was inspected through, every folder on the walk's current path
//! and each folder holding files stay open, the last until its last file is
//! hashed, or inspected in a large copy (at most one handle per folder or
//! copied item, `MAX_ENTRIES` in all, only for the time of the scan); the
//! file being hashed or inspected is open too.
//! Handles share read, write and delete, so a held folder or file can itself
//! still be renamed or deleted meanwhile (depending on the file system and
//! Windows version a deleted one may linger as a pending deletion, its name
//! not reusable, until the scan closes its handle). But Windows refuses to
//! rename any folder above an open handle: while a scan runs, the copied
//! items' folders and every folder above them (up to the volume root) cannot
//! be renamed or moved (`handle` test
//! `a_held_handle_blocks_renaming_its_ancestors_only`). Nothing stays open
//! between the scan and the serve, nor after a serve; a serve holds only the
//! file it streams (the folders on its way are closed once it is open).
//! A file served without a hash (a large copy) is the exception to sharing
//! write: [`open_unchanged_with`] and [`Writers::Refused`] open it, data
//! handle included, so that no one can write it while it is sent, and a file
//! someone already holds for writing counts as changed.
#![cfg(windows)]

#[cfg(test)]
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::ops::ControlFlow;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use ::windows::Win32::Foundation::HANDLE;
use ::windows::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_TAG_INFO,
    FILE_INFO_BY_HANDLE_CLASS,
};

pub use super::handle::FileIdentity;
use super::handle::{identity, win_error, Dir, Listed};
use super::manifest::{name_allowed, EntryKind, FileEntry, FileManifest, ManifestError};
use super::{MAX_DEPTH, MAX_ENTRIES, MAX_REL_PATH_UNITS, MAX_TRANSFER_BYTES};

/// Size of the read buffer used for hashing.
const HASH_BUF: usize = 256 * 1024;

/// What a scan takes, by the total size of the files it listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    /// Up to this many bytes in all (never more than `MAX_TRANSFER_BYTES`),
    /// every file is hashed.
    pub hash_up_to: u64,
    /// Over `hash_up_to`: `true` lists the files without reading them (a
    /// large copy, no hash), `false` refuses the copy (`TooLarge`).
    pub large_allowed: bool,
}

impl ScanLimits {
    /// The version 1 rule: hashed up to the protocol cap, refused above.
    pub const V1: ScanLimits = ScanLimits {
        hash_up_to: MAX_TRANSFER_BYTES,
        large_allowed: false,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesRefusal {
    /// More than `MAX_ENTRIES` entries, more bytes than the scan hashes when
    /// large copies are not allowed (see [`ScanLimits`]), or a total over
    /// `u64`.
    TooLarge,
    /// A link or junction, a bad name, a cloud-only file, an unreadable or
    /// changing file: anything that cannot be shared as it is.
    Unsupported,
}

/// The folder that holds a copied (top-level) item, as opened at copy time:
/// its path (followed if it is redirected) and the identity of the folder
/// the path led to.
#[derive(Clone, PartialEq)]
pub struct Anchor {
    pub path: PathBuf,
    pub identity: FileIdentity,
}

impl fmt::Debug for Anchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Anchor(..)")
    }
}

/// Source file captured at copy time, aligned with `manifest.files()`.
#[derive(Clone, PartialEq)]
pub struct SourceFile {
    pub anchor: Arc<Anchor>,
    /// Components from the anchor; `rel[0]` is the copied item's name.
    pub rel: Vec<String>,
    /// Identity of each folder `rel[..rel.len() - 1]`, at scan time.
    pub dirs: Vec<FileIdentity>,
    /// `anchor.path` joined with `rel`: where the file was copied from, for
    /// bookkeeping only (it is never opened by path).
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

/// Walks the dropped paths (CF_HDROP order), refuses what cannot be shared, then,
/// as `limits` say for their total size, hashes the files, lists them without
/// reading them, or refuses them. Blocking: call it on the blocking pool.
///
/// Links and junctions are refused wherever they are, never followed (only
/// the folder holding a dropped item may be reached through one). Folders
/// are walked depth-first, entries sorted by name. Every entry is counted,
/// and every file size added, as soon as it is listed, across the whole
/// walk: it stops with `TooLarge` the moment a bound is passed
/// (`MAX_ENTRIES`; `MAX_TRANSFER_BYTES` unless large copies are allowed, else
/// `u64`), during the enumeration. The total then chooses what happens next,
/// before any file is read. Empty folders, hidden and system files are kept,
/// as Explorer copies them.
pub fn scan(paths: &[PathBuf], limits: ScanLimits) -> Result<LocalFiles, FilesRefusal> {
    scan_cancellable(paths, limits, &AtomicBool::new(false))
        .expect("a scan without a set cancel flag always ends")
}

/// [`scan`] that stops soon after `cancel` is set (checked before each listed
/// entry, each hashed chunk and each file of a large copy): `None`, nothing
/// kept.
pub fn scan_cancellable(
    paths: &[PathBuf],
    limits: ScanLimits,
    cancel: &AtomicBool,
) -> Option<Result<LocalFiles, FilesRefusal>> {
    match scan_with(paths, limits, cancel) {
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

fn unsupported<E>(_: E) -> FilesRefusal {
    FilesRefusal::Unsupported
}

/// Test hook: a scan reaching an entry with this name waits until it is
/// cancelled (at most 10 s, then goes on).
#[cfg(test)]
pub(crate) const BLOCKING_NAME: &str = "__hyphen_scan_blocks_until_cancelled__";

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

/// Test hook: a scan reaching an entry with this name blocks, ignoring
/// cancellation (a read on a hung disk or share), until [`release_stuck`] is
/// called for a folder above it (at most 120 s, then goes on).
#[cfg(test)]
pub(crate) const STUCK_NAME: &str = "__hyphen_scan_stuck_until_released__";

/// The stuck entries scans have reached, and the folders released (tests run
/// in parallel: each test counts and releases what is below its own folder).
#[cfg(test)]
static STUCK_REACHED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
#[cfg(test)]
static STUCK_RELEASED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// How many scans have reached a stuck entry below `root` (see [`STUCK_NAME`]).
#[cfg(test)]
pub(crate) fn stuck_scans(root: &Path) -> usize {
    let reached = STUCK_REACHED.lock().unwrap();
    reached.iter().filter(|p| p.starts_with(root)).count()
}

/// Unblocks the scans stuck below `root`, now and from now on.
#[cfg(test)]
pub(crate) fn release_stuck(root: &Path) {
    STUCK_RELEASED.lock().unwrap().push(root.to_path_buf());
}

#[cfg(test)]
fn test_stuck(abs: &Path, name: &str) {
    if name != STUCK_NAME {
        return;
    }
    STUCK_REACHED.lock().unwrap().push(abs.to_path_buf());
    let released = || {
        let roots = STUCK_RELEASED.lock().unwrap();
        roots.iter().any(|root| abs.starts_with(root))
    };
    let start = std::time::Instant::now();
    while !released() && start.elapsed() < std::time::Duration::from_secs(120) {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[cfg(test)]
thread_local! {
    /// Directory entries listed on this thread (tests only).
    static LISTED: Cell<usize> = const { Cell::new(0) };
    /// Called with a folder's components once it is listed, before any of
    /// its children is opened (tests only).
    pub(crate) static AFTER_LIST: RefCell<AfterList> = const { RefCell::new(None) };
}

/// See [`AFTER_LIST`].
#[cfg(test)]
type AfterList = Option<Box<dyn FnMut(&[String])>>;

fn scan_with(
    paths: &[PathBuf],
    limits: ScanLimits,
    cancel: &AtomicBool,
) -> Result<LocalFiles, Halt> {
    let mut walk = Walk {
        cancel,
        entries: Vec::new(),
        files: Vec::new(),
        listed: 0,
        total: 0,
        max_total: if limits.large_allowed {
            u64::MAX
        } else {
            MAX_TRANSFER_BYTES
        },
    };
    let mut top_names = HashSet::with_capacity(paths.len());
    // Dropped items usually share their folder: each anchor is opened once.
    let mut anchors: Vec<(&Path, Arc<Anchor>, Arc<Dir>)> = Vec::new();
    let mut top = Vec::with_capacity(paths.len());
    for path in paths {
        check(cancel)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(FilesRefusal::Unsupported)?
            .to_owned();
        // A name we would refuse anyway is never opened.
        if !name_allowed(&name) || !top_names.insert(name.to_uppercase()) {
            return Err(FilesRefusal::Unsupported.into());
        }
        let parent = path.parent().ok_or(FilesRefusal::Unsupported)?;
        let (anchor, dir) = match anchors.iter().find(|a| a.0 == parent) {
            Some((_, anchor, dir)) => (anchor.clone(), dir.clone()),
            None => {
                let dir = Dir::open_path(parent).map_err(unsupported)?;
                let anchor = Arc::new(Anchor {
                    path: parent.to_path_buf(),
                    identity: identity(dir.as_file()).map_err(unsupported)?,
                });
                let dir = Arc::new(dir);
                anchors.push((parent, anchor.clone(), dir.clone()));
                (anchor, dir)
            }
        };
        // Opened without following, folder or file: inspected, then walked
        // or hashed through this same handle.
        let file = dir
            .open_file(OsStr::new(&name), false)
            .map_err(unsupported)?;
        let info = Info::of_handle(&file).map_err(unsupported)?;
        walk.admit(&info)?;
        top.push((anchor, dir, file, info, name));
    }
    drop(anchors);
    for (anchor, dir, file, info, name) in top {
        let at = At {
            anchor: &anchor,
            parent: &dir,
            dirs: &[],
        };
        walk.visit(at, Some(file), &info, &[], 0, name)?;
    }

    // A hashed manifest never passes the protocol cap, whatever is asked.
    let hash_up_to = limits.hash_up_to.min(MAX_TRANSFER_BYTES);
    let large = walk.total > hash_up_to;
    if large && !limits.large_allowed {
        return Err(FilesRefusal::TooLarge.into());
    }

    // The handle sizes are authoritative: the caps are checked again on them.
    let mut buf = vec![0u8; if large { 0 } else { HASH_BUF }];
    let mut sources = Vec::with_capacity(walk.files.len());
    let mut hashes = Vec::with_capacity(walk.files.len());
    let mut total = 0u64;
    for pending in walk.files {
        let name = pending.rel.last().expect("a file has a name").clone();
        let (hash, opened) = if large {
            check(cancel)?;
            // Nothing is read: what the opened handle says is all it takes.
            let opened = open_listed(&pending.parent, &name, pending.opened)?;
            (None, opened)
        } else {
            // `total <= hash_up_to` always holds here.
            let (hash, opened) = hash_file(
                &pending.parent,
                &name,
                pending.opened,
                hash_up_to - total,
                &mut buf,
                cancel,
            )?;
            (Some(hash), opened)
        };
        // This file's folder handle goes as soon as its last file is done.
        drop(pending.parent);
        total = total
            .checked_add(opened.size)
            .ok_or(FilesRefusal::TooLarge)?;
        hashes.push(hash);
        let path = pending
            .rel
            .iter()
            .fold(pending.anchor.path.clone(), |p, c| p.join(c));
        sources.push(SourceFile {
            anchor: pending.anchor,
            rel: pending.rel,
            dirs: pending.dirs,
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
/// identity changed, or if any folder on its way changed. Blocking: call it
/// on the blocking pool.
///
/// Re-walks from the anchor: the anchor path is opened (following, as at the
/// scan) and must still be the same folder; then each folder is opened
/// relative to the previous one without following, and must be a folder
/// accepted by [`handle_ok`] with the identity recorded at the scan; the file
/// is opened relative to the last folder without following. A link, junction,
/// unknown reparse point, non-file or cloud-only file is `None` (see
/// [`handle_ok`]). Size, time and identity come from the opened handle. Serve
/// at most `src.size` bytes from it. The identity checks are best-effort off
/// NTFS/ReFS (see [`FileIdentity`]); for a hashed file, the receiver's BLAKE3
/// check is what guarantees integrity.
///
/// The handle shares read, write and delete ([`Writers::Allowed`]); see
/// [`open_unchanged_with`] for a file served without a hash.
pub fn open_unchanged(src: &SourceFile) -> io::Result<Option<File>> {
    open_unchanged_with(src, Writers::Allowed)
}

/// Whether others may open a source file for writing while a serve holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writers {
    /// Shared read, write and delete: a hashed file, which the receiver checks.
    Allowed,
    /// Shared read and delete only: a file without a hash. Nothing but its
    /// size and time tells the receiver it changed, and Windows does not
    /// promise to update the time while a writing handle stays open, so no
    /// writer may hold it while it is served. Already held for writing: `None`
    /// (changed), as the open fails with a sharing violation.
    Refused,
}

/// [`open_unchanged`] with the write sharing `writers`. With
/// [`Writers::Refused`] the handle returned, the one that is read (the data
/// handle of a kept reparse point included), denies write sharing for as long
/// as it stays open.
pub fn open_unchanged_with(src: &SourceFile, writers: Writers) -> io::Result<Option<File>> {
    let Some((name, folders)) = src.rel.split_last() else {
        return Ok(None);
    };
    if folders.len() != src.dirs.len() {
        return Ok(None);
    }
    let mut dir = match Dir::open_path(&src.anchor.path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => return Ok(None),
        Err(e) => return Err(e),
    };
    if identity(dir.as_file())? != src.anchor.identity {
        return Ok(None);
    }
    for (folder, want) in folders.iter().zip(&src.dirs) {
        let opened = match dir.open_dir(OsStr::new(folder)) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotADirectory => return Ok(None),
            Err(e) => return Err(e),
        };
        if identity(opened.as_file())? != *want {
            return Ok(None);
        }
        let Some(next) = enter(&dir, folder, opened)? else {
            return Ok(None);
        };
        dir = next;
    }
    let opened = match open_plain(&dir, name, None, writers) {
        Ok(o) => o,
        Err(e) if writers == Writers::Refused && e.raw_os_error() == Some(SHARING_VIOLATION) => {
            return Ok(None)
        }
        Err(e) => return Err(e),
    };
    let Some(o) = opened else {
        return Ok(None);
    };
    if o.size != src.size || o.modified != src.modified || o.identity != src.identity {
        return Ok(None);
    }
    Ok(Some(o.file))
}

/// `ERROR_SHARING_VIOLATION`.
const SHARING_VIOLATION: i32 = 32;

/// `open_unchanged` for every file, without keeping them open (pre-check before streaming).
/// Blocking: call it on the blocking pool.
pub fn all_unchanged(files: &LocalFiles) -> bool {
    files
        .sources
        .iter()
        .all(|s| matches!(open_unchanged(s), Ok(Some(_))))
}

/// What a listing (or, for a dropped item, its opened handle) says of an entry.
struct Info {
    attributes: u32,
    tag: u32,
    size: u64,
}

impl Info {
    fn of_listed(l: &Listed) -> Info {
        Info {
            attributes: l.attributes,
            tag: l.reparse_tag,
            size: l.size,
        }
    }

    fn of_handle(file: &File) -> io::Result<Info> {
        let tag = attribute_tag(file)?;
        Ok(Info {
            attributes: tag.FileAttributes,
            tag: tag.ReparseTag,
            size: file.metadata()?.len(),
        })
    }

    fn is_dir(&self) -> bool {
        self.attributes & attrs::FILE_ATTRIBUTE_DIRECTORY != 0
    }

    /// A symbolic link, junction or any other name surrogate.
    fn is_link(&self) -> bool {
        self.attributes & attrs::FILE_ATTRIBUTE_REPARSE_POINT != 0
            && self.tag & attrs::NAME_SURROGATE_BIT != 0
    }

    /// Cloud-only or offline: reading it would download it first (F12).
    fn not_on_disk(&self) -> bool {
        self.attributes & attrs::NOT_ON_DISK != 0
    }
}

/// Where an entry is: its anchor, the opened folder that holds it, and the
/// identities of the folders from the anchor down to that one.
#[derive(Clone, Copy)]
struct At<'a> {
    anchor: &'a Arc<Anchor>,
    parent: &'a Arc<Dir>,
    dirs: &'a [FileIdentity],
}

/// A file listed by the walk, opened (and hashed, unless the copy is large)
/// once the whole walk is done.
struct Pending {
    anchor: Arc<Anchor>,
    /// The folder that holds it (kept open until the file is done).
    parent: Arc<Dir>,
    rel: Vec<String>,
    dirs: Vec<FileIdentity>,
    /// The handle a dropped file was inspected through, then used for it.
    opened: Option<File>,
}

/// Entries in manifest order (`Some(i)`: file `i` of `files`), the files,
/// and the walk-wide count of listed entries and sum of listed file sizes.
struct Walk<'c> {
    cancel: &'c AtomicBool,
    entries: Vec<(Vec<String>, Option<usize>)>,
    files: Vec<Pending>,
    listed: usize,
    total: u64,
    /// The walk stops once `total` passes this: `MAX_TRANSFER_BYTES`, or no
    /// bound but `u64` when large copies are allowed.
    max_total: u64,
}

impl Walk<'_> {
    /// Counts one listed entry (and its size for a file) against the caps.
    fn admit(&mut self, info: &Info) -> Result<(), FilesRefusal> {
        self.listed += 1;
        if self.listed > MAX_ENTRIES {
            return Err(FilesRefusal::TooLarge);
        }
        if !info.is_dir() {
            self.total = self
                .total
                .checked_add(info.size)
                .filter(|&t| t <= self.max_total)
                .ok_or(FilesRefusal::TooLarge)?;
        }
        Ok(())
    }

    /// Adds the entry `name` of `at.parent` (below `parent` whose joined
    /// length is `parent_units`, already admitted) and, for a folder,
    /// everything below it. `opened`: the entry's no-follow handle, when the
    /// caller already holds it (a dropped item).
    fn visit(
        &mut self,
        at: At<'_>,
        opened: Option<File>,
        info: &Info,
        parent: &[String],
        parent_units: usize,
        name: String,
    ) -> Result<(), Halt> {
        #[cfg(test)]
        {
            let abs = parent
                .iter()
                .fold(at.anchor.path.clone(), |p, c| p.join(c))
                .join(&name);
            test_block(&abs, &name, self.cancel);
            test_stuck(&abs, &name);
        }
        check(self.cancel)?;
        if info.is_link() || !name_allowed(&name) {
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
        let name = path.last().expect("just pushed");

        if !info.is_dir() {
            if info.not_on_disk() {
                return Err(FilesRefusal::Unsupported.into());
            }
            self.entries.push((path.clone(), Some(self.files.len())));
            self.files.push(Pending {
                anchor: at.anchor.clone(),
                parent: at.parent.clone(),
                rel: path,
                dirs: at.dirs.to_vec(),
                opened,
            });
            return Ok(());
        }

        if info.not_on_disk() {
            return Err(FilesRefusal::Unsupported.into());
        }
        let no_follow = match opened {
            Some(file) => Dir::from_file(file),
            None => at.parent.open_dir(OsStr::new(name)),
        }
        .map_err(unsupported)?;
        let dir = enter(at.parent, name, no_follow)
            .map_err(unsupported)?
            .ok_or(FilesRefusal::Unsupported)?;
        let id = identity(dir.as_file()).map_err(unsupported)?;
        self.entries.push((path.clone(), None));

        let mut children = Vec::new();
        let stopped = dir
            .for_each(|listed| {
                if let Err(h) = check(self.cancel) {
                    return ControlFlow::Break(h);
                }
                #[cfg(test)]
                LISTED.with(|c| c.set(c.get() + 1));
                let info = Info::of_listed(&listed);
                let Ok(child_name) = listed.name.into_string() else {
                    return ControlFlow::Break(FilesRefusal::Unsupported.into());
                };
                if let Err(r) = self.admit(&info) {
                    return ControlFlow::Break(r.into());
                }
                children.push((child_name, info));
                ControlFlow::Continue(())
            })
            .map_err(unsupported)?;
        if let Some(halt) = stopped {
            return Err(halt);
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        #[cfg(test)]
        AFTER_LIST.with(|h| {
            if let Some(hook) = h.borrow_mut().as_mut() {
                hook(&path);
            }
        });

        let dir = Arc::new(dir);
        let mut dirs = Vec::with_capacity(at.dirs.len() + 1);
        dirs.extend_from_slice(at.dirs);
        dirs.push(id);
        let below = At {
            anchor: at.anchor,
            parent: &dir,
            dirs: &dirs,
        };
        for (child_name, child_info) in children {
            self.visit(below, None, &child_info, &path, units, child_name)?;
        }
        Ok(())
    }
}

/// The folder to list for `name` of `parent`, from its no-follow handle:
/// `None` unless it is a folder accepted by [`handle_ok`]. A kept reparse
/// point (a cloud folder) is listed through a handle that follows it
/// (the filter shows its content), kept only if it is the same folder
/// (identity) with its data on the disk.
fn enter(parent: &Dir, name: &str, no_follow: Dir) -> io::Result<Option<Dir>> {
    let tag = attribute_tag(no_follow.as_file())?;
    if tag.FileAttributes & attrs::FILE_ATTRIBUTE_DIRECTORY == 0
        || !handle_ok(tag.FileAttributes, tag.ReparseTag)
    {
        return Ok(None);
    }
    if tag.FileAttributes & attrs::FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(Some(no_follow));
    }
    let checked = identity(no_follow.as_file())?;
    let followed = parent.open_dir_follow(OsStr::new(name))?;
    let after = attribute_tag(followed.as_file())?;
    let same = after.FileAttributes & attrs::FILE_ATTRIBUTE_DIRECTORY != 0
        && after.FileAttributes & attrs::NOT_ON_DISK == 0
        && identity(followed.as_file())? == checked;
    Ok(same.then_some(followed))
}

/// [`open_plain`] for a file the walk listed: anything but a shareable file
/// is `Unsupported`.
fn open_listed(dir: &Dir, name: &str, opened: Option<File>) -> Result<Opened, FilesRefusal> {
    open_plain(dir, name, opened, Writers::Allowed)
        .map_err(unsupported)?
        .ok_or(FilesRefusal::Unsupported)
}

/// Hashes the file `name` of `dir` (through `opened` when given); returns its
/// hash and what the opened handle says of it (size, time, identity). A
/// handle size over `budget` (the bytes left under what the scan hashes: the
/// file grew since it was listed) is `TooLarge`, before anything is read. A
/// change during the read is `Unsupported`.
fn hash_file(
    dir: &Dir,
    name: &str,
    opened: Option<File>,
    budget: u64,
    buf: &mut [u8],
    cancel: &AtomicBool,
) -> Result<([u8; blake3::OUT_LEN], Opened), Halt> {
    let opened = open_listed(dir, name, opened)?;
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

/// Opens `name` of `dir` for reading without following a link (or takes the
/// no-follow handle `opened`, already open on it). `None` when the opened
/// object is not a file or fails [`handle_ok`] (a redirecting or unknown
/// reparse point, or data not on the disk). Attributes, reparse tag, size,
/// time and identity all come from the opened handle, so nothing can be
/// swapped in between.
///
/// A kept reparse point (WOF, dedup, cloud file: see [`handle_ok`]) is read
/// through a second handle opened WITHOUT `FILE_OPEN_REPARSE_POINT`
/// ([`needs_data_handle`]): the no-follow handle bypasses the filter that
/// rebuilds the data, and would read the raw (possibly sparse, all-zero)
/// stream at its logical size. That handle must be the same file (identity),
/// still a plain file with its data on the disk and the same size; else `None`.
///
/// With [`Writers::Refused`], both handles deny write sharing (`opened` must
/// then be `None`), so the one that is read does.
fn open_plain(
    dir: &Dir,
    name: &str,
    opened: Option<File>,
    writers: Writers,
) -> io::Result<Option<Opened>> {
    debug_assert!(opened.is_none() || writers == Writers::Allowed);
    let file = match opened {
        Some(file) => file,
        None => open_with(dir, name, false, writers)?,
    };
    let meta = file.metadata()?;
    let tag = attribute_tag(&file)?;
    if !meta.is_file() || !handle_ok(tag.FileAttributes, tag.ReparseTag) {
        return Ok(None);
    }
    let identity = identity(&file)?;
    let file = if needs_data_handle(tag.FileAttributes) {
        match open_data(dir, name, identity, meta.len(), writers)? {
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

/// Opens `name` of `dir` normally (the filters apply) and keeps it only if it
/// is the file `identity` already checked, a plain file of `size` bytes whose
/// data is on the disk. A swap in between (even to a link, now followed)
/// changes the identity: `None`.
///
/// Residual window: the attribute checks (here and in `open_plain`) and the reads
/// that follow are not atomic. A cloud file dehydrated meanwhile (it turns
/// `RECALL_ON_DATA_ACCESS` / `RECALL_ON_OPEN`) may be recalled, i.e. downloaded, by
/// the read itself, or the read may fail. Either way integrity holds for a hashed
/// copy: the bytes read are hashed at the scan, re-checked (size, time, identity)
/// before serving, and verified against the BLAKE3 hash by the receiver.
fn open_data(
    dir: &Dir,
    name: &str,
    identity_checked: FileIdentity,
    size: u64,
    writers: Writers,
) -> io::Result<Option<File>> {
    use std::os::windows::fs::MetadataExt;
    let data = open_with(dir, name, true, writers)?;
    let meta = data.metadata()?;
    let same = meta.is_file()
        && meta.len() == size
        && meta.file_attributes() & attrs::NOT_ON_DISK == 0
        && identity(&data)? == identity_checked;
    Ok(same.then_some(data))
}

/// Opens `name` of `dir` for reading with the write sharing `writers`.
fn open_with(dir: &Dir, name: &str, follow_last: bool, writers: Writers) -> io::Result<File> {
    match writers {
        Writers::Allowed => dir.open_file(OsStr::new(name), follow_last),
        Writers::Refused => dir.open_file_no_writers(OsStr::new(name), follow_last),
    }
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

    pub const FILE_ATTRIBUTE_DIRECTORY: u32 = fs::FILE_ATTRIBUTE_DIRECTORY.0;
    pub const FILE_ATTRIBUTE_OFFLINE: u32 = fs::FILE_ATTRIBUTE_OFFLINE.0;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = fs::FILE_ATTRIBUTE_REPARSE_POINT.0;
    pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = fs::FILE_ATTRIBUTE_RECALL_ON_OPEN.0;
    pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 =
        fs::FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;
    /// Data that would be downloaded (or recalled) before it can be read.
    pub const NOT_ON_DISK: u32 = FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_OFFLINE;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::{MAX_ENTRIES, MAX_TRANSFER_BYTES};
    use std::fs;
    use std::io::Write as _;
    use std::os::windows::fs::MetadataExt as _;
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
        let dir = Dir::open_path(tmp.path()).unwrap();
        for writers in [Writers::Allowed, Writers::Refused] {
            assert!(open_data(&dir, "a", id_a, 4, writers).unwrap().is_some());
            assert!(
                open_data(&dir, "b", id_a, 4, writers).unwrap().is_none(),
                "another file"
            );
            assert!(
                open_data(&dir, "a", id_a, 5, writers).unwrap().is_none(),
                "another size"
            );
        }
    }

    #[test]
    fn wof_compressed_files_are_hashed_and_served_as_their_content() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("packed.txt");
        let content = b"hyphen, compressed ".repeat(40_000);
        fs::write(&path, &content).unwrap();
        assert!(wof_compress(&path), "compact /c /exe failed");
        let got = scan(std::slice::from_ref(&path), ScanLimits::V1).unwrap();
        let (_, size, hash) = got.manifest.files().next().unwrap();
        assert_eq!(size, content.len() as u64);
        assert_eq!(
            hash,
            Some(blake3::hash(&content).as_bytes()),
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

    /// Item A: a file served without a hash is read through a handle that
    /// refuses writers (for a WOF file too: the data handle, the one read); a
    /// file someone holds for writing is changed (`None`).
    #[test]
    fn unhashed_serves_refuse_writers() {
        let tmp = tempfile::tempdir().unwrap();
        let plain = tmp.path().join("plain.txt");
        fs::write(&plain, b"plain").unwrap();
        let packed = tmp.path().join("packed.txt");
        let content = b"hyphen, compressed ".repeat(40_000);
        fs::write(&packed, &content).unwrap();
        assert!(wof_compress(&packed), "compact /c /exe failed");
        let large = ScanLimits {
            hash_up_to: 0,
            large_allowed: true,
        };
        let got = scan(&[plain.clone(), packed.clone()], large).unwrap();
        assert!(got.manifest.is_large());
        for (src, path, want) in [
            (&got.sources[0], &plain, &b"plain"[..]),
            (&got.sources[1], &packed, &content[..]),
        ] {
            let mut held = open_unchanged_with(src, Writers::Refused)
                .unwrap()
                .expect("unchanged");
            let e = fs::OpenOptions::new().write(true).open(path).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(SHARING_VIOLATION));
            // Readers are welcome, and so is a second serve.
            assert!(fs::read(path).unwrap() == want);
            assert!(open_unchanged_with(src, Writers::Refused)
                .unwrap()
                .is_some());
            let mut served = Vec::new();
            held.read_to_end(&mut served).unwrap();
            assert!(served == want, "not the content");
            drop(held);
            // A writer holding it: changed, for a serve that refuses writers only.
            let writer = fs::OpenOptions::new().write(true).open(path).unwrap();
            assert!(open_unchanged_with(src, Writers::Refused)
                .unwrap()
                .is_none());
            assert!(open_unchanged(src).unwrap().is_some());
            drop(writer);
            assert!(open_unchanged_with(src, Writers::Refused)
                .unwrap()
                .is_some());
        }
    }

    /// An exclusive lock on the whole of a file (`LockFileEx`), held until
    /// dropped: the file can still be opened and inspected, but any read
    /// through another handle fails.
    fn lock_all(path: &Path) -> File {
        let f = File::options().read(true).write(true).open(path).unwrap();
        f.lock().unwrap();
        assert!(fs::read(path).is_err(), "the lock does not stop reads");
        f
    }

    fn limits(hash_up_to: u64, large_allowed: bool) -> ScanLimits {
        ScanLimits {
            hash_up_to,
            large_allowed,
        }
    }

    const MIB: u64 = 1024 * 1024;

    /// `big.bin` (3 MiB, a copied file, read through the handle it was
    /// inspected through) and the folder `d` with `inner.bin` (5 bytes, found
    /// by the walk).
    fn large_copy(tmp: &Path) -> [PathBuf; 2] {
        let big = tmp.join("big.bin");
        fs::write(&big, vec![7u8; 3 * MIB as usize]).unwrap();
        let d = tmp.join("d");
        fs::create_dir(&d).unwrap();
        fs::write(d.join("inner.bin"), b"inner").unwrap();
        [big, d]
    }

    #[test]
    fn under_the_cap_files_are_hashed() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::write(&a, b"aaa").unwrap();
        fs::write(&b, b"bbbbb").unwrap();
        // The total is exactly the cap; allowing large copies changes nothing.
        for large_allowed in [false, true] {
            let got = scan(&[a.clone(), b.clone()], limits(8, large_allowed)).unwrap();
            assert!(!got.manifest.is_large());
            let hashes: Vec<_> = got.manifest.files().map(|f| f.2.copied()).collect();
            assert_eq!(
                hashes,
                vec![
                    Some(*blake3::hash(b"aaa").as_bytes()),
                    Some(*blake3::hash(b"bbbbb").as_bytes())
                ]
            );
        }
    }

    #[test]
    fn over_the_cap_large_files_are_listed_without_reading() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = large_copy(tmp.path());
        let hashed = scan(&paths, ScanLimits::V1).unwrap();
        let _locks = [lock_all(&paths[0]), lock_all(&paths[1].join("inner.bin"))];
        // Under the cap the files are read, which the locks stop.
        assert_eq!(scan(&paths, ScanLimits::V1), Err(FilesRefusal::Unsupported));

        let got = scan(&paths, limits(MIB, true)).unwrap();
        assert!(got.manifest.is_large());
        let files: Vec<_> = got.manifest.files().map(|f| (f.1, f.2.copied())).collect();
        assert_eq!(files, vec![(3 * MIB, None), (5, None)]);
        assert_eq!(got.manifest.total_bytes(), 3 * MIB + 5);
        // Size, time, identity and the way there: recorded as when hashing.
        assert!(got.sources == hashed.sources);
        assert!(all_unchanged(&got));
    }

    #[test]
    fn over_the_cap_without_large_is_too_large() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = large_copy(tmp.path());
        // Nothing is read: reading a locked file would be `Unsupported`.
        let _locks = [lock_all(&paths[0]), lock_all(&paths[1].join("inner.bin"))];
        for cap in [MIB, 3 * MIB + 4] {
            assert_eq!(
                scan(&paths, limits(cap, false)),
                Err(FilesRefusal::TooLarge),
                "{cap}"
            );
        }
    }

    #[test]
    fn large_scan_still_caps_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let mut files = Vec::with_capacity(MAX_ENTRIES + 1);
        for i in 0..=MAX_ENTRIES {
            let f = tmp.path().join(format!("{i:05}"));
            File::create(&f).unwrap();
            files.push(f);
        }
        // One byte over the hashed size: a large copy, not an empty v1 one.
        fs::write(&files[0], b"x").unwrap();
        assert_eq!(scan(&files, limits(0, true)), Err(FilesRefusal::TooLarge));
        let got = scan(&files[..MAX_ENTRIES], limits(0, true)).unwrap();
        assert!(got.manifest.is_large());
    }

    #[test]
    fn a_large_copy_is_not_bound_by_the_protocol_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.bin");
        File::create(&big)
            .unwrap()
            .set_len(MAX_TRANSFER_BYTES + 1)
            .unwrap();
        let paths = std::slice::from_ref(&big);
        // Nothing is ever hashed over the protocol cap, whatever is asked.
        let got = scan(paths, limits(u64::MAX, true)).unwrap();
        assert!(got.manifest.is_large());
        assert_eq!(got.manifest.total_bytes(), MAX_TRANSFER_BYTES + 1);
        assert_eq!(
            scan(paths, limits(u64::MAX, false)),
            Err(FilesRefusal::TooLarge)
        );
    }

    #[test]
    fn listed_sizes_over_u64_are_too_large() {
        let cancel = AtomicBool::new(false);
        let mut walk = Walk {
            cancel: &cancel,
            entries: Vec::new(),
            files: Vec::new(),
            listed: 0,
            total: u64::MAX - 1,
            max_total: u64::MAX,
        };
        let file = |size| Info {
            attributes: 0,
            tag: 0,
            size,
        };
        assert_eq!(walk.admit(&file(1)), Ok(()));
        assert_eq!(walk.admit(&file(1)), Err(FilesRefusal::TooLarge));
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

        let got = scan(&[photos.clone(), note.clone()], ScanLimits::V1).unwrap();
        let rels: Vec<_> = got.sources.iter().map(|s| s.rel.clone()).collect();
        assert_eq!(
            rels,
            vec![
                p(&["Photos", "a.txt"]),
                p(&["Photos", "b.txt"]),
                p(&["note.txt"])
            ]
        );
        assert_eq!(got.sources[0].dirs.len(), 1);
        assert!(got.sources[2].dirs.is_empty());
        assert!(Arc::ptr_eq(&got.sources[0].anchor, &got.sources[2].anchor));
        assert_eq!(got.sources[0].anchor.path, tmp.path());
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
        assert_eq!(files[0].2, Some(blake3::hash(b"a").as_bytes()));
        assert_eq!(files[1].2, Some(blake3::hash(b"bb").as_bytes()));
        assert_eq!(files[2].2, Some(blake3::hash(b"n").as_bytes()));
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
            scan(std::slice::from_ref(&d), ScanLimits::V1),
            Err(FilesRefusal::Unsupported)
        );

        // A junction dropped at the top level.
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("t.txt"), "t").unwrap();
        let top = tmp.path().join("top");
        junction::create(&target, &top).unwrap();
        assert_eq!(scan(&[top], ScanLimits::V1), Err(FilesRefusal::Unsupported));
        assert!(scan(std::slice::from_ref(&target), ScanLimits::V1).is_ok());

        // A file symlink (needs SeCreateSymbolicLinkPrivilege or developer mode).
        let link = target.join("link.txt");
        match std::os::windows::fs::symlink_file(target.join("t.txt"), &link) {
            Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
                eprintln!("skipped the file symlink case: symlinks need a privilege here");
            }
            r => {
                r.unwrap();
                assert_eq!(
                    scan(std::slice::from_ref(&target), ScanLimits::V1),
                    Err(FilesRefusal::Unsupported)
                );
                assert_eq!(
                    scan(&[link], ScanLimits::V1),
                    Err(FilesRefusal::Unsupported)
                );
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
            scan(std::slice::from_ref(&big), ScanLimits::V1),
            Err(FilesRefusal::TooLarge)
        );
        fs::OpenOptions::new()
            .write(true)
            .open(&big)
            .unwrap()
            .set_len(MAX_TRANSFER_BYTES)
            .unwrap();
        let ok = scan(std::slice::from_ref(&big), ScanLimits::V1).unwrap();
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
            scan(std::slice::from_ref(&many), ScanLimits::V1),
            Err(FilesRefusal::TooLarge)
        );
        let ok = scan(&files, ScanLimits::V1).unwrap();
        assert_eq!(ok.sources.len(), MAX_ENTRIES);
        let extra = tmp.path().join("extra");
        fs::File::create(&extra).unwrap();
        files.push(extra);
        assert_eq!(scan(&files, ScanLimits::V1), Err(FilesRefusal::TooLarge));
    }

    fn listed_by(paths: &[PathBuf]) -> (Result<LocalFiles, FilesRefusal>, usize) {
        LISTED.with(|c| c.set(0));
        let r = scan(paths, ScanLimits::V1);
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
        let apart = [top.join("a"), top.join("z.bin"), top.join("y.bin")];
        let (r, listed) = listed_by(&apart);
        assert_eq!(r, Err(FilesRefusal::TooLarge));
        assert_eq!(listed, 0);

        // With large copies allowed, the sizes do not stop the walk: they are
        // summed walk-wide, and the total chooses the mode once it is done.
        for paths in [std::slice::from_ref(&top), &apart[..]] {
            let large = scan(paths, limits(MAX_TRANSFER_BYTES, true)).unwrap();
            assert!(large.manifest.is_large());
            assert_eq!(large.manifest.total_bytes(), MAX_TRANSFER_BYTES + 1);
        }
    }

    #[test]
    fn bad_names_and_duplicates_are_unsupported() {
        let tmp = tempfile::tempdir().unwrap();
        // Win32 strips a trailing dot; the `\\?\` form keeps it.
        let verbatim = format!(r"\\?\{}\x.", tmp.path().display());
        fs::write(&verbatim, "x").unwrap();
        assert_eq!(
            scan(&[PathBuf::from(&verbatim)], ScanLimits::V1),
            Err(FilesRefusal::Unsupported)
        );
        // Inside a folder too.
        let dir = tmp.path().join("dir");
        fs::create_dir(&dir).unwrap();
        fs::write(format!(r"\\?\{}\y.", dir.display()), "y").unwrap();
        assert_eq!(scan(&[dir], ScanLimits::V1), Err(FilesRefusal::Unsupported));
        fs::remove_file(&verbatim).unwrap();

        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        fs::write(a.join("Same.txt"), "1").unwrap();
        fs::write(b.join("same.txt"), "2").unwrap();
        assert_eq!(
            scan(&[a.join("Same.txt"), b.join("same.txt")], ScanLimits::V1),
            Err(FilesRefusal::Unsupported)
        );
        assert!(scan(&[a.join("Same.txt")], ScanLimits::V1).is_ok());
    }

    fn one_file(tmp: &Path, content: &[u8]) -> (PathBuf, LocalFiles) {
        let f = tmp.join("f.txt");
        fs::write(&f, content).unwrap();
        let scanned = scan(std::slice::from_ref(&f), ScanLimits::V1).unwrap();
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
            scan(std::slice::from_ref(&f), ScanLimits::V1),
            Err(FilesRefusal::Unsupported)
        );
        let dir = tmp.path().to_path_buf();
        let d = dir.join("d");
        fs::create_dir(&d).unwrap();
        fs::rename(&f, d.join("cloud.txt")).unwrap();
        assert_eq!(scan(&[d], ScanLimits::V1), Err(FilesRefusal::Unsupported));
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
        let dir = Dir::open_path(tmp.path()).unwrap();
        assert_eq!(
            hash_file(&dir, "grown.bin", None, 9, &mut [], &go).err(),
            Some(Halt::Refused(FilesRefusal::TooLarge))
        );
        let mut buf = vec![0u8; HASH_BUF];
        let (hash, opened) = hash_file(&dir, "grown.bin", None, 10, &mut buf, &go).unwrap();
        assert_eq!(&hash, blake3::hash(&[7u8; 10]).as_bytes());
        assert_eq!(opened.size, 10);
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

    /// Runs `f` with the [`AFTER_LIST`] hook set to `hook` (on this thread).
    fn with_after_list<R>(hook: impl FnMut(&[String]) + 'static, f: impl FnOnce() -> R) -> R {
        AFTER_LIST.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
        let r = f();
        AFTER_LIST.with(|h| *h.borrow_mut() = None);
        r
    }

    /// Copies the tree `from` to `to` (files and folders), with the same
    /// bytes and modification times.
    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let target = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_tree(&e.path(), &target);
            } else {
                fs::copy(e.path(), &target).unwrap();
                let modified = e.metadata().unwrap().modified().unwrap();
                fs::File::options()
                    .write(true)
                    .open(&target)
                    .unwrap()
                    .set_modified(modified)
                    .unwrap();
            }
        }
    }

    fn served_content(src: &SourceFile) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        open_unchanged(src).unwrap()?.read_to_end(&mut out).unwrap();
        Some(out)
    }

    #[test]
    fn parent_swapped_for_a_junction_after_listing_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let (d, s) = (tmp.path().join("D"), tmp.path().join("S"));
        fs::create_dir(&d).unwrap();
        fs::write(d.join("f.txt"), "public").unwrap();
        fs::create_dir(&s).unwrap();
        fs::write(s.join("f.txt"), "secret").unwrap();
        let swapped = std::rc::Rc::new(Cell::new(false));
        let hook = {
            let (d, s, swapped) = (d.clone(), s.clone(), swapped.clone());
            move |rel: &[String]| {
                if rel == ["D"] {
                    fs::rename(&d, d.with_file_name("D.old")).unwrap();
                    junction::create(&s, &d).unwrap();
                    swapped.set(true);
                }
            }
        };
        let got = with_after_list(hook, || scan(std::slice::from_ref(&d), ScanLimits::V1)).unwrap();
        assert!(swapped.get(), "the hook swapped the folder");
        assert_eq!(fs::read(d.join("f.txt")).unwrap(), b"secret");
        let (path, _, hash) = got.manifest.files().next().unwrap();
        assert_eq!(path, p(&["D", "f.txt"]).as_slice());
        assert_eq!(hash, Some(blake3::hash(b"public").as_bytes()));
    }

    /// Scans `tmp/D` (`f.txt`, `sub/g.txt`), then puts in place of `tmp/<swap>`
    /// a junction to an identical copy: nothing may be served any more.
    fn swapped_before_serving(swap: &[&str]) {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("D");
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("f.txt"), "f").unwrap();
        fs::write(d.join("sub").join("g.txt"), "g").unwrap();
        let got = scan(std::slice::from_ref(&d), ScanLimits::V1).unwrap();
        assert_eq!(got.sources.len(), 2);
        assert!(got.sources.iter().all(|s| served_content(s).is_some()));

        let victim = swap.iter().fold(tmp.path().to_path_buf(), |p, c| p.join(c));
        let copy = tmp.path().join("copy");
        copy_tree(&victim, &copy);
        fs::rename(&victim, victim.with_file_name("old")).unwrap();
        junction::create(&copy, &victim).unwrap();
        assert_eq!(fs::read(d.join("sub").join("g.txt")).unwrap(), b"g");
        for s in &got.sources {
            // Files below the swapped folder are refused, the others still served.
            let below = s.rel.iter().zip(swap).all(|(a, b)| a == b);
            assert_eq!(served_content(s).is_none(), below, "{swap:?} {:?}", s.rel);
        }
        assert!(!all_unchanged(&got));
    }

    /// How a folder is put back in place, keeping every file the same file.
    #[derive(Clone, Copy, Debug)]
    enum SameFiles {
        /// A junction to the original folder, renamed away.
        JunctionToOriginal,
        /// A new real folder whose files are hard links to the original ones.
        HardLinks,
    }

    /// Recreates the tree `from` at `to` with folders made anew and every
    /// file a hard link to the original (same file id, size and time).
    fn link_tree(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let target = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                link_tree(&e.path(), &target);
            } else {
                fs::hard_link(e.path(), &target).unwrap();
            }
        }
    }

    /// Scans `tmp/D` (`f.txt`, `sub/g.txt`), renames `tmp/<swap>` away and
    /// puts back in its place `how`: every path now reaches the very same
    /// files (identity, size and time unchanged), only the folder `<swap>` is
    /// not the one scanned. Files below it must be refused, the others served.
    fn swapped_keeping_the_files(swap: &[&str], how: SameFiles) {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("D");
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("f.txt"), "f").unwrap();
        fs::write(d.join("sub").join("g.txt"), "g").unwrap();
        let got = scan(std::slice::from_ref(&d), ScanLimits::V1).unwrap();
        assert_eq!(got.sources.len(), 2);

        let victim = swap.iter().fold(tmp.path().to_path_buf(), |p, c| p.join(c));
        let away = victim.with_file_name("away");
        fs::rename(&victim, &away).unwrap();
        match how {
            SameFiles::JunctionToOriginal => junction::create(&away, &victim).unwrap(),
            SameFiles::HardLinks => link_tree(&away, &victim),
        }
        for s in &got.sources {
            // By path, the file is exactly the one scanned.
            let f = File::open(&s.path).unwrap();
            let m = f.metadata().unwrap();
            assert_eq!(
                (identity(&f).unwrap(), m.len(), m.modified().unwrap()),
                (s.identity, s.size, s.modified)
            );
            let below = s.rel.iter().zip(swap).all(|(a, b)| a == b);
            assert_eq!(
                served_content(s).is_none(),
                below,
                "{swap:?} {how:?} {:?}",
                s.rel
            );
        }
        assert!(!all_unchanged(&got));
    }

    #[test]
    fn folder_swapped_for_a_junction_to_itself_is_refused() {
        swapped_keeping_the_files(&["D"], SameFiles::JunctionToOriginal);
        swapped_keeping_the_files(&["D", "sub"], SameFiles::JunctionToOriginal);
    }

    #[test]
    fn folder_rebuilt_with_hard_links_is_refused() {
        swapped_keeping_the_files(&["D"], SameFiles::HardLinks);
        swapped_keeping_the_files(&["D", "sub"], SameFiles::HardLinks);
    }

    #[test]
    fn top_level_folder_swapped_before_serving_is_refused() {
        swapped_before_serving(&["D"]);
    }

    #[test]
    fn nested_folder_swapped_before_serving_is_refused() {
        swapped_before_serving(&["D", "sub"]);
    }

    #[test]
    fn anchor_reached_through_a_junction_still_scans_and_serves() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir_all(real.join("D").join("sub")).unwrap();
        fs::write(real.join("D").join("f.txt"), "f").unwrap();
        fs::write(real.join("D").join("sub").join("g.txt"), "g").unwrap();
        fs::write(real.join("top.txt"), "t").unwrap();
        let j = tmp.path().join("J");
        junction::create(&real, &j).unwrap();
        let got = scan(&[j.join("D"), j.join("top.txt")], ScanLimits::V1).unwrap();
        let served: Vec<_> = got.sources.iter().map(served_content).collect();
        assert_eq!(
            served,
            vec![
                Some(b"f".to_vec()),
                Some(b"g".to_vec()),
                Some(b"t".to_vec())
            ]
        );
        assert!(all_unchanged(&got));
    }

    #[test]
    fn a_huge_folder_stops_at_the_cap_during_enumeration() {
        let tmp = tempfile::tempdir().unwrap();
        let huge = tmp.path().join("huge");
        fs::create_dir(&huge).unwrap();
        for i in 0..MAX_ENTRIES + 500 {
            fs::File::create(huge.join(format!("{i:05}"))).unwrap();
        }
        let (r, listed) = listed_by(std::slice::from_ref(&huge));
        assert_eq!(r, Err(FilesRefusal::TooLarge));
        // The folder itself is the first entry; the enumeration stops on the
        // child that passes the cap.
        assert!(listed <= MAX_ENTRIES + 1, "{listed}");
        assert_eq!(listed, MAX_ENTRIES);
    }

    #[test]
    fn a_cancelled_scan_stops_promptly() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("f.txt");
        fs::write(&f, vec![7u8; 3 * HASH_BUF]).unwrap();
        let set = AtomicBool::new(true);
        assert!(scan_cancellable(std::slice::from_ref(&f), ScanLimits::V1, &set).is_none());
        let clear = AtomicBool::new(false);
        assert_eq!(
            scan_cancellable(std::slice::from_ref(&f), ScanLimits::V1, &clear),
            Some(scan(std::slice::from_ref(&f), ScanLimits::V1))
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
        let result = scan_cancellable(&[blocked], ScanLimits::V1, &flag);
        let stopped = std::time::Instant::now();
        let set_at = setter.join().unwrap();
        assert!(result.is_none());
        let lag = stopped.saturating_duration_since(set_at);
        assert!(lag < Duration::from_millis(300), "{lag:?}");
    }

    #[test]
    fn a_large_scan_cancelled_after_the_walk_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("f.txt");
        fs::write(&file, b"f").unwrap();
        // Walked last and empty: once it is listed, the walk checks the cancel
        // flag no more. Only opening the files of the large copy is left.
        let empty = tmp.path().join("empty");
        fs::create_dir(&empty).unwrap();
        let flag = std::sync::Arc::new(AtomicBool::new(false));
        let hook = {
            let flag = flag.clone();
            move |_: &[String]| flag.store(true, Ordering::SeqCst)
        };
        let result = with_after_list(hook, || {
            scan_cancellable(&[file, empty], limits(0, true), &flag)
        });
        assert!(flag.load(Ordering::SeqCst), "the hook ran");
        assert!(result.is_none(), "{result:?}");
    }
}
