//! Receive side of a file transfer: every write stays inside
//! `<root>\<offer hex>` (`root` is `%LOCALAPPDATA%\HyphenData\recus` in the
//! node), every received file is marked as coming from the Internet zone
//! (Mark-of-the-Web), and old offer folders are purged.
//!
//! Confinement: the names come from a validated [`FileManifest`]; `root`
//! (`recus`), its parent (`HyphenData`) and the offer folder must be plain
//! directories (no link, junction or mount point); what is above
//! `HyphenData` (the profile, `%LOCALAPPDATA%`) is not checked, so a
//! junctioned or redirected profile works. Every folder below the offer
//! folder is made with `create_dir` and every file with `create_new`, so a
//! name that resolves to something already there (a case or 8.3 short-name
//! alias) fails the whole download, which then removes the offer folder. All
//! paths written are `\\?\` absolute paths, so a long profile path plus a
//! `MAX_REL_PATH_UNITS` relative path is fine.
//!
//! Threat model: every component a peer controls is created fresh by this
//! module. Races (TOCTOU) against local processes of the same user are out of
//! scope: they already have the user's rights over these folders.
//!
//! Same offer twice: an offer folder being filled is registered in this
//! process; a second `create` of the same offer fails (`Io`) until the first
//! `OfferDir` is finished or gone, and the purges leave it alone. A folder to
//! remove (failed download, leftover, purge) is first renamed, synchronously,
//! to a unique tombstone `<hex>.<n>.del` next to it, and only the tombstone is
//! removed (possibly in the background): a removal never hits a newer folder
//! of the same offer. Leftover tombstones are removed by the purges.
//! An `OfferDir` has a single owner and must be dropped, finished or
//! discarded: one that is leaked (`mem::forget`, a task never polled again)
//! blocks its offer with `Io` until the process restarts.
//!
//! The registry compares paths as spelled, after the same lexical
//! normalization in `create` and the purges (`std::path::absolute`, which
//! resolves `.`, `..`, `/` and relative paths but never junctions or 8.3
//! names, then `\\?\` and lowercase). Callers pass one and the same `root`
//! value to `create` and `purge_*` (the node computes it once); two spellings
//! that only a junction or a short name make equal are not recognized as the
//! same folder.
//!
//! Blocking: [`OfferDir::create`], [`OfferDir::finish`], [`free_space`],
//! [`purge_except`], [`purge_except_at`] and [`purge_older_than`] do blocking file-system work
//! (up to `MAX_ENTRIES` `create_dir`, or a `remove_dir_all`): from async code,
//! call them inside `tokio::task::spawn_blocking`. [`OfferDir::write_next`]
//! goes through `tokio::fs`. Dropping an unfinished `OfferDir` renames its
//! folder to a tombstone (one quick rename) and hands the removal of the
//! tombstone to `spawn_blocking` when a Tokio runtime is current, else removes
//! it at once; use [`OfferDir::discard`] to wait for the removal. If the
//! rename fails (a handle open inside), the folder stays registered while it
//! is removed in place (same blocking-pool rule, outside the registry lock)
//! and is unregistered afterwards, so even then nothing races.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::manifest::{EntryKind, FileManifest};
use super::FetchFailure;
use crate::clipboard::OfferId;

/// Name of the receive folder under `%LOCALAPPDATA%\HyphenData`.
pub const RECEIVED_DIR: &str = "recus";
/// Age after which a received offer folder is purged.
pub const PURGE_AGE: Duration = Duration::from_secs(24 * 3600);
/// Free space kept on the receiving volume beyond the transfer itself.
pub const DISK_MARGIN: u64 = 64 * 1024 * 1024;
/// Content of the `Zone.Identifier` stream of every received file (Internet zone).
pub const ZONE_IDENTIFIER: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

/// Size of the copy buffer (and so of each write to the file).
const WRITE_BUF: usize = 256 * 1024;
/// Length of an offer folder name.
const OFFER_DIR_LEN: usize = 32;
/// Suffix of a tombstone, after `<hex>.<n>`.
const TOMB_SUFFIX: &str = ".del";

/// Offer folders being filled in this process (`live_key` of their `\\?\` path).
static LIVE: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Source of the `<n>` of tombstone names.
static TOMB_SEQ: AtomicU64 = AtomicU64::new(0);

fn live() -> MutexGuard<'static, Vec<String>> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Windows paths compare without case.
fn live_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// `<root>\<offer hex>` being filled. Dropping it without `finish` removes the folder.
pub struct OfferDir {
    /// `\\?\` path of the offer folder, used for every write; empty once released.
    dir: PathBuf,
    /// Its entry in `LIVE`.
    key: String,
    /// The same folder as an ordinary absolute path, for `finish`.
    shown: PathBuf,
    manifest: FileManifest,
    /// Index into `manifest.files()` of the next file to write.
    next: usize,
    /// A `write_next` failed: nothing more is accepted.
    failed: bool,
    finished: bool,
}

impl fmt::Debug for OfferDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfferDir")
            .field("manifest", &self.manifest)
            .field("next", &self.next)
            .field("failed", &self.failed)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl OfferDir {
    /// Checks `root` (created if missing) is a directory and not a reparse point, checks free
    /// space >= manifest.total_bytes() + DISK_MARGIN (`NoSpace`), removes any leftover folder
    /// of this offer, creates it fresh with `create_dir` and every `Dir` entry in order.
    ///
    /// The parent of `root` (`HyphenData`, created if missing) must also be a plain
    /// directory; nothing above it is checked. The same offer already being filled in this
    /// process -> `Io`. Any failure (`Io`) after the offer folder is made removes it before
    /// returning. Blocking: see the module doc.
    pub fn create(
        root: &Path,
        offer: OfferId,
        manifest: &FileManifest,
    ) -> Result<OfferDir, FetchFailure> {
        let shown_root = std::path::absolute(root).map_err(|_| FetchFailure::Io)?;
        let vroot = verbatim(&shown_root).map_err(|_| FetchFailure::Io)?;
        plain_root(&vroot, true).map_err(|_| FetchFailure::Io)?;
        let free = free_space(&vroot).map_err(|_| FetchFailure::Io)?;
        if !enough_space(free, manifest.total_bytes()) {
            return Err(FetchFailure::NoSpace);
        }
        let name = offer_dir_name(offer);
        let dir = vroot.join(&name);
        let key = live_key(&dir);
        {
            let mut live = live();
            if live.contains(&key) {
                return Err(FetchFailure::Io);
            }
            live.push(key.clone());
        }
        // Registered: from here on, the drop of `od` releases it.
        let mut od = OfferDir {
            dir,
            key,
            shown: shown_root.join(name),
            manifest: manifest.clone(),
            next: 0,
            failed: false,
            finished: false,
        };
        if od.make_tree().is_err() {
            od.release(None);
            return Err(FetchFailure::Io);
        }
        Ok(od)
    }

    /// Replaces any leftover by a fresh offer folder holding every `Dir` entry.
    fn make_tree(&self) -> io::Result<()> {
        let dir = &self.dir;
        match fs::symlink_metadata(dir) {
            Ok(_) => {
                let tomb = entomb(dir)?;
                let _ = remove_entry(&tomb); // a leftover tombstone goes with the purges
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::create_dir(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || is_reparse(&meta) {
            return Err(io::Error::other("offer folder is not a plain directory"));
        }
        for e in self.manifest.entries() {
            if e.kind == EntryKind::Dir {
                fs::create_dir(join(dir, &e.path))?;
            }
        }
        Ok(())
    }

    /// Takes the folder and its registry key out of `self` (which then owns nothing) and
    /// hands them to [`release`]. Idempotent.
    fn release(&mut self, rt: Option<tokio::runtime::Handle>) {
        self.finished = true;
        let dir = std::mem::take(&mut self.dir);
        let key = std::mem::take(&mut self.key);
        if !dir.as_os_str().is_empty() {
            release(dir, key, rt);
        }
    }

    /// Writes the next file of `manifest.files()` from `bytes` (async, exactly `size` bytes,
    /// `create_new`), checks BLAKE3, writes `<file>:Zone.Identifier`. Short read or hash
    /// mismatch -> `Corrupt`; any I/O error -> `Io`.
    ///
    /// Never reads more than `size` bytes from `bytes`: with one stream for all the files,
    /// the caller checks the end of the stream after the last one. No file left -> `Corrupt`.
    /// After a failure every call fails (`Corrupt`); drop the `OfferDir`.
    pub async fn write_next<R: AsyncRead + Unpin>(
        &mut self,
        bytes: &mut R,
    ) -> Result<(), FetchFailure> {
        if self.failed || self.finished {
            return Err(FetchFailure::Corrupt);
        }
        let Some((rel, size, hash)) = self
            .manifest
            .files()
            .nth(self.next)
            .map(|(p, s, h)| (p.to_vec(), s, *h))
        else {
            self.failed = true;
            return Err(FetchFailure::Corrupt);
        };
        let path = join(&self.dir, &rel);
        let written = write_file(&path, size, &hash, bytes).await;
        match written {
            Ok(()) => {
                self.next += 1;
                Ok(())
            }
            Err(e) => {
                self.failed = true;
                Err(e)
            }
        }
    }

    /// All files written: returns the absolute paths of the top-level entries (CF_HDROP order).
    ///
    /// The paths are ordinary absolute paths (no `\\?\`), under `root` as given to
    /// `create`. Files missing or a failed write -> `Corrupt`, and the folder is removed.
    pub fn finish(mut self) -> Result<Vec<PathBuf>, FetchFailure> {
        if self.failed || self.next != self.manifest.files().count() {
            return Err(FetchFailure::Corrupt);
        }
        let entries = self.manifest.entries();
        let paths = self
            .manifest
            .top_level()
            .map(|i| self.shown.join(&entries[i].path[0]))
            .collect();
        self.finished = true;
        self.dir = PathBuf::new(); // the folder stays
        live().retain(|k| *k != self.key);
        Ok(paths)
    }

    /// Removes the folder of an unfinished `OfferDir` and waits until it is gone.
    pub async fn discard(mut self) {
        self.finished = true; // the folder moves to the blocking task
        let dir = std::mem::take(&mut self.dir);
        let key = std::mem::take(&mut self.key);
        if dir.as_os_str().is_empty() {
            return;
        }
        let _ = tokio::task::spawn_blocking(move || release(dir, key, None)).await;
    }
}

/// Unregisters the offer folder `dir` (registry entry `key`) and removes it. Under the
/// `LIVE` lock it is renamed to a tombstone and unregistered; the tombstone is then removed
/// through `rt`'s blocking pool, or at once without `rt`. If the rename fails (a handle
/// open inside), `dir` stays registered while it is removed in place (blocking pool or at
/// once, outside the lock) and is unregistered afterwards, so a new `create` of the same
/// offer cannot start meanwhile.
fn release(dir: PathBuf, key: String, rt: Option<tokio::runtime::Handle>) {
    let tomb = {
        let mut live = live();
        match entomb(&dir) {
            Ok(t) => {
                live.retain(|k| *k != key);
                Some(t)
            }
            Err(_) if fs::symlink_metadata(&dir).is_err() => {
                live.retain(|k| *k != key);
                return; // already gone
            }
            Err(_) => None, // keep it registered: removed in place below
        }
    };
    let job: Box<dyn FnOnce() + Send> = match tomb {
        Some(t) => Box::new(move || remove_quietly(&t)),
        None => Box::new(move || {
            remove_quietly(&dir);
            live().retain(|k| *k != key);
        }),
    };
    match rt {
        Some(rt) => drop(rt.spawn_blocking(job)),
        None => job(),
    }
}

impl Drop for OfferDir {
    fn drop(&mut self) {
        if !self.finished {
            self.release(tokio::runtime::Handle::try_current().ok());
        }
    }
}

/// Renames `path` to a fresh `<name>.<n>.del` in the same folder; returns the new path.
/// Never follows `path` (a link is renamed itself).
fn entomb(path: &Path) -> io::Result<PathBuf> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    // `<n>` = time in ns, process id and a per-process sequence number: unique in this
    // process by the sequence, across processes by the pid and the time. The retries only
    // guard against a name left by an earlier process.
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TOMB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tomb = parent.join(format!("{name}.{nanos:x}-{pid:x}-{seq:x}{TOMB_SUFFIX}"));
        match fs::symlink_metadata(&tomb) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => continue, // taken (or unreadable): try another name
        }
        fs::rename(path, &tomb)?;
        return Ok(tomb);
    }
    Err(io::Error::other("no free tombstone name"))
}

/// `<32 hex>.<anything>.del`: a tombstone made by `entomb`.
fn is_tombstone(name: &str) -> bool {
    name.len() > OFFER_DIR_LEN + 1 + TOMB_SUFFIX.len()
        && name.is_char_boundary(OFFER_DIR_LEN)
        && is_offer_dir_name(&name[..OFFER_DIR_LEN])
        && name[OFFER_DIR_LEN..].starts_with('.')
        && name.ends_with(TOMB_SUFFIX)
}

/// Creates `path` (`create_new`) with its Mark-of-the-Web, then copies exactly `size` bytes
/// from `bytes` while hashing them.
async fn write_file<R: AsyncRead + Unpin>(
    path: &Path,
    size: u64,
    hash: &[u8; blake3::OUT_LEN],
    bytes: &mut R,
) -> Result<(), FetchFailure> {
    let io = |_| FetchFailure::Io;
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .map_err(io)?;
    // The mark goes on first: the file never exists unmarked. No ADS support
    // (FAT, exFAT) fails the download.
    let mut zone = OsString::from(path.as_os_str());
    zone.push(":Zone.Identifier");
    let mut mark = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&zone)
        .await
        .map_err(io)?;
    mark.write_all(ZONE_IDENTIFIER.as_bytes())
        .await
        .map_err(io)?;
    mark.flush().await.map_err(io)?;
    drop(mark);

    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; usize::try_from(size).unwrap_or(WRITE_BUF).min(WRITE_BUF)];
    let mut remaining = size;
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let n = bytes.read(&mut buf[..want]).await.map_err(io)?;
        if n == 0 {
            return Err(FetchFailure::Corrupt);
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).await.map_err(io)?;
        remaining -= n as u64;
    }
    file.flush().await.map_err(io)?;
    if hasher.finalize().as_bytes() != hash {
        return Err(FetchFailure::Corrupt);
    }
    Ok(())
}

/// The offer folder name: 32 lowercase hex chars.
pub fn offer_dir_name(offer: OfferId) -> String {
    use std::fmt::Write;
    offer
        .0
        .iter()
        .fold(String::with_capacity(OFFER_DIR_LEN), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// A name `offer_dir_name` can produce.
fn is_offer_dir_name(name: &str) -> bool {
    name.len() == OFFER_DIR_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `free` covers `total` plus `DISK_MARGIN`.
fn enough_space(free: u64, total: u64) -> bool {
    total
        .checked_add(DISK_MARGIN)
        .is_some_and(|need| free >= need)
}

/// Free bytes for the caller on the volume of `path` (`GetDiskFreeSpaceExW`).
/// Blocking: see the module doc.
#[cfg(windows)]
pub fn free_space(path: &Path) -> io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // A UNC path needs the trailing backslash; it is harmless otherwise.
    if wide.last() != Some(&u16::from(b'\\')) {
        wide.push(u16::from(b'\\'));
    }
    wide.push(0);
    let mut free = 0u64;
    // SAFETY: `wide` is NUL-terminated and outlives the call; `free` is a valid out pointer.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free), None, None) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
    Ok(free)
}

#[cfg(not(windows))]
pub fn free_space(_path: &Path) -> io::Result<u64> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Removes every offer folder in `root` except `keep`. Entries whose name is not 32 hex
/// chars are left alone. Never follows links (`remove_dir_all`). Returns how many went.
///
/// Nothing is removed unless `root` and its parent are plain directories. An offer folder
/// being filled (a live `OfferDir`) is left alone. Every tombstone (`<hex>.<n>.del`) is
/// removed too, and not counted. Blocking.
pub fn purge_except(root: &Path, keep: Option<OfferId>) -> usize {
    let keep = keep.map(offer_dir_name);
    purge(root, || true, |name, _| keep.as_deref() != Some(name))
}

/// Orders the purges of one receive folder. Whoever places a newer offer (whose
/// folder a purge scheduled earlier must not remove) calls [`PurgeEpoch::advance`]
/// before that offer's download can start; a purge started with an older ticket
/// then removes nothing more. Cheap to clone (one shared counter).
#[derive(Clone, Debug, Default)]
pub struct PurgeEpoch(Arc<AtomicU64>);

impl PurgeEpoch {
    /// Makes every ticket handed out so far stale; returns the new current one.
    pub fn advance(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// The current ticket.
    pub fn current(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Removes every offer folder in `root` except those of `keep` (same rules as
/// [`purge_except`]), on behalf of `ticket`: stops as soon as `epoch` moved past
/// it. The check is made under the `LIVE` lock right before each removal, the lock
/// [`OfferDir::finish`] takes to release a downloaded folder: a newer offer whose
/// download finished (after the `advance` that preceded it) is never removed by a
/// purge scheduled before it (C5). Blocking.
pub fn purge_except_at(root: &Path, keep: &[OfferId], epoch: &PurgeEpoch, ticket: u64) -> usize {
    let keep: Vec<String> = keep.iter().copied().map(offer_dir_name).collect();
    purge(
        root,
        || epoch.current() == ticket,
        |name, _| !keep.iter().any(|k| k == name),
    )
}

/// Removes offer folders created more than `age` before `now`.
///
/// Same rules as [`purge_except`]. A folder whose creation time is unknown or after `now`
/// stays. Blocking.
pub fn purge_older_than(root: &Path, now: SystemTime, age: Duration) -> usize {
    purge(
        root,
        || true,
        |_, meta| {
            meta.created()
                .ok()
                .and_then(|c| now.duration_since(c).ok())
                .is_some_and(|d| d > age)
        },
    )
}

/// Removes the offer entries of `root` for which `doomed(name, metadata)` holds,
/// while `current()` holds (checked under the `LIVE` lock before each removal).
fn purge(
    root: &Path,
    current: impl Fn() -> bool,
    doomed: impl Fn(&str, &Metadata) -> bool,
) -> usize {
    let Ok(vroot) = std::path::absolute(root).and_then(|a| verbatim(&a)) else {
        return 0;
    };
    if plain_root(&vroot, false).is_err() {
        return 0;
    }
    let Ok(list) = fs::read_dir(&vroot) else {
        return 0;
    };
    let mut removed = 0;
    for entry in list.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let path = vroot.join(name);
        if is_tombstone(name) {
            let _ = remove_entry(&path);
            continue;
        }
        if !is_offer_dir_name(name) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !doomed(name, &meta) {
            continue;
        }
        let tomb = {
            let live = live();
            if !current() {
                break; // superseded: a newer offer's folder may be among the rest
            }
            if live.contains(&live_key(&path)) {
                continue;
            }
            match entomb(&path) {
                Ok(t) => t,
                Err(_) => continue,
            }
        };
        removed += 1; // the offer folder is gone; a failed removal leaves a tombstone
        let _ = remove_entry(&tomb);
    }
    removed
}

/// `base` joined with the components of a validated manifest path.
fn join(base: &Path, rel: &[String]) -> PathBuf {
    let mut p = base.to_path_buf();
    p.extend(rel);
    p
}

/// `abs` (absolute) as a `\\?\` path, which Windows takes as it is: no length
/// limit, no trimming of trailing dots or spaces.
#[cfg(windows)]
fn verbatim(abs: &Path) -> io::Result<PathBuf> {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = abs.components().next() else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    let s = abs.as_os_str();
    let mut out = OsString::new();
    match prefix.kind() {
        Prefix::Verbatim(_) | Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(..) => {
            return Ok(abs.to_path_buf())
        }
        Prefix::Disk(_) => {
            out.push(r"\\?\");
            out.push(s);
        }
        Prefix::UNC(..) => {
            let rest = s
                .to_str()
                .and_then(|t| t.strip_prefix(r"\\"))
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            out.push(r"\\?\UNC\");
            out.push(rest);
        }
        Prefix::DeviceNS(_) => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
    }
    Ok(PathBuf::from(out))
}

#[cfg(not(windows))]
fn verbatim(abs: &Path) -> io::Result<PathBuf> {
    Ok(abs.to_path_buf())
}

/// `root` (`recus`) and its parent (`HyphenData`, unless it is the volume root) are
/// directories and not reparse points; nothing above is checked. With `create`, a
/// missing one is made with `create_dir` (parent first) and checked once made; without
/// it, a missing one is an error.
fn plain_root(root: &Path, create: bool) -> io::Result<()> {
    let parent = root.parent().filter(|p| p.parent().is_some());
    for d in parent.into_iter().chain(std::iter::once(root)) {
        let meta = match fs::symlink_metadata(d) {
            Ok(m) => m,
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(d) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
                fs::symlink_metadata(d)?
            }
            Err(e) => return Err(e),
        };
        if !meta.is_dir() || is_reparse(&meta) {
            return Err(io::Error::other("not a plain directory"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Removes `path` without following it: a plain directory with all its content
/// (`remove_dir_all` removes links, never their targets), a link or junction
/// itself, or a file.
fn remove_entry(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !is_reparse(&meta) {
        fs::remove_dir_all(path)
    } else {
        // A directory link or junction goes with `remove_dir`, anything else
        // with `remove_file`.
        fs::remove_file(path).or_else(|_| fs::remove_dir(path))
    }
}

fn remove_quietly(path: &Path) {
    if path.as_os_str().is_empty() {
        return;
    }
    if let Err(e) = remove_entry(path) {
        if e.kind() != io::ErrorKind::NotFound {
            tracing::warn!(kind = ?e.kind(), "could not remove a received offer folder");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::OfferId;
    use crate::transfer::manifest::{EntryKind, FileEntry, FileManifest};
    use crate::transfer::FetchFailure;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    fn file(path: &[&str], data: &[u8]) -> FileEntry {
        FileEntry {
            path: path.iter().map(|s| s.to_string()).collect(),
            kind: EntryKind::File {
                size: data.len() as u64,
                hash: *blake3::hash(data).as_bytes(),
            },
        }
    }

    fn dir(path: &[&str]) -> FileEntry {
        FileEntry {
            path: path.iter().map(|s| s.to_string()).collect(),
            kind: EntryKind::Dir,
        }
    }

    fn sample() -> FileManifest {
        FileManifest::new(vec![
            dir(&["d"]),
            file(&["d", "a"], b"aa"),
            file(&["b"], b"b"),
        ])
        .unwrap()
    }

    const O1: OfferId = OfferId([0x11; 16]);
    const O2: OfferId = OfferId([0xab; 16]);

    /// The drop hands the removal to a blocking task: wait for it.
    async fn wait_gone(path: &Path) -> bool {
        for _ in 0..500 {
            if !path.exists() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[test]
    fn offer_dir_name_is_32_lowercase_hex() {
        let mut id = [0u8; 16];
        id[0] = 0xAB;
        id[15] = 0x01;
        assert_eq!(
            offer_dir_name(OfferId(id)),
            "ab000000000000000000000000000001"
        );
    }

    #[tokio::test]
    async fn files_land_under_the_offer_folder_with_motw() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("recus");
        let mut od = OfferDir::create(&root, O1, &sample()).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let paths = od.finish().unwrap();
        let base = root.join(offer_dir_name(O1));
        assert_eq!(paths, vec![base.join("d"), base.join("b")]);
        assert_eq!(fs::read(base.join("d").join("a")).unwrap(), b"aa");
        assert_eq!(fs::read(base.join("b")).unwrap(), b"b");
        let motw = |p: PathBuf| {
            let mut s = p.into_os_string();
            s.push(":Zone.Identifier");
            fs::read_to_string(s).unwrap()
        };
        assert_eq!(motw(base.join("d").join("a")), ZONE_IDENTIFIER);
        assert_eq!(motw(base.join("b")), ZONE_IDENTIFIER);
        // Finished: the folder stays.
        assert!(base.exists());
    }

    #[tokio::test]
    async fn one_reader_for_all_files_is_never_over_read() {
        let tmp = tempfile::tempdir().unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let mut stream = &b"aabXYZ"[..];
        od.write_next(&mut stream).await.unwrap();
        od.write_next(&mut stream).await.unwrap();
        assert_eq!(stream, b"XYZ");
        // A third file does not exist.
        assert_eq!(od.write_next(&mut stream).await, Err(FetchFailure::Corrupt));
    }

    #[tokio::test]
    async fn wrong_bytes_are_corrupt_and_remove_the_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join(offer_dir_name(O1));

        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        assert_eq!(
            od.write_next(&mut &b"ab"[..]).await,
            Err(FetchFailure::Corrupt)
        );
        // A failed OfferDir refuses to go on.
        assert_eq!(
            od.write_next(&mut &b"b"[..]).await,
            Err(FetchFailure::Corrupt)
        );
        drop(od);
        assert!(wait_gone(&base).await);

        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        assert_eq!(
            od.write_next(&mut &b"a"[..]).await,
            Err(FetchFailure::Corrupt)
        );
        drop(od);
        assert!(wait_gone(&base).await);

        // Not every file written: finish fails, the folder goes.
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        assert_eq!(od.finish(), Err(FetchFailure::Corrupt));
        assert!(wait_gone(&base).await);

        // discard removes it before returning.
        let od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        od.discard().await;
        assert!(!base.exists());
    }

    #[test]
    fn reparse_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        let root = tmp.path().join("recus");
        junction::create(&target, &root).unwrap();
        assert_eq!(
            OfferDir::create(&root, O1, &sample()).err(),
            Some(FetchFailure::Io)
        );
        // A junction as `HyphenData` (the parent of `recus`) is refused too.
        assert_eq!(
            OfferDir::create(&root.join("inner"), O1, &sample()).err(),
            Some(FetchFailure::Io)
        );
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        // The purges do not walk through it either.
        fs::create_dir(target.join(offer_dir_name(O2))).unwrap();
        assert_eq!(purge_except(&root, None), 0);
        assert!(target.join(offer_dir_name(O2)).exists());
    }

    #[tokio::test]
    async fn a_junction_above_hyphen_is_fine() {
        // A junctioned profile: <link> -> <real>, root = <link>\HyphenData\recus.
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("profile");
        junction::create(&real, &link).unwrap();
        let root = link.join("HyphenData").join(RECEIVED_DIR);
        let mut od = OfferDir::create(&root, O1, &sample()).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let paths = od.finish().unwrap();
        assert_eq!(paths[1], root.join(offer_dir_name(O1)).join("b"));
        let landed = real
            .join("HyphenData")
            .join(RECEIVED_DIR)
            .join(offer_dir_name(O1))
            .join("b");
        assert_eq!(fs::read(landed).unwrap(), b"b");
        assert_eq!(purge_except(&root, None), 1);
    }

    #[test]
    fn not_enough_space_is_no_space() {
        assert!(enough_space(DISK_MARGIN + 10, 10));
        assert!(!enough_space(DISK_MARGIN + 9, 10));
        assert!(!enough_space(u64::MAX, u64::MAX));
        let tmp = tempfile::tempdir().unwrap();
        assert!(free_space(tmp.path()).unwrap() > 0);
        let v = verbatim(&std::path::absolute(tmp.path()).unwrap()).unwrap();
        assert!(v.to_str().unwrap().starts_with(r"\\?\"));
        assert!(free_space(&v).unwrap() > 0);
    }

    #[tokio::test]
    async fn a_failed_download_never_removes_the_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join(offer_dir_name(O1));
        for _ in 0..20 {
            let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
            od.write_next(&mut &b"aa"[..]).await.unwrap();
            assert!(od.write_next(&mut &b"x"[..]).await.is_err());
            drop(od); // removal handed to the blocking pool
            let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
            od.write_next(&mut &b"aa"[..]).await.unwrap();
            od.write_next(&mut &b"b"[..]).await.unwrap();
            od.finish().unwrap();
            // Let every background removal run, then check the retry is whole.
            let tombs_gone = async {
                for _ in 0..500 {
                    let n = fs::read_dir(tmp.path()).unwrap().count();
                    if n == 1 {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                false
            };
            assert!(tombs_gone.await);
            assert_eq!(fs::read(base.join("d").join("a")).unwrap(), b"aa");
            assert_eq!(fs::read(base.join("b")).unwrap(), b"b");
        }
    }

    #[tokio::test]
    async fn a_live_offer_folder_is_not_taken_over() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join(offer_dir_name(O1));
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        assert_eq!(
            OfferDir::create(tmp.path(), O1, &sample()).err(),
            Some(FetchFailure::Io)
        );
        // Nor purged while it is filled.
        assert_eq!(purge_except(tmp.path(), None), 0);
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        assert!(base.join("d").join("a").exists());
        od.discard().await;
        assert!(!base.exists());
        // Released: the offer can be created again.
        let od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        od.discard().await;
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn a_folder_that_cannot_be_renamed_is_removed_in_place_then_released() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join(offer_dir_name(O1));
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        // An open handle inside makes the rename of the folder fail.
        let held = fs::File::open(base.join("d").join("a")).unwrap();
        assert!(fs::rename(&base, tmp.path().join("probe")).is_err());
        drop(od); // in-place removal on the blocking pool, still registered
        drop(held);
        // Unregistered once that removal is over: the offer can be created again.
        let mut again = None;
        for _ in 0..500 {
            if let Ok(od) = OfferDir::create(tmp.path(), O1, &sample()) {
                again = Some(od);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut od = again.expect("the offer stays registered");
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        od.finish().unwrap();
        assert_eq!(fs::read(base.join("b")).unwrap(), b"b");
    }

    #[test]
    fn leftover_folder_of_the_same_offer_is_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join(offer_dir_name(O1));
        fs::create_dir_all(base.join("d")).unwrap();
        fs::write(base.join("junk"), b"x").unwrap();
        let od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        assert!(!base.join("junk").exists());
        assert!(base.join("d").is_dir());
        drop(od);
        assert!(!base.exists()); // no runtime: removed at once
    }

    #[test]
    fn short_name_alias_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        // Is 8.3 name creation on for this volume?
        let probe = tmp.path().join("longname-folder");
        fs::create_dir(&probe).unwrap();
        let aliased = tmp.path().join("LONGNA~1").exists();
        fs::remove_dir(&probe).unwrap();
        if !aliased {
            eprintln!("8.3 names are off on this volume: alias case not exercised");
        }
        let m = FileManifest::new(vec![dir(&["longname-folder"]), dir(&["LONGNA~1"])]).unwrap();
        let got = OfferDir::create(tmp.path(), O1, &m);
        if aliased {
            assert_eq!(got.err(), Some(FetchFailure::Io));
            assert!(!tmp.path().join(offer_dir_name(O1)).exists());
        } else {
            assert!(got.is_ok());
        }
    }

    #[tokio::test]
    async fn long_paths_work() {
        let tmp = tempfile::tempdir().unwrap();
        // Root itself long (a long profile name), and a 160-unit relative path.
        let root = tmp.path().join("r".repeat(120)).join("s".repeat(60));
        let a = "a".repeat(79);
        let b = "b".repeat(80);
        let m = FileManifest::new(vec![dir(&[&a]), file(&[&a, &b], b"xyz")]).unwrap();
        let mut od = OfferDir::create(&root, O1, &m).unwrap();
        od.write_next(&mut &b"xyz"[..]).await.unwrap();
        let paths = od.finish().unwrap();
        assert_eq!(paths, vec![root.join(offer_dir_name(O1)).join(&a)]);
    }

    /// C5: offer A schedules a purge keeping A; before it runs, B replaces A, is
    /// downloaded and published. A's purge, run last, must leave B's folder.
    #[tokio::test]
    async fn a_stale_purge_never_removes_a_newer_offer() {
        let tmp = tempfile::tempdir().unwrap();
        let epoch = PurgeEpoch::default();
        let ticket_a = epoch.advance(); // A placed: its purge is scheduled
        epoch.advance(); // B placed, before A's purge ran
        let mut od = OfferDir::create(tmp.path(), O2, &sample()).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let published = od.finish().unwrap();
        // A's purge finally runs.
        assert_eq!(purge_except_at(tmp.path(), &[O1], &epoch, ticket_a), 0);
        assert!(
            published.iter().all(|p| p.exists()),
            "B's files were removed"
        );
        // A purge with the current ticket still works.
        assert_eq!(purge_except_at(tmp.path(), &[], &epoch, epoch.current()), 1);
        assert!(!tmp.path().join(offer_dir_name(O2)).exists());
    }

    /// Every folder of `keep` stays (the current offer and the drained ones whose
    /// pastes are still answered), the others go.
    #[test]
    fn a_purge_keeps_every_listed_offer() {
        let tmp = tempfile::tempdir().unwrap();
        let o3 = OfferId([0x33; 16]);
        for o in [O1, O2, o3] {
            fs::create_dir(tmp.path().join(offer_dir_name(o))).unwrap();
        }
        let epoch = PurgeEpoch::default();
        assert_eq!(
            purge_except_at(tmp.path(), &[O1, o3], &epoch, epoch.current()),
            1
        );
        assert!(tmp.path().join(offer_dir_name(O1)).exists());
        assert!(!tmp.path().join(offer_dir_name(O2)).exists());
        assert!(tmp.path().join(offer_dir_name(o3)).exists());
    }

    #[test]
    fn purge_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(offer_dir_name(O1)).join("sub")).unwrap();
        fs::create_dir(root.join(offer_dir_name(O2))).unwrap();
        fs::create_dir(root.join("keep-me")).unwrap();
        fs::write(root.join("x"), b"x").unwrap();
        // Leftover tombstones go too (uncounted); look-alikes stay.
        let tomb = format!("{}.7{TOMB_SUFFIX}", offer_dir_name(O2));
        fs::create_dir_all(root.join(&tomb).join("sub")).unwrap();
        let tomb_file = format!("{}.8{TOMB_SUFFIX}", offer_dir_name(O2));
        fs::write(root.join(&tomb_file), b"t").unwrap();
        assert!(is_tombstone(&tomb) && !is_tombstone("keep-me.del"));
        assert!(!is_tombstone(&format!("{}x1.del", offer_dir_name(O2))));

        assert_eq!(purge_except(root, Some(O1)), 1);
        let mut left: Vec<String> = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut want = vec![offer_dir_name(O1), "keep-me".into(), "x".into()];
        want.sort();
        assert_eq!(left, want);

        let now = SystemTime::now();
        assert_eq!(purge_older_than(root, now, PURGE_AGE), 0);
        assert!(root.join(offer_dir_name(O1)).exists());
        assert_eq!(
            purge_older_than(root, now + Duration::from_secs(25 * 3600), PURGE_AGE),
            1
        );
        assert!(!root.join(offer_dir_name(O1)).exists());
        assert!(root.join("keep-me").exists() && root.join("x").exists());
        // A missing root is nothing to purge.
        assert_eq!(purge_except(&root.join("none"), None), 0);
    }
}
