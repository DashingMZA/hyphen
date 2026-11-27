//! Receive side of a file transfer: every write stays inside
//! `<root>\<offer hex>` (`root` is `%LOCALAPPDATA%\ShareMyGlue\recus` in the
//! node), every received file is marked as coming from the Internet zone
//! (Mark-of-the-Web), and old offer folders are purged.
//!
//! Confinement: the names come from a validated [`FileManifest`]; `root` and
//! each of its parents must be plain directories (no link, junction or mount
//! point); every folder below the offer folder is made with `create_dir` and
//! every file with `create_new`, so a name that resolves to something already
//! there (a case or 8.3 short-name alias) fails the whole download, which then
//! removes the offer folder. All paths written are `\\?\` absolute paths, so a
//! long profile path plus a `MAX_REL_PATH_UNITS` relative path is fine.
//!
//! Blocking: [`OfferDir::create`], [`OfferDir::finish`], [`free_space`],
//! [`purge_except`] and [`purge_older_than`] do blocking file-system work
//! (up to `MAX_ENTRIES` `create_dir`, or a `remove_dir_all`): from async code,
//! call them inside `tokio::task::spawn_blocking`. [`OfferDir::write_next`]
//! goes through `tokio::fs`. Dropping an unfinished `OfferDir` hands the
//! removal of its folder to `spawn_blocking` when a Tokio runtime is current
//! (it runs in the background), else removes it at once; use
//! [`OfferDir::discard`] to wait for the removal.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::manifest::{EntryKind, FileManifest};
use super::FetchFailure;
use crate::clipboard::OfferId;

/// Name of the receive folder under `%LOCALAPPDATA%\ShareMyGlue`.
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

/// `<root>\<offer hex>` being filled. Dropping it without `finish` removes the folder.
pub struct OfferDir {
    /// `\\?\` path of the offer folder, used for every write.
    dir: PathBuf,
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
    /// Every parent of `root` must also be a plain directory. Any failure (`Io`) after the
    /// offer folder is made removes it before returning. Blocking: see the module doc.
    pub fn create(
        root: &Path,
        offer: OfferId,
        manifest: &FileManifest,
    ) -> Result<OfferDir, FetchFailure> {
        let shown_root = std::path::absolute(root).map_err(|_| FetchFailure::Io)?;
        let vroot = verbatim(&shown_root).map_err(|_| FetchFailure::Io)?;
        plain_dir_chain(&vroot, true).map_err(|_| FetchFailure::Io)?;
        let free = free_space(&vroot).map_err(|_| FetchFailure::Io)?;
        if !enough_space(free, manifest.total_bytes()) {
            return Err(FetchFailure::NoSpace);
        }
        let name = offer_dir_name(offer);
        let dir = vroot.join(&name);
        match fs::symlink_metadata(&dir) {
            Ok(_) => remove_entry(&dir).map_err(|_| FetchFailure::Io)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(FetchFailure::Io),
        }
        fs::create_dir(&dir).map_err(|_| FetchFailure::Io)?;
        let made = (|| {
            let meta = fs::symlink_metadata(&dir)?;
            if !meta.is_dir() || is_reparse(&meta) {
                return Err(io::Error::other("offer folder is not a plain directory"));
            }
            for e in manifest.entries() {
                if e.kind == EntryKind::Dir {
                    fs::create_dir(join(&dir, &e.path))?;
                }
            }
            Ok(())
        })();
        if made.is_err() {
            let _ = remove_entry(&dir);
            return Err(FetchFailure::Io);
        }
        Ok(OfferDir {
            dir,
            shown: shown_root.join(name),
            manifest: manifest.clone(),
            next: 0,
            failed: false,
            finished: false,
        })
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
        Ok(paths)
    }

    /// Removes the folder of an unfinished `OfferDir` and waits until it is gone.
    pub async fn discard(mut self) {
        self.finished = true; // the drop has nothing left to do
        let dir = std::mem::take(&mut self.dir);
        let _ = tokio::task::spawn_blocking(move || remove_quietly(&dir)).await;
    }
}

impl Drop for OfferDir {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let dir = std::mem::take(&mut self.dir);
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => drop(rt.spawn_blocking(move || remove_quietly(&dir))),
            Err(_) => remove_quietly(&dir),
        }
    }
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
/// Nothing is removed unless `root` and its parents are plain directories. Blocking.
pub fn purge_except(root: &Path, keep: Option<OfferId>) -> usize {
    let keep = keep.map(offer_dir_name);
    purge(root, |name, _| keep.as_deref() != Some(name))
}

/// Removes offer folders created more than `age` before `now`.
///
/// Same rules as [`purge_except`]. A folder whose creation time is unknown or after `now`
/// stays. Blocking.
pub fn purge_older_than(root: &Path, now: SystemTime, age: Duration) -> usize {
    purge(root, |_, meta| {
        meta.created()
            .ok()
            .and_then(|c| now.duration_since(c).ok())
            .is_some_and(|d| d > age)
    })
}

/// Removes the offer entries of `root` for which `doomed(name, metadata)` holds.
fn purge(root: &Path, doomed: impl Fn(&str, &Metadata) -> bool) -> usize {
    let Ok(vroot) = std::path::absolute(root).and_then(|a| verbatim(&a)) else {
        return 0;
    };
    if plain_dir_chain(&vroot, false).is_err() {
        return 0;
    }
    let Ok(list) = fs::read_dir(&vroot) else {
        return 0;
    };
    let mut removed = 0;
    for entry in list.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|n| is_offer_dir_name(n)) else {
            continue;
        };
        let path = vroot.join(name);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if doomed(name, &meta) && remove_entry(&path).is_ok() {
            removed += 1;
        }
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

/// Each of `dir` and its parents (but the volume root) is a directory and not a
/// reparse point. With `create`, missing ones are made with `create_dir`, top down,
/// and checked once made; without it, a missing one is an error.
fn plain_dir_chain(dir: &Path, create: bool) -> io::Result<()> {
    let mut chain: Vec<&Path> = dir.ancestors().filter(|a| a.parent().is_some()).collect();
    chain.reverse();
    for d in chain {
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

    fn make_junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn reparse_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        let root = tmp.path().join("recus");
        make_junction(&root, &target);
        assert_eq!(
            OfferDir::create(&root, O1, &sample()).err(),
            Some(FetchFailure::Io)
        );
        // A junction among the parents is refused too.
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

    #[test]
    fn not_enough_space_is_no_space() {
        assert!(enough_space(DISK_MARGIN + 10, 10));
        assert!(!enough_space(DISK_MARGIN + 9, 10));
        assert!(!enough_space(u64::MAX, u64::MAX));
        let tmp = tempfile::tempdir().unwrap();
        assert!(free_space(tmp.path()).unwrap() > 0);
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

    #[test]
    fn purge_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(offer_dir_name(O1)).join("sub")).unwrap();
        fs::create_dir(root.join(offer_dir_name(O2))).unwrap();
        fs::create_dir(root.join("keep-me")).unwrap();
        fs::write(root.join("x"), b"x").unwrap();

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
