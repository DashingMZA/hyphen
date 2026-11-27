//! Source side of a file transfer: walks and hashes what the user copied,
//! never following a link or junction, and checks before serving that a file
//! has not changed since the copy.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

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

/// Source file captured at copy time, aligned with `manifest.files()`.
#[derive(Clone, PartialEq)]
pub struct SourceFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified: SystemTime,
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
/// are walked depth-first, entries sorted by name; the walk stops with
/// `TooLarge` as soon as a cap is passed, before any hashing. Empty folders,
/// hidden and system files are kept, as Explorer copies them.
pub fn scan(paths: &[PathBuf]) -> Result<LocalFiles, FilesRefusal> {
    let mut walk = Walk::default();
    let mut top_names = HashSet::with_capacity(paths.len());
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(FilesRefusal::Unsupported)?
            .to_owned();
        if !top_names.insert(name.to_uppercase()) {
            return Err(FilesRefusal::Unsupported);
        }
        let meta = fs::symlink_metadata(path).map_err(|_| FilesRefusal::Unsupported)?;
        walk.visit(path.clone(), &meta, &[], 0, name)?;
    }

    let mut buf = vec![0u8; HASH_BUF];
    let mut sources = Vec::with_capacity(walk.files.len());
    let mut hashes = Vec::with_capacity(walk.files.len());
    for (path, size) in walk.files {
        let (hash, modified) = hash_file(&path, size, &mut buf)?;
        hashes.push(hash);
        sources.push(SourceFile {
            path,
            size,
            modified,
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

/// Opens a source file for serving; `None` if its size or modification time changed.
///
/// The path is opened without following a link (`FILE_FLAG_OPEN_REPARSE_POINT`)
/// and a reparse point, a non-file or a cloud-only file is `None`; size and
/// time come from the opened handle. Serve at most `src.size` bytes from it.
pub fn open_unchanged(src: &SourceFile) -> io::Result<Option<File>> {
    let Some((file, meta)) = open_plain(&src.path)? else {
        return Ok(None);
    };
    if meta.len() != src.size || meta.modified()? != src.modified {
        return Ok(None);
    }
    Ok(Some(file))
}

/// `open_unchanged` for every file, without keeping them open (pre-check before streaming).
pub fn all_unchanged(files: &LocalFiles) -> bool {
    files
        .sources
        .iter()
        .all(|s| matches!(open_unchanged(s), Ok(Some(_))))
}

/// Entries in manifest order (`Some(i)`: file `i` of `files`) and the files
/// with the size the walk saw.
#[derive(Default)]
struct Walk {
    entries: Vec<(Vec<String>, Option<usize>)>,
    files: Vec<(PathBuf, u64)>,
    total: u64,
}

impl Walk {
    /// Adds `abs` (named `name`, below `parent` whose joined length is
    /// `parent_units`) and, for a folder, everything below it.
    fn visit(
        &mut self,
        abs: PathBuf,
        meta: &Metadata,
        parent: &[String],
        parent_units: usize,
        name: String,
    ) -> Result<(), FilesRefusal> {
        let ft = meta.file_type();
        // Rust reports symbolic links and junctions both as `is_symlink`.
        if ft.is_symlink() || !name_allowed(&name) {
            return Err(FilesRefusal::Unsupported);
        }
        let units = if parent.is_empty() {
            name.encode_utf16().count()
        } else {
            parent_units + 1 + name.encode_utf16().count()
        };
        if parent.len() + 1 > MAX_DEPTH || units > MAX_REL_PATH_UNITS {
            return Err(FilesRefusal::Unsupported);
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(FilesRefusal::TooLarge);
        }
        let mut path = Vec::with_capacity(parent.len() + 1);
        path.extend_from_slice(parent);
        path.push(name);

        if ft.is_dir() {
            self.entries.push((path.clone(), None));
            let mut children = Vec::new();
            for e in fs::read_dir(&abs).map_err(|_| FilesRefusal::Unsupported)? {
                let e = e.map_err(|_| FilesRefusal::Unsupported)?;
                // Bound the memory of a huge folder before sorting it.
                if self.entries.len() + children.len() >= MAX_ENTRIES {
                    return Err(FilesRefusal::TooLarge);
                }
                let child_name = e
                    .file_name()
                    .into_string()
                    .map_err(|_| FilesRefusal::Unsupported)?;
                // On Windows this comes from the directory listing: no link is followed.
                let child_meta = e.metadata().map_err(|_| FilesRefusal::Unsupported)?;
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
                return Err(FilesRefusal::Unsupported);
            }
            let size = meta.len();
            self.total = self
                .total
                .checked_add(size)
                .filter(|&t| t <= MAX_TRANSFER_BYTES)
                .ok_or(FilesRefusal::TooLarge)?;
            self.entries.push((path, Some(self.files.len())));
            self.files.push((abs, size));
            Ok(())
        } else {
            Err(FilesRefusal::Unsupported)
        }
    }
}

/// Hashes the file the walk saw with `size` bytes; returns its hash and
/// modification time. Any difference, before or during the read, is `Unsupported`.
fn hash_file(
    path: &Path,
    size: u64,
    buf: &mut [u8],
) -> Result<([u8; blake3::OUT_LEN], SystemTime), FilesRefusal> {
    let unsupported = |_| FilesRefusal::Unsupported;
    let (file, meta) = open_plain(path)
        .map_err(unsupported)?
        .ok_or(FilesRefusal::Unsupported)?;
    let modified = meta.modified().map_err(unsupported)?;
    if meta.len() != size {
        return Err(FilesRefusal::Unsupported);
    }
    let mut hasher = blake3::Hasher::new();
    // One byte more than expected is enough to see that the file grew.
    let mut reader = (&file).take(size.saturating_add(1));
    let mut count = 0u64;
    loop {
        let n = match reader.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(FilesRefusal::Unsupported),
        };
        hasher.update(&buf[..n]);
        count += n as u64;
    }
    let after = file.metadata().map_err(unsupported)?;
    if count != size || after.len() != size || after.modified().map_err(unsupported)? != modified {
        return Err(FilesRefusal::Unsupported);
    }
    Ok((*hasher.finalize().as_bytes(), modified))
}

/// Opens `path` for reading without following a link. `None` when the opened
/// object is a reparse point (link, junction or other), not a file, or a
/// file whose data is not on the disk.
fn open_plain(path: &Path) -> io::Result<Option<(File, Metadata)>> {
    let file = open_no_follow(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || is_reparse_point(&meta) || not_on_disk(&meta) {
        return Ok(None);
    }
    Ok(Some((file, meta)))
}

#[cfg(windows)]
mod attrs {
    // Values from WinNT.h / WinBase.h.
    pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    /// Needed to open a directory (a junction put in place of the file) so
    /// that it can be inspected and refused rather than fail the open.
    pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(attrs::FILE_FLAG_OPEN_REPARSE_POINT | attrs::FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(not(windows))]
fn open_no_follow(path: &Path) -> io::Result<File> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(io::Error::other("link"));
    }
    File::open(path)
}

#[cfg(windows)]
fn is_reparse_point(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & attrs::FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Cloud-only or offline: reading it would download it first (F12).
#[cfg(windows)]
fn not_on_disk(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes()
        & (attrs::FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | attrs::FILE_ATTRIBUTE_OFFLINE)
        != 0
}

#[cfg(not(windows))]
fn not_on_disk(_meta: &Metadata) -> bool {
    false
}

#[cfg(all(test, windows))]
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
        let st = std::process::Command::new("attrib")
            .arg("+O")
            .arg(&f)
            .status()
            .unwrap();
        assert!(st.success());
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
    fn debug_prints_no_path() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, scanned) = one_file(tmp.path(), b"abc");
        let dbg = format!("{scanned:?} {:?}", scanned.sources[0]);
        let tmp_name = tmp.path().file_name().unwrap().to_str().unwrap();
        assert!(!dbg.contains(tmp_name), "{dbg}");
        assert!(!dbg.contains("f.txt"), "{dbg}");
        assert!(dbg.contains('3'), "{dbg}");
    }
}
