//! Protected on-disk storage helpers: DPAPI protector, atomic writes, quarantine.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// Protects secrets before they are written to disk, and recovers them on load.
pub trait Protector: Send + Sync {
    fn protect(&self, plain: &[u8]) -> io::Result<Vec<u8>>;
    fn unprotect(&self, blob: &[u8]) -> io::Result<Vec<u8>>;
}

/// Windows DPAPI (current-user scope): only this Windows account can decrypt.
#[cfg(windows)]
pub struct DpapiProtector;

#[cfg(windows)]
impl DpapiProtector {
    /// Copies the output blob into a `Vec`, optionally wipes it, and frees the system buffer.
    ///
    /// # Safety
    /// `blob` must have been filled in by a successful DPAPI call.
    unsafe fn take_blob(
        blob: windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
        wipe: bool,
    ) -> io::Result<Vec<u8>> {
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        if blob.pbData.is_null() {
            // `from_raw_parts` on a null pointer is undefined even for length 0.
            return if blob.cbData == 0 {
                Ok(Vec::new())
            } else {
                Err(io::Error::other("DPAPI returned a null buffer"))
            };
        }
        let slice = std::slice::from_raw_parts_mut(blob.pbData, blob.cbData as usize);
        let out = slice.to_vec();
        if wipe {
            zeroize::Zeroize::zeroize(slice);
        }
        LocalFree(Some(HLOCAL(blob.pbData.cast())));
        Ok(out)
    }
}

#[cfg(windows)]
impl Protector for DpapiProtector {
    fn protect(&self, plain: &[u8]) -> io::Result<Vec<u8>> {
        use windows::core::PCWSTR;
        use windows::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };
        let len = u32::try_from(plain.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "data too large"))?;
        let input = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: plain.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: `input` points to `plain` for the duration of the call (DPAPI only
        // reads it); `output` is a valid out-parameter, freed in `take_blob`.
        unsafe {
            CryptProtectData(
                &input,
                PCWSTR::null(),
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
            .map_err(io::Error::other)?;
            Self::take_blob(output, false)
        }
    }

    fn unprotect(&self, blob: &[u8]) -> io::Result<Vec<u8>> {
        use windows::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };
        let len = u32::try_from(blob.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "data too large"))?;
        let input = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: blob.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as in `protect`; the decrypted output buffer is wiped before being freed.
        unsafe {
            CryptUnprotectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
            .map_err(io::Error::other)?;
            Self::take_blob(output, true)
        }
    }
}

/// Identity protector for tests: no protection at all. Never use in production.
#[cfg(any(test, feature = "test-util"))]
pub struct PlainProtector;

#[cfg(any(test, feature = "test-util"))]
impl Protector for PlainProtector {
    fn protect(&self, plain: &[u8]) -> io::Result<Vec<u8>> {
        Ok(plain.to_vec())
    }
    fn unprotect(&self, blob: &[u8]) -> io::Result<Vec<u8>> {
        Ok(blob.to_vec())
    }
}

/// `%LOCALAPPDATA%\HyphenData`. Does not create the directory.
///
/// Fails (`NotFound`) if `LOCALAPPDATA` is not set or empty (not expected on
/// Windows 11): there is no silent fallback to the current directory.
pub fn default_data_dir() -> io::Result<PathBuf> {
    data_dir_from(std::env::var_os("LOCALAPPDATA"))
}

fn data_dir_from(local_app_data: Option<OsString>) -> io::Result<PathBuf> {
    local_app_data
        .filter(|v| !v.is_empty())
        .map(|base| PathBuf::from(base).join("HyphenData"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the LOCALAPPDATA environment variable is missing: give the data folder with \
                 --data-dir",
            )
        })
}

/// Makes every temporary file name of this process unique.
static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Attempts of the rename in [`write_atomic`] while another handle blocks it.
const RENAME_ATTEMPTS: u32 = 5;
/// Pause between two of those attempts.
const RENAME_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// Writes `bytes` to a temporary file next to `path`, flushes it to disk, renames
/// it over `path` in one step and flushes the renamed file again. After a crash
/// `path` is expected to hold the old or the new content, complete (power cuts are
/// not tested); that the last save itself survives a crash relies on the flush
/// after the rename. Creates the parent directory if needed.
///
/// A reader never gets partial content, but this is not atomic for a concurrent
/// open: under heavy load, Windows can make one fail with "not found" or "access
/// denied" for a short while during a successful replace. Hyphen does not read a
/// file it may be saving: while a node runs, saves and the `config.toml` reload
/// are on its central task, and the other reads happen when no node runs.
///
/// Two kinds of failure: before the rename, `path` keeps the old content (no
/// temporary file is left); after it (the final flush failed), `path` already
/// holds the new content but whether it survives a crash is unknown: the error
/// then carries [`DurabilityUnknown`] ([`replaced_unflushed`] tells), and a caller
/// must not report that nothing changed.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_with(path, bytes, |_| std::thread::sleep(RENAME_RETRY_DELAY))
}

/// The error of a [`write_atomic`] that failed after the file was replaced: its
/// flush failed, so the new content is in place but may not survive a crash (the
/// old content may come back). Carried inside the `io::Error`, with the flush's
/// error kind.
#[derive(Debug)]
pub struct DurabilityUnknown(io::Error);

impl std::fmt::Display for DurabilityUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "file replaced, but its flush failed: {}", self.0)
    }
}

impl std::error::Error for DurabilityUnknown {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// `e` comes from a [`write_atomic`] that failed after replacing the file (see
/// [`DurabilityUnknown`]): the new content may be what a restart reads.
pub fn replaced_unflushed(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(|inner| inner.is::<DurabilityUnknown>())
}

#[cfg(any(test, feature = "test-util"))]
thread_local! {
    /// Test hook ([`with_failed_flush`]): the flush after the rename fails.
    static FAIL_FLUSH_AFTER_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test hook: runs `f` with every [`write_atomic`] on this thread failing its
/// flush after the rename (the file is replaced, the error is
/// [`DurabilityUnknown`]).
#[cfg(any(test, feature = "test-util"))]
pub fn with_failed_flush<T>(f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FAIL_FLUSH_AFTER_RENAME.with(|c| c.set(false));
        }
    }
    FAIL_FLUSH_AFTER_RENAME.with(|c| c.set(true));
    let _reset = Reset;
    f()
}

/// The flush after the rename (or the test hook's failure in its place).
fn flush_replaced(f: &std::fs::File) -> io::Result<()> {
    #[cfg(any(test, feature = "test-util"))]
    if FAIL_FLUSH_AFTER_RENAME.with(std::cell::Cell::get) {
        return Err(io::Error::other("test hook: flush after rename failed"));
    }
    f.sync_all()
}

/// The rename failed because another handle on `path` (or the temp file) does not
/// share delete access: worth a short retry.
fn blocked_by_another_handle(e: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    cfg!(windows)
        && matches!(
            e.raw_os_error(),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
        )
}

/// [`write_atomic`], calling `before_retry(attempt)` before each new rename
/// attempt (tests replace the pause).
fn write_atomic_with(
    path: &Path,
    bytes: &[u8],
    mut before_retry: impl FnMut(u32),
) -> io::Result<()> {
    use std::io::Write;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;
    let mut tmp_name = OsString::from(".");
    tmp_name.push(
        path.file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?,
    );
    let n = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    tmp_name.push(format!(".{}.{n}.tmp", std::process::id()));
    let tmp = parent.join(tmp_name);
    let result = (|| {
        // `create_new`: never truncate a file another writer is still using.
        let mut f = std::fs::File::create_new(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        // One rename over the existing file, never "delete, then rename" (a crash
        // in between would leave no file). On Windows `std::fs::rename` calls
        // `MoveFileExW(REPLACE_EXISTING)` (not write-through) and, only when that
        // fails with ERROR_ACCESS_DENIED (the old file is open, even shared for
        // delete), retries with `SetFileInformationByHandle(FileRenameInfoEx)` and
        // POSIX semantics, which replaces a file that other handles still read.
        // Both fail while a handle without delete sharing is open on either file:
        // then a few short retries. The temp file stays open (it is shared for
        // delete) across the rename.
        let mut attempt = 1;
        loop {
            match std::fs::rename(&tmp, path) {
                Ok(()) => break,
                Err(e) if attempt < RENAME_ATTEMPTS && blocked_by_another_handle(&e) => {
                    before_retry(attempt);
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
        // Neither rename is write-through: flushing the renamed file commits its
        // metadata (the new name included) before returning. From here on `path`
        // holds the new content: a failure is not "nothing changed".
        flush_replaced(&f).map_err(|e| io::Error::new(e.kind(), DurabilityUnknown(e)))
    })();
    if let Err(e) = &result {
        tracing::warn!(
            kind = ?e.kind(),
            replaced = replaced_unflushed(e),
            "atomic write failed"
        );
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(kind = ?e.kind(), "cannot remove temporary file"),
        }
    }
    result
}

/// Renames `path` to `<name>.corrupt-<unix ms>` (with a `-<n>` suffix if that name
/// is taken). Never overwrites an earlier quarantined file.
pub fn quarantine(path: &Path) -> io::Result<PathBuf> {
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    quarantine_at(path, unix_ms)
}

/// [`quarantine`] with the time of the name given.
fn quarantine_at(path: &Path, unix_ms: u128) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_os_string();
    for n in 0u32.. {
        let mut candidate = name.clone();
        candidate.push(format!(".corrupt-{unix_ms}"));
        if n > 0 {
            candidate.push(format!("-{n}"));
        }
        let target = path.with_file_name(candidate);
        // A rename that never replaces: a name taken (even by a dangling link, or
        // by a file created since any check) is skipped, never overwritten.
        match rename_without_replace(path, &target) {
            Ok(()) => return Ok(target),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!("u32 range of quarantine names exhausted")
}

/// Renames `from` to `to`, failing with `AlreadyExists` if `to` exists.
#[cfg(windows)]
pub(crate) fn rename_without_replace(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVE_FILE_FLAGS};
    let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(Some(0)).collect() };
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both arguments are NUL-terminated UTF-16 strings that outlive the
    // call. Without MOVEFILE_REPLACE_EXISTING an existing target is never replaced.
    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVE_FILE_FLAGS(0),
        )
    }
    .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

/// Renames `from` to `to`, failing with `AlreadyExists` if `to` exists (not
/// atomic against a concurrent creator outside Windows).
#[cfg(not(windows))]
pub(crate) fn rename_without_replace(from: &Path, to: &Path) -> io::Result<()> {
    if to.symlink_metadata().is_ok() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    std::fs::rename(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip() {
        let blob = DpapiProtector.protect(b"seed").unwrap();
        assert_ne!(blob, b"seed");
        assert_eq!(DpapiProtector.unprotect(&blob).unwrap(), b"seed");
    }

    #[test]
    fn write_atomic_creates_and_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub").join("f.bin");
        write_atomic(&p, b"one").unwrap();
        write_atomic(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);
    }

    /// C4: a failure before the rename keeps the old file and is not marked; a
    /// failed flush after it leaves the new content in place and is marked.
    #[test]
    fn a_failed_flush_after_the_rename_is_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("group.pb");
        write_atomic(&p, b"old").unwrap();
        let e = with_failed_flush(|| write_atomic(&p, b"new")).unwrap_err();
        assert!(replaced_unflushed(&e), "{e}");
        assert_eq!(std::fs::read(&p).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        // The hook is over: saves succeed again.
        write_atomic(&p, b"newer").unwrap();
        // Before the rename (no file name): not marked.
        let e = write_atomic(Path::new(""), b"x").unwrap_err();
        assert!(!replaced_unflushed(&e));
        assert!(!replaced_unflushed(&io::Error::other("other")));
    }

    #[test]
    fn quarantine_names_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.key");
        let mut seen = Vec::new();
        for i in 0..3u8 {
            std::fs::write(&p, [i]).unwrap();
            let q = quarantine(&p).unwrap();
            assert!(!p.exists());
            let name = q.file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.starts_with("a.key.corrupt-"), "{name}");
            assert!(!seen.contains(&q), "{name} reused");
            seen.push(q);
        }
        // Nothing was overwritten: every quarantined copy keeps its own content.
        for (i, q) in seen.iter().enumerate() {
            assert_eq!(std::fs::read(q).unwrap(), [i as u8]);
        }
    }

    #[test]
    fn default_data_dir_ends_with_app_name() {
        assert!(default_data_dir().unwrap().ends_with("HyphenData"));
    }

    #[test]
    fn missing_local_app_data_is_an_error_not_cwd() {
        assert_eq!(
            data_dir_from(None).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(data_dir_from(Some(OsString::new())).is_err());
        assert_eq!(
            data_dir_from(Some(OsString::from(r"C:\x"))).unwrap(),
            PathBuf::from(r"C:\x\HyphenData")
        );
    }

    /// A concurrent reader never gets partial content, and after every save,
    /// successful or not, the file is there, whole. An open made during a replace
    /// may fail for a short while (see [`write_atomic`]): that must not last.
    #[test]
    fn a_reader_never_sees_a_partial_file_and_every_save_leaves_a_whole_one() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        // Far longer than a replace takes, even on a loaded machine.
        const LONGEST_GAP: Duration = Duration::from_secs(10);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("group.pb");
        let (a, b) = (vec![0xAA; 64 * 1024], vec![0xBB; 96 * 1024]);
        write_atomic(&p, &a).unwrap();
        let done = AtomicBool::new(false);
        let (saved, failed, reads) = std::thread::scope(|s| {
            let reader = s.spawn(|| {
                let mut reads = 0u32;
                let mut unreadable_since = None;
                while !done.load(Ordering::Relaxed) {
                    match std::fs::read(&p) {
                        Ok(bytes) => {
                            assert!(bytes == a || bytes == b, "partial file read");
                            unreadable_since = None;
                            reads += 1;
                        }
                        Err(e) => {
                            assert!(
                                matches!(
                                    e.kind(),
                                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                                ),
                                "the file could not be read: {:?}",
                                e.kind()
                            );
                            let since = *unreadable_since.get_or_insert_with(Instant::now);
                            assert!(since.elapsed() < LONGEST_GAP, "the file stayed unreadable");
                        }
                    }
                }
                reads
            });
            let (mut saved, mut failed) = (0u32, 0u32);
            let mut current = &a;
            for i in 0..200 {
                let next = if i % 2 == 0 { &b } else { &a };
                match write_atomic(&p, next) {
                    Ok(()) => {
                        saved += 1;
                        current = next;
                    }
                    Err(e) => {
                        failed += 1;
                        if replaced_unflushed(&e) {
                            current = next;
                        }
                    }
                }
                // Only this thread changes the file: this is what a save leaves.
                let left = std::fs::read(&p).expect("no readable file after a save");
                assert!(left == *current, "wrong content after save {i}");
            }
            done.store(true, Ordering::Relaxed);
            (saved, failed, reader.join().unwrap())
        });
        println!("{saved} saves, {failed} failed, {reads} concurrent reads");
        assert!(reads > 0);
        // A failed save leaves the old file (above); most saves succeed.
        assert!(saved >= 150, "{saved} saves, {failed} failed");
        // No temp file left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// `p` opened for reading without delete sharing: renaming over it fails.
    #[cfg(windows)]
    fn held_without_delete_sharing(p: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(p)
            .unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn a_save_retries_while_a_reader_briefly_holds_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("group.pb");
        write_atomic(&p, b"old").unwrap();
        let mut reader = Some(held_without_delete_sharing(&p));
        let mut retries = 0;
        // The reader lets go at the first retry.
        write_atomic_with(&p, b"new", |_| {
            retries += 1;
            reader = None;
        })
        .unwrap();
        assert_eq!(retries, 1);
        assert_eq!(std::fs::read(&p).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn a_reader_that_never_lets_go_fails_the_save_and_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("group.pb");
        write_atomic(&p, b"old").unwrap();
        let reader = held_without_delete_sharing(&p);
        let mut retries = 0;
        assert!(write_atomic_with(&p, b"new", |_| retries += 1).is_err());
        assert_eq!(retries, RENAME_ATTEMPTS - 1);
        drop(reader);
        assert_eq!(std::fs::read(&p).unwrap(), b"old");
        // No temp file left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_rename_without_replace_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"b").unwrap();
        let e = rename_without_replace(&a, &b).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&a).unwrap(), b"a");
        assert_eq!(std::fs::read(&b).unwrap(), b"b");
        std::fs::remove_file(&b).unwrap();
        rename_without_replace(&a, &b).unwrap();
        assert_eq!(std::fs::read(&b).unwrap(), b"a");
        assert!(!a.exists());
    }

    #[test]
    fn quarantine_never_overwrites_an_earlier_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("group.pb");
        let earlier = dir.path().join("group.pb.corrupt-1234");
        std::fs::write(&earlier, b"earlier").unwrap();
        std::fs::write(&p, b"now").unwrap();
        let q = quarantine_at(&p, 1234).unwrap();
        assert_eq!(q, dir.path().join("group.pb.corrupt-1234-1"));
        assert_eq!(std::fs::read(&earlier).unwrap(), b"earlier");
        assert_eq!(std::fs::read(&q).unwrap(), b"now");
        assert!(!p.exists());
    }

    #[test]
    fn concurrent_atomic_writes_use_distinct_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.bin");
        std::thread::scope(|s| {
            for i in 0..8u8 {
                let p = &p;
                s.spawn(move || {
                    for _ in 0..20 {
                        // Renames may race on Windows (access denied); a temp-file
                        // collision would make a writer truncate another's file.
                        let _ = write_atomic(p, &[i; 64]);
                    }
                });
            }
        });
        let content = std::fs::read(&p).unwrap();
        assert_eq!(content.len(), 64);
        assert!(content.iter().all(|b| *b == content[0]), "torn write");
        // No temp file left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
