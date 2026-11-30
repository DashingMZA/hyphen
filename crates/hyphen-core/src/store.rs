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
                "la variable d'environnement LOCALAPPDATA est absente : indiquez le dossier \
                 des données avec --data-dir",
            )
        })
}

/// Makes every temporary file name of this process unique.
static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Writes `bytes` to a temporary file next to `path`, flushes it to disk, renames
/// it over `path` in one step and flushes again (so the rename is on disk when this
/// returns). A failure before the rename leaves the old file. Creates the parent
/// directory if needed.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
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
        // in between would leave no file). On Windows `rename` replaces with POSIX
        // semantics, so a reader holding the old file open does not make it fail
        // (`MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` does: measured, most
        // saves then fail while another process reads the file). The temp file
        // stays open (shared for delete) across the rename.
        std::fs::rename(&tmp, path)?;
        // Write-through: flushing the renamed file commits its metadata, the new
        // name included, before returning.
        f.sync_all()
    })();
    if let Err(e) = &result {
        tracing::warn!(kind = ?e.kind(), "atomic write failed");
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
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_os_string();
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    for n in 0u32.. {
        let mut candidate = name.clone();
        candidate.push(format!(".corrupt-{unix_ms}"));
        if n > 0 {
            candidate.push(format!("-{n}"));
        }
        let target = path.with_file_name(candidate);
        // `symlink_metadata` also sees dangling links; `rename` would replace them.
        if target.symlink_metadata().is_ok() {
            continue;
        }
        std::fs::rename(path, &target)?;
        return Ok(target);
    }
    unreachable!("u32 range of quarantine names exhausted")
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

    /// A reader never sees a missing or partial file while it is replaced (NTFS:
    /// the replace is one rename over the existing file, never delete-then-rename).
    #[test]
    fn a_reader_never_sees_a_missing_or_partial_file_during_saves() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("group.pb");
        let (a, b) = (vec![0xAA; 64 * 1024], vec![0xBB; 96 * 1024]);
        write_atomic(&p, &a).unwrap();
        let done = AtomicBool::new(false);
        let (saved, failed, reads) = std::thread::scope(|s| {
            let reader = s.spawn(|| {
                let mut reads = 0u32;
                while !done.load(Ordering::Relaxed) {
                    match std::fs::read(&p) {
                        Ok(bytes) => assert!(bytes == a || bytes == b, "partial file read"),
                        Err(e) => panic!("the file could not be read: {:?}", e.kind()),
                    }
                    reads += 1;
                }
                reads
            });
            let (mut saved, mut failed) = (0u32, 0u32);
            for i in 0..200 {
                match write_atomic(&p, if i % 2 == 0 { &b } else { &a }) {
                    Ok(()) => saved += 1,
                    Err(_) => failed += 1,
                }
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
