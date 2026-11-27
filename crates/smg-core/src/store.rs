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
    ) -> Vec<u8> {
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        let slice = std::slice::from_raw_parts_mut(blob.pbData, blob.cbData as usize);
        let out = slice.to_vec();
        if wipe {
            zeroize::Zeroize::zeroize(slice);
        }
        LocalFree(Some(HLOCAL(blob.pbData.cast())));
        out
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
            Ok(Self::take_blob(output, false))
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
            Ok(Self::take_blob(output, true))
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

/// `%LOCALAPPDATA%\ShareMyGlue`. Does not create the directory.
///
/// If `LOCALAPPDATA` is not set (not expected on Windows 11), falls back to
/// `<current dir>\ShareMyGlue`.
pub fn default_data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    base.join("ShareMyGlue")
}

/// Writes `bytes` to a temporary file next to `path`, then renames it over `path`.
/// Creates the parent directory if needed.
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
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = parent.join(tmp_name);
    let result = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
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
        assert!(default_data_dir().ends_with("ShareMyGlue"));
    }
}
