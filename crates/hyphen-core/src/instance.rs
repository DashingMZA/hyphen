//! Single-instance lock: a file in the data folder held open with no sharing for
//! the life of the process.
//!
//! The open handle is the lock, not the file: while it exists, every other open of
//! `<data_dir>\instance.lock` fails with a sharing violation. The kernel closes it
//! at exit, even after a crash, so a file left behind blocks nothing (it is never
//! deleted). The lock is per data folder, hence per Windows user for the default
//! one, and covers all of that user's sessions. Another account cannot take it
//! first (the profile's access rights), unlike a named kernel object, which anyone
//! who knows its name can create. Both the tray application and `hyphen` take it,
//! so only one node runs on a data folder.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::ERROR_SHARING_VIOLATION;

/// Name of the lock file in the data folder.
pub const INSTANCE_LOCK_FILE: &str = "instance.lock";

/// How long every start waits for the lock ([`InstanceLock::acquire_waiting`]): an
/// antivirus or an indexer may hold the file for a moment, which must not read as
/// « already running ».
pub const START_LOCK_WAIT: Duration = Duration::from_secs(1);

/// Delay between two tries of [`InstanceLock::acquire_waiting`].
const RETRY_EVERY: Duration = Duration::from_millis(100);

/// Holds the lock file open; released on drop.
#[derive(Debug)]
pub struct InstanceLock {
    /// Never read or written: owning the handle is the lock. Rust opens it
    /// non-inheritable, so a child process (a restart) never keeps the lock.
    _file: File,
}

impl InstanceLock {
    /// Creates `data_dir` if missing, then opens `<data_dir>\instance.lock` for
    /// reading and writing with share mode 0. `Ok(None)` on a sharing violation (held
    /// by another process of this user, in any session); any other error is returned.
    pub fn acquire(data_dir: &Path) -> io::Result<Option<InstanceLock>> {
        std::fs::create_dir_all(data_dir)?;
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(data_dir.join(INSTANCE_LOCK_FILE));
        match opened {
            Ok(file) => Ok(Some(InstanceLock { _file: file })),
            Err(e) if is_sharing_violation(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Retries every 100 ms until `timeout`. Blocks the calling thread (it sleeps
    /// between tries): call it before starting an async runtime, or inside
    /// `spawn_blocking`, never on an async worker.
    pub fn acquire_waiting(data_dir: &Path, timeout: Duration) -> io::Result<Option<InstanceLock>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(lock) = Self::acquire(data_dir)? {
                return Ok(Some(lock));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            std::thread::sleep(RETRY_EVERY.min(deadline - now));
        }
    }
}

fn is_sharing_violation(error: &io::Error) -> bool {
    error.raw_os_error() == i32::try_from(ERROR_SHARING_VIOLATION.0).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Multiplier for wall-clock bounds (`HYPHEN_TEST_TIME_SCALE`, at least 1).
    fn time_scale() -> u32 {
        std::env::var("HYPHEN_TEST_TIME_SCALE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
            .max(1)
    }

    #[test]
    fn lock_is_exclusive_then_released() {
        let dir = tempfile::tempdir().unwrap();
        let a = InstanceLock::acquire(dir.path()).unwrap().expect("first");
        assert!(InstanceLock::acquire(dir.path()).unwrap().is_none());
        drop(a);
        assert!(InstanceLock::acquire(dir.path()).unwrap().is_some());
    }

    #[test]
    fn waiting_acquire_succeeds_after_release() {
        let dir = tempfile::tempdir().unwrap();
        let held = InstanceLock::acquire(dir.path()).unwrap().expect("first");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        let start = Instant::now();
        let lock = InstanceLock::acquire_waiting(dir.path(), Duration::from_secs(2) * time_scale())
            .unwrap();
        let waited = start.elapsed();
        assert!(lock.is_some());
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        assert!(waited < Duration::from_secs(1) * time_scale(), "{waited:?}");
        release.join().unwrap();

        // Still held (by `lock`): gives up after the timeout.
        let start = Instant::now();
        let none = InstanceLock::acquire_waiting(dir.path(), Duration::from_millis(200)).unwrap();
        assert!(none.is_none());
        assert!(start.elapsed() >= Duration::from_millis(200));
        drop(lock);
    }

    #[test]
    fn locks_of_two_folders_are_independent() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let _a = InstanceLock::acquire(a.path()).unwrap().expect("a");
        let _b = InstanceLock::acquire(b.path()).unwrap().expect("b");
        assert!(InstanceLock::acquire(a.path()).unwrap().is_none());
        assert!(InstanceLock::acquire(b.path()).unwrap().is_none());
    }

    /// The file stays behind an exit or a crash: only an open handle is the lock.
    #[test]
    fn a_leftover_lock_file_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(INSTANCE_LOCK_FILE), "ancien").unwrap();
        assert!(InstanceLock::acquire(dir.path()).unwrap().is_some());
    }

    #[test]
    fn lock_creates_a_missing_data_folder() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("profil").join("HyphenData");
        let lock = InstanceLock::acquire(&data).unwrap();
        assert!(lock.is_some());
        assert!(data.join(INSTANCE_LOCK_FILE).is_file());
    }

    /// Only a sharing violation means "held": anything else must not be reported
    /// as another running instance.
    #[test]
    fn other_failures_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        // A folder where the lock file goes: access denied, not a sharing violation.
        std::fs::create_dir(dir.path().join(INSTANCE_LOCK_FILE)).unwrap();
        assert!(InstanceLock::acquire(dir.path()).is_err());
        assert!(InstanceLock::acquire_waiting(dir.path(), Duration::ZERO).is_err());
        // The data folder cannot be created: a file is in the way.
        let file = dir.path().join("fichier");
        std::fs::write(&file, "x").unwrap();
        assert!(InstanceLock::acquire(&file).is_err());
    }
}
