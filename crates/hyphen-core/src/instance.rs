//! Single-instance lock: a named Windows mutex held for the life of the process.
//!
//! The existence of the named object is the lock (nobody waits on it): the first
//! process to create it holds it until its handle is closed (drop, or process exit,
//! even a crash). Both the tray application and `hyphen` take it, so only one node
//! runs per machine on the default data folder.

use std::io;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
};
use windows::Win32::System::Threading::CreateMutexW;

/// Machine-wide (every session): a second user's instance would fight over the
/// same UDP port.
pub const INSTANCE_LOCK_NAME: &str = r"Global\Hyphen.Instance";

/// Delay between two tries of [`InstanceLock::acquire_waiting`].
const RETRY_EVERY: Duration = Duration::from_millis(100);

/// Holds a named mutex; released on drop.
#[derive(Debug)]
pub struct InstanceLock {
    handle: HANDLE,
}

// The handle is a kernel object reference, usable and closable from any thread.
unsafe impl Send for InstanceLock {}
unsafe impl Sync for InstanceLock {}

impl InstanceLock {
    /// Ok(None) when another holder exists (CreateMutexW -> ERROR_ALREADY_EXISTS;
    /// handle closed). A `Global\` mutex created by another user's session cannot be
    /// opened (ERROR_ACCESS_DENIED): it is held as well.
    pub fn acquire(name: &str) -> io::Result<Option<InstanceLock>> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated and outlives the call; no attributes.
        let created = unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) };
        match created {
            Ok(handle) => {
                // Read right after the call: nothing in between sets the last error.
                // SAFETY: plain thread-local read.
                let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
                if already {
                    // SAFETY: we own this handle and close it once.
                    let _ = unsafe { CloseHandle(handle) };
                    Ok(None)
                } else {
                    Ok(Some(InstanceLock { handle }))
                }
            }
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => Ok(None),
            Err(e) => Err(io::Error::other(e)),
        }
    }

    /// Retries every 100 ms until `timeout`. Blocks the calling thread (it sleeps
    /// between tries): call it before starting an async runtime, or inside
    /// `spawn_blocking`, never on an async worker.
    pub fn acquire_waiting(name: &str, timeout: Duration) -> io::Result<Option<InstanceLock>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(lock) = Self::acquire(name)? {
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

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateMutexW and is closed only here.
        let _ = unsafe { CloseHandle(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_hex() -> String {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).unwrap();
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn test_name() -> String {
        format!(r"Local\hyphen-test-{}", random_hex())
    }

    #[test]
    fn lock_is_exclusive_then_released() {
        let name = test_name();
        let a = InstanceLock::acquire(&name).unwrap().expect("first");
        assert!(InstanceLock::acquire(&name).unwrap().is_none());
        drop(a);
        assert!(InstanceLock::acquire(&name).unwrap().is_some());
    }

    #[test]
    fn waiting_acquire_succeeds_after_release() {
        let name = test_name();
        let held = InstanceLock::acquire(&name).unwrap().expect("first");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        let start = Instant::now();
        let lock = InstanceLock::acquire_waiting(&name, Duration::from_secs(2)).unwrap();
        let waited = start.elapsed();
        assert!(lock.is_some());
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        assert!(waited < Duration::from_millis(1000), "{waited:?}");
        release.join().unwrap();

        // Still held (by `lock`): gives up after the timeout.
        let start = Instant::now();
        let none = InstanceLock::acquire_waiting(&name, Duration::from_millis(200)).unwrap();
        assert!(none.is_none());
        assert!(start.elapsed() >= Duration::from_millis(200));
        drop(lock);
    }
}
