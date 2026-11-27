//! Per-user start at sign-in: one value under `HKCU\…\Run` (never `HKLM`, no admin
//! rights), reconciled with `Config::autostart` at each start and after each save.

use std::io;
use std::path::Path;

use windows_registry::CURRENT_USER;

/// The per-user Run key, under `HKEY_CURRENT_USER`.
pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Name of our value in the Run key.
pub const RUN_VALUE: &str = "ShareMyGlue";

/// `"<exe>" --demarrage`: the path is always quoted (it may contain spaces).
pub fn command_line(exe: &Path) -> String {
    format!("\"{}\" --demarrage", exe.display())
}

/// The [`RUN_VALUE`] value of a key under `HKEY_CURRENT_USER` (only there).
#[derive(Debug, Clone)]
pub struct RunKey {
    subkey: String,
}

fn not_found(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
}

impl RunKey {
    /// `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
    pub fn user_run() -> RunKey {
        RunKey::at(RUN_SUBKEY)
    }

    /// Another key under `HKEY_CURRENT_USER` (tests).
    pub fn at(subkey: &str) -> RunKey {
        RunKey {
            subkey: subkey.to_string(),
        }
    }

    /// The value's data; `None` when the value (or the key) is absent.
    pub fn get(&self) -> io::Result<Option<String>> {
        let key = match CURRENT_USER.open(&self.subkey).map_err(io::Error::from) {
            Ok(key) => key,
            Err(e) if not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        match key.get_string(RUN_VALUE).map_err(io::Error::from) {
            Ok(data) => Ok(Some(data)),
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Writes the value (`REG_SZ`), creating the key if needed.
    pub fn set(&self, data: &str) -> io::Result<()> {
        let key = CURRENT_USER.create(&self.subkey)?;
        key.set_string(RUN_VALUE, data)?;
        Ok(())
    }

    /// Removes the value; an absent value (or key) is `Ok`.
    pub fn remove(&self) -> io::Result<()> {
        let key = match CURRENT_USER
            .options()
            .read()
            .write()
            .open(&self.subkey)
            .map_err(io::Error::from)
        {
            Ok(key) => key,
            Err(e) if not_found(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        match key.remove_value(RUN_VALUE).map_err(io::Error::from) {
            Err(e) if not_found(&e) => Ok(()),
            other => other,
        }
    }
}

/// `wanted`: the value is [`command_line`]`(exe)` (written if absent, different or
/// unreadable, e.g. a stale path after a move). `!wanted`: the value is removed.
pub fn reconcile(key: &RunKey, wanted: bool, exe: &Path) -> io::Result<()> {
    if !wanted {
        return key.remove();
    }
    let line = command_line(exe);
    // An unreadable value (another type…) is rewritten too.
    if !key
        .get()
        .ok()
        .flatten()
        .is_some_and(|v| same_command(&v, &line))
    {
        key.set(&line)?;
    }
    Ok(())
}

/// Windows paths are case-insensitive: `C:\Users\X\…` and `c:\users\x\…` name
/// the same exe, no rewrite needed.
fn same_command(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Mutex, MutexGuard};
    use std::time::{SystemTime, UNIX_EPOCH};

    const SCRATCH_ROOT: &str = r"Software\ShareMyGlue-tests";

    /// `HKCU\Software\ShareMyGlue-tests\<random>\Run`, deleted on drop: the real Run
    /// key is never touched.
    /// Serializes the registry tests: no test sees (or removes) another's keys.
    static REGISTRY: Mutex<()> = Mutex::new(());

    struct Scratch {
        base: String,
        key: RunKey,
        // Last field: released after the keys are removed in `drop`.
        _serial: MutexGuard<'static, ()>,
    }

    impl Scratch {
        fn new() -> Scratch {
            let serial = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base = format!(
                r"{SCRATCH_ROOT}\{}-{nanos}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let key = RunKey::at(&format!(r"{base}\Run"));
            Scratch {
                base,
                key,
                _serial: serial,
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            // Deletes this test's key and everything under it. The shared root
            // (empty) is never removed: another test process may be using it.
            let _ = CURRENT_USER.remove_tree(&self.base);
        }
    }

    fn exe(path: &str) -> PathBuf {
        PathBuf::from(path)
    }

    #[test]
    fn command_line_quotes_the_path() {
        assert_eq!(
            command_line(Path::new(
                r"C:\Users\x\AppData\Local\Share My Glue\smg-app.exe"
            )),
            r#""C:\Users\x\AppData\Local\Share My Glue\smg-app.exe" --demarrage"#
        );
    }

    #[test]
    fn the_real_key_is_per_user_run() {
        assert_eq!(
            RunKey::user_run().subkey,
            r"Software\Microsoft\Windows\CurrentVersion\Run"
        );
    }

    #[test]
    fn reconcile_sets_and_removes() {
        let s = Scratch::new();
        let app = exe(r"C:\Program Files\Share My Glue\smg-app.exe");
        // Absent key: nothing to read, nothing to remove.
        assert_eq!(s.key.get().unwrap(), None);
        s.key.remove().unwrap();
        reconcile(&s.key, false, &app).unwrap();

        reconcile(&s.key, true, &app).unwrap();
        assert_eq!(s.key.get().unwrap(), Some(command_line(&app)));
        reconcile(&s.key, true, &app).unwrap();
        assert_eq!(s.key.get().unwrap(), Some(command_line(&app)));

        reconcile(&s.key, false, &app).unwrap();
        assert_eq!(s.key.get().unwrap(), None);
        reconcile(&s.key, false, &app).unwrap();
        assert_eq!(s.key.get().unwrap(), None);
    }

    #[test]
    fn reconcile_rewrites_stale_path() {
        let s = Scratch::new();
        s.key.set("\"C:\\old\\smg-app.exe\" --demarrage").unwrap();
        let new = exe(r"C:\Users\x\AppData\Local\Share My Glue\smg-app.exe");
        reconcile(&s.key, true, &new).unwrap();
        assert_eq!(s.key.get().unwrap(), Some(command_line(&new)));
    }

    #[test]
    fn reconcile_ignores_case_differences() {
        let s = Scratch::new();
        let stored = "\"C:\\USERS\\X\\APPDATA\\LOCAL\\SHARE MY GLUE\\SMG-APP.EXE\" --demarrage";
        s.key.set(stored).unwrap();
        let app = exe(r"c:\Users\x\AppData\Local\Share My Glue\smg-app.exe");
        reconcile(&s.key, true, &app).unwrap();
        // Same exe: left as is.
        assert_eq!(s.key.get().unwrap().as_deref(), Some(stored));
        assert!(!same_command(
            stored,
            &command_line(Path::new(r"C:\autre.exe"))
        ));
    }

    #[test]
    fn reconcile_rewrites_a_value_of_another_type() {
        let s = Scratch::new();
        CURRENT_USER
            .create(&s.key.subkey)
            .unwrap()
            .set_u32(RUN_VALUE, 1)
            .unwrap();
        assert!(s.key.get().is_err());
        let app = exe(r"C:\a\smg-app.exe");
        reconcile(&s.key, true, &app).unwrap();
        assert_eq!(s.key.get().unwrap(), Some(command_line(&app)));
    }
}
