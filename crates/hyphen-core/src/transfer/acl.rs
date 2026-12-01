//! The receive folder (`recus`) is private to this user: its DACL is
//! protected (nothing inherited from the data folder above it) and grants
//! full control, inherited by everything below, to three principals only: the
//! current user, `SYSTEM` and `Administrators`. So another account can neither
//! plant a name in a received folder, nor turn one into a junction, nor change
//! a received file or its mark, even when the data folder (a custom
//! `--data-dir`) is writable by others. Only `recus` itself is changed, never
//! the data folder nor anything above it. A `recus` the receive side makes is
//! created with that DACL ([`private_descriptor`]); [`protect`] re-applies it
//! to an existing one, removing any permission added since.
//!
//! The folder must also be owned by one of those three principals: an owner
//! can always rewrite the DACL, so a `recus` made by another account first is
//! refused, not adopted.
//!
//! A volume that keeps no access rights (FAT, exFAT: no `FILE_PERSISTENT_ACLS`)
//! cannot be protected: the caller receives there all the same and logs it.
//! Processes of this same user stay inside the trust boundary: they can change
//! anything here, before or after a download is published.
#![cfg(windows)]

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use ::windows::core::{PCWSTR, PWSTR};
use ::windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL, WIN32_ERROR};
use ::windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use ::windows::Win32::Security::{
    EqualSid, GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_QUERY, TOKEN_USER,
};
use ::windows::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
use ::windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::handle::win_error;

/// `FILE_PERSISTENT_ACLS`: the volume keeps access rights.
const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;

/// What [`protect`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protection {
    /// The folder already had exactly the private DACL.
    Already,
    /// The private DACL was set now.
    Applied,
    /// The volume keeps no access rights: nothing could be done.
    NoAcls,
}

/// Memory the system allocated with `LocalAlloc`, freed on drop.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a system call that allocates with
            // `LocalAlloc` and hands ownership to the caller; freed once.
            unsafe { LocalFree(Some(HLOCAL(self.0))) };
        }
    }
}

/// Gives the folder `dir` (opened with `READ_CONTROL` and `WRITE_DAC`, see
/// `Dir::open_dir_security`) the private DACL of the module doc, unless it
/// already has it. `PermissionDenied` when its owner is another account.
pub(crate) fn protect(dir: &File) -> io::Result<Protection> {
    let handle = HANDLE(dir.as_raw_handle());
    if !persistent_acls(handle)? {
        return Ok(Protection::NoAcls);
    }
    let user = TokenUserSid::current()?;
    let (current, owner) = security_of(handle)?;
    if !trusted_owner(owner, user.sid())? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the receive folder is owned by another account",
        ));
    }
    let wanted = Descriptor::from_sddl(&private_sddl(&user.string()?))?;
    if same_private_dacl(&dacl_sddl_of(current.0)?, &dacl_sddl_of(wanted.0 .0)?) {
        return Ok(Protection::Already);
    }
    let dacl = wanted.dacl()?;
    // SAFETY: the handle is open with `WRITE_DAC`; `dacl` points into `wanted`,
    // alive for the call.
    let r = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    win32(r)?;
    Ok(Protection::Applied)
}

/// The private security descriptor (DACL only; the owner is the creator), to
/// create `recus` with it (`Dir::create_dir_secured`): it never exists with
/// the DACL it would inherit, not even for a moment.
pub(crate) fn private_descriptor() -> io::Result<Descriptor> {
    let user = TokenUserSid::current()?;
    Descriptor::from_sddl(&private_sddl(&user.string()?))
}

/// The DACL of `dir` (opened with `READ_CONTROL`) in SDDL (`D:...`).
#[cfg(test)]
pub(crate) fn dacl_sddl(dir: &File) -> io::Result<String> {
    let (sd, _) = security_of(HANDLE(dir.as_raw_handle()))?;
    dacl_sddl_of(sd.0)
}

/// The current user (in SDDL) has full control, as do `SYSTEM` and
/// `Administrators`, inherited by every folder and file below; protected.
fn private_sddl(user: &str) -> String {
    format!("D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

/// Both DACLs (SDDL) are protected and hold the same ACEs, in any order (the
/// auto-inherit flags Windows adds when it applies a DACL do not count).
fn same_private_dacl(current: &str, wanted: &str) -> bool {
    match (parse_dacl(current), parse_dacl(wanted)) {
        (Some((true, have)), Some((_, want))) => have == want,
        _ => false,
    }
}

/// `D:<flags>(ace)(ace)...`: whether the flags hold `P` (protected), and the ACEs.
pub(crate) fn parse_dacl(sddl: &str) -> Option<(bool, BTreeSet<&str>)> {
    let rest = sddl.strip_prefix("D:")?;
    let at = rest.find('(')?;
    let (flags, aces) = rest.split_at(at);
    let aces = aces.strip_prefix('(')?.strip_suffix(')')?;
    Some((flags.contains('P'), aces.split(")(").collect()))
}

/// Whether the volume of `handle` keeps access rights.
fn persistent_acls(handle: HANDLE) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: the handle is open; `flags` is a valid out pointer.
    unsafe { GetVolumeInformationByHandleW(handle, None, None, None, Some(&mut flags), None) }
        .map_err(win_error)?;
    Ok(flags & FILE_PERSISTENT_ACLS != 0)
}

/// The security descriptor of `handle` (owner and DACL) and its owner, which
/// points into it.
fn security_of(handle: HANDLE) -> io::Result<(Local, PSID)> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the handle is open with `READ_CONTROL`; the out pointers are valid.
    let r = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    let sd = Local(sd.0);
    win32(r)?;
    Ok((sd, owner))
}

/// The owner is the current user, `SYSTEM` or `Administrators`.
fn trusted_owner(owner: PSID, user: PSID) -> io::Result<bool> {
    if owner.0.is_null() {
        return Ok(false);
    }
    // SAFETY: both SIDs are valid (from the system) for the calls.
    Ok(unsafe {
        EqualSid(owner, user).is_ok()
            || IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool()
    })
}

/// The DACL of the security descriptor `sd` in SDDL.
fn dacl_sddl_of(sd: *mut c_void) -> io::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: `sd` is a valid security descriptor; `text` is a valid out pointer.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            PSECURITY_DESCRIPTOR(sd),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )
    }
    .map_err(win_error)?;
    let text = (text, Local(text.0.cast()));
    // SAFETY: a NUL-terminated string from the call, alive until `text.1` drops.
    unsafe { text.0.to_string() }.map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// A security descriptor built from SDDL.
pub(crate) struct Descriptor(Local);

impl Descriptor {
    /// For `OBJECT_ATTRIBUTES::SecurityDescriptor`; valid while `self` lives.
    pub(crate) fn as_ptr(&self) -> *const ::windows::Win32::Security::SECURITY_DESCRIPTOR {
        self.0 .0.cast()
    }

    fn from_sddl(sddl: &str) -> io::Result<Descriptor> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated and outlives the call.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(win_error)?;
        Ok(Descriptor(Local(sd.0)))
    }

    /// Its DACL, pointing into it.
    fn dacl(&self) -> io::Result<*const ACL> {
        let mut present = ::windows::core::BOOL::default();
        let mut defaulted = ::windows::core::BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: the descriptor is valid; the out pointers are valid.
        unsafe {
            GetSecurityDescriptorDacl(
                PSECURITY_DESCRIPTOR(self.0 .0),
                &mut present,
                &mut dacl,
                &mut defaulted,
            )
        }
        .map_err(win_error)?;
        if !present.as_bool() || dacl.is_null() {
            return Err(io::Error::other("no DACL"));
        }
        Ok(dacl)
    }
}

/// The `TOKEN_USER` of this process (its SID points into the buffer).
struct TokenUserSid(Vec<u64>);

impl TokenUserSid {
    fn current() -> io::Result<TokenUserSid> {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo-handle of this process; `token` is a valid out pointer.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(win_error)?;
        // SAFETY: a new handle we own.
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        let token = HANDLE(token.as_raw_handle());
        let mut len = 0u32;
        // SAFETY: a size query (no buffer); fails with "insufficient buffer".
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut len) };
        if (len as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(io::Error::other("no token user"));
        }
        // u64 elements: aligned for `TOKEN_USER`.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` is writable for `len` bytes.
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                len,
                &mut len,
            )
        }
        .map_err(win_error)?;
        Ok(TokenUserSid(buf))
    }

    fn sid(&self) -> PSID {
        // SAFETY: the buffer holds a `TOKEN_USER` (checked size, aligned).
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// The SID in SDDL form (`S-1-5-21-...`).
    fn string(&self) -> io::Result<String> {
        let mut text = PWSTR::null();
        // SAFETY: the SID is valid while `self` lives; `text` is a valid out pointer.
        unsafe { ConvertSidToStringSidW(self.sid(), &mut text) }.map_err(win_error)?;
        let text = (text, Local(text.0.cast()));
        // SAFETY: a NUL-terminated string from the call, alive until `text.1` drops.
        unsafe { text.0.to_string() }.map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }
}

fn win32(r: WIN32_ERROR) -> io::Result<()> {
    if r == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(r.0 as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::handle::Dir;
    use std::ffi::OsStr;

    #[test]
    fn dacl_parsing() {
        let (p, aces) = parse_dacl("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").unwrap();
        assert!(p);
        assert_eq!(aces.len(), 2);
        assert!(!parse_dacl("D:AI(A;OICI;FA;;;SY)").unwrap().0);
        assert!(parse_dacl("O:SY").is_none());
        assert!(parse_dacl("D:P").is_none());
        assert!(same_private_dacl(
            "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ));
        assert!(!same_private_dacl(
            "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ));
        assert!(!same_private_dacl(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;WD)",
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ));
    }

    /// Read back: protected, exactly the three principals, inherited below;
    /// a second call changes nothing; the parent's DACL is untouched.
    #[test]
    fn the_private_dacl_is_set_once_and_read_back() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("recus")).unwrap();
        let parent = Dir::open_path(tmp.path()).unwrap();
        let parent_before = dacl_sddl(parent.as_file()).unwrap();
        let dir = parent.open_dir_security(OsStr::new("recus")).unwrap();
        assert!(!dacl_sddl(&dir).unwrap().starts_with("D:P"));
        assert_eq!(protect(&dir).unwrap(), Protection::Applied);

        let user = TokenUserSid::current().unwrap().string().unwrap();
        let read = dacl_sddl(&dir).unwrap();
        let (protected, aces) = parse_dacl(&read).unwrap();
        assert!(protected, "{read}");
        // Windows writes some accounts as aliases (the built-in administrator,
        // under which CI runs, is `LA`): the expected DACL, written here on its
        // own, goes through the same conversion.
        let want = Descriptor::from_sddl(&format!(
            "D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ))
        .unwrap();
        let want = dacl_sddl_of(want.0 .0).unwrap();
        let (_, want) = parse_dacl(&want).unwrap();
        assert_eq!(want.len(), 3, "{read}");
        assert_eq!(aces, want, "{read}");
        assert_eq!(protect(&dir).unwrap(), Protection::Already);
        assert_eq!(dacl_sddl(parent.as_file()).unwrap(), parent_before);

        // A folder made below inherits exactly those three, nothing else.
        let sub = Dir::open_path(&tmp.path().join("recus"))
            .unwrap()
            .create_dir(OsStr::new("o"))
            .unwrap();
        drop(sub);
        let recus = Dir::open_path(&tmp.path().join("recus")).unwrap();
        let sub = recus.open_dir_security(OsStr::new("o")).unwrap();
        let read = dacl_sddl(&sub).unwrap();
        let (_, aces) = parse_dacl(&read).unwrap();
        assert_eq!(aces.len(), 3, "{read}");
        // Inherited ACEs carry the `ID` flag (`OICIID` on a folder).
        assert!(aces.iter().all(|a| a.contains("ID;")), "{read}");
    }
}
