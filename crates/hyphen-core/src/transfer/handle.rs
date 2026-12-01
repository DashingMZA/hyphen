//! Handle-relative file primitives: a folder is opened once, then every name
//! below it is opened relative to that folder's handle (`NtCreateFile` with
//! `OBJECT_ATTRIBUTES { RootDirectory = folder handle, ObjectName = one
//! component }`), so that on a local volume a folder renamed or replaced by a
//! junction after it was opened can never redirect what is opened through it.
//! On a network share (SMB) the redirector turns a relative open back into a
//! full path on the server, so callers there rely on identity checks instead.
//! Windows only.
//!
//! Every relative open is case-insensitive (`OBJ_CASE_INSENSITIVE`, as Win32
//! opens are), synchronous (`FILE_SYNCHRONOUS_IO_NONALERT`, so the handle works
//! as a `std::fs::File`) and shares read, write and delete, like `std` does,
//! except a created file or stream, and a source file opened for a serve
//! without a hash ([`Dir::open_file_no_writers`]), which others may read or
//! delete but never write while it is open. No name holds ':' except a stream created on an
//! open file's handle ([`create_stream`]).
#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::ops::ControlFlow;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::Path;

use ::windows::core::PWSTR;
use ::windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use ::windows::Wdk::Storage::FileSystem::{
    NtCreateFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_DISPOSITION,
    NTCREATEFILE_CREATE_OPTIONS,
};
use ::windows::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_DIRECTORY, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    ERROR_NO_MORE_FILES, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, UNICODE_STRING,
};
use ::windows::Win32::Storage::FileSystem::{
    FileDispositionInfo, FileDispositionInfoEx, FileFullDirectoryInfo,
    FileFullDirectoryRestartInfo, FileIdInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
    FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FULL_DIR_INFO,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, READ_CONTROL, SYNCHRONIZE,
    WRITE_DAC,
};
use ::windows::Win32::System::IO::IO_STATUS_BLOCK;

use super::acl::Descriptor;

/// Every open but a created file shares everything, like `std` does.
const SHARE_ALL: FILE_SHARE_MODE =
    FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0);

/// Size of the kernel buffer one enumeration call fills (many entries each).
const LIST_BUF_BYTES: usize = 64 * 1024;

/// An open folder. Names below it are opened relative to its handle.
pub(crate) struct Dir {
    file: File,
}

impl std::fmt::Debug for Dir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dir(..)")
    }
}

/// One entry of a folder listing ("." and ".." are never listed).
pub(crate) struct Listed {
    pub name: OsString,
    pub attributes: u32,
    /// The reparse tag; meaningful only with `FILE_ATTRIBUTE_REPARSE_POINT`.
    pub reparse_tag: u32,
    /// Logical size (end of file); 0 for a folder.
    pub size: u64,
}

impl Dir {
    /// Opens the folder at `path`, following links and junctions on the way
    /// and at the end (an anchor may be a redirected folder). Not a folder:
    /// `ERROR_DIRECTORY` (`NotADirectory`).
    pub(crate) fn open_path(path: &Path) -> io::Result<Dir> {
        Self::open_path_with(path, FILE_FLAG_BACKUP_SEMANTICS.0)
    }

    /// [`Dir::open_path`] without following the last component: a junction
    /// there is opened itself, for the caller to inspect and refuse.
    pub(crate) fn open_path_no_follow(path: &Path) -> io::Result<Dir> {
        Self::open_path_with(
            path,
            FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
        )
    }

    fn open_path_with(path: &Path, flags: u32) -> io::Result<Dir> {
        let file = OpenOptions::new()
            .access_mode(dir_access().0)
            .custom_flags(flags)
            .open(path)?;
        Dir::from_file(file)
    }

    /// A handle already opened (for example by [`Dir::open_file`], which opens
    /// folders too) that turns out to be a folder. Not a folder: `ERROR_DIRECTORY`.
    pub(crate) fn from_file(file: File) -> io::Result<Dir> {
        // The attribute, not `Metadata::is_dir` (false for a junction, which
        // the caller of a no-follow open wants to inspect itself).
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
            Ok(Dir { file })
        } else {
            Err(io::Error::from_raw_os_error(ERROR_DIRECTORY.0 as i32))
        }
    }

    /// Opens the folder `name` below this one, without following it: a
    /// junction or link there is opened itself (the caller checks its
    /// attributes). A file there: `ERROR_DIRECTORY`.
    pub(crate) fn open_dir(&self, name: &OsStr) -> io::Result<Dir> {
        self.open_dir_with(name, FILE_OPEN_REPARSE_POINT.0)
    }

    /// [`Dir::open_dir`] following a reparse point: for a kept one (a cloud
    /// folder), whose content is only seen through the filter. The caller
    /// checks that the followed handle is the folder it inspected (identity).
    pub(crate) fn open_dir_follow(&self, name: &OsStr) -> io::Result<Dir> {
        self.open_dir_with(name, 0)
    }

    fn open_dir_with(&self, name: &OsStr, extra: u32) -> io::Result<Dir> {
        let file = self.open_relative(
            name,
            dir_access(),
            SHARE_ALL,
            FILE_OPEN,
            FILE_DIRECTORY_FILE.0 | extra,
        )?;
        Ok(Dir { file })
    }

    /// Creates the folder `name` below this one (it must not exist, in any case).
    pub(crate) fn create_dir(&self, name: &OsStr) -> io::Result<Dir> {
        let file = self.open_relative(
            name,
            dir_access(),
            SHARE_ALL,
            FILE_CREATE,
            FILE_DIRECTORY_FILE.0,
        )?;
        Ok(Dir { file })
    }

    /// Opens `name` below this one for reading. `follow_last: false` opens a
    /// reparse point itself. A folder (or a junction in place of a file) opens
    /// too: the caller inspects the handle and refuses it.
    pub(crate) fn open_file(&self, name: &OsStr, follow_last: bool) -> io::Result<File> {
        let options = if follow_last {
            0
        } else {
            FILE_OPEN_REPARSE_POINT.0
        };
        self.open_relative(name, FILE_GENERIC_READ, SHARE_ALL, FILE_OPEN, options)
    }

    /// [`Dir::open_file`] denying write sharing: others may still read or
    /// delete the file while this handle is open, but no one can open it for
    /// writing, and the open fails with a sharing violation
    /// (`ERROR_SHARING_VIOLATION`) if someone already holds it with write
    /// access. For a source file served without a hash (`transfer::source`).
    pub(crate) fn open_file_no_writers(&self, name: &OsStr, follow_last: bool) -> io::Result<File> {
        let options = if follow_last {
            0
        } else {
            FILE_OPEN_REPARSE_POINT.0
        };
        self.open_relative(
            name,
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            FILE_OPEN,
            options,
        )
    }

    /// [`Dir::create_dir`] with the security descriptor `security` given in
    /// the create call itself: the folder never exists with another DACL. A
    /// volume without access rights (FAT, exFAT) ignores it.
    pub(crate) fn create_dir_secured(
        &self,
        name: &OsStr,
        security: &Descriptor,
    ) -> io::Result<Dir> {
        check_component(name, false)?;
        let file = open_below_with(
            &self.file,
            name,
            dir_access(),
            SHARE_ALL,
            FILE_CREATE,
            FILE_DIRECTORY_FILE.0,
            Some(security),
        )?;
        Ok(Dir { file })
    }

    /// Opens the folder `name` below this one, without following it, to read
    /// and change its security descriptor (`READ_CONTROL`, `WRITE_DAC`; no
    /// data access). See `transfer::acl`.
    pub(crate) fn open_dir_security(&self, name: &OsStr) -> io::Result<File> {
        self.open_relative(
            name,
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_DIRECTORY_FILE.0 | FILE_OPEN_REPARSE_POINT.0,
        )
    }

    /// Opens `name` below this one, without following it, for its attributes
    /// and identity only (`FILE_READ_ATTRIBUTES`, plus the `SYNCHRONIZE` that
    /// a synchronous handle needs; no data access). Such an open is not
    /// subject to share modes: it works while another process holds the file
    /// without sharing, and never blocks anyone.
    pub(crate) fn open_attributes(&self, name: &OsStr) -> io::Result<File> {
        self.open_relative(
            name,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT.0,
        )
    }

    /// Creates the file `name` below this one for writing (it must not
    /// exist, in any case; a stream name such as `f:x` is refused, see
    /// [`create_stream`]). The handle may also delete the file
    /// ([`delete_on_close`]). Others may read or delete it while it is open,
    /// never write it.
    pub(crate) fn create_file(&self, name: &OsStr) -> io::Result<File> {
        self.open_relative(
            name,
            FILE_GENERIC_WRITE | DELETE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE.0,
        )
    }

    /// Calls `f` with every entry of this folder, in the file system's order,
    /// one kernel buffer at a time (never the whole listing in memory), until
    /// the end (`Ok(None)`) or until `f` breaks (`Ok(Some(b))`).
    pub(crate) fn for_each<B>(
        &self,
        mut f: impl FnMut(Listed) -> ControlFlow<B>,
    ) -> io::Result<Option<B>> {
        // u64 elements: the entries are 8-byte aligned in the buffer.
        let mut buf = vec![0u64; LIST_BUF_BYTES / 8];
        // The "full" class (no short name, no file id): the most widely supported
        // by third-party file systems, and it carries the reparse tag.
        let mut class = FileFullDirectoryRestartInfo;
        loop {
            // SAFETY: the handle is open for the lifetime of `self`; `buf` is
            // writable for the length passed.
            let r = unsafe {
                GetFileInformationByHandleEx(
                    HANDLE(self.file.as_raw_handle()),
                    class,
                    buf.as_mut_ptr().cast(),
                    LIST_BUF_BYTES as u32,
                )
            };
            if let Err(e) = r {
                let e = win_error(e);
                if e.raw_os_error() == Some(ERROR_NO_MORE_FILES.0 as i32) {
                    return Ok(None);
                }
                return Err(e);
            }
            class = FileFullDirectoryInfo;
            let bytes = LIST_BUF_BYTES;
            let base = buf.as_ptr().cast::<u8>();
            let name_at = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
            // The call does not say how many bytes it wrote: the kernel chains
            // whole entries through `NextEntryOffset` inside the length passed.
            // Every read below is checked against the whole buffer (zeroed, so
            // initialised even past the last entry) and `off` only grows, so a
            // malformed chain can at worst end the listing with `InvalidData`,
            // never read outside `buf` or loop forever.
            let mut off = 0usize;
            loop {
                if off + name_at > bytes {
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
                // SAFETY: `off + name_at <= bytes`: the fixed part of the
                // entry lies inside `buf`; it may be unaligned in principle.
                let info: FILE_FULL_DIR_INFO = unsafe {
                    let mut info = FILE_FULL_DIR_INFO::default();
                    std::ptr::copy_nonoverlapping(
                        base.add(off),
                        (&mut info as *mut FILE_FULL_DIR_INFO).cast::<u8>(),
                        name_at,
                    );
                    info
                };
                let name_len = info.FileNameLength as usize;
                if off + name_at + name_len > bytes || !name_len.is_multiple_of(2) {
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
                let mut wide = vec![0u16; name_len / 2];
                // SAFETY: the name lies inside `buf` (checked above).
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        base.add(off + name_at),
                        wide.as_mut_ptr().cast::<u8>(),
                        name_len,
                    );
                }
                let dot = wide == [b'.' as u16] || wide == [b'.' as u16, b'.' as u16];
                if !dot {
                    let listed = Listed {
                        name: OsString::from_wide(&wide),
                        attributes: info.FileAttributes,
                        // For a reparse point the EA size field holds its tag
                        // (FILE_FULL_DIR_INFORMATION, NtQueryDirectoryFile).
                        reparse_tag: info.EaSize,
                        size: u64::try_from(info.EndOfFile).unwrap_or(0),
                    };
                    if let ControlFlow::Break(b) = f(listed) {
                        return Ok(Some(b));
                    }
                }
                if info.NextEntryOffset == 0 {
                    break;
                }
                off += info.NextEntryOffset as usize;
            }
        }
    }

    /// The folder's handle, for queries (attributes, identity).
    pub(crate) fn as_file(&self) -> &File {
        &self.file
    }

    fn open_relative(
        &self,
        name: &OsStr,
        access: FILE_ACCESS_RIGHTS,
        share: FILE_SHARE_MODE,
        disposition: NTCREATEFILE_CREATE_DISPOSITION,
        options: u32,
    ) -> io::Result<File> {
        check_component(name, false)?;
        open_below(&self.file, name, access, share, disposition, options)
    }
}

/// Which file on which volume (volume serial number and file id), as the
/// file system reports it for an open handle: a different file renamed into
/// place is a different identity. The source side (`transfer::source`, which
/// re-exports it) and the receive side both use it.
///
/// Best-effort off NTFS and ReFS: on FAT and exFAT the index can be reused
/// by a new file and times are coarse (2 s for FAT), so a swap there can go
/// unseen. Integrity then rests on the receiver's BLAKE3 check of every file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    volume: u64,
    id: [u8; 16],
}

impl std::fmt::Debug for FileIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileIdentity(..)")
    }
}

/// The file system does not support the `FileIdInfo` class.
fn class_unsupported(code: i32) -> bool {
    code == ERROR_INVALID_PARAMETER.0 as i32 || code == ERROR_NOT_SUPPORTED.0 as i32
}

/// The identity of the open `file`: volume serial number and 128-bit file id
/// (`FileIdInfo`). A file system that does not support that class (FAT,
/// exFAT: `ERROR_INVALID_PARAMETER` or `ERROR_NOT_SUPPORTED`) falls back to
/// the 64-bit index of `GetFileInformationByHandle` (best effort there: an
/// index can be reused); any other error is returned.
pub(crate) fn identity(file: &File) -> io::Result<FileIdentity> {
    let handle = HANDLE(file.as_raw_handle());
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the handle is open; `info` is writable for the size passed.
    let r = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    match r.map_err(win_error) {
        Ok(()) => {
            return Ok(FileIdentity {
                volume: info.VolumeSerialNumber,
                id: info.FileId.Identifier,
            })
        }
        Err(e) if e.raw_os_error().is_some_and(class_unsupported) => {}
        Err(e) => return Err(e),
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open; `info` is writable.
    unsafe { GetFileInformationByHandle(handle, &mut info) }.map_err(win_error)?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&index.to_le_bytes());
    Ok(FileIdentity {
        volume: u64::from(info.dwVolumeSerialNumber),
        id,
    })
}

/// Creates the alternate data stream `stream` (`":Zone.Identifier"`, the
/// leading ':' included) of the open file `file`, relative to that file's
/// handle: the stream belongs to the very file the handle holds, whatever
/// its name names by now. It must not exist. For writing; others may read or
/// delete it while it is open, never write it.
pub(crate) fn create_stream(file: &File, stream: &OsStr) -> io::Result<File> {
    check_component(stream, true)?;
    if stream.encode_wide().next() != Some(b':' as u16) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    open_below(
        file,
        stream,
        FILE_GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE.0,
    )
}

/// Opens the existing alternate data stream `stream` (leading ':' included)
/// of the open file `file` for reading, relative to that file's handle (which
/// may be an attribute-only one, [`Dir::open_attributes`]). Shares
/// everything: a stream has its own share modes, so another process holding
/// the file's data without sharing does not block it.
pub(crate) fn open_stream(file: &File, stream: &OsStr) -> io::Result<File> {
    check_component(stream, true)?;
    if stream.encode_wide().next() != Some(b':' as u16) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    open_below(
        file,
        stream,
        FILE_GENERIC_READ,
        SHARE_ALL,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE.0,
    )
}

/// Asks for the file `file` (opened with `DELETE` access, as
/// [`Dir::create_file`] does) to be removed when this handle closes: with
/// POSIX semantics (`FileDispositionInfoEx`, the name goes at once even if
/// others hold it open) where the file system supports it, else the legacy
/// delete-on-close (`FileDispositionInfo`, the name goes with the last handle).
pub(crate) fn delete_on_close(file: &File) -> io::Result<()> {
    let handle = HANDLE(file.as_raw_handle());
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0,
        ),
    };
    // SAFETY: the handle is open; `ex` is valid for the size passed.
    let posix = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&ex as *const FILE_DISPOSITION_INFO_EX).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if posix.is_ok() {
        return Ok(());
    }
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle is open; `info` is valid for the size passed.
    unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(win_error)
}

/// `NtCreateFile` of the single component (or stream suffix) `name`, already
/// checked, relative to the handle `root`.
fn open_below(
    root: &File,
    name: &OsStr,
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: u32,
) -> io::Result<File> {
    open_below_with(root, name, access, share, disposition, options, None)
}

/// [`open_below`] with the security descriptor `security` (none: the
/// inherited one) for an entry it creates.
fn open_below_with(
    root: &File,
    name: &OsStr,
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: u32,
    security: Option<&Descriptor>,
) -> io::Result<File> {
    let mut wide: Vec<u16> = name.encode_wide().collect();
    let len =
        u16::try_from(wide.len() * 2).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let object_name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: PWSTR(wide.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(root.as_raw_handle()),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: security.map_or(std::ptr::null(), Descriptor::as_ptr),
        ..Default::default()
    };
    let mut handle = HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    let file_attributes: FILE_FLAGS_AND_ATTRIBUTES = FILE_ATTRIBUTE_NORMAL;
    // SAFETY: every pointer is valid for the call (`object_name` and the
    // `wide` buffer it points to outlive it, and so does the borrowed security
    // descriptor); the root handle is open for the lifetime of `root`.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut status_block,
            None,
            file_attributes,
            share,
            disposition,
            NTCREATEFILE_CREATE_OPTIONS(options | FILE_SYNCHRONOUS_IO_NONALERT.0),
            None,
            0,
        )
    };
    nt_result(status)?;
    // SAFETY: a successful `NtCreateFile` returns a new handle we own.
    Ok(unsafe { File::from_raw_handle(handle.0 as RawHandle) })
}

/// Access asked for a folder: list it, read its attributes, open below it.
fn dir_access() -> FILE_ACCESS_RIGHTS {
    FILE_GENERIC_READ | FILE_TRAVERSE
}

/// `InvalidInput` for a name that is not exactly one path component: "",
/// ".", "..", or one holding '\\', '/' or NUL; ':' (a stream suffix such as
/// ":Zone.Identifier") only when `allow_stream` (only [`create_stream`]).
pub(crate) fn check_component(name: &OsStr, allow_stream: bool) -> io::Result<()> {
    let wide: Vec<u16> = name.encode_wide().collect();
    let dot = b'.' as u16;
    let bad = wide.is_empty()
        || wide == [dot]
        || wide == [dot, dot]
        || wide.iter().any(|&c| {
            c == b'\\' as u16 || c == b'/' as u16 || c == 0 || (c == b':' as u16 && !allow_stream)
        });
    if bad {
        Err(io::Error::from(io::ErrorKind::InvalidInput))
    } else {
        Ok(())
    }
}

/// An `NTSTATUS` as an `io::Error` carrying the matching Win32 code (so that
/// `kind()` and `raw_os_error()` mean what they do for std errors).
fn nt_result(status: NTSTATUS) -> io::Result<()> {
    if status.0 >= 0 {
        return Ok(());
    }
    // SAFETY: a pure conversion with no pointer argument.
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(code as i32))
}

/// A `windows` error as an `io::Error` carrying the Win32 code (so that
/// `kind()` and `raw_os_error()` mean what they do for std errors).
pub(crate) fn win_error(e: ::windows::core::Error) -> io::Error {
    let hr = e.code().0 as u32;
    // HRESULT_FROM_WIN32: 0x8007_xxxx carries the Win32 code in the low word.
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((hr & 0xFFFF) as i32)
    } else {
        io::Error::from(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn component_checks_refuse_separators_and_dots() {
        for bad in ["a\\b", "a/b", "..", ".", "", "a\0b"] {
            for stream in [false, true] {
                let e = check_component(OsStr::new(bad), stream).unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
            }
        }
        assert!(check_component(OsStr::new("f:Zone.Identifier"), false).is_err());
        check_component(OsStr::new("f:Zone.Identifier"), true).unwrap();
        check_component(OsStr::new("a b.txt"), false).unwrap();
        check_component(OsStr::new("..."), false).unwrap();
    }

    #[test]
    fn relative_create_refuses_an_existing_name_and_a_case_alias() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.txt"), "a").unwrap();
        let dir = Dir::open_path(tmp.path()).unwrap();
        let e = dir.create_file(OsStr::new("A.txt")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        let e = dir.create_file(OsStr::new("a.txt")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"a");
        let e = dir.create_dir(OsStr::new("A.TXT")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn relative_opens_create_read_and_map_errors() {
        use std::io::{Read, Write};
        let tmp = tempfile::tempdir().unwrap();
        let root = Dir::open_path(tmp.path()).unwrap();
        let sub = root.create_dir(OsStr::new("sub")).unwrap();
        let f = sub.create_file(OsStr::new("f.txt")).unwrap();
        (&f).write_all(b"hello").unwrap();
        create_stream(&f, OsStr::new(":Zone.Identifier"))
            .unwrap()
            .write_all(b"[ZoneTransfer]")
            .unwrap();
        // While it is open, others may read it, never write it.
        let p = tmp.path().join("sub").join("f.txt");
        assert_eq!(fs::read(&p).unwrap(), b"hello");
        let e = fs::OpenOptions::new().write(true).open(&p).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(32)); // ERROR_SHARING_VIOLATION
        drop(f);
        // A stream name is refused by `create_file`.
        let e = sub
            .create_file(OsStr::new("g.txt:Zone.Identifier"))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let sub = root.open_dir(OsStr::new("SUB")).unwrap();
        let mut s = String::new();
        sub.open_file(OsStr::new("f.txt"), false)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "hello");
        assert_eq!(
            fs::read(tmp.path().join("sub").join("f.txt:Zone.Identifier")).unwrap(),
            b"[ZoneTransfer]"
        );
        let e = sub.open_file(OsStr::new("missing"), false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        let e = sub.open_dir(OsStr::new("f.txt")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotADirectory);
        let e = Dir::open_path(&tmp.path().join("sub").join("f.txt")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotADirectory);
        // A folder opens through `open_file` too (the caller inspects it).
        let as_file = root.open_file(OsStr::new("sub"), false).unwrap();
        assert!(Dir::from_file(as_file).is_ok());
        let e = sub.open_file(OsStr::new("..\\sub"), false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    /// What NTFS does with `f:Zone.Identifier` when `f` is absent (Task 6,
    /// review amendment 7): it creates `f` too, empty, holding that stream. So a
    /// mark created first would make the name `f` exist before its exclusive
    /// creation; the receive side creates `f` first and the stream on its handle.
    #[test]
    fn a_stream_of_a_missing_file_creates_the_file() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        // By path, as `create_file` refuses stream names. String concatenation:
        // `Path::join` would read a one-letter name before ':' as a drive.
        let mut stream = tmp.path().join("ff").into_os_string();
        stream.push(":Zone.Identifier");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stream)
            .unwrap()
            .write_all(b"mark")
            .unwrap();
        let f = tmp.path().join("ff");
        let meta = fs::symlink_metadata(&f).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.len(), 0);
        assert_eq!(fs::read(&stream).unwrap(), b"mark");
        // `f` now exists: its exclusive creation fails.
        let dir = Dir::open_path(tmp.path()).unwrap();
        let e = dir.create_file(OsStr::new("ff")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
    }

    /// What a held handle (shared read, write and delete, as every open here
    /// but a created file) allows others, on NTFS: the held folder or file can
    /// be renamed or deleted, but no folder above it can be renamed while it
    /// is open (`transfer::source` relies on this description).
    #[test]
    fn a_held_handle_blocks_renaming_its_ancestors_only() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        fs::create_dir_all(a.join("b").join("c")).unwrap();
        fs::write(a.join("b").join("f"), "f").unwrap();
        let root = Dir::open_path(tmp.path()).unwrap();

        // A held folder: renamed itself, its parent and grandparent stay put.
        let b = root
            .open_dir(OsStr::new("a"))
            .unwrap()
            .open_dir(OsStr::new("b"))
            .unwrap();
        fs::rename(a.join("b"), a.join("b2")).unwrap();
        assert!(fs::rename(&a, tmp.path().join("a2")).is_err());
        drop(b);
        fs::rename(a.join("b2"), a.join("b")).unwrap();
        fs::rename(&a, tmp.path().join("a2")).unwrap();
        fs::rename(tmp.path().join("a2"), &a).unwrap();

        // A held file: renamed or deleted itself, its folders stay put.
        let f = Dir::open_path(&a.join("b"))
            .unwrap()
            .open_file(OsStr::new("f"), false)
            .unwrap();
        fs::rename(a.join("b").join("f"), a.join("b").join("g")).unwrap();
        assert!(fs::rename(a.join("b"), a.join("b2")).is_err());
        assert!(fs::rename(&a, tmp.path().join("a2")).is_err());
        fs::remove_file(a.join("b").join("g")).unwrap();
        drop(f);
        fs::rename(&a, tmp.path().join("a2")).unwrap();
    }

    #[test]
    fn identity_fallback_is_narrow() {
        use ::windows::core::{Error, HRESULT};
        let not_found = win_error(Error::from(HRESULT::from_win32(2)));
        assert_eq!(not_found.kind(), io::ErrorKind::NotFound);
        assert_eq!(not_found.raw_os_error(), Some(2));
        for code in [87, 50] {
            let e = win_error(Error::from(HRESULT::from_win32(code)));
            assert!(e.raw_os_error().is_some_and(class_unsupported));
        }
        // Access denied, sharing violation, not found: not a reason to fall back.
        for code in [5, 32, 2] {
            let e = win_error(Error::from(HRESULT::from_win32(code)));
            assert!(!e.raw_os_error().is_some_and(class_unsupported));
        }
        // On NTFS the 128-bit id is used and differs between two files.
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::write(&a, "a").unwrap();
        fs::write(&b, "b").unwrap();
        let ia = identity(&File::open(&a).unwrap()).unwrap();
        let ib = identity(&File::open(&b).unwrap()).unwrap();
        assert_ne!(ia, ib);
        assert_eq!(ia, identity(&File::open(&a).unwrap()).unwrap());
    }

    #[test]
    fn identities_tell_files_apart() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a"), "1").unwrap();
        fs::write(tmp.path().join("b"), "1").unwrap();
        let dir = Dir::open_path(tmp.path()).unwrap();
        let id = |n: &str| identity(&dir.open_file(OsStr::new(n), false).unwrap()).unwrap();
        assert_eq!(id("a"), id("A"));
        assert_ne!(id("a"), id("b"));
        assert_eq!(
            identity(dir.as_file()).unwrap(),
            identity(Dir::open_path(tmp.path()).unwrap().as_file()).unwrap()
        );
    }

    #[test]
    fn a_stream_is_created_on_the_file_its_handle_holds() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let dir = Dir::open_path(tmp.path()).unwrap();
        let file = dir.create_file(OsStr::new("ff")).unwrap();
        // The name moves away and another file takes it: the stream still goes
        // on the file the handle holds.
        fs::rename(tmp.path().join("ff"), tmp.path().join("moved")).unwrap();
        fs::write(tmp.path().join("ff"), "other").unwrap();
        create_stream(&file, OsStr::new(":Zone.Identifier"))
            .unwrap()
            .write_all(b"mark")
            .unwrap();
        assert_eq!(
            fs::read(tmp.path().join("moved:Zone.Identifier")).unwrap(),
            b"mark"
        );
        assert!(fs::metadata(tmp.path().join("ff:Zone.Identifier")).is_err());
        // It must not exist yet, and must be a stream suffix.
        let e = create_stream(&file, OsStr::new(":Zone.Identifier")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        for bad in ["Zone.Identifier", "x:Zone.Identifier", ":a\\b", ""] {
            let e = create_stream(&file, OsStr::new(bad)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
        // A created file can delete itself; with POSIX semantics (NTFS) its
        // name goes when this handle closes, even while a reader holds it.
        let reader = fs::File::open(tmp.path().join("moved")).unwrap();
        delete_on_close(&file).unwrap();
        drop(file);
        assert!(fs::symlink_metadata(tmp.path().join("moved")).is_err());
        drop(reader);
        assert_eq!(fs::read(tmp.path().join("ff")).unwrap(), b"other");
    }

    #[test]
    fn listing_reports_names_sizes_and_reparse_tags() {
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("five"), "12345").unwrap();
        fs::create_dir(tmp.path().join("d")).unwrap();
        junction::create(tmp.path().join("d"), tmp.path().join("j")).unwrap();
        let dir = Dir::open_path(tmp.path()).unwrap();
        let mut seen = Vec::new();
        let r: Option<()> = dir
            .for_each(|l| {
                seen.push(l);
                ControlFlow::Continue(())
            })
            .unwrap();
        assert!(r.is_none());
        seen.sort_by(|a, b| a.name.cmp(&b.name));
        let names: Vec<_> = seen.iter().map(|l| l.name.clone()).collect();
        assert_eq!(names, ["d", "five", "j"]);
        const DIR: u32 = 0x10;
        const REPARSE: u32 = 0x400;
        assert_eq!(seen[0].attributes & (DIR | REPARSE), DIR);
        assert_eq!((seen[1].size, seen[1].attributes & DIR), (5, 0));
        assert_eq!(seen[2].attributes & (DIR | REPARSE), DIR | REPARSE);
        assert_eq!(seen[2].reparse_tag, IO_REPARSE_TAG_MOUNT_POINT);

        // Opened without following, the junction is itself (a reparse point);
        // followed, it is the folder it points to.
        let j = tmp.path().join("j");
        let own = Dir::open_path_no_follow(&j).unwrap();
        let target = Dir::open_path(&j).unwrap();
        let attrs = |d: &Dir| d.as_file().metadata().unwrap().file_attributes();
        assert_eq!(attrs(&own) & REPARSE, REPARSE);
        assert_eq!(attrs(&target) & REPARSE, 0);
        assert_eq!(
            attrs(&dir.open_dir(OsStr::new("j")).unwrap()) & REPARSE,
            REPARSE
        );

        // An empty folder lists nothing ("." and ".." are skipped).
        let d = dir.open_dir(OsStr::new("d")).unwrap();
        assert_eq!(d.for_each(|_| ControlFlow::Break(())).unwrap(), None::<()>);
    }

    #[test]
    fn enumeration_streams_and_stops_when_asked() {
        let tmp = tempfile::tempdir().unwrap();
        // More entries than one kernel buffer holds.
        for i in 0..2_000 {
            fs::File::create(tmp.path().join(format!("file-with-a-long-name-{i:05}"))).unwrap();
        }
        let dir = Dir::open_path(tmp.path()).unwrap();
        let mut all = 0;
        dir.for_each(|_| {
            all += 1;
            ControlFlow::<()>::Continue(())
        })
        .unwrap();
        assert_eq!(all, 2_000);
        let mut calls = 0;
        let r = dir
            .for_each(|_| {
                calls += 1;
                if calls == 1_500 {
                    ControlFlow::Break(calls)
                } else {
                    ControlFlow::Continue(())
                }
            })
            .unwrap();
        assert_eq!((r, calls), (Some(1_500), 1_500));
        // Each call restarts the enumeration.
        let mut again = 0;
        dir.for_each(|_| {
            again += 1;
            ControlFlow::<()>::Continue(())
        })
        .unwrap();
        assert_eq!(again, 2_000);
    }
}
