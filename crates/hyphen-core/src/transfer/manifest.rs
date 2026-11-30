//! Names and manifests of the files and folders of an offer. Everything here
//! comes from peers on the receiving side, so every rule is checked before a
//! single path is built.

use std::collections::HashMap;
use std::fmt;

use hyphen_proto::v1::{FileEntry as WireEntry, FileList};

use super::{
    HASH_LEN, MAX_DEPTH, MAX_ENTRIES, MAX_NAME_UNITS, MAX_REL_PATH_UNITS, MAX_TRANSFER_BYTES,
};
use crate::discovery::is_unsafe_name_char;

/// Characters Windows refuses in a file name (besides those below U+0020).
const FORBIDDEN_CHARS: &str = "<>:\"/\\|?*";

/// One component is acceptable as a Windows file or folder name:
/// 1..=`MAX_NAME_UNITS` UTF-16 units; not `.` or `..`; no character below
/// U+0020, none of `< > : " / \ | ? *`, none for which `is_unsafe_name_char`
/// holds; does not end with `.` or space; and not a reserved DOS device name
/// (`CON PRN AUX NUL COM0-9 LPT0-9 CONIN$ CONOUT$`, also with `¹ ² ³` as the
/// digit), compared on the part before the first `.` with trailing spaces
/// removed, ASCII-case-insensitively.
pub fn name_allowed(name: &str) -> bool {
    let units = name.encode_utf16().count();
    if units == 0 || units > MAX_NAME_UNITS || name == "." || name == ".." {
        return false;
    }
    if name
        .chars()
        .any(|c| c < '\u{20}' || FORBIDDEN_CHARS.contains(c) || is_unsafe_name_char(c))
    {
        return false;
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    !is_reserved_device(stem)
}

/// `stem` is a reserved DOS device name (see [`name_allowed`]).
fn is_reserved_device(stem: &str) -> bool {
    // The longest reserved name is `CONOUT$` (7 chars): anything longer is
    // skipped without allocating.
    if stem.chars().nth(7).is_some() {
        return false;
    }
    let up: String = stem
        .chars()
        .map(|c| match c {
            '¹' => '1',
            '²' => '2',
            '³' => '3',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    match up.as_bytes() {
        b"CON" | b"PRN" | b"AUX" | b"NUL" | b"CONIN$" | b"CONOUT$" => true,
        [b'C', b'O', b'M', d] | [b'L', b'P', b'T', d] => d.is_ascii_digit(),
        _ => false,
    }
}

/// Depth 1..=`MAX_DEPTH`, every component allowed, joined length within
/// `MAX_REL_PATH_UNITS`. Allocates nothing.
fn path_shape_ok(path: &[String]) -> bool {
    if path.is_empty() || path.len() > MAX_DEPTH {
        return false;
    }
    let mut units = path.len() - 1; // the `\` separators
    for c in path {
        if !name_allowed(c) {
            return false;
        }
        // At most MAX_DEPTH components of at most MAX_NAME_UNITS each: no overflow.
        units += c.encode_utf16().count();
    }
    units <= MAX_REL_PATH_UNITS
}

#[derive(Clone, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File {
        size: u64,
        /// BLAKE3 of the content; `None` in a large manifest ([`FileManifest::is_large`]).
        hash: Option<[u8; HASH_LEN]>,
    },
}

impl fmt::Debug for EntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryKind::Dir => f.write_str("Dir"),
            EntryKind::File { size, .. } => f
                .debug_struct("File")
                .field("size", size)
                .finish_non_exhaustive(),
        }
    }
}

/// One file or folder; `path` is relative to the offer root, one component each.
#[derive(Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub path: Vec<String>,
    pub kind: EntryKind,
}

impl fmt::Debug for FileEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileEntry")
            .field("depth", &self.path.len())
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    /// More than `MAX_ENTRIES` entries; or, in all, more than
    /// `MAX_TRANSFER_BYTES` with hashes, or than a `u64` holds without.
    TooLarge,
    /// Any other rule is broken.
    Invalid,
}

/// A manifest that satisfies every rule below; only `new` / `from_proto` build one.
///
/// Rules: at least one entry; at most `MAX_ENTRIES` (else `TooLarge`); either
/// every file has a hash or none has (a mix is `Invalid`); file sizes summed
/// with `checked_add`, at most `MAX_TRANSFER_BYTES` with hashes and any `u64`
/// without (a large manifest, [`is_large`](Self::is_large)), else `TooLarge`;
/// every path of depth 1..=`MAX_DEPTH`, every component [`name_allowed`],
/// joined length at most `MAX_REL_PATH_UNITS`; an entry of depth > 1 has its
/// exact parent as an earlier `Dir` entry; no two paths equal after
/// `to_uppercase()` of each component. `Invalid` wins over `TooLarge`, except
/// that the cross-entry rules (parents, duplicates, the mix) are not evaluated
/// beyond `MAX_ENTRIES` entries, which bounds the memory a hostile list can
/// cost.
#[derive(Clone, PartialEq, Eq)]
pub struct FileManifest {
    entries: Vec<FileEntry>,
    total: u64,
}

impl fmt::Debug for FileManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileManifest")
            .field("entries", &self.entries.len())
            .field("total_bytes", &self.total)
            .finish()
    }
}

impl FileManifest {
    pub fn new(entries: Vec<FileEntry>) -> Result<FileManifest, ManifestError> {
        if entries.is_empty() {
            return Err(ManifestError::Invalid);
        }
        // Pass 1, per entry, no allocation.
        if !entries.iter().all(|e| path_shape_ok(&e.path)) {
            return Err(ManifestError::Invalid);
        }
        if entries.len() > MAX_ENTRIES {
            return Err(ManifestError::TooLarge);
        }
        FileManifest::new_checked(entries)
    }

    /// Pass 2 and the size cap, for entries that already passed pass 1: not
    /// empty, every path `path_shape_ok`, at most `MAX_ENTRIES`.
    fn new_checked(entries: Vec<FileEntry>) -> Result<FileManifest, ManifestError> {
        debug_assert!(!entries.is_empty() && entries.len() <= MAX_ENTRIES);
        let mut total = Some(0u64);
        let (mut hashed, mut unhashed) = (false, false);
        for e in &entries {
            if let EntryKind::File { size, hash } = e.kind {
                total = total.and_then(|t| t.checked_add(size));
                match hash {
                    Some(_) => hashed = true,
                    None => unhashed = true,
                }
            }
        }
        if hashed && unhashed {
            return Err(ManifestError::Invalid);
        }
        // Pass 2, across entries: parents and case-insensitive duplicates.
        let mut seen: HashMap<Vec<String>, usize> = HashMap::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            let key: Vec<String> = e.path.iter().map(|c| c.to_uppercase()).collect();
            let parent_key = &key[..key.len() - 1];
            if !parent_key.is_empty() {
                let parent_ok = seen.get(parent_key).is_some_and(|&j| {
                    let p = &entries[j];
                    p.kind == EntryKind::Dir && p.path[..] == e.path[..e.path.len() - 1]
                });
                if !parent_ok {
                    return Err(ManifestError::Invalid);
                }
            }
            if seen.insert(key, i).is_some() {
                return Err(ManifestError::Invalid);
            }
        }
        // Only the one-stream download is capped: it needs the hashes.
        let cap = if unhashed {
            u64::MAX
        } else {
            MAX_TRANSFER_BYTES
        };
        match total {
            Some(total) if total <= cap => Ok(FileManifest { entries, total }),
            _ => Err(ManifestError::TooLarge),
        }
    }

    /// The rules of [`new`](Self::new), plus: `Dir` entries have size 0 and an
    /// empty hash, files a hash of exactly `HASH_LEN` bytes or none (empty);
    /// else `Invalid`.
    pub fn from_proto(list: &FileList) -> Result<FileManifest, ManifestError> {
        if list.entries.is_empty() {
            return Err(ManifestError::Invalid);
        }
        // Pass 1 (plus the wire kind rules) on the wire list itself, before
        // anything is copied out of it.
        for w in &list.entries {
            let kind_ok = if w.dir {
                w.size == 0 && w.blake3.is_empty()
            } else {
                w.blake3.is_empty() || w.blake3.len() == HASH_LEN
            };
            if !kind_ok || !path_shape_ok(&w.path) {
                return Err(ManifestError::Invalid);
            }
        }
        if list.entries.len() > MAX_ENTRIES {
            return Err(ManifestError::TooLarge);
        }
        let entries = list
            .entries
            .iter()
            .map(entry_from_wire)
            .collect::<Option<Vec<_>>>()
            .ok_or(ManifestError::Invalid)?;
        FileManifest::new_checked(entries)
    }

    pub fn to_proto(&self) -> FileList {
        FileList {
            entries: self
                .entries
                .iter()
                .map(|e| match &e.kind {
                    EntryKind::Dir => WireEntry {
                        path: e.path.clone(),
                        dir: true,
                        size: 0,
                        blake3: Vec::new(),
                    },
                    EntryKind::File { size, hash } => WireEntry {
                        path: e.path.clone(),
                        dir: false,
                        size: *size,
                        blake3: hash.map_or_else(Vec::new, |h| h.to_vec()),
                    },
                })
                .collect(),
        }
    }

    pub fn entries(&self) -> &[FileEntry] {
        &self.entries
    }

    /// Sum of the file sizes: at most `MAX_TRANSFER_BYTES`, unless the manifest
    /// [`is_large`](Self::is_large), where any `u64` is possible.
    pub fn total_bytes(&self) -> u64 {
        self.total
    }

    /// A large manifest: its files carry no hash (none does, or all do). A
    /// manifest without any file (folders alone) is not large.
    pub fn is_large(&self) -> bool {
        // The files agree, so the first one tells.
        self.files()
            .next()
            .is_some_and(|(_, _, hash)| hash.is_none())
    }

    /// Files only, in manifest order (the order of `all_files` bytes; `file_index` indexes it).
    pub fn files(&self) -> impl Iterator<Item = (&[String], u64, Option<&[u8; HASH_LEN]>)> {
        self.entries.iter().filter_map(|e| match &e.kind {
            EntryKind::File { size, hash } => Some((e.path.as_slice(), *size, hash.as_ref())),
            EntryKind::Dir => None,
        })
    }

    /// Indices into `entries()` of the top-level entries (what CF_HDROP lists).
    pub fn top_level(&self) -> impl Iterator<Item = usize> + '_ {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.path.len() == 1)
            .map(|(i, _)| i)
    }
}

/// The wire entry as a [`FileEntry`] (an empty hash is no hash); `None` for a
/// bad hash length. That case is unreachable from `from_proto`, which checks
/// the hash length first; the `None` is kept defensively instead of a panic.
fn entry_from_wire(w: &WireEntry) -> Option<FileEntry> {
    let kind = if w.dir {
        EntryKind::Dir
    } else {
        let hash = if w.blake3.is_empty() {
            None
        } else {
            Some(w.blake3.as_slice().try_into().ok()?)
        };
        EntryKind::File { size: w.size, hash }
    };
    Some(FileEntry {
        path: w.path.clone(),
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::{ImageRef, MAX_TRANSFER_BYTES};
    use hyphen_proto::v1::{FileEntry as WireEntry, FileList, ImageRef as WireImage};

    fn path(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| s.to_string()).collect()
    }
    fn dir(p: &[&str]) -> FileEntry {
        FileEntry {
            path: path(p),
            kind: EntryKind::Dir,
        }
    }
    fn file(p: &[&str], size: u64) -> FileEntry {
        FileEntry {
            path: path(p),
            kind: EntryKind::File {
                size,
                hash: Some([1; 32]),
            },
        }
    }
    fn large_file(p: &[&str], size: u64) -> FileEntry {
        FileEntry {
            path: path(p),
            kind: EntryKind::File { size, hash: None },
        }
    }

    #[test]
    fn large_manifest_has_no_hash_and_no_size_cap() {
        let m = FileManifest::new(vec![
            dir(&["d"]),
            large_file(&["d", "a"], 6 << 30),
            large_file(&["b"], 0),
        ])
        .unwrap();
        assert!(m.is_large());
        assert_eq!(m.total_bytes(), 6 << 30);
        assert_eq!(
            m.files()
                .map(|(_, size, hash)| (size, hash))
                .collect::<Vec<_>>(),
            vec![(6 << 30, None), (0, None)]
        );
        assert!(m.to_proto().entries.iter().all(|w| w.blake3.is_empty()));
        assert_eq!(FileManifest::from_proto(&m.to_proto()), Ok(m));
        // A total of exactly u64::MAX still fits.
        let max = FileManifest::new(vec![large_file(&["a"], u64::MAX)]).unwrap();
        assert_eq!(max.total_bytes(), u64::MAX);
        // Folders alone have no file without a hash: not large.
        assert!(!FileManifest::new(vec![dir(&["d"])]).unwrap().is_large());
    }

    #[test]
    fn hashed_and_unhashed_files_cannot_mix() {
        for mixed in [
            vec![file(&["a"], 1), large_file(&["b"], 1)],
            vec![large_file(&["a"], 1), file(&["b"], 1)],
            // Invalid wins over a size error, whichever rule the sizes would break.
            vec![file(&["a"], MAX_TRANSFER_BYTES + 1), large_file(&["b"], 1)],
            vec![large_file(&["a"], u64::MAX), file(&["b"], 1)],
        ] {
            assert_eq!(FileManifest::new(mixed), Err(ManifestError::Invalid));
        }
    }

    #[test]
    fn large_total_overflow_is_too_large() {
        assert_eq!(
            FileManifest::new(vec![large_file(&["a"], u64::MAX), large_file(&["b"], 1)]),
            Err(ManifestError::TooLarge)
        );
    }

    #[test]
    fn hashed_manifest_keeps_the_v1_cap() {
        assert_eq!(
            FileManifest::new(vec![file(&["a"], MAX_TRANSFER_BYTES + 1)]),
            Err(ManifestError::TooLarge)
        );
        assert!(!FileManifest::new(vec![file(&["a"], 1)]).unwrap().is_large());
    }

    #[test]
    fn wire_hash_must_be_empty_or_full() {
        let wire = |hashes: &[usize]| FileList {
            entries: hashes
                .iter()
                .enumerate()
                .map(|(i, &len)| WireEntry {
                    path: vec![format!("f{i}")],
                    dir: false,
                    size: 1,
                    blake3: vec![2; len],
                })
                .collect(),
        };
        let bad_lists: [&[usize]; 7] = [&[1], &[5], &[31], &[33], &[0, 5], &[0, 32], &[32, 0]];
        for bad in bad_lists {
            assert_eq!(
                FileManifest::from_proto(&wire(bad)),
                Err(ManifestError::Invalid),
                "{bad:?}"
            );
        }
        let large = FileManifest::from_proto(&wire(&[0, 0])).unwrap();
        assert!(large.is_large());
        assert_eq!(large.to_proto(), wire(&[0, 0]));
        assert!(!FileManifest::from_proto(&wire(&[32, 32]))
            .unwrap()
            .is_large());
    }

    #[test]
    fn legit_names_pass() {
        let long = "x".repeat(255);
        for n in [
            "a",
            "é",
            "日本語.txt",
            "🎉 fête.docx",
            ".gitignore",
            "a.b.c",
            " lead",
            "CONSOLE",
            "COM10",
            "nul1.txt",
            long.as_str(),
            // More legit names close to the reserved ones.
            "CON1",
            "COMX",
            "LPT",
            "AUXILIARY.txt",
            "xCON",
            "CON_",
            "COM¹0",
            "COM⁴",
            "CONIN",
            "CONOUT",
            "..a",
            "a..b",
            "...x",
            "~$doc.docx",
            "#!$%&'()+,;=@[]^_`{}~",
            "a\u{00A0}b",
        ] {
            assert!(name_allowed(n), "{n}");
        }
        // 255 UTF-16 units made of surrogate pairs (127 emoji = 254 units + 1).
        let pairs = format!("{}x", "🎉".repeat(127));
        assert!(name_allowed(&pairs));
    }

    #[test]
    fn hostile_names_fail() {
        for n in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "C:",
            "a:stream",
            "a\u{7}",
            "a\u{202e}txt.exe",
            "trail.",
            "trail ",
            "CON",
            "con.txt",
            "Nul ",
            "COM1",
            "lpt9.log",
            "COM¹",
            "CONOUT$",
            "a*b",
            "a?b",
            "a\"b",
            "a<b",
            "a|b",
        ] {
            assert!(!name_allowed(n), "{n:?}");
        }
        assert!(!name_allowed(&"x".repeat(256)));
    }

    #[test]
    fn hostile_names_exhaustive() {
        // Every reserved device name, any case, bare, with extensions, with
        // trailing spaces before the extension.
        let mut reserved: Vec<String> = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        for base in ["COM", "LPT"] {
            for d in [
                "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³",
            ] {
                reserved.push(format!("{base}{d}"));
            }
        }
        for r in &reserved {
            for v in [
                r.clone(),
                r.to_lowercase(),
                format!("{r}.txt"),
                format!("{}.tar.gz", r.to_lowercase()),
                format!("{r} .txt"),
                format!("{r}   .log"),
                format!("{r}."),
                format!("{r} "),
                format!("{r}.."),
            ] {
                assert!(!name_allowed(&v), "{v:?}");
            }
        }
        // Mixed case.
        for n in [
            "cOn",
            "Prn.x",
            "aUx",
            "nUl.dat",
            "Com3",
            "lPt7.txt",
            "conin$",
            "ConOut$.x",
        ] {
            assert!(!name_allowed(n), "{n:?}");
        }
        // Every character below U+0020, and each forbidden ASCII character, in
        // any position.
        let mut bad: Vec<char> = (0u32..0x20).filter_map(char::from_u32).collect();
        bad.extend(['<', '>', ':', '"', '/', '\\', '|', '?', '*', '\u{7F}']);
        // Control (C1) and bidi / invisible format characters.
        bad.extend([
            '\u{80}',
            '\u{9F}',
            '\u{AD}',
            '\u{61C}',
            '\u{180E}',
            '\u{200B}',
            '\u{200D}',
            '\u{200E}',
            '\u{200F}',
            '\u{2028}',
            '\u{2029}',
            '\u{202A}',
            '\u{202E}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{206F}',
            '\u{FEFF}',
            '\u{FFF9}',
            '\u{E0001}',
            '\u{E0041}',
        ]);
        for c in bad {
            for n in [
                format!("{c}"),
                format!("{c}a"),
                format!("a{c}"),
                format!("a{c}b.txt"),
            ] {
                assert!(!name_allowed(&n), "{n:?}");
            }
        }
        // Paths, drive letters, UNC, device namespaces, ADS.
        for n in [
            "C:\\x",
            "c:",
            "\\\\server\\share",
            "\\\\?\\C:\\x",
            "\\\\.\\COM1",
            "/etc/passwd",
            "../x",
            "..\\x",
            "a/..",
            "file.txt::$DATA",
            "file:Zone.Identifier",
            "NUL\u{0}",
            "a\u{0}b",
            "a\r\nb",
            "a\tb",
        ] {
            assert!(!name_allowed(n), "{n:?}");
        }
        // Trailing dots and spaces in any mix.
        for n in ["a. ", "a .", "a...", "a   ", " ", "  ", ". .", ".. ", " ."] {
            assert!(!name_allowed(n), "{n:?}");
        }
        // 256 UTF-16 units with surrogate pairs (128 emoji), although it is
        // only 128 chars.
        assert!(!name_allowed(&"🎉".repeat(128)));
    }

    #[test]
    fn name_rules_property() {
        // Names are built from parts whose verdict is known by construction,
        // never by re-parsing the name: a stem (reserved or near miss), a case
        // form, 0..=2 spaces, a suffix, optionally a letter glued onto the
        // stem, optionally one forbidden character injected. The expected
        // verdict follows from those choices alone.
        let mut reserved: Vec<String> = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        for base in ["COM", "LPT"] {
            for d in '0'..='9' {
                reserved.push(format!("{base}{d}"));
            }
            for d in ['¹', '²', '³'] {
                reserved.push(format!("{base}{d}"));
            }
        }
        let near_miss = [
            "CONSOLE", "COM10", "COM", "LPT", "CO", "NULL", "AUXX", "PRN2", "COM⁴", "LPT¹0",
            "CONIN", "CONOUT", "COMA", "CON$", "XCON", "CONOUT$$", "€", "a", "日本",
        ];
        // (suffix, the name then ends with '.' or ' ')
        let suffixes = [
            ("", false),
            (".txt", false),
            (".tar.gz", false),
            (".", true),
            ("..", true),
            (". ", true),
            (".txt.", true),
            (".txt ", true),
            (". x", false),
        ];
        let bad_chars = [
            '\u{0}', '\u{1F}', '<', '>', ':', '"', '/', '\\', '|', '?', '*', '\u{7F}', '\u{85}',
            '\u{202E}', '\u{2066}', '\u{200B}', '\u{FEFF}',
        ];
        let case_forms = |s: &str| -> [String; 3] {
            let alt: String = s
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_lowercase()
                    } else {
                        c
                    }
                })
                .collect();
            [s.to_string(), s.to_lowercase(), alt]
        };
        let stems = reserved
            .iter()
            .map(|s| (s.as_str(), true))
            .chain(near_miss.iter().map(|s| (*s, false)));
        let mut checked = 0;
        let mut pick = 0usize;
        for (stem, is_reserved) in stems {
            for cased in case_forms(stem) {
                for spaces in 0..=2 {
                    for (suffix, ends_bad) in suffixes {
                        for glued in [false, true] {
                            if glued && spaces > 0 {
                                continue;
                            }
                            let name = format!(
                                "{cased}{}{}{suffix}",
                                if glued { "Q" } else { "" },
                                " ".repeat(spaces)
                            );
                            let ends_bad = ends_bad || (suffix.is_empty() && spaces > 0);
                            let expected = !ends_bad && !(is_reserved && !glued);
                            assert_eq!(name_allowed(&name), expected, "{name:?}");
                            // The same name with one forbidden character inserted.
                            pick += 1;
                            let bad = bad_chars[pick % bad_chars.len()];
                            let chars: Vec<char> = name.chars().collect();
                            let at = pick % (chars.len() + 1);
                            let injected: String = chars[..at]
                                .iter()
                                .chain(std::iter::once(&bad))
                                .chain(&chars[at..])
                                .collect();
                            assert!(!name_allowed(&injected), "{injected:?}");
                            checked += 2;
                        }
                    }
                }
            }
        }
        assert!(checked > 5_000, "{checked}");
    }

    #[test]
    fn structure_rules() {
        assert!(FileManifest::new(vec![dir(&["d"]), file(&["d", "f"], 1)]).is_ok());
        assert_eq!(FileManifest::new(vec![]), Err(ManifestError::Invalid));
        assert_eq!(
            FileManifest::new(vec![file(&["d", "f"], 1)]),
            Err(ManifestError::Invalid)
        ); // orphan
        assert_eq!(
            FileManifest::new(vec![file(&["d"], 1), file(&["d", "f"], 1)]),
            Err(ManifestError::Invalid)
        ); // parent is a file
        assert_eq!(
            FileManifest::new(vec![file(&["..", "x"], 1)]),
            Err(ManifestError::Invalid)
        );
        // Parent listed after the child.
        assert_eq!(
            FileManifest::new(vec![file(&["d", "f"], 1), dir(&["d"])]),
            Err(ManifestError::Invalid)
        );
        // Parent differs only by case: refused (the scanner keeps exact names).
        assert_eq!(
            FileManifest::new(vec![dir(&["D"]), file(&["d", "f"], 1)]),
            Err(ManifestError::Invalid)
        );
        // Empty path, empty component, hostile component deep inside.
        assert_eq!(
            FileManifest::new(vec![file(&[], 1)]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![dir(&["d"]), file(&["d", ""], 1)]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![dir(&["d"]), file(&["d", "CON.txt"], 1)]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![dir(&["d"]), file(&["d", "a:b"], 1)]),
            Err(ManifestError::Invalid)
        );
        // A component that hides a separator.
        assert_eq!(
            FileManifest::new(vec![file(&["d\\f"], 1)]),
            Err(ManifestError::Invalid)
        );

        // Depth: a chain of 32 dirs (plus nothing) is Ok, 33 is Invalid.
        let chain = |n: usize| -> Vec<FileEntry> {
            (1..=n)
                .map(|d| FileEntry {
                    path: vec!["d".to_string(); d],
                    kind: EntryKind::Dir,
                })
                .collect()
        };
        assert!(FileManifest::new(chain(MAX_DEPTH)).is_ok());
        assert_eq!(
            FileManifest::new(chain(MAX_DEPTH + 1)),
            Err(ManifestError::Invalid)
        );

        // Joined length: 160 units Ok, 161 Invalid ("aaaa…\b…").
        let a = "a".repeat(100);
        let b59 = "b".repeat(59); // 100 + 1 + 59 = 160
        let b60 = "b".repeat(60);
        assert!(FileManifest::new(vec![dir(&[&a]), file(&[&a, &b59], 1)]).is_ok());
        assert_eq!(
            FileManifest::new(vec![dir(&[&a]), file(&[&a, &b60], 1)]),
            Err(ManifestError::Invalid)
        );
        assert!(FileManifest::new(vec![file(&[&"c".repeat(160)], 1)]).is_ok());
        assert_eq!(
            FileManifest::new(vec![file(&[&"c".repeat(161)], 1)]),
            Err(ManifestError::Invalid)
        );
        // UTF-16 units, not bytes nor chars: 80 emoji = 160 units Ok, 81 not.
        assert!(FileManifest::new(vec![file(&[&"🎉".repeat(80)], 1)]).is_ok());
        assert_eq!(
            FileManifest::new(vec![file(&[&"🎉".repeat(81)], 1)]),
            Err(ManifestError::Invalid)
        );
        // Empty files and empty folders are fine.
        assert!(FileManifest::new(vec![file(&["empty"], 0)]).is_ok());
        assert!(FileManifest::new(vec![dir(&["empty"])]).is_ok());
    }

    #[test]
    fn case_duplicates_only_within_one_folder() {
        assert_eq!(
            FileManifest::new(vec![file(&["A.txt"], 1), file(&["a.TXT"], 1)]),
            Err(ManifestError::Invalid)
        );
        assert!(FileManifest::new(vec![
            dir(&["x"]),
            dir(&["y"]),
            file(&["x", "a"], 1),
            file(&["y", "A"], 1)
        ])
        .is_ok());
        // Exact duplicates, file vs dir, nested, non-ASCII case folding.
        assert_eq!(
            FileManifest::new(vec![file(&["a"], 1), file(&["a"], 1)]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![dir(&["a"]), file(&["A"], 1)]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![dir(&["a"]), dir(&["a"])]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![
                dir(&["d"]),
                file(&["d", "x"], 1),
                file(&["d", "X"], 1)
            ]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![file(&["été"], 1), file(&["ÉTÉ"], 1)]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![file(&["straße"], 1), file(&["STRASSE"], 1)]),
            Err(ManifestError::Invalid)
        );
        // The same name in different folders and at different depths is fine.
        assert!(FileManifest::new(vec![
            dir(&["a"]),
            dir(&["a", "a"]),
            file(&["a", "a", "a"], 1)
        ])
        .is_ok());
    }

    #[test]
    fn caps_are_too_large() {
        let m = MAX_TRANSFER_BYTES;
        assert!(FileManifest::new(vec![file(&["a"], m)]).is_ok());
        assert_eq!(
            FileManifest::new(vec![file(&["a"], m), file(&["b"], 1)]),
            Err(ManifestError::TooLarge)
        );
        assert_eq!(
            FileManifest::new(vec![file(&["a"], u64::MAX), file(&["b"], u64::MAX)]),
            Err(ManifestError::TooLarge)
        );
        assert_eq!(
            FileManifest::new(vec![file(&["a"], m + 1)]),
            Err(ManifestError::TooLarge)
        );
        // Overflow back to a small total must not wrap: u64::MAX + 2 == 1.
        assert_eq!(
            FileManifest::new(vec![file(&["a"], u64::MAX), file(&["b"], 2)]),
            Err(ManifestError::TooLarge)
        );
        // Invalid wins over a size error.
        assert_eq!(
            FileManifest::new(vec![file(&["a"], u64::MAX), file(&["A"], 1)]),
            Err(ManifestError::Invalid)
        );
        assert_eq!(
            FileManifest::new(vec![file(&["a"], u64::MAX), file(&["x", "y"], 1)]),
            Err(ManifestError::Invalid)
        );

        let files = |n: usize| -> Vec<FileEntry> {
            (0..n).map(|i| file(&[&format!("f{i:05}")], 0)).collect()
        };
        // F19: 10 000 files dropped directly Ok; one folder + 10 000 files TooLarge.
        let ok = FileManifest::new(files(MAX_ENTRIES)).unwrap();
        assert_eq!(ok.entries().len(), MAX_ENTRIES);
        assert_eq!(
            FileManifest::new(files(MAX_ENTRIES + 1)),
            Err(ManifestError::TooLarge)
        );
        let mut with_dir = vec![dir(&["d"])];
        with_dir.extend((0..MAX_ENTRIES).map(|i| file(&["d", &format!("f{i:05}")], 0)));
        assert_eq!(FileManifest::new(with_dir), Err(ManifestError::TooLarge));
        // A hostile component still wins over the entry count.
        let mut bad = files(MAX_ENTRIES + 1);
        bad[MAX_ENTRIES].path = path(&[".."]);
        assert_eq!(FileManifest::new(bad), Err(ManifestError::Invalid));
    }

    #[test]
    fn proto_roundtrip_and_wire_checks() {
        let entries = vec![
            dir(&["d"]),
            FileEntry {
                path: path(&["d", "f"]),
                kind: EntryKind::File {
                    size: 7,
                    hash: Some([9; 32]),
                },
            },
            file(&["g"], 5),
            dir(&["d", "sub"]),
        ];
        let m = FileManifest::new(entries.clone()).unwrap();
        assert_eq!(m.entries(), entries.as_slice());
        assert_eq!(m.total_bytes(), 12);
        let wire = m.to_proto();
        assert_eq!(wire.entries.len(), 4);
        assert!(
            wire.entries[0].dir && wire.entries[0].size == 0 && wire.entries[0].blake3.is_empty()
        );
        assert_eq!(wire.entries[1].blake3, vec![9; 32]);
        assert_eq!(FileManifest::from_proto(&wire), Ok(m.clone()));
        let files: Vec<_> = m.files().collect();
        assert_eq!(
            files,
            vec![
                (path(&["d", "f"]).as_slice(), 7, Some(&[9; 32])),
                (path(&["g"]).as_slice(), 5, Some(&[1; 32])),
            ]
        );
        assert_eq!(m.top_level().collect::<Vec<_>>(), vec![0, 2]);

        let wf = |p: &[&str], size: u64, hash: Vec<u8>| WireEntry {
            path: path(p),
            dir: false,
            size,
            blake3: hash,
        };
        let wd = |p: &[&str], size: u64, hash: Vec<u8>| WireEntry {
            path: path(p),
            dir: true,
            size,
            blake3: hash,
        };
        let list = |e: Vec<WireEntry>| FileList { entries: e };
        assert!(FileManifest::from_proto(&list(vec![wf(&["a"], 1, vec![0; 32])])).is_ok());
        for bad in [
            vec![wf(&["a"], 1, vec![0; 31])],
            vec![wf(&["a"], 1, vec![0; 33])],
            vec![wd(&["d"], 5, vec![])],
            vec![wd(&["d"], 0, vec![0; 32])],
            vec![wd(&["d"], 0, vec![0])],
            vec![],
            vec![wf(&["a\\b"], 1, vec![0; 32])],
            vec![wf(&["d", "f"], 1, vec![0; 32])],
        ] {
            assert_eq!(
                FileManifest::from_proto(&list(bad)),
                Err(ManifestError::Invalid)
            );
        }
        // Wire size overflow and the caps.
        assert_eq!(
            FileManifest::from_proto(&list(vec![
                wf(&["a"], u64::MAX, vec![0; 32]),
                wf(&["b"], 1, vec![0; 32])
            ])),
            Err(ManifestError::TooLarge)
        );
        let many: Vec<WireEntry> = (0..=MAX_ENTRIES)
            .map(|i| wf(&[&format!("f{i:05}")], 0, vec![0; 32]))
            .collect();
        assert_eq!(
            FileManifest::from_proto(&list(many)),
            Err(ManifestError::TooLarge)
        );
        // Invalid wins on the wire too.
        assert_eq!(
            FileManifest::from_proto(&list(vec![
                wf(&["a"], u64::MAX, vec![0; 32]),
                wd(&["d"], 1, vec![])
            ])),
            Err(ManifestError::Invalid)
        );
    }

    #[test]
    fn image_ref_validation() {
        let good = WireImage {
            size: 1000,
            width: 640,
            height: 480,
            blake3: vec![3; 32],
        };
        let r = ImageRef::from_proto(&good).unwrap();
        assert_eq!(
            (r.size, r.width, r.height, r.hash),
            (1000, 640, 480, [3; 32])
        );
        assert_eq!(ImageRef::from_proto(&r.to_proto()), Some(r));
        assert_eq!(r.to_proto().blake3, vec![3; 32]);
        let max = WireImage {
            size: MAX_TRANSFER_BYTES,
            ..good.clone()
        };
        assert!(ImageRef::from_proto(&max).is_some());
        for bad in [
            WireImage {
                size: 0,
                ..good.clone()
            },
            WireImage {
                size: MAX_TRANSFER_BYTES + 1,
                ..good.clone()
            },
            WireImage {
                size: u64::MAX,
                ..good.clone()
            },
            WireImage {
                width: 16_385,
                ..good.clone()
            },
            WireImage {
                width: 0,
                ..good.clone()
            },
            WireImage {
                height: 0,
                ..good.clone()
            },
            WireImage {
                width: 16_384,
                height: 16_384,
                ..good.clone()
            }, // too many pixels
            WireImage {
                blake3: vec![3; 31],
                ..good.clone()
            },
            WireImage {
                blake3: vec![3; 33],
                ..good.clone()
            },
            WireImage {
                blake3: vec![],
                ..good.clone()
            },
        ] {
            assert_eq!(ImageRef::from_proto(&bad), None);
        }
        let dbg = format!("{r:?}");
        assert!(dbg.contains("640") && !dbg.contains("3, 3"), "{dbg}");
    }

    #[test]
    fn debug_never_prints_names() {
        let m =
            FileManifest::new(vec![dir(&["s3cret"]), file(&["s3cret", "s3cret.txt"], 42)]).unwrap();
        let dbg = format!("{m:?} {:?} {:?}", m.entries(), m.entries()[1].kind);
        assert!(!dbg.contains("s3cret"), "{dbg}");
        assert!(dbg.contains("42"), "{dbg}");
        assert!(!dbg.contains("1, 1"), "hash printed: {dbg}");
    }
}
