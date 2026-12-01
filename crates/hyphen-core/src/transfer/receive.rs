//! Receive side of a file transfer: every write stays inside
//! `<root>\<offer hex>-<local part>` (`root` is `%LOCALAPPDATA%\HyphenData\recus` in the
//! node), every received file is marked as coming from the Internet zone
//! (Mark-of-the-Web), and old offer folders are purged.
//!
//! Confinement: the names come from a validated [`FileManifest`]; `root`
//! (`recus`) and its parent (`HyphenData`) must be plain directories (no
//! link, junction or mount point); what is above `HyphenData` (the profile,
//! `%LOCALAPPDATA%`) is not checked, so a junctioned or redirected profile
//! works. Every write is handle-relative (`transfer::handle`): `HyphenData`
//! is opened without following, `recus` relative to its handle, the offer
//! folder is created relative to `recus`'s handle and every manifest folder
//! relative to its parent's handle; each file is created relative to its
//! folder's handle. Only the offer folder and the chain of folders last used
//! stay open (the manifest is pre-order); a folder reopened later is opened
//! relative to its open parent, without following, and must be the folder
//! made (file identity), else the download fails. Every folder and file is
//! created exclusively, so a name that resolves to something already there (a
//! case or 8.3 short-name alias) fails the whole download, which then removes
//! the offer folder. Each file's Mark-of-the-Web (`:Zone.Identifier`) is
//! created on the new file's own handle and written before any data byte;
//! while a file is being written nobody else can write it.
//!
//! Threat model: every component a peer controls is created fresh by this
//! module, and once `recus` is opened no path component is resolved again
//! for a write: on a local volume, a folder renamed or replaced by a junction
//! (by any local process) while the offer is filled can only move what is
//! written along with the folder itself, never redirect a write outside the
//! offer tree. A folder held open for the next write, the offer folder
//! included, must not have become a reparse point: an empty folder can be made
//! a junction in place (`FSCTL_SET_REPARSE_POINT`, same file id) while it is
//! held, as folder handles share write. [`OfferDir::finish`] then walks the
//! tree again from the offer folder's path, without following: every folder
//! and file must still be the one made (identity) and not a reparse point;
//! every folder of the tree, the offer folder included, must hold only the
//! names made in it (listed through its handle, bounded by the manifest's own
//! size); every file must still have its size and its `Zone.Identifier` stream
//! exactly as written. So the paths handed to the clipboard lead to what was
//! written and marked, and nothing else (a file planted in a received folder
//! would be pasted along without Mark-of-the-Web). The bytes are not hashed
//! again: a rewrite of the same size before publication goes unseen by this
//! check.
//!
//! Other accounts: `recus` is private (`transfer::acl`: protected DACL, full
//! control for this user, `SYSTEM` and `Administrators` only, inherited
//! below). A `recus` this module makes is created with that DACL in the create
//! call itself, so it never exists with another one; an existing `recus` gets
//! it again before every reception (any permission added since, by a backup
//! or sync agent or another account, is removed), and one owned by another
//! account is refused. So in a custom data folder that others can write to,
//! no other account can open `recus` afresh, hence plant, swap or change
//! anything in a received folder. What remains: a handle another account
//! opened on a `recus` that existed with a wider DACL (before an upgrade, or
//! before an added permission was removed) keeps the rights it was opened with
//! until it is closed, as Windows checks access only at open. On a volume
//! without access rights (FAT, exFAT) none of this is possible: receiving goes
//! on, logged. What stays
//! open is this same user's own processes: they can change a received folder
//! after the final check, or a file's bytes (same size) before it; they are
//! inside the trust boundary (they could equally change the files once pasted).
//!
//! The leftover removal before creation, the removals of `release`/`discard`
//! and the purges stay path-based: they rename and remove entries of `recus`
//! without following links. On a network share the redirector resolves
//! relative opens by path on the server, so there this guarantee is only as
//! good as the server's.
//!
//! Folder names: `<offer hex>-<local part>`. The offer id is chosen by the
//! peer (a member may reuse the id of another member's offer); the 8-hex local
//! part is chosen here and the folder is created exclusively, a name already
//! taken being skipped for another local part. So each download has a folder of
//! its own: a download never names, fills, checks (`finish` lists only its own
//! folder), publishes or removes another one, also of the same offer id, and
//! an `OfferDir` removes its folder only if it made it. Folders named
//! `<offer hex>` alone (made before) are still recognized and purged. The
//! purges keep folders by name, never by offer id ([`purge_except_at`]: lists of
//! names, [`FolderNames`], that a download fills before it makes its folder), so
//! the superseded folders of a reused id go, and a peer sending offer after
//! offer under one id cannot pile folders up until the age sweep.
//!
//! Folders being filled are registered in this process, and the purges leave
//! them alone. A folder to remove (failed download, purge) is first renamed,
//! synchronously, to a unique tombstone `<folder>.<n>.del` next to it, and only
//! the tombstone is removed (possibly in the background). Leftover tombstones
//! are removed by the purges.
//! An `OfferDir` has a single owner and must be dropped, finished or
//! discarded: one that is leaked (`mem::forget`, a task never polled again)
//! keeps its folder registered (never purged) until the process restarts.
//!
//! The registry compares paths as spelled, after the same lexical
//! normalization in `create` and the purges (`std::path::absolute`, which
//! resolves `.`, `..`, `/` and relative paths but never junctions or 8.3
//! names, then `\\?\` and lowercase). Callers pass one and the same `root`
//! value to `create` and `purge_*` (the node computes it once); two spellings
//! that only a junction or a short name make equal are not recognized as the
//! same folder.
//!
//! Blocking: [`OfferDir::create`], [`OfferDir::finish`], [`free_space`],
//! [`purge_except`], [`purge_except_at`] and [`purge_older_than`] do blocking file-system work
//! (up to `MAX_ENTRIES` `create_dir`, or a `remove_dir_all`): from async code,
//! call them inside `tokio::task::spawn_blocking`. [`OfferDir::write_next`]
//! creates each file on the blocking pool and writes it through `tokio::fs`.
//! A live `OfferDir` holds at most `MAX_DEPTH` + 1 folder handles; relative
//! opens take one component each, so a long profile path plus a
//! `MAX_REL_PATH_UNITS` relative path is fine. A file creation already queued
//! on the blocking pool when its `OfferDir` is cancelled can still run after
//! it: it stays confined (relative to the folder handle it holds), is marked
//! before any data, and what it leaves goes with the tombstone or the purges.
//!
//! Dropping an unfinished `OfferDir` closes its handles, renames its folder to
//! a tombstone (one quick rename) and hands the removal of the tombstone to
//! `spawn_blocking` when a Tokio runtime is current, else removes it at once;
//! use [`OfferDir::discard`] to wait for the removal. If the rename fails (a
//! handle open inside, such as a file still being written by a cancelled
//! `write_next` on the blocking pool), the folder stays registered while it
//! is removed in place (same blocking-pool rule, outside the registry lock)
//! and is unregistered afterwards, so even then nothing races. A download that
//! passed its final check stays registered until [`Finished::into_paths`] hands
//! it over: a [`Finished`] dropped instead (the fetch cancelled while the check
//! ran on the blocking pool) removes the folder the same way.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, Metadata};
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::acl::{self, Protection};
use super::handle::{self, Dir, FileIdentity};
use super::manifest::{EntryKind, FileManifest};
use super::FetchFailure;
use crate::clipboard::OfferId;

/// Name of the receive folder under `%LOCALAPPDATA%\HyphenData`.
pub const RECEIVED_DIR: &str = "recus";
/// Age after which a received offer folder is purged.
pub const PURGE_AGE: Duration = Duration::from_secs(24 * 3600);
/// Free space kept on the receiving volume beyond the transfer itself.
pub const DISK_MARGIN: u64 = 64 * 1024 * 1024;
/// Content of the `Zone.Identifier` stream of every received file (Internet zone).
pub const ZONE_IDENTIFIER: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";
/// That stream, as a suffix of the file name.
const ZONE_STREAM: &str = ":Zone.Identifier";

/// Size of the copy buffer (and so of each write to the file).
const WRITE_BUF: usize = 256 * 1024;
/// Length of the offer id part of an offer folder name (32 hex chars).
const OFFER_DIR_LEN: usize = 32;
/// Length of the local part after it (`-` and 8 hex chars), chosen here, never by
/// a peer. Folders of Hyphen 0.2.0 before this (`<offer hex>` alone) are still
/// recognized by the purges.
const LOCAL_PART_LEN: usize = 9;
/// Names tried for one download before giving up (each taken one is skipped).
const NAME_ATTEMPTS: u32 = 16;
/// Suffix of a tombstone, after `<hex>.<n>`.
const TOMB_SUFFIX: &str = ".del";

/// Names of the offer folders made for one use (a placement's downloads, or what
/// the clipboard holds), shared with the purges that must keep them. A download
/// adds its folder's name before making the folder, so a purge that sees the
/// folder also sees its name here.
pub type FolderNames = Arc<Mutex<Vec<String>>>;

/// An empty [`FolderNames`].
pub fn folder_names() -> FolderNames {
    Arc::new(Mutex::new(Vec::new()))
}

/// A [`FolderNames`] holding `names`.
pub fn folder_names_of(names: Vec<String>) -> FolderNames {
    Arc::new(Mutex::new(names))
}

/// Whether one of `keep` holds `name`.
fn kept_by(keep: &[FolderNames], name: &str) -> bool {
    keep.iter().any(|k| {
        k.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|n| n == name)
    })
}

/// Offer folders being filled in this process (`live_key` of their `\\?\` path).
static LIVE: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Source of the `<n>` of tombstone names.
static TOMB_SEQ: AtomicU64 = AtomicU64::new(0);
/// Source of the local part of offer folder names.
static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// A fresh local part for an offer folder name: time, process id and a sequence
/// number mixed into 32 bits. Not secret: the folder is created exclusively, and
/// a name already taken is skipped, so it only has to come from here.
fn local_part() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let mixed = nanos
        ^ u64::from(std::process::id()).rotate_left(40)
        ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed ^ (mixed >> 32)) as u32
}

fn live() -> MutexGuard<'static, Vec<String>> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Windows paths compare without case.
fn live_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// `<root>\<offer hex>-<local part>` being filled. Dropping it without `finish` removes the
/// folder (only ever one it made).
pub struct OfferDir {
    /// `\\?\` path of the offer folder, for its removal; empty once released.
    dir: PathBuf,
    /// Its entry in `LIVE`.
    key: String,
    /// The same folder as an ordinary absolute path, for `finish`.
    shown: PathBuf,
    /// The offer folder, open while it is filled (`None` once the handles are dropped).
    offer: Option<Arc<Dir>>,
    /// The folders last written into, open; out of `self` while a file is created on the
    /// blocking pool (rebuilt from `offer` if that creation was cancelled).
    chain: Option<Chain>,
    /// Identity of the offer folder and of every manifest folder, as created.
    offer_id: Option<FileIdentity>,
    folder_ids: HashMap<Vec<String>, FileIdentity>,
    /// Identity of every file written, in `manifest.files()` order.
    file_ids: Vec<FileIdentity>,
    manifest: FileManifest,
    /// Index into `manifest.files()` of the next file to write.
    next: usize,
    /// A `write_next` failed: nothing more is accepted.
    failed: bool,
    finished: bool,
    /// The offer folder was made by this `OfferDir`: only then is it ever removed.
    created: bool,
    /// The list its name was added to ([`OfferDir::create_recorded`]): the name is
    /// taken out again once the folder is removed (a failed attempt), so retries
    /// never grow the list; a published folder keeps it.
    recorded: Option<(FolderNames, String)>,
    /// Test hook: writing the next mark fails.
    #[cfg(test)]
    fail_mark: bool,
}

impl fmt::Debug for OfferDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfferDir")
            .field("manifest", &self.manifest)
            .field("next", &self.next)
            .field("failed", &self.failed)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

/// The open folders from the offer folder down to the one last used. The manifest is
/// pre-order, so consecutive entries share most of it: a folder is reopened only when
/// the walk comes back to it, relative to its open parent, and must then still be the
/// folder made (identity). At most `MAX_DEPTH` handles besides the offer folder's.
struct Chain {
    offer: Arc<Dir>,
    /// Name and handle of each folder below the offer folder, outermost first.
    dirs: Vec<(String, Arc<Dir>)>,
}

impl Chain {
    fn new(offer: Arc<Dir>) -> Chain {
        Chain {
            offer,
            dirs: Vec::new(),
        }
    }

    /// The folder `path` (below the offer folder): the open prefix is kept, the rest
    /// opened one component at a time relative to its parent, without following; the
    /// folder opened for `path[..=j]` must have the identity `ids[j]` (else an error).
    /// Every folder on the way, kept or opened, the offer folder included, must not
    /// be a reparse point: an empty folder can be made a junction in place (same
    /// identity, `FSCTL_SET_REPARSE_POINT`) while it is held, as folder handles
    /// share write.
    fn to(&mut self, path: &[String], ids: &[FileIdentity]) -> io::Result<Arc<Dir>> {
        let kept = self
            .dirs
            .iter()
            .zip(path)
            .take_while(|((name, _), p)| name == *p)
            .count();
        self.dirs.truncate(kept);
        plain_handle(self.offer.as_file())?;
        for (_, d) in &self.dirs {
            plain_handle(d.as_file())?;
        }
        for (j, name) in path.iter().enumerate().skip(kept) {
            let opened = self.last().open_dir(OsStr::new(name))?;
            plain_handle(opened.as_file())?;
            if Some(&handle::identity(opened.as_file())?) != ids.get(j) {
                return Err(io::Error::other("a received folder was replaced"));
            }
            self.dirs.push((name.clone(), Arc::new(opened)));
        }
        Ok(self.last().clone())
    }

    fn last(&self) -> &Arc<Dir> {
        self.dirs.last().map_or(&self.offer, |(_, d)| d)
    }
}

/// The identities recorded for each prefix `path[..=j]` of a folder path.
fn folder_ids(
    ids: &HashMap<Vec<String>, FileIdentity>,
    path: &[String],
) -> io::Result<Vec<FileIdentity>> {
    (1..=path.len())
        .map(|k| {
            ids.get(&path[..k])
                .copied()
                .ok_or_else(|| io::Error::other("folder not made"))
        })
        .collect()
}

impl OfferDir {
    /// Opens `root` (created if missing), which must be a directory and not a reparse
    /// point, checks free space >= manifest.total_bytes() + DISK_MARGIN (`NoSpace`),
    /// creates a fresh offer folder `<offer hex>-<local part>` relative to `root`'s
    /// handle (exclusively: a name already there is skipped for another local part,
    /// never removed or reused) and every `Dir` entry in order, each relative to its
    /// parent's handle.
    ///
    /// The offer id is the peer's choice: the local part is not. So a download never
    /// names, reuses or removes another download's folder, also of the same offer id
    /// (another peer may reuse it). The parent of `root` (`HyphenData`, created if
    /// missing) must also be a plain directory and `root` is opened relative to it;
    /// nothing above it is checked. Any failure (`Io`) after the offer folder is made
    /// removes it before returning; nothing else is ever removed. Blocking: see the
    /// module doc.
    pub fn create(
        root: &Path,
        offer: OfferId,
        manifest: &FileManifest,
    ) -> Result<OfferDir, FetchFailure> {
        Self::create_recorded(root, offer, manifest, &folder_names())
    }

    /// [`OfferDir::create`], adding the folder's name to `names` before the folder
    /// is made (a purge keeping `names` then never removes it).
    pub fn create_recorded(
        root: &Path,
        offer: OfferId,
        manifest: &FileManifest,
        names: &FolderNames,
    ) -> Result<OfferDir, FetchFailure> {
        let shown_root = std::path::absolute(root).map_err(|_| FetchFailure::Io)?;
        let vroot = verbatim(&shown_root).map_err(|_| FetchFailure::Io)?;
        let root_dir = open_root(&vroot).map_err(|_| FetchFailure::Io)?;
        let free = free_space(&vroot).map_err(|_| FetchFailure::Io)?;
        if !enough_space(free, manifest.total_bytes()) {
            return Err(FetchFailure::NoSpace);
        }
        for _ in 0..NAME_ATTEMPTS {
            let name = format!("{}-{:08x}", offer_dir_name(offer), local_part());
            let dir = vroot.join(&name);
            let key = live_key(&dir);
            {
                let mut live = live();
                if live.contains(&key) {
                    continue;
                }
                live.push(key.clone());
            }
            names
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(name.clone());
            // Registered: from here on, the drop of `od` releases it (and removes the
            // folder only once this `od` made it).
            let mut od = OfferDir {
                dir,
                key,
                shown: shown_root.join(&name),
                offer: None,
                chain: None,
                offer_id: None,
                folder_ids: HashMap::new(),
                file_ids: Vec::new(),
                manifest: manifest.clone(),
                next: 0,
                failed: false,
                finished: false,
                created: false,
                recorded: Some((Arc::clone(names), name.clone())),
                #[cfg(test)]
                fail_mark: false,
            };
            match od.make_tree(&root_dir, OsStr::new(&name)) {
                Ok(()) => return Ok(od),
                // Taken (a leftover, or anything else): left alone, another name.
                Err(e) if !od.created && e.kind() == io::ErrorKind::AlreadyExists => {
                    od.release(None);
                }
                Err(_) => {
                    od.release(None);
                    return Err(FetchFailure::Io);
                }
            }
        }
        Err(FetchFailure::Io)
    }

    /// Makes the fresh offer folder `name` in `root` (exclusively), holding every
    /// `Dir` entry, and records their identities.
    fn make_tree(&mut self, root: &Dir, name: &OsStr) -> io::Result<()> {
        // Made here, through these handles: plain folders by construction.
        let offer = Arc::new(root.create_dir(name)?);
        self.created = true;
        self.offer_id = Some(handle::identity(offer.as_file())?);
        self.offer = Some(offer.clone());
        let mut chain = Chain::new(offer);
        for e in self.manifest.entries() {
            if e.kind != EntryKind::Dir {
                continue;
            }
            let Some((last, up)) = e.path.split_last() else {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            };
            let parent = chain.to(up, &folder_ids(&self.folder_ids, up)?)?;
            let made = parent.create_dir(OsStr::new(last))?;
            self.folder_ids
                .insert(e.path.clone(), handle::identity(made.as_file())?);
            chain.dirs.push((last.clone(), Arc::new(made)));
        }
        self.chain = Some(chain);
        #[cfg(test)]
        tests::after_tree(&self.dir);
        Ok(())
    }

    /// Takes the folder and its registry key out of `self` (which then owns nothing) and
    /// hands them to [`release`]. Idempotent.
    fn release(&mut self, rt: Option<tokio::runtime::Handle>) {
        self.finished = true;
        self.drop_handles();
        let dir = std::mem::take(&mut self.dir);
        let key = std::mem::take(&mut self.key);
        if dir.as_os_str().is_empty() {
            return;
        }
        if self.created {
            release(dir, key, rt);
        } else {
            // Never made by this download: whatever is there is not ours.
            live().retain(|k| *k != key);
        }
        self.forget_name();
    }

    /// Takes this attempt's name out of its list (one occurrence): its folder is
    /// gone (moved to a tombstone), or still registered while it is removed in
    /// place (the purges leave it alone), or was never made by it.
    fn forget_name(&mut self) {
        if let Some((names, name)) = self.recorded.take() {
            let mut names = names.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(i) = names.iter().position(|n| *n == name) {
                names.remove(i);
            }
        }
    }

    #[cfg(test)]
    fn take_fail_mark(&mut self) -> bool {
        std::mem::take(&mut self.fail_mark)
    }

    #[cfg(not(test))]
    fn take_fail_mark(&mut self) -> bool {
        false
    }

    /// Closes every folder handle (a handle open inside the offer folder would make its
    /// rename fail).
    fn drop_handles(&mut self) {
        self.chain = None;
        self.offer = None;
    }

    /// Writes the next file of `manifest.files()` from `bytes` (async, exactly `size` bytes):
    /// creates it exclusively relative to its folder's handle, writes its
    /// `Zone.Identifier` stream on it before any data byte, then the data, and checks
    /// BLAKE3. Short read or hash mismatch -> `Corrupt`; any I/O error (the mark included,
    /// or a folder found replaced) -> `Io`. A file without a hash (a large manifest)
    /// cannot be checked here: `Corrupt`, before anything is made or read.
    ///
    /// Never reads more than `size` bytes from `bytes`: with one stream for all the files,
    /// the caller checks the end of the stream after the last one. No file left -> `Corrupt`.
    /// After a failure every call fails (`Corrupt`); drop the `OfferDir`.
    pub async fn write_next<R: AsyncRead + Unpin>(
        &mut self,
        bytes: &mut R,
    ) -> Result<(), FetchFailure> {
        if self.failed || self.finished {
            return Err(FetchFailure::Corrupt);
        }
        let Some((rel, size, hash)) = self
            .manifest
            .files()
            .nth(self.next)
            .and_then(|(p, s, h)| Some((p.to_vec(), s, *h?)))
        else {
            self.failed = true;
            return Err(FetchFailure::Corrupt);
        };
        let fail_mark = self.take_fail_mark();
        let chain = self
            .chain
            .take()
            .or_else(|| self.offer.clone().map(Chain::new));
        let ids = rel
            .split_last()
            .and_then(|(_, up)| folder_ids(&self.folder_ids, up).ok());
        let (Some(mut chain), Some(ids)) = (chain, ids) else {
            self.failed = true;
            return Err(FetchFailure::Io);
        };
        let created = tokio::task::spawn_blocking(move || {
            let created = match rel.split_last() {
                Some((name, up)) => chain
                    .to(up, &ids)
                    .and_then(|parent| create_marked(&parent, OsStr::new(name), fail_mark)),
                None => Err(io::Error::from(io::ErrorKind::InvalidInput)),
            };
            (chain, created)
        })
        .await;
        let created = match created {
            Ok((chain, created)) => {
                self.chain = Some(chain);
                created.map_err(|_| FetchFailure::Io)
            }
            Err(_) => Err(FetchFailure::Io),
        };
        let written = match created {
            Ok((file, id)) => write_data(file, size, &hash, bytes).await.map(|()| id),
            Err(e) => Err(e),
        };
        match written {
            Ok(id) => {
                self.file_ids.push(id);
                self.next += 1;
                Ok(())
            }
            Err(e) => {
                self.failed = true;
                Err(e)
            }
        }
    }

    /// All files written: returns the absolute paths of the top-level entries (CF_HDROP order).
    ///
    /// The paths are ordinary absolute paths (no `\\?\`), under `root` as given to
    /// `create`. Files missing or a failed write -> `Corrupt`, and the folder is removed.
    /// Before the paths are handed out, the tree they name is walked again from the
    /// offer folder's path, without following anything: the offer folder, every folder
    /// and every file must still be the one made here (identity), none a reparse point,
    /// every folder must hold no other name than those made in it, and every file its
    /// size and its mark as written. One renamed, replaced (by a junction, a link or
    /// another file) or made a junction in place, any name added, or a file's size or
    /// mark changed since -> `Io`, and the folder is removed: the clipboard never gets a
    /// path that leads elsewhere, or to a file without its mark. Blocking (two opens per
    /// file, one per folder and one listing per folder).
    pub fn finish(self) -> Result<Vec<PathBuf>, FetchFailure> {
        self.finish_held().map(Finished::into_paths)
    }

    /// [`OfferDir::finish`] in two steps: the check, then [`Finished::into_paths`],
    /// which hands the folder over. Until then the folder stays registered, and a
    /// `Finished` dropped without being handed over (its receiver gone: the fetch
    /// was cancelled while this ran on the blocking pool) removes it like a failed
    /// download, instead of leaving a complete folder nobody uses until the next
    /// purge.
    pub fn finish_held(mut self) -> Result<Finished, FetchFailure> {
        if self.failed || self.next != self.manifest.files().count() {
            return Err(FetchFailure::Corrupt);
        }
        if let Err(e) = self.verify() {
            tracing::warn!(kind = ?e.kind(), "a received folder or file changed before it was published");
            return Err(FetchFailure::Io);
        }
        let entries = self.manifest.entries();
        let paths = self
            .manifest
            .top_level()
            .map(|i| self.shown.join(&entries[i].path[0]))
            .collect();
        self.drop_handles();
        Ok(Finished { od: self, paths })
    }

    /// The check of [`OfferDir::finish`].
    fn verify(&self) -> io::Result<()> {
        let offer = Dir::open_path_no_follow(&self.dir)?;
        plain_handle(offer.as_file())?;
        if Some(handle::identity(offer.as_file())?) != self.offer_id {
            return Err(io::Error::other("the offer folder was replaced"));
        }
        let made = made_names(&self.manifest);
        only_made(&offer, made.get(&[][..]))?;
        let mut chain = Chain::new(Arc::new(offer));
        let mut files = self.file_ids.iter();
        for e in self.manifest.entries() {
            match e.kind {
                EntryKind::Dir => {
                    let folder = chain.to(&e.path, &folder_ids(&self.folder_ids, &e.path)?)?;
                    only_made(&folder, made.get(e.path.as_slice()))?;
                }
                EntryKind::File { size, .. } => {
                    let Some((last, up)) = e.path.split_last() else {
                        return Err(io::Error::from(io::ErrorKind::InvalidInput));
                    };
                    let parent = chain.to(up, &folder_ids(&self.folder_ids, up)?)?;
                    let file = parent.open_attributes(OsStr::new(last))?;
                    if Some(&handle::identity(&file)?) != files.next() {
                        return Err(io::Error::other("a received file was replaced"));
                    }
                    check_written(&file, size)?;
                }
            }
        }
        Ok(())
    }

    /// Removes the folder of an unfinished `OfferDir` and waits until it is gone.
    pub async fn discard(mut self) {
        self.finished = true; // the folder moves to the blocking task
        self.drop_handles();
        let dir = std::mem::take(&mut self.dir);
        let key = std::mem::take(&mut self.key);
        if dir.as_os_str().is_empty() {
            return;
        }
        // Before the wait (which a deadline may cancel): until `release` unregisters
        // it, the folder is protected from the purges by the live registry.
        self.forget_name();
        let _ = tokio::task::spawn_blocking(move || release(dir, key, None)).await;
    }
}

/// `Err` when the handle `file` is a reparse point (a junction or link made in
/// place keeps the identity of what was there).
fn plain_handle(file: &fs::File) -> io::Result<()> {
    if is_reparse(&file.metadata()?) {
        Err(io::Error::other("a received entry became a reparse point"))
    } else {
        Ok(())
    }
}

/// A received file, opened for its attributes, is still as written: a plain file
/// (no reparse point, not a folder) of `size` bytes whose `Zone.Identifier` stream
/// is exactly [`ZONE_IDENTIFIER`]. Cheap: the bytes themselves are not hashed again
/// (a same-size rewrite goes unseen; see the module doc).
fn check_written(file: &fs::File, size: u64) -> io::Result<()> {
    let meta = file.metadata()?;
    if is_reparse(&meta) || !meta.is_file() || meta.len() != size {
        return Err(io::Error::other("a received file changed"));
    }
    let mark = handle::open_stream(file, OsStr::new(ZONE_STREAM))?;
    let mut read = Vec::with_capacity(ZONE_IDENTIFIER.len() + 1);
    io::Read::read_to_end(
        &mut io::Read::take(mark, ZONE_IDENTIFIER.len() as u64 + 1),
        &mut read,
    )?;
    if read != ZONE_IDENTIFIER.as_bytes() {
        return Err(io::Error::other("a received file's mark changed"));
    }
    Ok(())
}

/// The names made in each received folder (the offer folder is the empty path):
/// the last component of every manifest entry, under the path of its folder.
fn made_names(manifest: &FileManifest) -> HashMap<&[String], HashSet<&str>> {
    let mut made: HashMap<&[String], HashSet<&str>> = HashMap::new();
    for e in manifest.entries() {
        if let Some((last, up)) = e.path.split_last() {
            made.entry(up).or_default().insert(last.as_str());
        }
    }
    made
}

/// Lists `folder` through its handle: every name in it must be one of `made`
/// (`None`: no name at all). Bounded: the listing stops at the first other name,
/// so it never goes past `made.len()` + 1 entries. The names compare exactly, as
/// created (a case variant can only exist in a case-sensitive folder, where it is
/// another file).
fn only_made(folder: &Dir, made: Option<&HashSet<&str>>) -> io::Result<()> {
    let expected = made.map_or(0, HashSet::len);
    let mut seen = 0usize;
    let stray = folder.for_each(|listed| {
        seen += 1;
        let known = listed
            .name
            .to_str()
            .is_some_and(|n| made.is_some_and(|m| m.contains(n)));
        if known && seen <= expected {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    })?;
    match stray {
        Some(()) => Err(io::Error::other(
            "a received folder holds a name not made here",
        )),
        None => Ok(()),
    }
}

/// A received folder checked by [`OfferDir::finish_held`], not yet handed over.
/// Dropped without [`Finished::into_paths`], it removes the folder.
pub struct Finished {
    od: OfferDir,
    paths: Vec<PathBuf>,
}

impl fmt::Debug for Finished {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finished")
            .field("paths", &self.paths.len())
            .finish_non_exhaustive()
    }
}

impl Finished {
    /// Hands the folder over: it stays (until a purge) and is unregistered; returns
    /// the absolute paths of the top-level entries (CF_HDROP order).
    pub fn into_paths(self) -> Vec<PathBuf> {
        let Finished { mut od, paths } = self;
        od.finished = true;
        od.dir = PathBuf::new(); // the folder stays
        live().retain(|k| *k != od.key);
        paths
    }
}

/// Unregisters the offer folder `dir` (registry entry `key`) and removes it. Under the
/// `LIVE` lock it is renamed to a tombstone and unregistered; the tombstone is then removed
/// through `rt`'s blocking pool, or at once without `rt`. If the rename fails (a handle
/// open inside), `dir` stays registered while it is removed in place (blocking pool or at
/// once, outside the lock) and is unregistered afterwards, so a new `create` of the same
/// offer cannot start meanwhile.
fn release(dir: PathBuf, key: String, rt: Option<tokio::runtime::Handle>) {
    let tomb = {
        let mut live = live();
        match entomb(&dir) {
            Ok(t) => {
                live.retain(|k| *k != key);
                Some(t)
            }
            Err(_) if fs::symlink_metadata(&dir).is_err() => {
                live.retain(|k| *k != key);
                return; // already gone
            }
            Err(_) => None, // keep it registered: removed in place below
        }
    };
    let job: Box<dyn FnOnce() + Send> = match tomb {
        Some(t) => Box::new(move || remove_quietly(&t)),
        None => Box::new(move || {
            remove_quietly(&dir);
            live().retain(|k| *k != key);
        }),
    };
    match rt {
        Some(rt) => drop(rt.spawn_blocking(job)),
        None => job(),
    }
}

impl Drop for OfferDir {
    fn drop(&mut self) {
        if !self.finished {
            self.release(tokio::runtime::Handle::try_current().ok());
        }
    }
}

/// Renames `path` to a fresh `<name>.<n>.del` in the same folder; returns the new path.
/// Never follows `path` (a link is renamed itself).
fn entomb(path: &Path) -> io::Result<PathBuf> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    // `<n>` = time in ns, process id and a per-process sequence number: unique in this
    // process by the sequence, across processes by the pid and the time. The retries only
    // guard against a name left by an earlier process.
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TOMB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tomb = parent.join(format!("{name}.{nanos:x}-{pid:x}-{seq:x}{TOMB_SUFFIX}"));
        match fs::symlink_metadata(&tomb) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => continue, // taken (or unreadable): try another name
        }
        fs::rename(path, &tomb)?;
        return Ok(tomb);
    }
    Err(io::Error::other("no free tombstone name"))
}

/// `<offer folder name>.<anything>.del`: a tombstone made by `entomb`.
fn is_tombstone(name: &str) -> bool {
    let Some((folder, rest)) = name.split_once('.') else {
        return false;
    };
    is_offer_dir_name(folder) && rest.len() > TOMB_SUFFIX.len() && name.ends_with(TOMB_SUFFIX)
}

/// Copies exactly `size` bytes from `bytes` into `file` (created and marked by
/// [`create_marked`]) while hashing them.
async fn write_data<R: AsyncRead + Unpin>(
    file: fs::File,
    size: u64,
    hash: &[u8; blake3::OUT_LEN],
    bytes: &mut R,
) -> Result<(), FetchFailure> {
    let io = |_| FetchFailure::Io;
    let mut file = tokio::fs::File::from_std(file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; usize::try_from(size).unwrap_or(WRITE_BUF).min(WRITE_BUF)];
    let mut remaining = size;
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let n = bytes.read(&mut buf[..want]).await.map_err(io)?;
        if n == 0 {
            return Err(FetchFailure::Corrupt);
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).await.map_err(io)?;
        remaining -= n as u64;
    }
    file.flush().await.map_err(io)?;
    if hasher.finalize().as_bytes() != hash {
        return Err(FetchFailure::Corrupt);
    }
    Ok(())
}

/// Creates the file `name` in `parent` exclusively, then its `Zone.Identifier` stream
/// relative to that file's handle (so on the very file created, whatever its name names
/// by now), and writes the mark: the file holds no data byte before its mark (each write
/// is synchronous, complete when it returns). A stream created first would itself make
/// the name exist (NTFS then creates an empty file; `handle` tests). While the file is
/// open nobody else can write it. A mark that cannot be written (no ADS support: FAT,
/// exFAT) fails the download and removes the file. Returns the file and its identity.
/// Blocking.
fn create_marked(
    parent: &Dir,
    name: &OsStr,
    fail_mark: bool,
) -> io::Result<(fs::File, FileIdentity)> {
    let file = parent.create_file(name)?;
    let marked = (|| {
        if fail_mark {
            return Err(io::Error::other("test: the mark fails"));
        }
        let mut mark = handle::create_stream(&file, OsStr::new(ZONE_STREAM))?;
        io::Write::write_all(&mut mark, ZONE_IDENTIFIER.as_bytes())?;
        io::Write::flush(&mut mark)?;
        handle::identity(&file)
    })();
    match marked {
        Ok(id) => Ok((file, id)),
        Err(e) => {
            // Removed when `file`, its only handle, closes on return.
            if let Err(d) = handle::delete_on_close(&file) {
                tracing::warn!(kind = ?d.kind(), "could not remove a received file left unmarked");
            }
            Err(e)
        }
    }
}

/// The offer id part of an offer folder name: 32 lowercase hex chars (the whole
/// name of a folder made before 0.2.0's local part; see [`offer_of_dir_name`]).
pub fn offer_dir_name(offer: OfferId) -> String {
    use std::fmt::Write;
    offer
        .0
        .iter()
        .fold(String::with_capacity(OFFER_DIR_LEN), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The offer of an offer folder name: `<32 lowercase hex>-<8 lowercase hex>` (made by
/// [`OfferDir::create`]) or `<32 lowercase hex>` alone (made by earlier versions,
/// still purged). `None` for any other name.
pub fn offer_of_dir_name(name: &str) -> Option<OfferId> {
    let lower_hex = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let offer = name.get(..OFFER_DIR_LEN)?;
    let rest = name.get(OFFER_DIR_LEN..)?;
    let local_ok = rest.is_empty()
        || (rest.len() == LOCAL_PART_LEN && rest.starts_with('-') && lower_hex(&rest[1..]));
    if !lower_hex(offer) || !local_ok {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&offer[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(OfferId(id))
}

/// A name of an offer folder (see [`offer_of_dir_name`]).
fn is_offer_dir_name(name: &str) -> bool {
    offer_of_dir_name(name).is_some()
}

/// The offer folders of `offer` in `root` (test helper: names have a local part).
#[cfg(any(test, feature = "test-util"))]
pub fn offer_dirs(root: &Path, offer: OfferId) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .and_then(offer_of_dir_name)
                .is_some_and(|o| o == offer)
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

/// The names of the offer folders of `offer` in `root` now (at start: the folders
/// the received content a previous run left on the clipboard may come from; only
/// its offer id is known). Blocking.
pub fn offer_dir_names(root: &Path, offer: OfferId) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| offer_of_dir_name(n) == Some(offer))
        .collect();
    found.sort();
    found
}

/// The one offer folder of `offer` in `root`, or, when there is none, its name the
/// old way (`<offer hex>`, which does not exist) (test helper).
#[cfg(any(test, feature = "test-util"))]
pub fn offer_dir(root: &Path, offer: OfferId) -> PathBuf {
    let found = offer_dirs(root, offer);
    assert!(found.len() <= 1, "{} folders of one offer", found.len());
    found
        .into_iter()
        .next()
        .unwrap_or_else(|| root.join(offer_dir_name(offer)))
}

/// `free` covers `total` plus `DISK_MARGIN`.
fn enough_space(free: u64, total: u64) -> bool {
    total
        .checked_add(DISK_MARGIN)
        .is_some_and(|need| free >= need)
}

/// Free bytes for the caller on the volume of `path` (`GetDiskFreeSpaceExW`).
/// Blocking: see the module doc.
#[cfg(windows)]
pub fn free_space(path: &Path) -> io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // A UNC path needs the trailing backslash; it is harmless otherwise.
    if wide.last() != Some(&u16::from(b'\\')) {
        wide.push(u16::from(b'\\'));
    }
    wide.push(0);
    let mut free = 0u64;
    // SAFETY: `wide` is NUL-terminated and outlives the call; `free` is a valid out pointer.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free), None, None) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
    Ok(free)
}

#[cfg(not(windows))]
pub fn free_space(_path: &Path) -> io::Result<u64> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Removes every offer folder in `root` except those of `keep`. Entries that are not offer
/// folders ([`offer_of_dir_name`]) are left alone. Never follows links (`remove_dir_all`). Returns how many went.
///
/// Nothing is removed unless `root` and its parent are plain directories. An offer folder
/// being filled (a live `OfferDir`) is left alone. Every tombstone (`<hex>.<n>.del`) is
/// removed too, and not counted. Blocking.
pub fn purge_except(root: &Path, keep: Option<OfferId>) -> usize {
    purge(
        root,
        || true,
        |name, _| keep.is_none() || offer_of_dir_name(name) != keep,
    )
}

/// Orders the purges of one receive folder. Whoever places a newer offer (whose
/// folder a purge scheduled earlier must not remove) calls [`PurgeEpoch::advance`]
/// before that offer's download can start; a purge started with an older ticket
/// then removes nothing more. Cheap to clone (one shared counter).
#[derive(Clone, Debug, Default)]
pub struct PurgeEpoch(Arc<AtomicU64>);

impl PurgeEpoch {
    /// Makes every ticket handed out so far stale; returns the new current one.
    pub fn advance(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// The current ticket.
    pub fn current(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Removes every offer folder in `root` but the ones named in `keep` (same rules
/// as [`purge_except`]), on behalf of `ticket`: stops as soon as `epoch` moved past
/// it. The check is made under the `LIVE` lock right before each removal, the lock
/// [`OfferDir::finish`] takes to release a downloaded folder: a newer offer whose
/// download finished (after the `advance` that preceded it) is never removed by a
/// purge scheduled before it (C5). `keep` is read for each folder found: a folder
/// made by [`OfferDir::create_recorded`] is named there before it exists. Folders
/// are kept by name, not by offer id (which a peer chooses and may reuse): the
/// superseded folders of a reused id go too. Blocking.
pub fn purge_except_at(
    root: &Path,
    keep: &[FolderNames],
    epoch: &PurgeEpoch,
    ticket: u64,
) -> usize {
    purge(
        root,
        || epoch.current() == ticket,
        |name, _| !kept_by(keep, name),
    )
}

/// Removes offer folders created more than `age` before `now`.
///
/// Same rules as [`purge_except`]. A folder whose creation time is unknown or after `now`
/// stays. Blocking.
pub fn purge_older_than(root: &Path, now: SystemTime, age: Duration) -> usize {
    purge(
        root,
        || true,
        |_, meta| {
            meta.created()
                .ok()
                .and_then(|c| now.duration_since(c).ok())
                .is_some_and(|d| d > age)
        },
    )
}

/// Removes the offer entries of `root` for which `doomed(name, metadata)` holds,
/// while `current()` holds (checked under the `LIVE` lock before each removal).
fn purge(
    root: &Path,
    current: impl Fn() -> bool,
    doomed: impl Fn(&str, &Metadata) -> bool,
) -> usize {
    let Ok(vroot) = std::path::absolute(root).and_then(|a| verbatim(&a)) else {
        return 0;
    };
    if plain_root(&vroot).is_err() {
        return 0;
    }
    let Ok(list) = fs::read_dir(&vroot) else {
        return 0;
    };
    let mut removed = 0;
    for entry in list.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let path = vroot.join(name);
        if is_tombstone(name) {
            let _ = remove_entry(&path);
            continue;
        }
        if !is_offer_dir_name(name) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !doomed(name, &meta) {
            continue;
        }
        let tomb = {
            let live = live();
            if !current() {
                break; // superseded: a newer offer's folder may be among the rest
            }
            if live.contains(&live_key(&path)) {
                continue;
            }
            match entomb(&path) {
                Ok(t) => t,
                Err(_) => continue,
            }
        };
        removed += 1; // the offer folder is gone; a failed removal leaves a tombstone
        let _ = remove_entry(&tomb);
    }
    removed
}

/// Opens `root` (`recus`, a `\\?\` path) for `create`, making it and its parent
/// (`HyphenData`) when missing. The parent, unless it is the volume root, is opened
/// without following and must be a plain directory; `root` is opened relative to the
/// parent's handle, without following, and must be a plain directory too; it is then made
/// private ([`make_private`]). Nothing above the parent is checked or changed. Blocking.
fn open_root(root: &Path) -> io::Result<Dir> {
    let (Some(parent), Some(name)) = (root.parent(), root.file_name()) else {
        // `root` is a volume root itself.
        return plain(Dir::open_path_no_follow(root)?);
    };
    let parent = if parent.parent().is_some() {
        plain(open_or_make(parent)?)?
    } else {
        Dir::open_path(parent)? // the volume root
    };
    let root = match parent.open_dir(name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Created private (see `make_private` for an existing one).
            let private = acl::private_descriptor()?;
            match parent.create_dir_secured(name, &private) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            #[cfg(test)]
            tests::after_root_made(&parent, name);
            parent.open_dir(name)?
        }
        r => r?,
    };
    let root = plain(root)?;
    make_private(&parent, name, &root)?;
    Ok(root)
}

/// Logged once per process: received files on a volume without access rights.
static NO_ACLS_LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Gives `recus` (`name` in `parent`, opened as `root`) its private DACL
/// (`transfer::acl`), checked before every reception and set when it differs:
/// a `recus` that cannot be made private on a volume that keeps access rights
/// (owned by another account, access denied) refuses the reception, since its
/// received folders could then be changed by others before they are published.
/// A volume without access rights (FAT, exFAT) cannot be protected at all:
/// receiving there goes on, with a warning in the logs (once per process), as
/// refusing would break every reception into such a data folder.
fn make_private(parent: &Dir, name: &OsStr, root: &Dir) -> io::Result<()> {
    let secured = parent.open_dir_security(name)?;
    if handle::identity(&secured)? != handle::identity(root.as_file())? {
        return Err(io::Error::other("the receive folder was replaced"));
    }
    match acl::protect(&secured) {
        Ok(Protection::Applied) => {
            tracing::info!("receive folder made private to this user");
            Ok(())
        }
        Ok(Protection::Already) => Ok(()),
        Ok(Protection::NoAcls) => {
            if !NO_ACLS_LOGGED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "the receive folder's volume keeps no access rights: received files are \
                     not protected from other accounts"
                );
            }
            Ok(())
        }
        Err(e) => {
            tracing::warn!(kind = ?e.kind(), "the receive folder cannot be made private");
            Err(e)
        }
    }
}

/// The folder `path` opened without following, made first when missing.
fn open_or_make(path: &Path) -> io::Result<Dir> {
    match Dir::open_path_no_follow(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match fs::create_dir(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            Dir::open_path_no_follow(path)
        }
        r => r,
    }
}

/// `dir` (a folder opened without following) when it is not a reparse point.
fn plain(dir: Dir) -> io::Result<Dir> {
    if is_reparse(&dir.as_file().metadata()?) {
        Err(io::Error::other("not a plain directory"))
    } else {
        Ok(dir)
    }
}

/// `abs` (absolute) as a `\\?\` path, which Windows takes as it is: no length
/// limit, no trimming of trailing dots or spaces.
#[cfg(windows)]
fn verbatim(abs: &Path) -> io::Result<PathBuf> {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = abs.components().next() else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    let s = abs.as_os_str();
    let mut out = OsString::new();
    match prefix.kind() {
        Prefix::Verbatim(_) | Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(..) => {
            return Ok(abs.to_path_buf())
        }
        Prefix::Disk(_) => {
            out.push(r"\\?\");
            out.push(s);
        }
        Prefix::UNC(..) => {
            let rest = s
                .to_str()
                .and_then(|t| t.strip_prefix(r"\\"))
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            out.push(r"\\?\UNC\");
            out.push(rest);
        }
        Prefix::DeviceNS(_) => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
    }
    Ok(PathBuf::from(out))
}

#[cfg(not(windows))]
fn verbatim(abs: &Path) -> io::Result<PathBuf> {
    Ok(abs.to_path_buf())
}

/// For the purges (path-based): `root` (`recus`) and its parent (`HyphenData`, unless it
/// is the volume root) exist and are directories, not reparse points; nothing above is
/// checked.
fn plain_root(root: &Path) -> io::Result<()> {
    let parent = root.parent().filter(|p| p.parent().is_some());
    for d in parent.into_iter().chain(std::iter::once(root)) {
        let meta = fs::symlink_metadata(d)?;
        if !meta.is_dir() || is_reparse(&meta) {
            return Err(io::Error::other("not a plain directory"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Removes `path` without following it: a plain directory with all its content
/// (`remove_dir_all` removes links, never their targets), a link or junction
/// itself, or a file.
fn remove_entry(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !is_reparse(&meta) {
        fs::remove_dir_all(path)
    } else {
        // A directory link or junction goes with `remove_dir`, anything else
        // with `remove_file`.
        fs::remove_file(path).or_else(|_| fs::remove_dir(path))
    }
}

fn remove_quietly(path: &Path) {
    if path.as_os_str().is_empty() {
        return;
    }
    if let Err(e) = remove_entry(path) {
        if e.kind() != io::ErrorKind::NotFound {
            tracing::warn!(kind = ?e.kind(), "could not remove a received offer folder");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::OfferId;
    use crate::transfer::manifest::{EntryKind, FileEntry, FileManifest};
    use crate::transfer::FetchFailure;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    fn file(path: &[&str], data: &[u8]) -> FileEntry {
        FileEntry {
            path: path.iter().map(|s| s.to_string()).collect(),
            kind: EntryKind::File {
                size: data.len() as u64,
                hash: Some(*blake3::hash(data).as_bytes()),
            },
        }
    }

    fn dir(path: &[&str]) -> FileEntry {
        FileEntry {
            path: path.iter().map(|s| s.to_string()).collect(),
            kind: EntryKind::Dir,
        }
    }

    fn sample() -> FileManifest {
        FileManifest::new(vec![
            dir(&["d"]),
            file(&["d", "a"], b"aa"),
            file(&["b"], b"b"),
        ])
        .unwrap()
    }

    const O1: OfferId = OfferId([0x11; 16]);
    const O2: OfferId = OfferId([0xab; 16]);

    type TreeHook = Box<dyn FnMut(&Path)>;

    thread_local! {
        /// Called once with the offer folder path when its tree is made.
        static AFTER_TREE: std::cell::RefCell<Option<TreeHook>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn after_tree(offer: &Path) {
        if let Some(mut hook) = AFTER_TREE.with(|h| h.borrow_mut().take()) {
            hook(offer);
        }
    }

    fn set_after_tree(hook: impl FnMut(&Path) + 'static) {
        AFTER_TREE.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// The `Zone.Identifier` stream of `path` (string concatenation: `Path::join`
    /// would read a one-letter name before ':' as a drive).
    fn motw_of(path: &Path) -> io::Result<String> {
        let mut s = path.as_os_str().to_owned();
        s.push(":Zone.Identifier");
        fs::read_to_string(s)
    }

    /// Makes a junction `<offer>\<rel>` -> `target` once the tree is made, the
    /// folder that was there moving to `<rel>.old`; returns whether it ran.
    fn swap_after_tree(rel: &'static [&'static str], target: &Path) -> std::rc::Rc<Cell<bool>> {
        let target = target.to_path_buf();
        let swapped = std::rc::Rc::new(Cell::new(false));
        let done = swapped.clone();
        set_after_tree(move |offer| {
            let mut at = offer.to_path_buf();
            at.extend(rel);
            let mut old = at.clone().into_os_string();
            old.push(".old");
            fs::rename(&at, &old).unwrap();
            junction::create(&target, &at).unwrap();
            done.set(true);
        });
        swapped
    }

    use std::cell::Cell;

    #[tokio::test]
    async fn subfolder_swapped_for_a_junction_during_download_stays_confined() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("recus");
        let t = tmp.path().join("T");
        fs::create_dir(&t).unwrap();
        let m = FileManifest::new(vec![dir(&["d"]), file(&["d", "f"], b"data")]).unwrap();
        let swapped = swap_after_tree(&["d"], &t);
        let mut od = OfferDir::create(&root, O1, &m).unwrap();
        assert!(swapped.get(), "the hook did not run");
        od.write_next(&mut &b"data"[..]).await.unwrap();
        let base = offer_dir(&root, O1);
        let f = base.join("d.old").join("f");
        assert_eq!(fs::read(&f).unwrap(), b"data");
        assert_eq!(motw_of(&f).unwrap(), ZONE_IDENTIFIER);
        // `<offer>\d` now leads to T: never handed to the clipboard.
        assert_eq!(od.finish(), Err(FetchFailure::Io));
        assert!(wait_gone(&base).await);
        assert_eq!(
            fs::read_dir(&t).unwrap().count(),
            0,
            "written through the junction"
        );
    }

    #[tokio::test]
    async fn nested_folder_swapped_during_download_fails_the_finish() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("recus");
        let t = tmp.path().join("T");
        fs::create_dir(&t).unwrap();
        let m = FileManifest::new(vec![
            dir(&["d"]),
            dir(&["d", "s"]),
            file(&["d", "s", "f"], b"data"),
            file(&["d", "g"], b"g"),
        ])
        .unwrap();
        let swapped = swap_after_tree(&["d", "s"], &t);
        let mut od = OfferDir::create(&root, O1, &m).unwrap();
        assert!(swapped.get(), "the hook did not run");
        od.write_next(&mut &b"data"[..]).await.unwrap();
        od.write_next(&mut &b"g"[..]).await.unwrap();
        let base = offer_dir(&root, O1);
        assert_eq!(
            fs::read(base.join("d").join("s.old").join("f")).unwrap(),
            b"data"
        );
        assert_eq!(od.finish(), Err(FetchFailure::Io));
        assert!(wait_gone(&base).await);
        assert_eq!(
            fs::read_dir(&t).unwrap().count(),
            0,
            "written through the junction"
        );
    }

    #[tokio::test]
    async fn a_folder_reopened_for_a_write_must_be_the_one_made() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("recus");
        let t = tmp.path().join("T");
        fs::create_dir(&t).unwrap();
        // `e` is made last: `d` is reopened (not held) to write `d\f`.
        let m =
            FileManifest::new(vec![dir(&["d"]), dir(&["e"]), file(&["d", "f"], b"data")]).unwrap();
        let swapped = swap_after_tree(&["d"], &t);
        let mut od = OfferDir::create(&root, O1, &m).unwrap();
        assert!(swapped.get(), "the hook did not run");
        assert_eq!(
            od.write_next(&mut &b"data"[..]).await,
            Err(FetchFailure::Io)
        );
        od.discard().await;
        assert_eq!(
            fs::read_dir(&t).unwrap().count(),
            0,
            "written through the junction"
        );
    }

    #[tokio::test]
    async fn offer_folder_swapped_before_writing_stays_confined() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("recus");
        let t = tmp.path().join("T");
        fs::create_dir(&t).unwrap();
        let m = FileManifest::new(vec![file(&["b"], b"b")]).unwrap();
        let target = t.clone();
        let swapped = std::rc::Rc::new(Cell::new(false));
        let done = swapped.clone();
        set_after_tree(move |offer| {
            fs::rename(offer, offer.with_file_name("moved")).unwrap();
            junction::create(&target, offer).unwrap();
            done.set(true);
        });
        let mut od = OfferDir::create(&root, O1, &m).unwrap();
        assert!(swapped.get(), "the hook did not run");
        // Written through the held handle, into the moved folder.
        od.write_next(&mut &b"b"[..]).await.unwrap();
        assert_eq!(fs::read(root.join("moved").join("b")).unwrap(), b"b");
        // The offer folder's path leads to T: never handed to the clipboard.
        assert_eq!(od.finish(), Err(FetchFailure::Io));
        assert!(wait_gone(&offer_dir(&root, O1)).await);
        assert_eq!(
            fs::read_dir(&t).unwrap().count(),
            0,
            "written through the junction"
        );
    }

    #[tokio::test]
    async fn a_file_replaced_after_writing_fails_the_finish() {
        let tmp = tempfile::tempdir().unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = offer_dir(tmp.path(), O1);
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        // Same name, same bytes, but another file (without the mark).
        fs::rename(base.join("b"), base.join("b.old")).unwrap();
        fs::write(base.join("b"), b"b").unwrap();
        assert_eq!(od.finish(), Err(FetchFailure::Io));
        assert!(wait_gone(&base).await);
    }

    /// A name planted in a received folder before it is published (another user
    /// writing in a shared `--data-dir`) was not made here and carries no mark:
    /// published, it would be pasted with the rest. The finish refuses the offer.
    #[tokio::test]
    async fn a_name_planted_in_a_received_folder_fails_the_finish() {
        let m = || {
            FileManifest::new(vec![
                dir(&["d"]),
                dir(&["d", "empty"]),
                file(&["d", "a"], b"aa"),
                file(&["b"], b"b"),
            ])
            .unwrap()
        };
        let tmp = tempfile::tempdir().unwrap();
        let fill = || async {
            let mut od = OfferDir::create(tmp.path(), O1, &m()).unwrap();
            od.write_next(&mut &b"aa"[..]).await.unwrap();
            od.write_next(&mut &b"b"[..]).await.unwrap();
            od
        };
        // Nothing planted: published, the empty folder included.
        let od = fill().await;
        let base = od.shown.clone();
        assert_eq!(od.finish().unwrap(), vec![base.join("d"), base.join("b")]);

        type Plant = fn(&Path);
        let plants: [(&str, Plant); 4] = [
            ("file at the root", |b| {
                fs::write(b.join("x.exe"), "x").unwrap()
            }),
            ("file in a folder", |b| {
                fs::write(b.join("d").join("x.exe"), "x").unwrap()
            }),
            ("file in an empty folder", |b| {
                fs::write(b.join("d").join("empty").join("x.exe"), "x").unwrap()
            }),
            ("folder in a folder", |b| {
                fs::create_dir(b.join("d").join("x")).unwrap()
            }),
        ];
        for (what, plant) in plants {
            let od = fill().await;
            let base = od.shown.clone();
            plant(&base);
            assert_eq!(od.finish(), Err(FetchFailure::Io), "{what}");
            assert!(wait_gone(&base).await, "{what}");
        }
    }

    /// Turns the empty folder `dir` into a junction to `target` in place
    /// (`FSCTL_SET_REPARSE_POINT`): same file id, now a reparse point. It works
    /// while the download holds the folder open (folder handles share write).
    fn junction_in_place(dir: &Path, target: &Path) {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::IO::DeviceIoControl;
        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        const BACKUP_SEMANTICS_OPEN_REPARSE: u32 = 0x0200_0000 | 0x0020_0000;
        let mut sub: Vec<u16> = r"\??\".encode_utf16().collect();
        sub.extend(
            std::path::absolute(target)
                .unwrap()
                .as_os_str()
                .encode_wide(),
        );
        // Substitute name, NUL, empty print name, NUL.
        let mut names = sub.clone();
        names.extend([0, 0]);
        let mut buf: Vec<u8> = Vec::new();
        buf.extend(IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buf.extend(((8 + names.len() * 2) as u16).to_le_bytes());
        buf.extend(0u16.to_le_bytes());
        for v in [0u16, (sub.len() * 2) as u16, (sub.len() * 2 + 2) as u16, 0] {
            buf.extend(v.to_le_bytes());
        }
        buf.extend(names.iter().flat_map(|c| c.to_le_bytes()));
        let f = fs::OpenOptions::new()
            .write(true)
            .custom_flags(BACKUP_SEMANTICS_OPEN_REPARSE)
            .open(dir)
            .unwrap();
        // SAFETY: the handle is open; `buf` is valid for the length passed.
        unsafe {
            DeviceIoControl(
                HANDLE(f.as_raw_handle()),
                FSCTL_SET_REPARSE_POINT,
                Some(buf.as_ptr().cast()),
                buf.len() as u32,
                None,
                0,
                None,
                None,
            )
        }
        .unwrap();
    }

    /// An empty received folder turned into a junction in place keeps its id:
    /// the final check refuses it as a reparse point, so no published path leads
    /// outside the tree.
    #[tokio::test]
    async fn a_folder_made_a_junction_in_place_is_not_published() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path().join("T");
        fs::create_dir(&t).unwrap();
        fs::write(t.join("outside.exe"), "x").unwrap();
        let m = FileManifest::new(vec![dir(&["e"]), file(&["b"], b"b")]).unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &m).unwrap();
        let base = od.shown.clone();
        junction_in_place(&base.join("e"), &t);
        assert!(
            base.join("e").join("outside.exe").exists(),
            "not a junction"
        );
        od.write_next(&mut &b"b"[..]).await.unwrap();
        assert_eq!(od.finish(), Err(FetchFailure::Io));
        assert!(wait_gone(&base).await);
        assert!(
            t.join("outside.exe").exists(),
            "removed through the junction"
        );

        // A folder held open for the next write is checked too.
        let m = FileManifest::new(vec![dir(&["d"]), file(&["d", "f"], b"f")]).unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &m).unwrap();
        let base = od.shown.clone();
        junction_in_place(&base.join("d"), &t);
        assert_eq!(od.write_next(&mut &b"f"[..]).await, Err(FetchFailure::Io));
        od.discard().await;
        let mut left: Vec<_> = fs::read_dir(&t)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["outside.exe"]);
    }

    /// A received file changed after it was written (its size, or its mark
    /// removed or rewritten) is not published.
    #[tokio::test]
    async fn a_file_changed_after_writing_is_not_published() {
        let tmp = tempfile::tempdir().unwrap();
        type Change = fn(&Path);
        let changes: [(&str, Change); 4] = [
            ("bytes added", |f| {
                let mut w = fs::OpenOptions::new().append(true).open(f).unwrap();
                io::Write::write_all(&mut w, b"b").unwrap();
            }),
            ("mark removed", |f| {
                let mut s = f.as_os_str().to_owned();
                s.push(":Zone.Identifier");
                fs::remove_file(s).unwrap();
            }),
            ("mark rewritten", |f| {
                let mut s = f.as_os_str().to_owned();
                s.push(":Zone.Identifier");
                fs::write(s, "[ZoneTransfer]\r\nZoneId=1\r\n").unwrap();
            }),
            ("mark extended", |f| {
                let mut s = f.as_os_str().to_owned();
                s.push(":Zone.Identifier");
                let mut w = fs::OpenOptions::new().append(true).open(s).unwrap();
                io::Write::write_all(&mut w, b"x").unwrap();
            }),
        ];
        for (what, change) in changes {
            let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
            od.write_next(&mut &b"aa"[..]).await.unwrap();
            od.write_next(&mut &b"b"[..]).await.unwrap();
            let base = od.shown.clone();
            assert_eq!(motw_of(&base.join("b")).unwrap(), ZONE_IDENTIFIER);
            change(&base.join("b"));
            assert_eq!(od.finish(), Err(FetchFailure::Io), "{what}");
            assert!(wait_gone(&base).await, "{what}");
        }
    }

    thread_local! {
        /// The DACL of `recus` read right after `open_root` made it.
        static MADE_DACL: std::cell::RefCell<Option<String>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn after_root_made(parent: &Dir, name: &OsStr) {
        let dacl = acl::dacl_sddl(&parent.open_dir_security(name).unwrap()).unwrap();
        MADE_DACL.with(|d| *d.borrow_mut() = Some(dacl));
    }

    /// A `recus` made by `open_root` is private from its creation: no other
    /// account can open it between its creation and the reception's re-apply.
    #[test]
    fn the_receive_root_is_created_private() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("HyphenData").join(RECEIVED_DIR);
        drop(OfferDir::create(&root, O1, &sample()).unwrap());
        let made = MADE_DACL.with(|d| d.borrow_mut().take()).expect("not made");
        let (protected, aces) = acl::parse_dacl(&made).unwrap();
        assert!(protected, "{made}");
        assert_eq!(aces.len(), 3, "{made}");
        assert!(aces.iter().all(|a| !a.contains("ID;")), "{made}");
    }

    /// `recus` is made private before anything is received into it, made or
    /// found; the data folder above it keeps its own DACL.
    #[test]
    fn the_receive_root_is_private_to_this_user() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("HyphenData");
        let root = data.join(RECEIVED_DIR);
        let sddl = |parent: &Path, name: &str| {
            let d = Dir::open_path(parent).unwrap();
            acl::dacl_sddl(&d.open_dir_security(OsStr::new(name)).unwrap()).unwrap()
        };
        // Made by `create`.
        drop(OfferDir::create(&root, O1, &sample()).unwrap());
        assert!(sddl(&data, RECEIVED_DIR).starts_with("D:P"));
        let data_dacl = sddl(tmp.path(), "HyphenData");
        assert!(!data_dacl.starts_with("D:P"), "{data_dacl}");
        // Found with an ordinary inherited DACL (an older version made it).
        let other = tmp.path().join("other");
        fs::create_dir_all(other.join(RECEIVED_DIR)).unwrap();
        assert!(!sddl(&other, RECEIVED_DIR).starts_with("D:P"));
        drop(OfferDir::create(&other.join(RECEIVED_DIR), O1, &sample()).unwrap());
        assert!(sddl(&other, RECEIVED_DIR).starts_with("D:P"));
        assert_eq!(sddl(tmp.path(), "HyphenData"), data_dacl);
    }

    /// A verified download whose result is never taken (the fetch cancelled while
    /// `finish` ran on the blocking pool) is removed like a failed one, and its offer
    /// can be created again.
    #[tokio::test]
    async fn a_finished_download_never_handed_over_is_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let finished = od.finish_held().unwrap();
        assert!(base.join("b").exists());
        drop(finished);
        assert!(wait_gone(&base).await);
        // Handed over: the folder stays.
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let paths = od.finish_held().unwrap().into_paths();
        assert_eq!(paths, vec![base.join("d"), base.join("b")]);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(base.join("b").exists());
    }

    /// The final check only reads identities (attribute access): a received file
    /// that another process holds without sharing (an antivirus scanning it, say)
    /// does not fail the download.
    #[tokio::test]
    async fn a_file_held_without_sharing_still_finishes() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = offer_dir(tmp.path(), O1);
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(base.join("b"))
            .unwrap();
        assert_eq!(od.finish().unwrap(), vec![base.join("d"), base.join("b")]);
        drop(held);
    }

    /// Reads from `inner`, after checking once, at its first read, that
    /// `file` exists, empty, with its mark in place.
    struct MarkFirst<'a> {
        file: PathBuf,
        checked: bool,
        inner: &'a [u8],
    }

    impl tokio::io::AsyncRead for MarkFirst<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if !self.checked {
                self.checked = true;
                assert_eq!(fs::metadata(&self.file).unwrap().len(), 0);
                assert_eq!(motw_of(&self.file).unwrap(), ZONE_IDENTIFIER);
            }
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    #[tokio::test]
    async fn the_mark_is_in_place_before_any_data() {
        let tmp = tempfile::tempdir().unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        let mut r = MarkFirst {
            file: base.join("d").join("a"),
            checked: false,
            inner: b"aa",
        };
        od.write_next(&mut r).await.unwrap();
        assert!(r.checked);
        od.discard().await;

        // A mark that cannot be written fails the download, and the file goes
        // at once (before the offer folder does).
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        od.fail_mark = true;
        assert_eq!(od.write_next(&mut &b"aa"[..]).await, Err(FetchFailure::Io));
        assert!(fs::symlink_metadata(base.join("d").join("a")).is_err());
        assert!(base.join("d").is_dir());
        assert_eq!(
            od.write_next(&mut &b"aa"[..]).await,
            Err(FetchFailure::Corrupt)
        );
        od.discard().await;
        assert!(!base.exists());
    }

    /// The drop hands the removal to a blocking task: wait for it.
    async fn wait_gone(path: &Path) -> bool {
        for _ in 0..500 {
            if !path.exists() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// Folder names: the offer id, then the local part (or none, the old way);
    /// nothing else is an offer folder.
    #[test]
    fn offer_folder_names_are_parsed_strictly() {
        let hex = offer_dir_name(O2);
        assert_eq!(offer_of_dir_name(&hex), Some(O2));
        assert_eq!(offer_of_dir_name(&format!("{hex}-0123abcd")), Some(O2));
        for bad in [
            format!("{hex}-0123ABCD"),
            format!("{hex}-0123abc"),
            format!("{hex}-0123abcde"),
            format!("{hex}x0123abcd"),
            format!("{hex}-0123abcd.7.del"),
            hex.to_uppercase(),
            hex[..31].to_string(),
            "é".repeat(20),
            String::new(),
        ] {
            assert_eq!(offer_of_dir_name(&bad), None, "{bad}");
        }
    }

    #[test]
    fn offer_dir_name_is_32_lowercase_hex() {
        let mut id = [0u8; 16];
        id[0] = 0xAB;
        id[15] = 0x01;
        assert_eq!(
            offer_dir_name(OfferId(id)),
            "ab000000000000000000000000000001"
        );
    }

    #[tokio::test]
    async fn files_land_under_the_offer_folder_with_motw() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("recus");
        let mut od = OfferDir::create(&root, O1, &sample()).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let paths = od.finish().unwrap();
        let base = offer_dir(&root, O1);
        assert_eq!(paths, vec![base.join("d"), base.join("b")]);
        assert_eq!(fs::read(base.join("d").join("a")).unwrap(), b"aa");
        assert_eq!(fs::read(base.join("b")).unwrap(), b"b");
        let motw = |p: PathBuf| {
            let mut s = p.into_os_string();
            s.push(":Zone.Identifier");
            fs::read_to_string(s).unwrap()
        };
        assert_eq!(motw(base.join("d").join("a")), ZONE_IDENTIFIER);
        assert_eq!(motw(base.join("b")), ZONE_IDENTIFIER);
        // Finished: the folder stays.
        assert!(base.exists());
    }

    #[tokio::test]
    async fn one_reader_for_all_files_is_never_over_read() {
        let tmp = tempfile::tempdir().unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let mut stream = &b"aabXYZ"[..];
        od.write_next(&mut stream).await.unwrap();
        od.write_next(&mut stream).await.unwrap();
        assert_eq!(stream, b"XYZ");
        // A third file does not exist.
        assert_eq!(od.write_next(&mut stream).await, Err(FetchFailure::Corrupt));
    }

    /// A manifest without hashes (a large offer) cannot be checked here: refused
    /// before any file is made, whatever the bytes.
    #[tokio::test]
    async fn a_file_without_a_hash_is_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let unhashed = FileEntry {
            path: vec!["a".to_string()],
            kind: EntryKind::File {
                size: 2,
                hash: None,
            },
        };
        let m = FileManifest::new(vec![unhashed]).unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &m).unwrap();
        let base = od.shown.clone();
        let mut stream = &b"aa"[..];
        assert_eq!(od.write_next(&mut stream).await, Err(FetchFailure::Corrupt));
        assert_eq!(stream, b"aa", "nothing was read");
        assert!(!base.join("a").exists(), "no file was made");
        assert_eq!(od.finish(), Err(FetchFailure::Corrupt));
        assert!(wait_gone(&base).await);
    }

    #[tokio::test]
    async fn wrong_bytes_are_corrupt_and_remove_the_folder() {
        let tmp = tempfile::tempdir().unwrap();

        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        assert_eq!(
            od.write_next(&mut &b"ab"[..]).await,
            Err(FetchFailure::Corrupt)
        );
        // A failed OfferDir refuses to go on.
        assert_eq!(
            od.write_next(&mut &b"b"[..]).await,
            Err(FetchFailure::Corrupt)
        );
        drop(od);
        assert!(wait_gone(&base).await);

        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        assert_eq!(
            od.write_next(&mut &b"a"[..]).await,
            Err(FetchFailure::Corrupt)
        );
        drop(od);
        assert!(wait_gone(&base).await);

        // Not every file written: finish fails, the folder goes.
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        assert_eq!(od.finish(), Err(FetchFailure::Corrupt));
        assert!(wait_gone(&base).await);

        // discard removes it before returning.
        let od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        od.discard().await;
        assert!(!base.exists());
    }

    #[test]
    fn reparse_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        let root = tmp.path().join("recus");
        junction::create(&target, &root).unwrap();
        assert_eq!(
            OfferDir::create(&root, O1, &sample()).err(),
            Some(FetchFailure::Io)
        );
        // A junction as `HyphenData` (the parent of `recus`) is refused too.
        assert_eq!(
            OfferDir::create(&root.join("inner"), O1, &sample()).err(),
            Some(FetchFailure::Io)
        );
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        // The purges do not walk through it either.
        fs::create_dir(target.join(offer_dir_name(O2))).unwrap();
        assert_eq!(purge_except(&root, None), 0);
        assert!(offer_dir(&target, O2).exists());
    }

    #[tokio::test]
    async fn a_junction_above_hyphen_is_fine() {
        // A junctioned profile: <link> -> <real>, root = <link>\HyphenData\recus.
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("profile");
        junction::create(&real, &link).unwrap();
        let root = link.join("HyphenData").join(RECEIVED_DIR);
        let mut od = OfferDir::create(&root, O1, &sample()).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let paths = od.finish().unwrap();
        assert_eq!(paths[1], offer_dir(&root, O1).join("b"));
        let landed = offer_dir(&real.join("HyphenData").join(RECEIVED_DIR), O1).join("b");
        assert_eq!(fs::read(landed).unwrap(), b"b");
        assert_eq!(purge_except(&root, None), 1);
    }

    #[test]
    fn not_enough_space_is_no_space() {
        assert!(enough_space(DISK_MARGIN + 10, 10));
        assert!(!enough_space(DISK_MARGIN + 9, 10));
        assert!(!enough_space(u64::MAX, u64::MAX));
        let tmp = tempfile::tempdir().unwrap();
        assert!(free_space(tmp.path()).unwrap() > 0);
        let v = verbatim(&std::path::absolute(tmp.path()).unwrap()).unwrap();
        assert!(v.to_str().unwrap().starts_with(r"\\?\"));
        assert!(free_space(&v).unwrap() > 0);
    }

    #[tokio::test]
    async fn a_failed_download_never_removes_the_retry() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..20 {
            let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
            od.write_next(&mut &b"aa"[..]).await.unwrap();
            assert!(od.write_next(&mut &b"x"[..]).await.is_err());
            drop(od); // removal handed to the blocking pool
            let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
            let base = od.shown.clone();
            od.write_next(&mut &b"aa"[..]).await.unwrap();
            od.write_next(&mut &b"b"[..]).await.unwrap();
            od.finish().unwrap();
            // Let every background removal run, then check the retry is whole
            // (the retries before it stay: each has its own folder).
            let tombs_gone = async {
                for _ in 0..500 {
                    let n = fs::read_dir(tmp.path()).unwrap().count();
                    if n == i + 1 {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                false
            };
            assert!(tombs_gone.await);
            assert_eq!(fs::read(base.join("d").join("a")).unwrap(), b"aa");
            assert_eq!(fs::read(base.join("b")).unwrap(), b"b");
        }
    }

    /// A peer reusing the offer id of another download (finished and on the
    /// clipboard, or still being filled) never reaches its folder: the new download
    /// gets a folder of its own, and its failure removes that one only.
    #[tokio::test]
    async fn a_reused_offer_id_never_touches_another_downloads_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let mut p = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        p.write_next(&mut &b"aa"[..]).await.unwrap();
        p.write_next(&mut &b"b"[..]).await.unwrap();
        let published = p.finish().unwrap();
        // Q reuses the id: its download fails, then another is dropped unused.
        let mut q = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        q.write_next(&mut &b"aa"[..]).await.unwrap();
        assert!(q.write_next(&mut &b"x"[..]).await.is_err());
        q.discard().await;
        let q2 = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        drop(q2);
        // A download being filled is not taken over either.
        let mut live = OfferDir::create(tmp.path(), O2, &sample()).unwrap();
        live.write_next(&mut &b"aa"[..]).await.unwrap();
        let q3 = OfferDir::create(tmp.path(), O2, &sample()).unwrap();
        q3.discard().await;
        live.write_next(&mut &b"b"[..]).await.unwrap();
        let live = live.finish().unwrap();
        for p in published.iter().chain(&live) {
            assert!(p.exists(), "another download's folder was removed");
        }
        let b = published[1].clone();
        assert_eq!(fs::read(&b).unwrap(), b"b");
    }

    #[tokio::test]
    async fn a_live_offer_folder_is_not_taken_over() {
        let tmp = tempfile::tempdir().unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        // The same offer again: a folder of its own.
        let other = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        assert_ne!(other.shown, base);
        assert_eq!(offer_dirs(tmp.path(), O1).len(), 2);
        // Neither is purged while it is filled.
        assert_eq!(purge_except(tmp.path(), None), 0);
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        assert!(base.join("d").join("a").exists());
        other.discard().await;
        assert!(base.join("d").join("a").exists());
        od.discard().await;
        assert!(!base.exists());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn a_folder_that_cannot_be_renamed_is_removed_in_place_then_released() {
        let tmp = tempfile::tempdir().unwrap();
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        let key = od.key.clone();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        // An open handle inside makes the rename of the folder fail.
        let held = fs::File::open(base.join("d").join("a")).unwrap();
        assert!(fs::rename(&base, tmp.path().join("probe")).is_err());
        drop(od); // in-place removal on the blocking pool, still registered
        drop(held);
        // Unregistered once that removal is over.
        let mut released = false;
        for _ in 0..500 {
            if !live().contains(&key) {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(released, "the folder stays registered");
        assert!(!base.exists());
        let mut od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        od.finish().unwrap();
        assert_eq!(fs::read(base.join("b")).unwrap(), b"b");
    }

    /// A folder already there with the offer's id (a leftover of an earlier
    /// version, or another download's) is never reused nor removed: a new
    /// download makes its own, and removes only that one.
    #[test]
    fn a_leftover_folder_of_the_same_offer_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let old = tmp.path().join(offer_dir_name(O1));
        fs::create_dir_all(old.join("d")).unwrap();
        fs::write(old.join("junk"), b"x").unwrap();
        let od = OfferDir::create(tmp.path(), O1, &sample()).unwrap();
        let base = od.shown.clone();
        assert_ne!(base, old);
        assert!(base.join("d").is_dir() && !base.join("junk").exists());
        drop(od);
        assert!(!base.exists()); // no runtime: removed at once
        assert!(
            old.join("junk").exists(),
            "a folder it did not make was removed"
        );
    }

    /// A name already taken (whatever made it) is skipped for another local part,
    /// never opened or removed: the drop of a download that did not make its
    /// folder removes nothing.
    #[test]
    fn a_download_removes_only_a_folder_it_made() {
        let tmp = tempfile::tempdir().unwrap();
        let theirs = tmp.path().join(format!("{}-00000001", offer_dir_name(O1)));
        fs::create_dir(&theirs).unwrap();
        fs::write(theirs.join("f"), b"x").unwrap();
        let mut od = OfferDir {
            dir: verbatim(&theirs).unwrap(),
            key: "test: never registered".into(),
            shown: theirs.clone(),
            offer: None,
            chain: None,
            offer_id: None,
            folder_ids: HashMap::new(),
            file_ids: Vec::new(),
            manifest: sample(),
            next: 0,
            failed: false,
            finished: false,
            created: false,
            recorded: None,
            fail_mark: false,
        };
        let root = Dir::open_path_no_follow(&verbatim(tmp.path()).unwrap()).unwrap();
        let name = theirs.file_name().unwrap().to_owned();
        let e = od.make_tree(&root, &name).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert!(!od.created);
        drop(od);
        assert_eq!(fs::read(theirs.join("f")).unwrap(), b"x");
    }

    #[test]
    fn short_name_alias_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        // Is 8.3 name creation on for this volume?
        let probe = tmp.path().join("longname-folder");
        fs::create_dir(&probe).unwrap();
        let aliased = tmp.path().join("LONGNA~1").exists();
        fs::remove_dir(&probe).unwrap();
        if !aliased {
            eprintln!("8.3 names are off on this volume: alias case not exercised");
        }
        let m = FileManifest::new(vec![dir(&["longname-folder"]), dir(&["LONGNA~1"])]).unwrap();
        let got = OfferDir::create(tmp.path(), O1, &m);
        if aliased {
            assert_eq!(got.err(), Some(FetchFailure::Io));
            assert!(!offer_dir(tmp.path(), O1).exists());
        } else {
            assert!(got.is_ok());
        }
    }

    #[tokio::test]
    async fn long_paths_work() {
        let tmp = tempfile::tempdir().unwrap();
        // Root itself long (a long profile name), and a 160-unit relative path.
        let root = tmp.path().join("r".repeat(120)).join("s".repeat(60));
        let a = "a".repeat(79);
        let b = "b".repeat(80);
        let m = FileManifest::new(vec![dir(&[&a]), file(&[&a, &b], b"xyz")]).unwrap();
        let mut od = OfferDir::create(&root, O1, &m).unwrap();
        od.write_next(&mut &b"xyz"[..]).await.unwrap();
        let paths = od.finish().unwrap();
        assert_eq!(paths, vec![offer_dir(&root, O1).join(&a)]);
    }

    /// C5: offer A schedules a purge keeping A; before it runs, B replaces A, is
    /// downloaded and published. A's purge, run last, must leave B's folder.
    #[tokio::test]
    async fn a_stale_purge_never_removes_a_newer_offer() {
        let tmp = tempfile::tempdir().unwrap();
        let epoch = PurgeEpoch::default();
        let ticket_a = epoch.advance(); // A placed: its purge is scheduled
        epoch.advance(); // B placed, before A's purge ran
        let mut od = OfferDir::create(tmp.path(), O2, &sample()).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let published = od.finish().unwrap();
        // A's purge finally runs.
        assert_eq!(
            purge_except_at(tmp.path(), &[folder_names()], &epoch, ticket_a),
            0
        );
        assert!(
            published.iter().all(|p| p.exists()),
            "B's files were removed"
        );
        // A purge with the current ticket still works.
        assert_eq!(purge_except_at(tmp.path(), &[], &epoch, epoch.current()), 1);
        assert!(!offer_dir(tmp.path(), O2).exists());
    }

    /// Every folder named in `keep` stays (the current offer and the drained ones
    /// whose pastes are still answered, what the clipboard holds), the others go,
    /// old-style names included.
    #[test]
    fn a_purge_keeps_every_listed_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let o3 = OfferId([0x33; 16]);
        for o in [O1, O2, o3] {
            fs::create_dir(tmp.path().join(offer_dir_name(o))).unwrap();
        }
        let epoch = PurgeEpoch::default();
        let keep = [
            folder_names_of(vec![offer_dir_name(O1)]),
            folder_names_of(vec![offer_dir_name(o3)]),
        ];
        assert_eq!(
            purge_except_at(tmp.path(), &keep, &epoch, epoch.current()),
            1
        );
        assert!(offer_dir(tmp.path(), O1).exists());
        assert!(!offer_dir(tmp.path(), O2).exists());
        assert!(offer_dir(tmp.path(), o3).exists());
    }

    /// C2: a failed attempt takes its name out of the list once its folder is
    /// removed (dropped, discarded, or failed at creation); a published one keeps
    /// it. Retries never grow the list.
    #[tokio::test]
    async fn failed_attempts_leave_no_name_behind() {
        let tmp = tempfile::tempdir().unwrap();
        let names = folder_names();
        let count = |n: &FolderNames| n.lock().unwrap().len();
        for discard in [false, true, false, true] {
            let mut od = OfferDir::create_recorded(tmp.path(), O1, &sample(), &names).unwrap();
            assert_eq!(count(&names), 1, "named before it is used");
            od.write_next(&mut &b"aa"[..]).await.unwrap();
            assert!(od.write_next(&mut &b"x"[..]).await.is_err());
            if discard {
                od.discard().await;
            } else {
                drop(od);
            }
            assert_eq!(count(&names), 0, "a failed attempt's name stayed");
        }
        // A discard cancelled while it waits for the removal (a deadline).
        let od = OfferDir::create_recorded(tmp.path(), O1, &sample(), &names).unwrap();
        let _ = tokio::time::timeout(Duration::ZERO, od.discard()).await;
        assert_eq!(count(&names), 0, "a cancelled discard left its name");
        let mut od = OfferDir::create_recorded(tmp.path(), O1, &sample(), &names).unwrap();
        od.write_next(&mut &b"aa"[..]).await.unwrap();
        od.write_next(&mut &b"b"[..]).await.unwrap();
        let published = od.finish().unwrap();
        assert_eq!(count(&names), 1, "the published folder lost its name");
        let name = names.lock().unwrap()[0].clone();
        assert!(published[0].starts_with(tmp.path().join(name)));
    }

    /// R1: folders are kept by name, never by offer id. A peer reusing one id
    /// round after round: each round's purge keeps only the folders still named
    /// (here the latest one), so their number stays bounded; a folder recorded in a
    /// list before it exists is kept once it does.
    #[tokio::test]
    async fn a_reused_offer_id_cannot_pile_up_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let epoch = PurgeEpoch::default();
        let mut latest = Vec::new();
        for _ in 0..6 {
            let names = folder_names();
            let mut od = OfferDir::create_recorded(tmp.path(), O1, &sample(), &names).unwrap();
            od.write_next(&mut &b"aa"[..]).await.unwrap();
            od.write_next(&mut &b"b"[..]).await.unwrap();
            latest = od.finish().unwrap();
            purge_except_at(tmp.path(), &[names], &epoch, epoch.current());
            assert_eq!(offer_dirs(tmp.path(), O1).len(), 1);
        }
        assert!(
            latest.iter().all(|p| p.exists()),
            "the latest folder was removed"
        );
    }

    #[test]
    fn purge_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // O1 named as now, O2 the old way (no local part): both are offer folders.
        let o1 = format!("{}-0000002a", offer_dir_name(O1));
        fs::create_dir_all(root.join(&o1).join("sub")).unwrap();
        fs::create_dir(root.join(offer_dir_name(O2))).unwrap();
        fs::create_dir(root.join("keep-me")).unwrap();
        fs::write(root.join("x"), b"x").unwrap();
        // Leftover tombstones go too (uncounted); look-alikes stay.
        let tomb = format!("{}.7{TOMB_SUFFIX}", offer_dir_name(O2));
        fs::create_dir_all(root.join(&tomb).join("sub")).unwrap();
        let tomb_file = format!("{}.8{TOMB_SUFFIX}", offer_dir_name(O2));
        fs::write(root.join(&tomb_file), b"t").unwrap();
        assert!(is_tombstone(&tomb) && !is_tombstone("keep-me.del"));
        assert!(!is_tombstone(&format!("{}x1.del", offer_dir_name(O2))));
        assert!(is_tombstone(&format!("{o1}.9{TOMB_SUFFIX}")));
        assert!(!is_tombstone(&format!("{o1}{TOMB_SUFFIX}")));

        assert_eq!(purge_except(root, Some(O1)), 1);
        let mut left: Vec<String> = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut want = vec![o1.clone(), "keep-me".into(), "x".into()];
        want.sort();
        assert_eq!(left, want);

        let now = SystemTime::now();
        assert_eq!(purge_older_than(root, now, PURGE_AGE), 0);
        assert!(offer_dir(root, O1).exists());
        assert_eq!(
            purge_older_than(root, now + Duration::from_secs(25 * 3600), PURGE_AGE),
            1
        );
        assert!(!offer_dir(root, O1).exists());
        assert!(root.join("keep-me").exists() && root.join("x").exists());
        // A missing root is nothing to purge.
        assert_eq!(purge_except(&root.join("none"), None), 0);
    }
}
