//! Fetch streams: one QUIC bidirectional stream per download, opened by the
//! receiver once the user pastes (or at once in immediate mode).
//!
//! Wire: the client sends one framed `FetchRequest` and finishes its send side;
//! the source answers one framed `FetchResponse`, then, with status `Ok`, the
//! raw bytes (the files in manifest order, or the image) and finishes. Fetch
//! streams are sent at [`FETCH_PRIORITY`], below the control stream, so a copy
//! made during a transfer still reaches the peers at once.
//!
//! The source decides what a request gets ([`ServeJob`]); this module never
//! trusts the peer for anything but the bytes it checks (sizes, BLAKE3, PNG
//! header). Nothing here logs a name, a path or content.
//!
//! A serve runs under a [`ServeLimit`] the node picks: a total deadline
//! (`Total`: images, whole offers, files of version 1 offers), or, for a file of
//! a large offer, streamed for as long as a paste takes, an idle bound on each
//! step that can wait (`Idle`: open, read, write, close, ...; each write is one
//! `CHUNK` of 256 KiB, which must go out within the bound) and no total one.
//! The bound thus applies per 256 KiB `write_all`: with `LARGE_IDLE_TIMEOUT`
//! at 30 s, a receiver reading slower than about 9 KB/s times out.
//! Every file served is checked once more after its bytes went out: its open
//! handle must still give the recorded size and time, else the stream is reset
//! (never finished), so a file written while it was sent is not taken for whole.
//! A file without a hash (a large offer) is also opened denying write sharing
//! ([`Writers::Refused`]), from the pre-check of its serve and, for the
//! streaming, from before its first byte is read until after that re-check and
//! its close: Windows does not promise to update the time while a writing
//! handle stays open, so for such a file, which the receiver cannot check, no
//! one may write it while it is sent. Someone already holding it for writing
//! makes it `Changed` (before `Ok`) or resets the stream (after). A hashed
//! file keeps sharing everything: the receiver's BLAKE3 check covers it.
//!
//! Blocking work of a serve (the pre-check, each open, each read, the re-check
//! and the close of a source file) runs on the blocking pool, and every such
//! job holds a clone of the serve's [`ServeSlot`] until it returns. A read on a
//! disk or network share that stops answering cannot be interrupted: when the
//! serve is cancelled (its connection closed, its deadline or idle bound
//! passed, its peer blocked), the job goes on detached, and the slot (the
//! node's serve quota: `MAX_SERVES` and `MAX_SERVES_PER_PEER`, or
//! `MAX_LARGE_SERVES` and `MAX_LARGE_SERVES_PER_PEER` for an idle-bounded serve)
//! stays taken until it really ends. Repeated requests
//! of a peer therefore never pile up blocking jobs beyond those caps: past
//! them the peer is answered `Busy`, and the blocking pool stays available for
//! merges and preparations. File bytes are read with explicit blocking reads,
//! not through `tokio::fs`, whose reads would go on detached without the slot.
//! Each source file is closed on the blocking pool too, and the serve waits for
//! that close before opening the next file: a share whose closes hang holds one
//! job per serve, not one per file (only a cancelled or failed serve leaves its
//! one open file to a detached close, slot held).

use std::fmt;
use std::future::Future;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyphen_proto::v1::{
    envelope::Body, fetch_request::Item, Envelope, FetchRequest, FetchResponse,
};
use hyphen_proto::{read_frame_max, write_frame, FrameError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;

use super::manifest::FileManifest;
use super::receive::{folder_names, Finished, FolderNames, OfferDir};
use super::source::{all_unchanged, open_unchanged_with, LocalFiles, Writers};
use super::{FetchFailure, ImageRef, MAX_TRANSFER_BYTES};
use crate::clipboard::image::{dimensions_allowed, png_dimensions};
use crate::clipboard::OfferId;

/// Time the source waits for the request frame of a new fetch stream.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest request (and response) frame.
pub const MAX_REQUEST_FRAME: usize = 4096;
/// Size of the pieces the source reads and writes.
pub const CHUNK: usize = 256 * 1024;
/// Fetch streams yield to the control stream (default priority 0).
pub const FETCH_PRIORITY: i32 = -1;
/// Error code of a fetch stream reset by the source.
pub const RESET_CODE: u32 = 0;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchStatus {
    Ok = 0,
    Gone = 1,
    Changed = 2,
    Busy = 3,
    BadRequest = 4,
    Failed = 5,
}

impl FetchStatus {
    /// `None` for a value this version does not know.
    pub fn from_wire(value: u32) -> Option<FetchStatus> {
        Some(match value {
            0 => FetchStatus::Ok,
            1 => FetchStatus::Gone,
            2 => FetchStatus::Changed,
            3 => FetchStatus::Busy,
            4 => FetchStatus::BadRequest,
            5 => FetchStatus::Failed,
            _ => return None,
        })
    }
}

/// What a request asks for, once checked by [`parse_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    AllFiles,
    /// Index into `manifest.files()` (files only, manifest order).
    File(usize),
    Image,
}

/// The offer and item of a request. An offer id that is not 16 bytes, no item,
/// `all_files: false` or `image: false` -> `BadRequest`. Whether the offer is
/// the one served and the item exists is the node's decision.
pub fn parse_request(req: &FetchRequest) -> Result<(OfferId, Wanted), FetchStatus> {
    let id: [u8; 16] = req
        .offer_id
        .as_slice()
        .try_into()
        .map_err(|_| FetchStatus::BadRequest)?;
    let wanted = match req.item {
        Some(Item::AllFiles(true)) => Wanted::AllFiles,
        Some(Item::FileIndex(i)) => {
            Wanted::File(usize::try_from(i).map_err(|_| FetchStatus::BadRequest)?)
        }
        Some(Item::Image(true)) => Wanted::Image,
        Some(Item::AllFiles(false)) | Some(Item::Image(false)) | None => {
            return Err(FetchStatus::BadRequest)
        }
    };
    Ok((OfferId(id), wanted))
}

/// What a source streams after `Ok`, decided by the node (never by the peer).
pub enum ServeJob {
    AllFiles(Arc<LocalFiles>),
    /// One file, by index into `sources` (= `manifest.files()`).
    File(Arc<LocalFiles>, usize),
    Image(Bytes),
}

impl fmt::Debug for ServeJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServeJob::AllFiles(files) => f.debug_tuple("AllFiles").field(files).finish(),
            ServeJob::File(files, i) => f.debug_tuple("File").field(files).field(i).finish(),
            ServeJob::Image(png) => f.debug_struct("Image").field("len", &png.len()).finish(),
        }
    }
}

/// What a serve holds for as long as it, or any blocking job it started, runs:
/// typically the node's serve quota, released when the last clone is dropped.
/// Every blocking job of a serve keeps a clone until it returns, so a cancelled
/// serve whose job is stuck on a hung read keeps its quota taken.
#[derive(Clone)]
pub struct ServeSlot {
    _held: Arc<dyn std::any::Any + Send + Sync>,
    #[cfg(any(test, feature = "test-util"))]
    stall: Option<Arc<IoStall>>,
    #[cfg(any(test, feature = "test-util"))]
    close_stall: Option<Arc<IoStall>>,
}

impl ServeSlot {
    pub fn new<T: Send + Sync + 'static>(held: T) -> ServeSlot {
        ServeSlot {
            _held: Arc::new(held),
            #[cfg(any(test, feature = "test-util"))]
            stall: None,
            #[cfg(any(test, feature = "test-util"))]
            close_stall: None,
        }
    }

    /// Test hook: every close of a source file of this serve waits at `stall`
    /// while it is on (a share where opens and reads work but closes hang).
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_close_stall(mut self, stall: Arc<IoStall>) -> ServeSlot {
        self.close_stall = Some(stall);
        self
    }

    /// Called on the blocking pool just before a source file is closed.
    fn close_start(&self) {
        #[cfg(any(test, feature = "test-util"))]
        if let Some(stall) = &self.close_stall {
            stall.pass();
        }
    }

    /// Test hook: every blocking job of this serve waits at `stall` while it is on.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_stall(mut self, stall: Arc<IoStall>) -> ServeSlot {
        self.stall = Some(stall);
        self
    }

    /// Called at the start of each blocking job (on the blocking pool).
    fn blocking_start(&self) {
        #[cfg(any(test, feature = "test-util"))]
        if let Some(stall) = &self.stall {
            stall.pass();
        }
    }
}

impl fmt::Debug for ServeSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServeSlot").finish_non_exhaustive()
    }
}

/// Test hook: a disk that stops answering. While on, every serve blocking job
/// that reaches it waits (on its blocking-pool thread) until it is turned off.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
pub struct IoStall {
    on: std::sync::Mutex<bool>,
    changed: std::sync::Condvar,
    waiting: std::sync::atomic::AtomicUsize,
}

#[cfg(any(test, feature = "test-util"))]
impl IoStall {
    pub fn set(&self, on: bool) {
        *self
            .on
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = on;
        self.changed.notify_all();
    }

    /// Blocking jobs waiting at the stall now.
    pub fn waiting(&self) -> usize {
        self.waiting.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn pass(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let mut on = self
            .on
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*on {
            return;
        }
        self.waiting.fetch_add(1, SeqCst);
        while *on {
            on = self
                .changed
                .wait(on)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        self.waiting.fetch_sub(1, SeqCst);
    }
}

/// Server side: first frame of a fetch stream (bounded by MAX_REQUEST_FRAME; the caller
/// applies REQUEST_TIMEOUT). A frame that is not a `FetchRequest` is an `Io` error
/// (`InvalidData`): drop the stream.
pub async fn read_request<R: AsyncRead + Unpin>(recv: &mut R) -> Result<FetchRequest, FrameError> {
    let env = read_frame_max(recv, MAX_REQUEST_FRAME).await?;
    match env.body {
        Some(Body::FetchRequest(req)) => Ok(req),
        _ => Err(FrameError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a fetch request",
        ))),
    }
}

/// Writes a non-Ok status and finishes. (`Ok` is sent as `Failed`: an `Ok`
/// always comes with the bytes, from [`serve`].)
pub async fn refuse<W: AsyncWrite + Unpin>(send: &mut W, status: FetchStatus) -> io::Result<()> {
    let status = if status == FetchStatus::Ok {
        FetchStatus::Failed
    } else {
        status
    };
    write_status(send, status).await?;
    send.shutdown().await
}

/// How long a serve may last, chosen by the node with the job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServeLimit {
    /// The whole serve within this time (images, whole offers, v1 files).
    Total(Duration),
    /// No total bound, but no step may wait longer than this (a large file,
    /// streamed for as long as the paste takes: see [`serve`]).
    Idle(Duration),
}

/// Pre-checks files (`Changed` header if one changed), writes `Ok`, streams the bytes in
/// CHUNK pieces. A file shorter than recorded while streaming -> Err (caller resets the stream).
///
/// Every file is opened again with `open_unchanged` just before it is streamed
/// (a change since the pre-check -> Err) and at most its recorded size is read.
/// Once its bytes are sent, and before it is closed, its open handle must still
/// give the recorded size and time, else Err: a file written while it was
/// streamed never ends cleanly (for a file without a hash, this is what tells
/// the receiver). A file without a hash is opened refusing writers, at the
/// pre-check and for the streaming (see the module doc): one held for writing
/// elsewhere is `Changed` at the pre-check. A `File` index out of range -> `BadRequest`. The
/// file checks and reads run on the blocking pool, each job holding a clone of
/// `slot` until it returns (see the module doc).
///
/// With `idle: Some(d)`, every step that can wait (the pre-check, each open,
/// read, re-check and close, each write of a chunk or status, the shutdown)
/// fails with `TimedOut` past `d`. The bound is per step: each write of a
/// `CHUNK` (256 KiB) must complete within `d`, so a receiver that takes in less
/// than one chunk per `d` fails the serve though bytes still flow. That ends the serve, not a blocking job it
/// started: the job keeps its clone of `slot` until it returns. With `None`, no
/// bound: see [`serve_stream`].
pub async fn serve<W: AsyncWrite + Unpin>(
    send: &mut W,
    job: ServeJob,
    slot: &ServeSlot,
    idle: Option<Duration>,
) -> io::Result<()> {
    match job {
        ServeJob::Image(png) => {
            bounded(idle, write_status(send, FetchStatus::Ok)).await?;
            for piece in png.chunks(CHUNK) {
                bounded(idle, send.write_all(piece)).await?;
            }
            bounded(idle, send.shutdown()).await
        }
        ServeJob::AllFiles(files) => {
            let range = 0..files.sources.len();
            serve_files(send, files, range, slot, idle).await
        }
        ServeJob::File(files, i) => {
            if i >= files.sources.len() {
                return bounded(idle, refuse(send, FetchStatus::BadRequest)).await;
            }
            serve_files(send, files, i..i + 1, slot, idle).await
        }
    }
}

/// `step`, failing with `TimedOut` if it takes longer than `idle` (if any).
/// Dropping a [`blocking`] step only stops waiting for it.
async fn bounded<T>(
    idle: Option<Duration>,
    step: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match idle {
        None => step.await,
        Some(d) => tokio::time::timeout(d, step)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
    }
}

/// Runs `f` on the blocking pool with a clone of `slot` held until `f` returns,
/// whether or not the caller still waits for it. The clone goes out with the
/// output, after it: an output nobody takes any more (the serve was cancelled) is
/// dropped before the slot is released.
async fn blocking<T, F>(slot: &ServeSlot, f: F) -> io::Result<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let slot = slot.clone();
    tokio::task::spawn_blocking(move || {
        slot.blocking_start();
        // A tuple drops its fields in order: the output first, then the slot.
        (f(), slot)
    })
    .await
    .map(|(out, _slot)| out)
    .map_err(io::Error::other)
}

/// A source file being streamed, with a clone of the serve's slot. Closing a
/// handle on a share that stopped answering can block too. A serve closes each
/// file itself and awaits it ([`SourceFile::close`]) before opening the next, so
/// a serve never has more than one blocking job running. Only when it is dropped
/// unclosed (a failed serve, a cancelled one, or an untaken job output: at most
/// one open file per serve) is the close handed to the blocking pool without
/// waiting, the slot held until the close returns.
struct SourceFile {
    file: Option<io::Take<std::fs::File>>,
    slot: ServeSlot,
}

impl SourceFile {
    /// Closes the file on the blocking pool and waits for it (slot held).
    async fn close(mut self, slot: &ServeSlot) -> io::Result<()> {
        let Some(file) = self.file.take() else {
            return Ok(());
        };
        let closing = slot.clone();
        blocking(slot, move || {
            closing.close_start();
            drop(file);
        })
        .await
    }

    /// Whether the open handle still gives `size` and `modified` (blocking: a
    /// query on a share can hang).
    fn unchanged(&self, size: u64, modified: std::time::SystemTime) -> io::Result<bool> {
        let Some(file) = self.file.as_ref() else {
            return Ok(false);
        };
        let meta = file.get_ref().metadata()?;
        Ok(meta.len() == size && meta.modified()? == modified)
    }
}

impl io::Read for SourceFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.file.as_mut() {
            Some(f) => f.read(buf),
            None => Ok(0),
        }
    }
}

impl Drop for SourceFile {
    fn drop(&mut self) {
        let Some(file) = self.file.take() else {
            return;
        };
        let slot = self.slot.clone();
        let close = move || {
            slot.close_start();
            drop(file);
            drop(slot); // after the close returned
        };
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => drop(rt.spawn_blocking(close)),
            Err(_) => close(),
        }
    }
}

async fn serve_files<W: AsyncWrite + Unpin>(
    send: &mut W,
    files: Arc<LocalFiles>,
    range: Range<usize>,
    slot: &ServeSlot,
    idle: Option<Duration>,
) -> io::Result<()> {
    // A file without a hash refuses writers while it is open (item A).
    let writers = if files.manifest.is_large() {
        Writers::Refused
    } else {
        Writers::Allowed
    };
    let unchanged = {
        let files = files.clone();
        let range = range.clone();
        bounded(
            idle,
            blocking(slot, move || {
                if range == (0..files.sources.len()) && writers == Writers::Allowed {
                    all_unchanged(&files)
                } else {
                    files.sources[range]
                        .iter()
                        .all(|s| matches!(open_unchanged_with(s, writers), Ok(Some(_))))
                }
            }),
        )
        .await?
    };
    if !unchanged {
        return bounded(idle, refuse(send, FetchStatus::Changed)).await;
    }
    bounded(idle, write_status(send, FetchStatus::Ok)).await?;
    let mut buf = vec![0u8; CHUNK];
    for i in range {
        let src = files.sources[i].clone();
        let (size, modified) = (src.size, src.modified);
        let held = slot.clone();
        // Wrapped in the job itself: an opened file is always closed off the
        // runtime threads, slot held, even if this serve is gone by then.
        let mut reader = bounded(
            idle,
            blocking(slot, move || {
                open_unchanged_with(&src, writers).map(|f| {
                    f.map(|f| SourceFile {
                        file: Some(io::Read::take(f, size)),
                        slot: held,
                    })
                })
            }),
        )
        .await??
        .ok_or_else(|| io::Error::other("a source file changed"))?;
        let mut left = size;
        while left > 0 {
            // A blocking read of at most CHUNK bytes; the reader and the buffer
            // go to the job and come back with its result.
            let (r, b, n) = bounded(
                idle,
                blocking(slot, move || {
                    let mut b = buf;
                    let mut r = reader;
                    let n = io::Read::read(&mut r, &mut b);
                    (r, b, n)
                }),
            )
            .await?;
            (reader, buf) = (r, b);
            let n = n?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "a source file shrank",
                ));
            }
            bounded(idle, send.write_all(&buf[..n])).await?;
            left -= n as u64;
        }
        // Every byte sent: the file must not have changed meanwhile (else the
        // stream is reset, never finished). Read from the open handle, before
        // it is closed.
        let (r, same) = bounded(
            idle,
            blocking(slot, move || {
                let same = reader.unchanged(size, modified);
                (reader, same)
            }),
        )
        .await?;
        reader = r;
        if !same? {
            return Err(io::Error::other("a source file changed while it was sent"));
        }
        // Closed, and awaited, before the next file is opened: a share whose
        // closes hang holds this serve here, one blocking job, never one per file.
        bounded(idle, reader.close(slot)).await?;
    }
    bounded(idle, send.shutdown()).await
}

async fn write_status<W: AsyncWrite + Unpin>(send: &mut W, status: FetchStatus) -> io::Result<()> {
    let env = Envelope {
        body: Some(Body::FetchResponse(FetchResponse {
            status: status as u32,
        })),
    };
    write_frame(send, &env).await.map_err(|e| match e {
        FrameError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    })
}

/// Serves one accepted fetch stream for the node (F10): sets [`FETCH_PRIORITY`],
/// runs [`serve`] under `limit` and resets the stream on an error or on expiry
/// (`TimedOut`). `Total(d)`: the whole serve within `d` (the node passes
/// `IMMEDIATE_DEADLINE`); `Idle(d)`: no total bound, each step within `d` (a
/// large file: `LARGE_IDLE_TIMEOUT`). Dropping or aborting the future resets
/// the stream too, so an aborted serve never looks like a finished one. `slot`
/// is released once this returns (or is dropped) and every blocking job it
/// started has ended.
pub async fn serve_stream(
    send: quinn::SendStream,
    job: ServeJob,
    limit: ServeLimit,
    slot: ServeSlot,
) -> io::Result<()> {
    let mut guard = ResetOnDrop(Some(send));
    let send = guard.0.as_mut().expect("set above");
    let _ = send.set_priority(FETCH_PRIORITY);
    let served = match limit {
        ServeLimit::Total(deadline) => {
            tokio::time::timeout(deadline, serve(send, job, &slot, None))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        }
        ServeLimit::Idle(idle) => serve(send, job, &slot, Some(idle)).await,
    };
    if served.is_ok() {
        // Finished: dropping it lets the buffered bytes go out.
        guard.0.take();
    }
    served
}

/// Resets the stream when dropped, unless taken out (quinn finishes on drop).
struct ResetOnDrop(Option<quinn::SendStream>);

impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if let Some(send) = self.0.as_mut() {
            let _ = send.reset(RESET_CODE.into());
        }
    }
}

/// The serve tasks of one connection (F10). The node aborts them with
/// [`ServeTasks::abort_all`] when the connection closes and when the peer is
/// revoked; dropping the set aborts them as well. With [`serve_stream`] inside,
/// an aborted serve resets its stream.
#[derive(Debug, Default)]
pub struct ServeTasks {
    set: JoinSet<()>,
}

impl ServeTasks {
    pub fn new() -> ServeTasks {
        ServeTasks::default()
    }

    /// Runs `task` (typically: read the request, ask the node, `serve_stream`).
    /// Must be called within a Tokio runtime.
    pub fn spawn<F>(&mut self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.reap();
        self.set.spawn(task);
    }

    /// Tasks still running.
    pub fn len(&mut self) -> usize {
        self.reap();
        self.set.len()
    }

    pub fn is_empty(&mut self) -> bool {
        self.len() == 0
    }

    /// Aborts every task (they stop at their next await point).
    pub fn abort_all(&mut self) {
        self.set.abort_all();
    }

    fn reap(&mut self) {
        while let Some(done) = self.set.try_join_next() {
            if let Err(e) = done {
                if e.is_panic() {
                    tracing::warn!("a serve task panicked");
                }
            }
        }
    }
}

/// Client side over any stream pair: writes the request, reads the status, then the bytes.
///
/// The files land in `root/<offer hex>-<local part>` through [`OfferDir`]; any failure after
/// it is made removes it (`discard`) before returning. Dropping the future
/// (a deadline) leaves the removal to `OfferDir`'s drop, in the background.
pub async fn fetch_files_on<W, R>(
    send: W,
    recv: R,
    offer: OfferId,
    manifest: &FileManifest,
    root: &Path,
) -> Result<Vec<PathBuf>, FetchFailure>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    fetch_files_recorded(send, recv, offer, manifest, root, folder_names()).await
}

/// [`fetch_files_on`], the folder's name added to `names` before it is made
/// ([`OfferDir::create_recorded`]).
pub async fn fetch_files_recorded<W, R>(
    send: W,
    recv: R,
    offer: OfferId,
    manifest: &FileManifest,
    root: &Path,
    names: FolderNames,
) -> Result<Vec<PathBuf>, FetchFailure>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut recv = Tracked::new(recv);
    start(send, &mut recv, offer, Item::AllFiles(true)).await?;
    let mut dir = {
        let (manifest, root) = (manifest.clone(), root.to_path_buf());
        tokio::task::spawn_blocking(move || {
            OfferDir::create_recorded(&root, offer, &manifest, &names)
        })
        .await
        .map_err(|_| FetchFailure::Io)??
    };
    let received = async {
        for _ in 0..manifest.files().count() {
            dir.write_next(&mut recv).await.map_err(|e| recv.blame(e))?;
        }
        expect_end(&mut recv).await
    }
    .await;
    match received {
        // Every file of the manifest was written: the check fails only when a
        // folder or file changed meanwhile (`Io`). It consumes `dir`, so no
        // `discard` can follow; when it fails, its drop removes the folder. It
        // walks the whole tree again: on the blocking pool. The folder is handed
        // over only here: if this future is dropped while the check runs, the
        // `Finished` it returns is dropped with the task's output and removes the
        // folder too.
        Ok(()) => tokio::task::spawn_blocking(move || dir.finish_held())
            .await
            .unwrap_or(Err(FetchFailure::Io))
            .map(Finished::into_paths),
        Err(e) => {
            dir.discard().await;
            Err(e)
        }
    }
}

/// Client side for an on-demand image: exactly `image.size` bytes, then the end of
/// the stream, the BLAKE3 hash and the PNG header dimensions of `image`, else `Corrupt`.
pub async fn fetch_image_on<W, R>(
    send: W,
    recv: R,
    offer: OfferId,
    image: &ImageRef,
) -> Result<Bytes, FetchFailure>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut recv = Tracked::new(recv);
    start(send, &mut recv, offer, Item::Image(true)).await?;
    // `ImageRef` is validated (size <= MAX_TRANSFER_BYTES); the min keeps it so.
    let len = usize::try_from(image.size.min(MAX_TRANSFER_BYTES)).map_err(|_| FetchFailure::Io)?;
    if len as u64 != image.size {
        return Err(FetchFailure::Corrupt);
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|_| FetchFailure::Corrupt)?;
    expect_end(&mut recv).await?;
    // Hashing up to 50 MiB is CPU work: keep it off the runtime threads.
    let image = *image;
    let (ok, buf) = tokio::task::spawn_blocking(move || {
        let ok = blake3::hash(&buf).as_bytes() == &image.hash
            && png_dimensions(&buf) == Some((image.width, image.height))
            && dimensions_allowed(image.width, image.height);
        (ok, buf)
    })
    .await
    .map_err(|_| FetchFailure::Io)?;
    if !ok {
        return Err(FetchFailure::Corrupt);
    }
    Ok(Bytes::from(buf))
}

/// QUIC wrapper: open_bi, set_priority(FETCH_PRIORITY), then [`fetch_files_on`].
pub async fn fetch_files(
    conn: &quinn::Connection,
    offer: OfferId,
    manifest: &FileManifest,
    root: &Path,
    names: FolderNames,
) -> Result<Vec<PathBuf>, FetchFailure> {
    let (send, recv) = open(conn).await?;
    fetch_files_recorded(send, recv, offer, manifest, root, names).await
}

/// QUIC wrapper: open_bi, set_priority(FETCH_PRIORITY), then [`fetch_image_on`].
pub async fn fetch_image(
    conn: &quinn::Connection,
    offer: OfferId,
    image: &ImageRef,
) -> Result<Bytes, FetchFailure> {
    let (send, recv) = open(conn).await?;
    fetch_image_on(send, recv, offer, image).await
}

pub(crate) async fn open(
    conn: &quinn::Connection,
) -> Result<(quinn::SendStream, quinn::RecvStream), FetchFailure> {
    let (send, recv) = conn.open_bi().await.map_err(|_| FetchFailure::SourceGone)?;
    let _ = send.set_priority(FETCH_PRIORITY);
    Ok((send, recv))
}

/// Sends the request, finishes the send side, reads the status. Any failure
/// up to the status -> `SourceGone` (or the status's own failure).
pub(crate) async fn start<W, R>(
    mut send: W,
    recv: &mut Tracked<R>,
    offer: OfferId,
    item: Item,
) -> Result<(), FetchFailure>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let req = Envelope {
        body: Some(Body::FetchRequest(FetchRequest {
            offer_id: offer.0.to_vec(),
            item: Some(item),
        })),
    };
    write_frame(&mut send, &req)
        .await
        .map_err(|_| FetchFailure::SourceGone)?;
    send.shutdown()
        .await
        .map_err(|_| FetchFailure::SourceGone)?;
    drop(send);
    let env = read_frame_max(recv, MAX_REQUEST_FRAME)
        .await
        .map_err(|_| FetchFailure::SourceGone)?;
    let Some(Body::FetchResponse(resp)) = env.body else {
        return Err(FetchFailure::SourceGone);
    };
    match FetchStatus::from_wire(resp.status) {
        Some(FetchStatus::Ok) => Ok(()),
        Some(FetchStatus::Changed) => Err(FetchFailure::Changed),
        Some(FetchStatus::Busy) => Err(FetchFailure::Busy),
        _ => Err(FetchFailure::SourceGone),
    }
}

/// One more read must be the end of the stream; extra bytes or an error -> `Corrupt`.
async fn expect_end<R: AsyncRead + Unpin>(recv: &mut R) -> Result<(), FetchFailure> {
    let mut probe = [0u8; 1];
    match recv.read(&mut probe).await {
        Ok(0) => Ok(()),
        _ => Err(FetchFailure::Corrupt),
    }
}

/// Remembers whether the stream itself failed (reset, connection lost), so a
/// failed `write_next` is told apart: the stream -> `Corrupt`, the disk -> `Io`.
pub(crate) struct Tracked<R> {
    inner: R,
    failed: bool,
}

impl<R> Tracked<R> {
    pub(crate) fn new(inner: R) -> Tracked<R> {
        Tracked {
            inner,
            failed: false,
        }
    }

    fn blame(&self, e: FetchFailure) -> FetchFailure {
        if self.failed {
            FetchFailure::Corrupt
        } else {
            e
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Tracked<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Err(_)) = &polled {
            this.failed = true;
        }
        polled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::transfer::manifest::{EntryKind, FileEntry};
    use crate::transfer::receive::offer_dir;
    use crate::transfer::source::{scan, ScanLimits};
    use crate::transport::{Alpn, Transport};
    use hyphen_proto::read_frame;
    use hyphen_proto::v1::Hello;
    use std::fs;
    use std::time::Instant;
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};
    use tokio::sync::oneshot;

    const OFFER: OfferId = OfferId([0x5a; 16]);

    type Side = (WriteHalf<DuplexStream>, ReadHalf<DuplexStream>);

    /// (client send, client recv), (server send, server recv).
    fn pipe() -> (Side, Side) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        ((aw, ar), (bw, br))
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// A "PNG" of `len` bytes: signature and IHDR, then noise (only the header is checked).
    fn fake_png(width: u32, height: u32, len: usize) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
        png.extend_from_slice(&width.to_be_bytes());
        png.extend_from_slice(&height.to_be_bytes());
        png.extend_from_slice(&noise(len - png.len(), 7));
        png
    }

    fn image_ref(png: &[u8], width: u32, height: u32) -> ImageRef {
        ImageRef {
            size: png.len() as u64,
            width,
            height,
            hash: *blake3::hash(png).as_bytes(),
        }
    }

    /// tmp/d/a = "aaa", tmp/b = 300 KiB of noise; scanned as [d, b].
    fn served(tmp: &Path) -> Arc<LocalFiles> {
        let d = tmp.join("d");
        fs::create_dir(&d).unwrap();
        fs::write(d.join("a"), b"aaa").unwrap();
        fs::write(tmp.join("b"), noise(300 * 1024, 3)).unwrap();
        Arc::new(scan(&[d, tmp.join("b")], ScanLimits::V1).unwrap())
    }

    /// Every file's bytes, in manifest order.
    fn all_bytes(files: &LocalFiles) -> Vec<u8> {
        files
            .sources
            .iter()
            .flat_map(|s| fs::read(&s.path).unwrap())
            .collect()
    }

    async fn status_of<R: AsyncRead + Unpin>(recv: &mut R) -> u32 {
        match read_frame(recv).await.unwrap().body {
            Some(Body::FetchResponse(r)) => r.status,
            _ => panic!("not a response"),
        }
    }

    async fn send_request<W: AsyncWrite + Unpin>(send: &mut W, item: Option<Item>) {
        let env = Envelope {
            body: Some(Body::FetchRequest(FetchRequest {
                offer_id: OFFER.0.to_vec(),
                item,
            })),
        };
        write_frame(send, &env).await.unwrap();
        send.shutdown().await.unwrap();
    }

    /// Reads the request, answers `status`, then writes `bytes` and finishes.
    fn fake_server(
        (mut ss, mut sr): Side,
        status: u32,
        bytes: Vec<u8>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            read_request(&mut sr).await.unwrap();
            let env = Envelope {
                body: Some(Body::FetchResponse(FetchResponse { status })),
            };
            write_frame(&mut ss, &env).await.unwrap();
            let _ = ss.write_all(&bytes).await;
            let _ = ss.shutdown().await;
        })
    }

    /// The real server side: read the request, then serve `job`.
    fn real_server((mut ss, mut sr): Side, job: ServeJob) -> tokio::task::JoinHandle<Wanted> {
        tokio::spawn(async move {
            let req = read_request(&mut sr).await.unwrap();
            let (offer, wanted) = parse_request(&req).unwrap();
            assert_eq!(offer, OFFER);
            serve(&mut ss, job, &ServeSlot::new(()), None)
                .await
                .unwrap();
            wanted
        })
    }

    #[tokio::test]
    async fn all_files_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        let root = tmp.path().join("recus");
        let (client, server) = pipe();
        let srv = real_server(server, ServeJob::AllFiles(files.clone()));
        let paths = fetch_files_on(client.0, client.1, OFFER, &files.manifest, &root)
            .await
            .unwrap();
        assert_eq!(srv.await.unwrap(), Wanted::AllFiles);
        let base = offer_dir(&root, OFFER);
        assert_eq!(paths, vec![base.join("d"), base.join("b")]);
        assert_eq!(fs::read(base.join("d").join("a")).unwrap(), b"aaa");
        assert_eq!(
            fs::read(base.join("b")).unwrap(),
            fs::read(tmp.path().join("b")).unwrap()
        );
    }

    #[tokio::test]
    async fn single_file_and_image_items() {
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());

        // A raw client: status Ok, then exactly b's bytes, then the end.
        let ((mut cs, mut cr), server) = pipe();
        let srv = real_server(server, ServeJob::File(files.clone(), 1));
        send_request(&mut cs, Some(Item::FileIndex(1))).await;
        assert_eq!(status_of(&mut cr).await, FetchStatus::Ok as u32);
        let mut rest = Vec::new();
        cr.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, fs::read(tmp.path().join("b")).unwrap());
        assert_eq!(srv.await.unwrap(), Wanted::File(1));

        let png = fake_png(1200, 900, 3 * 1024 * 1024);
        let image = image_ref(&png, 1200, 900);
        let (client, server) = pipe();
        let srv = real_server(server, ServeJob::Image(Bytes::from(png.clone())));
        let got = fetch_image_on(client.0, client.1, OFFER, &image)
            .await
            .unwrap();
        assert_eq!(srv.await.unwrap(), Wanted::Image);
        assert_eq!(got, png);
    }

    #[tokio::test]
    async fn changed_file_is_refused_before_streaming() {
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        let root = tmp.path().join("recus");
        let mut appended = fs::OpenOptions::new()
            .append(true)
            .open(tmp.path().join("d").join("a"))
            .unwrap();
        std::io::Write::write_all(&mut appended, b"!").unwrap();
        drop(appended);

        // Status Changed and not one byte after it.
        let ((mut cs, mut cr), server) = pipe();
        let srv = real_server(server, ServeJob::AllFiles(files.clone()));
        send_request(&mut cs, Some(Item::AllFiles(true))).await;
        assert_eq!(status_of(&mut cr).await, FetchStatus::Changed as u32);
        let mut rest = Vec::new();
        cr.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        srv.await.unwrap();

        let (client, server) = pipe();
        let srv = real_server(server, ServeJob::AllFiles(files.clone()));
        let got = fetch_files_on(client.0, client.1, OFFER, &files.manifest, &root).await;
        srv.await.unwrap();
        assert_eq!(got, Err(FetchFailure::Changed));
        assert!(!offer_dir(&root, OFFER).exists());
    }

    /// Truncates `victim` to 10 bytes on write call number `at` (1-based),
    /// swallows everything.
    struct Truncating {
        victim: Option<PathBuf>,
        at: usize,
        calls: usize,
    }

    impl AsyncWrite for Truncating {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.calls += 1;
            if self.calls < self.at {
                return Poll::Ready(Ok(buf.len()));
            }
            if let Some(p) = self.victim.take() {
                fs::OpenOptions::new()
                    .write(true)
                    .open(p)
                    .unwrap()
                    .set_len(10)
                    .unwrap();
            }
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn truncation_during_streaming_fails_and_removes_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        let root = tmp.path().join("recus");
        let bytes = all_bytes(&files);

        let (client, server) = pipe();
        let srv = fake_server(server, 0, bytes[..bytes.len() / 2].to_vec());
        let got = fetch_files_on(client.0, client.1, OFFER, &files.manifest, &root).await;
        srv.await.unwrap();
        assert_eq!(got, Err(FetchFailure::Corrupt));
        assert!(!offer_dir(&root, OFFER).exists());

        // The second file shrinks after the pre-check (first write: the status),
        // before it is opened.
        let mut sink = Truncating {
            victim: Some(tmp.path().join("b")),
            at: 1,
            calls: 0,
        };
        let err = serve(
            &mut sink,
            ServeJob::AllFiles(files),
            &ServeSlot::new(()),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other, "{err}");

        // A file larger than CHUNK shrinks while it is streamed: after its first
        // chunk was read and written (write 2), the next read comes up short.
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        assert!(files.sources[1].size > CHUNK as u64);
        let mut sink = Truncating {
            victim: Some(tmp.path().join("b")),
            at: 2,
            calls: 0,
        };
        let err = serve(
            &mut sink,
            ServeJob::File(files, 1),
            &ServeSlot::new(()),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{err}");
        assert_eq!(sink.calls, 2);
    }

    #[tokio::test]
    async fn extra_or_wrong_bytes_are_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        let root = tmp.path().join("recus");
        let bytes = all_bytes(&files);

        let mut extra = bytes.clone();
        extra.push(0);
        let mut flipped = bytes.clone();
        flipped[10] ^= 1;
        for wrong in [extra, flipped] {
            let (client, server) = pipe();
            let srv = fake_server(server, 0, wrong);
            let got = fetch_files_on(client.0, client.1, OFFER, &files.manifest, &root).await;
            srv.await.unwrap();
            assert_eq!(got, Err(FetchFailure::Corrupt));
            assert!(!offer_dir(&root, OFFER).exists());
        }

        // Right hash, but the header says 64x64 where the offer said 64x65.
        let png = fake_png(64, 64, 4096);
        let mut extra = png.clone();
        extra.push(0);
        for (bytes, image) in [
            (png.clone(), image_ref(&png, 64, 65)),
            (extra, image_ref(&png, 64, 64)),
        ] {
            let (client, server) = pipe();
            let srv = fake_server(server, 0, bytes);
            let got = fetch_image_on(client.0, client.1, OFFER, &image).await;
            srv.await.unwrap();
            assert_eq!(got, Err(FetchFailure::Corrupt));
        }
    }

    /// The one-stream download checks every file against its hash: a manifest
    /// without hashes is refused and leaves nothing behind.
    #[tokio::test]
    async fn a_manifest_without_hashes_is_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("recus");
        let manifest = FileManifest::new(vec![FileEntry {
            path: vec!["a".to_string()],
            kind: EntryKind::File {
                size: 3,
                hash: None,
            },
        }])
        .unwrap();
        let (client, server) = pipe();
        let srv = fake_server(server, 0, b"aaa".to_vec());
        let got = fetch_files_on(client.0, client.1, OFFER, &manifest, &root).await;
        srv.await.unwrap();
        assert_eq!(got, Err(FetchFailure::Corrupt));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn statuses_map_to_failures() {
        let png = fake_png(8, 8, 100);
        let image = image_ref(&png, 8, 8);
        for (status, want) in [
            (FetchStatus::Gone, FetchFailure::SourceGone),
            (FetchStatus::Busy, FetchFailure::Busy),
            (FetchStatus::BadRequest, FetchFailure::SourceGone),
            (FetchStatus::Failed, FetchFailure::SourceGone),
            (FetchStatus::Changed, FetchFailure::Changed),
        ] {
            let (client, (mut ss, mut sr)) = pipe();
            let srv = tokio::spawn(async move {
                read_request(&mut sr).await.unwrap();
                refuse(&mut ss, status).await.unwrap();
            });
            assert_eq!(
                fetch_image_on(client.0, client.1, OFFER, &image).await,
                Err(want)
            );
            srv.await.unwrap();
        }
        // An unknown status.
        let (client, server) = pipe();
        let srv = fake_server(server, 99, Vec::new());
        assert_eq!(
            fetch_image_on(client.0, client.1, OFFER, &image).await,
            Err(FetchFailure::SourceGone)
        );
        srv.await.unwrap();

        // The server goes away before any status, after or before reading the request.
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        let root = tmp.path().join("recus");
        let (client, (ss, mut sr)) = pipe();
        let srv = tokio::spawn(async move {
            read_request(&mut sr).await.unwrap();
            drop((ss, sr));
        });
        assert_eq!(
            fetch_files_on(client.0, client.1, OFFER, &files.manifest, &root).await,
            Err(FetchFailure::SourceGone)
        );
        srv.await.unwrap();
        let (client, server) = pipe();
        drop(server);
        assert_eq!(
            fetch_image_on(client.0, client.1, OFFER, &image).await,
            Err(FetchFailure::SourceGone)
        );
        assert!(!offer_dir(&root, OFFER).exists());
    }

    /// Sets its flag when dropped.
    struct Released(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for Released {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// C3: a serve cancelled while its blocking job is stuck keeps its slot until
    /// the job really ends, for the pre-check and for a read alike.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_serve_keeps_its_slot_until_its_blocking_job_ends() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        for at_write in [false, true] {
            let stall = Arc::new(IoStall::default());
            let released = Arc::new(AtomicBool::new(false));
            let slot = ServeSlot::new(Released(released.clone())).with_stall(Arc::clone(&stall));
            // Stall at once (the pre-check), or after the status was written
            // (the open or a read of the first file).
            let gate = Arc::clone(&stall);
            if !at_write {
                gate.set(true);
            }
            let mut sink = StallOnWrite {
                stall: at_write.then_some(gate),
                data: None,
            };
            let job = ServeJob::AllFiles(files.clone());
            let serving = tokio::spawn(async move {
                let _ = serve(&mut sink, job, &slot, None).await;
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            while stall.waiting() == 0 {
                assert!(Instant::now() < deadline, "no blocking job stalled");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            serving.abort();
            let _ = serving.await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !released.load(SeqCst),
                "the slot was released while its blocking job still ran"
            );
            stall.set(false);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !released.load(SeqCst) {
                assert!(Instant::now() < deadline, "the slot was never released");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(stall.waiting(), 0);
        }
    }

    /// M1, R2: a serve closes each source file on the blocking pool and waits for
    /// the close before going on, so a share whose closes hang holds one blocking
    /// job per serve, never one per file. Cancelled during that close, the serve's
    /// slot stays taken until the close really returns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closes_are_awaited_one_at_a_time_and_hold_the_slot() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        let closes = Arc::new(IoStall::default());
        closes.set(true);
        // Lifted on a failed assertion too: the runtime waits for blocking jobs.
        struct Lift(Arc<IoStall>);
        impl Drop for Lift {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _lift = Lift(Arc::clone(&closes));
        let released = Arc::new(AtomicBool::new(false));
        let slot = ServeSlot::new(Released(released.clone())).with_close_stall(Arc::clone(&closes));
        let mut sink = StallOnWrite {
            stall: None,
            data: None,
        };
        // Two files: the first close hangs, the second file is never opened.
        let serving = tokio::spawn(async move {
            let _ = serve(&mut sink, ServeJob::AllFiles(files), &slot, None).await;
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while closes.waiting() == 0 {
            assert!(Instant::now() < deadline, "no close ran on the pool");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(closes.waiting(), 1, "the serve went on past a hung close");
        assert!(
            !serving.is_finished(),
            "the serve did not wait for the close"
        );
        serving.abort();
        let _ = serving.await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(closes.waiting(), 1);
        assert!(
            !released.load(SeqCst),
            "released before the file was closed"
        );
        closes.set(false);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !released.load(SeqCst) {
            assert!(Instant::now() < deadline, "the slot was never released");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Multiplier for wall-clock bounds (`HYPHEN_TEST_TIME_SCALE`, at least 1).
    fn time_scale() -> u32 {
        std::env::var("HYPHEN_TEST_TIME_SCALE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
            .max(1)
    }

    /// An idle-bounded serve whose reader stops reading fails with `TimedOut`
    /// once a write has waited the idle time, not before.
    #[tokio::test]
    async fn idle_serve_fails_when_the_reader_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        // Smaller than one chunk, and never read (its other end kept alive).
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let idle = Duration::from_millis(300);
        let started = Instant::now();
        let err = serve(
            &mut server,
            ServeJob::File(files, 1),
            &ServeSlot::new(()),
            Some(idle),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(elapsed >= idle, "gave up early: {elapsed:?}");
        drop(client);
    }

    /// An idle bound is no total deadline: a slow but steady reader gets the
    /// whole file, though it takes longer than the idle time in all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_serve_has_no_total_deadline() {
        let scale = time_scale();
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big");
        let bytes = noise(2 * 1024 * 1024, 5);
        fs::write(&big, &bytes).unwrap();
        let files = Arc::new(scan(&[big], ScanLimits::V1).unwrap());
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        // One chunk is read in about 4 pauses, the file in about 32.
        let pause = Duration::from_millis(25) * scale;
        let idle = Duration::from_millis(500) * scale;
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                tokio::time::sleep(pause).await;
                let n = client.read(&mut buf).await.unwrap();
                if n == 0 {
                    break got;
                }
                got.extend_from_slice(&buf[..n]);
            }
        });
        let started = Instant::now();
        serve(
            &mut server,
            ServeJob::File(files, 0),
            &ServeSlot::new(()),
            Some(idle),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        drop(server);
        let got = reader.await.unwrap();
        assert!(elapsed > idle, "too fast to tell: {elapsed:?}");
        let mut rest = &got[..];
        assert_eq!(status_of(&mut rest).await, FetchStatus::Ok as u32);
        assert!(rest == bytes, "not the file's bytes");
    }

    /// C3 under an idle bound: a serve whose disk stops answering ends with
    /// `TimedOut`, but its slot stays taken until the stuck job returns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_serve_stuck_on_its_disk_ends_but_keeps_its_slot() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        let stall = Arc::new(IoStall::default());
        // Lifted on a failed assertion too: the runtime waits for blocking jobs.
        struct Lift(Arc<IoStall>);
        impl Drop for Lift {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _lift = Lift(Arc::clone(&stall));
        let released = Arc::new(AtomicBool::new(false));
        let slot = ServeSlot::new(Released(released.clone())).with_stall(Arc::clone(&stall));
        // The status goes out, then the open of the file stalls.
        let mut sink = StallOnWrite {
            stall: Some(Arc::clone(&stall)),
            data: None,
        };
        let scale = time_scale();
        let idle = Duration::from_millis(200) * scale;
        let started = Instant::now();
        let err = serve(&mut sink, ServeJob::File(files, 1), &slot, Some(idle))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(started.elapsed() >= idle);
        // The stalled open is the one blocking job still running.
        let deadline = Instant::now() + Duration::from_secs(5) * scale;
        while stall.waiting() != 1 {
            assert!(
                Instant::now() < deadline,
                "jobs waiting on the disk: {}",
                stall.waiting()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(slot);
        tokio::time::sleep(Duration::from_millis(100) * scale).await;
        assert!(
            !released.load(SeqCst),
            "the slot was released while its blocking job still ran"
        );
        stall.set(false);
        let deadline = Instant::now() + Duration::from_secs(5) * scale;
        while !released.load(SeqCst) {
            assert!(Instant::now() < deadline, "the slot was never released");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Swallows everything; when the bytes `data` are written, changes `victim`
    /// with `change`. Records whether it was shut down (a clean end).
    struct ChangeOnWrite {
        victim: PathBuf,
        change: Option<fn(&Path)>,
        data: Vec<u8>,
        changed: bool,
        shut: bool,
    }

    impl AsyncWrite for ChangeOnWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf == self.data.as_slice() {
                if let Some(change) = self.change.take() {
                    change(&self.victim);
                    self.changed = true;
                }
            }
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shut = true;
            Poll::Ready(Ok(()))
        }
    }

    /// A file whose size or time changed while it was streamed (here: right
    /// after its last bytes went out) fails the serve: never a clean end.
    #[tokio::test]
    async fn a_file_changed_during_the_serve_is_not_finished() {
        fn grow_same_time(path: &Path) {
            let f = fs::OpenOptions::new().write(true).open(path).unwrap();
            let modified = f.metadata().unwrap().modified().unwrap();
            f.set_len(4).unwrap();
            f.set_modified(modified).unwrap();
        }
        fn touch(path: &Path) {
            let f = fs::OpenOptions::new().write(true).open(path).unwrap();
            let modified = f.metadata().unwrap().modified().unwrap();
            f.set_modified(modified + Duration::from_secs(10)).unwrap();
        }
        for change in [grow_same_time as fn(&Path), touch] {
            for idle in [None, Some(Duration::from_secs(5))] {
                let tmp = tempfile::tempdir().unwrap();
                let files = served(tmp.path());
                let mut sink = ChangeOnWrite {
                    victim: tmp.path().join("d").join("a"),
                    change: Some(change),
                    data: b"aaa".to_vec(),
                    changed: false,
                    shut: false,
                };
                let got = serve(
                    &mut sink,
                    ServeJob::File(files, 0),
                    &ServeSlot::new(()),
                    idle,
                )
                .await;
                assert!(sink.changed, "the bytes were never sent");
                assert!(got.is_err(), "a changed file was served");
                assert!(!sink.shut, "a changed file ended cleanly");
            }
        }
    }

    /// The files of [`served`], listed as a large copy: no hash.
    fn served_unhashed(tmp: &Path) -> Arc<LocalFiles> {
        let d = tmp.join("d");
        fs::create_dir(&d).unwrap();
        fs::write(d.join("a"), b"aaa").unwrap();
        fs::write(tmp.join("b"), noise(300 * 1024, 3)).unwrap();
        let limits = ScanLimits {
            hash_up_to: 0,
            large_allowed: true,
        };
        let files = Arc::new(scan(&[d, tmp.join("b")], limits).unwrap());
        assert!(files.manifest.is_large());
        files
    }

    /// Opens `path` for writing, as another application would; the raw OS
    /// error if that fails (32: a sharing violation).
    fn open_for_writing(path: &Path) -> Result<(), Option<i32>> {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map(drop)
            .map_err(|e| e.raw_os_error())
    }

    const SHARING_VIOLATION: Option<i32> = Some(32);

    /// Swallows everything; at the write of exactly `data`, opens `victim` for
    /// writing and keeps the outcome, then fails that write if `fail`.
    struct WriterProbe {
        victim: PathBuf,
        data: Vec<u8>,
        seen: Option<Result<(), Option<i32>>>,
        fail: bool,
    }

    impl AsyncWrite for WriterProbe {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf == self.data.as_slice() && self.seen.is_none() {
                self.seen = Some(open_for_writing(&self.victim));
                if self.fail {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Item A: a file without a hash that another handle holds open for
    /// writing cannot be served (`Changed`, before any byte); a hashed one
    /// still is (the receiver checks its hash).
    #[tokio::test]
    async fn an_unhashed_file_open_for_writing_elsewhere_is_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let files = served_unhashed(tmp.path());
        let writer = fs::OpenOptions::new()
            .write(true)
            .open(tmp.path().join("d").join("a"))
            .unwrap();
        let ((mut cs, mut cr), server) = pipe();
        let srv = real_server(server, ServeJob::File(files.clone(), 0));
        send_request(&mut cs, Some(Item::FileIndex(0))).await;
        assert_eq!(status_of(&mut cr).await, FetchStatus::Changed as u32);
        let mut rest = Vec::new();
        cr.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        srv.await.unwrap();
        // The other file is not held: it is served.
        let ((mut cs, mut cr), server) = pipe();
        let srv = real_server(server, ServeJob::File(files, 1));
        send_request(&mut cs, Some(Item::FileIndex(1))).await;
        assert_eq!(status_of(&mut cr).await, FetchStatus::Ok as u32);
        srv.await.unwrap();

        // Hashed: unaffected by the writer.
        let tmp2 = tempfile::tempdir().unwrap();
        let hashed = served(tmp2.path());
        let writer2 = fs::OpenOptions::new()
            .write(true)
            .open(tmp2.path().join("d").join("a"))
            .unwrap();
        let ((mut cs, mut cr), server) = pipe();
        let srv = real_server(server, ServeJob::File(hashed, 0));
        send_request(&mut cs, Some(Item::FileIndex(0))).await;
        assert_eq!(status_of(&mut cr).await, FetchStatus::Ok as u32);
        let mut rest = Vec::new();
        cr.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"aaa");
        srv.await.unwrap();
        drop((writer, writer2));
    }

    /// Item A: while a file without a hash is served, no one can open it for
    /// writing; once the serve ended (finished, or failed and its detached
    /// close done), they can again. A hashed serve never blocks a writer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unhashed_serve_refuses_writers_while_it_runs() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        for (hashed, fail) in [(false, false), (false, true), (true, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let files = if hashed {
                served(tmp.path())
            } else {
                served_unhashed(tmp.path())
            };
            let victim = tmp.path().join("d").join("a");
            let released = Arc::new(AtomicBool::new(false));
            let slot = ServeSlot::new(Released(released.clone()));
            let mut sink = WriterProbe {
                victim: victim.clone(),
                data: b"aaa".to_vec(),
                seen: None,
                fail,
            };
            let got = serve(&mut sink, ServeJob::File(files, 0), &slot, None).await;
            assert_eq!(got.is_err(), fail, "hashed {hashed}, fail {fail}");
            let want = if hashed {
                Ok(())
            } else {
                Err(SHARING_VIOLATION)
            };
            assert_eq!(sink.seen, Some(want), "hashed {hashed}, fail {fail}");
            drop(slot);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !released.load(SeqCst) {
                assert!(Instant::now() < deadline, "the slot was never released");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(open_for_writing(&victim), Ok(()), "after the serve");
        }
    }

    /// Item A: a cancelled unhashed serve whose blocking job is stuck keeps
    /// refusing writers until that job (and the file's close) really ended.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_unhashed_serve_refuses_writers_until_its_job_ends() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let tmp = tempfile::tempdir().unwrap();
        let files = served_unhashed(tmp.path());
        let victim = tmp.path().join("d").join("a");
        let stall = Arc::new(IoStall::default());
        struct Lift(Arc<IoStall>);
        impl Drop for Lift {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _lift = Lift(Arc::clone(&stall));
        let released = Arc::new(AtomicBool::new(false));
        let slot = ServeSlot::new(Released(released.clone())).with_stall(Arc::clone(&stall));
        // The file's bytes go out, then its re-check stalls with it open.
        let mut sink = StallOnWrite {
            stall: Some(Arc::clone(&stall)),
            data: Some(b"aaa".to_vec()),
        };
        let serving = tokio::spawn(async move {
            let _ = serve(&mut sink, ServeJob::File(files, 0), &slot, None).await;
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while stall.waiting() == 0 {
            assert!(Instant::now() < deadline, "no blocking job stalled");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(open_for_writing(&victim), Err(SHARING_VIOLATION));
        serving.abort();
        let _ = serving.await;
        assert_eq!(open_for_writing(&victim), Err(SHARING_VIOLATION));
        stall.set(false);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !released.load(SeqCst) {
            assert!(Instant::now() < deadline, "the slot was never released");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(open_for_writing(&victim), Ok(()));
    }

    /// Swallows everything; turns `stall` on at the first write, or at the write of `data`.
    struct StallOnWrite {
        stall: Option<Arc<IoStall>>,
        /// `None`: the first write; else the write of exactly these bytes.
        data: Option<Vec<u8>>,
    }

    impl AsyncWrite for StallOnWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.data.as_deref().is_none_or(|d| d == buf) {
                if let Some(stall) = self.stall.take() {
                    stall.set(true);
                }
            }
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn bad_items_are_bad_requests() {
        let req = |offer_id: Vec<u8>, item| FetchRequest { offer_id, item };
        let id = OFFER.0.to_vec();
        for item in [None, Some(Item::AllFiles(false)), Some(Item::Image(false))] {
            assert_eq!(
                parse_request(&req(id.clone(), item)),
                Err(FetchStatus::BadRequest)
            );
        }
        assert_eq!(
            parse_request(&req(vec![1; 15], Some(Item::Image(true)))),
            Err(FetchStatus::BadRequest)
        );
        assert_eq!(
            parse_request(&req(id.clone(), Some(Item::FileIndex(7)))),
            Ok((OFFER, Wanted::File(7)))
        );
        // A file index past the end is refused by serve itself.
        let tmp = tempfile::tempdir().unwrap();
        let files = served(tmp.path());
        let ((mut cs, mut cr), server) = pipe();
        let srv = real_server(server, ServeJob::File(files, 2));
        send_request(&mut cs, Some(Item::FileIndex(2))).await;
        assert_eq!(status_of(&mut cr).await, FetchStatus::BadRequest as u32);
        srv.await.unwrap();
        assert_eq!(FetchStatus::from_wire(5), Some(FetchStatus::Failed));
        assert_eq!(FetchStatus::from_wire(6), None);
    }

    #[tokio::test]
    async fn oversized_request_frame_is_refused() {
        let ((mut cs, _cr), (_ss, mut sr)) = pipe();
        // Only the length prefix: no payload ever comes.
        cs.write_all(&5000u32.to_be_bytes()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), read_request(&mut sr))
            .await
            .expect("refused before reading the payload");
        assert!(matches!(got, Err(FrameError::TooLarge(5000))), "{got:?}");
    }

    /// Fires `tx` on the first read that returns data.
    struct Tap<R> {
        inner: R,
        tx: Option<oneshot::Sender<Instant>>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for Tap<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() > before {
                if let Some(tx) = self.tx.take() {
                    let _ = tx.send(Instant::now());
                }
            }
            polled
        }
    }

    fn hello() -> Envelope {
        Envelope {
            body: Some(Body::Hello(Hello {
                proto_major: 1,
                proto_minor: 3,
                device_name: "pc".into(),
                clock: 0,
            })),
        }
    }

    async fn transports() -> (Transport, Transport) {
        let local = "127.0.0.1:0".parse().unwrap();
        let ta = Transport::bind(&Identity::generate("pc-a"), local).unwrap();
        let tb = Transport::bind(&Identity::generate("pc-b"), local).unwrap();
        (ta, tb)
    }

    #[tokio::test]
    async fn quic_fetch_streams_are_independent_of_the_control_stream() {
        let (ta, tb) = transports().await;
        let addr = tb.local_addr();
        let png = fake_png(2048, 1024, 8 * 1024 * 1024);
        let image = image_ref(&png, 2048, 1024);
        let (go_tx, go_rx) = oneshot::channel::<Instant>();

        // F16: the serving side writes on its control stream while it streams.
        let server = tokio::spawn(async move {
            let inc = tb.accept().await.unwrap();
            let (mut ctl_send, mut ctl_recv) = inc.conn.accept_bi().await.unwrap();
            read_frame(&mut ctl_recv).await.unwrap();
            let (fetch_send, mut fetch_recv) = inc.conn.accept_bi().await.unwrap();
            let req = read_request(&mut fetch_recv).await.unwrap();
            assert_eq!(parse_request(&req), Ok((OFFER, Wanted::Image)));
            let serving = tokio::spawn(serve_stream(
                fetch_send,
                ServeJob::Image(Bytes::from(png)),
                ServeLimit::Total(Duration::from_secs(60)),
                ServeSlot::new(()),
            ));
            let started = go_rx.await.unwrap();
            write_frame(&mut ctl_send, &hello()).await.unwrap();
            serving.await.unwrap().unwrap();
            (tb, inc.conn, ctl_send, started)
        });

        let (conn, _) = ta.connect(addr, Alpn::Sync, None).await.unwrap();
        let (mut ctl_send, mut ctl_recv) = conn.open_bi().await.unwrap();
        write_frame(&mut ctl_send, &hello()).await.unwrap();
        let control = tokio::spawn(async move {
            read_frame(&mut ctl_recv).await.unwrap();
            (Instant::now(), ctl_recv)
        });
        let (send, recv) = conn.open_bi().await.unwrap();
        send.set_priority(FETCH_PRIORITY).unwrap();
        let tapped = Tap {
            inner: recv,
            tx: Some(go_tx),
        };
        let got = fetch_image_on(send, tapped, OFFER, &image).await;
        let done = Instant::now();
        assert_eq!(got.as_deref().map(<[u8]>::len), Ok(8 * 1024 * 1024));
        let (ctl_at, _ctl_recv) = control.await.unwrap();
        let (_tb, _sconn, _sctl, started) = server.await.unwrap();
        assert!(ctl_at < done, "the control frame came after the transfer");
        assert!(
            ctl_at.duration_since(started) < Duration::from_millis(300),
            "control frame took {:?}",
            ctl_at.duration_since(started)
        );
        drop(ta);
    }

    #[tokio::test]
    async fn serves_are_bounded_and_aborted_with_a_reset() {
        let (ta, tb) = transports().await;
        let addr = tb.local_addr();
        let png = Bytes::from(fake_png(2048, 1024, 8 * 1024 * 1024));
        let server_png = png.clone();
        let server = tokio::spawn(async move {
            let inc = tb.accept().await.unwrap();
            // First stream: the deadline expires while the client does not read.
            let (send, mut recv) = inc.conn.accept_bi().await.unwrap();
            read_request(&mut recv).await.unwrap();
            let timed = serve_stream(
                send,
                ServeJob::Image(server_png.clone()),
                ServeLimit::Total(Duration::from_millis(200)),
                ServeSlot::new(()),
            )
            .await;
            assert_eq!(timed.unwrap_err().kind(), io::ErrorKind::TimedOut);
            // Second stream: aborted with the connection's serve tasks.
            let (send, mut recv) = inc.conn.accept_bi().await.unwrap();
            read_request(&mut recv).await.unwrap();
            let mut tasks = ServeTasks::new();
            tasks.spawn(async move {
                let _ = serve_stream(
                    send,
                    ServeJob::Image(server_png),
                    ServeLimit::Total(Duration::from_secs(60)),
                    ServeSlot::new(()),
                )
                .await;
            });
            assert_eq!(tasks.len(), 1);
            tokio::time::sleep(Duration::from_millis(200)).await;
            tasks.abort_all();
            for _ in 0..100 {
                if tasks.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(tasks.is_empty());
            (tb, inc.conn)
        });

        let (conn, _) = ta.connect(addr, Alpn::Sync, None).await.unwrap();
        // The raw stream must end in a reset with RESET_CODE: quinn alone would
        // finish a dropped stream, which reads as a clean (short) end.
        for case in ["deadline", "abort"] {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send_request(&mut send, Some(Item::Image(true))).await;
            // Read nothing while the server stalls on flow control.
            tokio::time::sleep(Duration::from_millis(600)).await;
            let mut buf = vec![0u8; 64 * 1024];
            let mut read = 0usize;
            let end = loop {
                match recv.read(&mut buf).await {
                    Ok(Some(n)) => read += n,
                    other => break other,
                }
            };
            assert!(
                matches!(end, Err(quinn::ReadError::Reset(code)) if code == quinn::VarInt::from_u32(RESET_CODE)),
                "{case}: {end:?} after {read} bytes"
            );
            assert!(read < png.len(), "{case}");
        }
        let _keep = server.await.unwrap();
    }
}
