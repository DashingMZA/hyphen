//! One file of a large offer, received as a stream: what File Explorer reads
//! when it pastes virtual files.
//!
//! [`file_stream`] gives three things: a blocking [`FileStreamReader`] (for a
//! thread outside the runtime; the clipboard sees it as a
//! [`FileStream`]), a [`StreamAbort`] handle, and the *pump*, a
//! future the caller runs where it wants (the node: among its tasks, so that it
//! can stop it). This module knows nothing of the node or of COM.
//!
//! Protocol (one fetch stream, see [`super::fetch`]): the pump waits at most
//! [`REQUEST_TIMEOUT`] for `connect` to give a stream pair, sends
//! `FetchRequest { offer_id, file_index }`, reads the status, then reads exactly
//! the announced size in blocks of [`CHUNK`] bytes, each handed to the reader
//! through a channel of [`STREAM_QUEUE`] blocks. A full channel stops the pump
//! reading, which holds the source back (QUIC flow control): a stream buffers a
//! few MiB, whatever the file size.
//!
//! Invariant: **a partial or altered file never reads as complete.** The pump
//! keeps the last block until the file is validated: the source ended the stream
//! cleanly, after exactly the announced number of bytes, and the BLAKE3 hash
//! matches if the offer carries one (a large offer carries none: the source then
//! resets the stream if the file changed while it was sent). The last block and
//! the end travel as one message, so [`FileStreamReader::read`] returns `Ok(0)`
//! only for a validated file; a channel that closes without that message is a
//! failure. No byte past the announced size is ever handed out.
//!
//! The first failed read is final: every later read returns the same cause.
//!
//! - A refusal by the source: `Gone` (or a status this version does not know) ->
//!   `SourceGone`, `Changed` -> `Changed`, `Busy` -> `Busy`, as for the v1
//!   downloads; so is any failure before the status.
//! - `connect` fails: its own cause.
//! - A transport error (stream reset, connection lost) or a pump dropped before
//!   the validation (its task aborted, the runtime shut down): `SourceGone`. A
//!   transfer cut by a pause or a revocation on either side is not invalid data.
//!   (The v1 one-stream download says `Corrupt` for a reset stream.)
//! - A clean end with too few bytes, a byte too many or a wrong hash: `Corrupt`.
//! - `connect` slower than `REQUEST_TIMEOUT`, or the status or any read waiting
//!   longer than the idle bound ([`LARGE_IDLE_TIMEOUT`]): `Timeout`. There is no
//!   total deadline, and a reader that stops reading is not timed here (the
//!   source has its own idle bound).
//! - [`StreamAbort::abort`]: the first cause given to it. Unlike the causes
//!   above, which come after the blocks received before them, it overrides
//!   everything not read yet, the end of a validated file included. Even a
//!   late abort, after a read returned `Ok(0)`, makes every later read `Err`.
//!
//! Dropping the reader or aborting stops the pump at whatever it waits for
//! (connect, network, room in the channel), or before it did anything if it has
//! not run yet; it drops its stream, which tells the source to stop. A read
//! blocked at that time is woken by the abort itself, whether or not the pump
//! ever runs. Nothing here logs.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use hyphen_proto::v1::fetch_request::Item;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, Notify};
use tokio::time::timeout;

use super::fetch::{open, start, Tracked, CHUNK, REQUEST_TIMEOUT};
use super::{FetchFailure, HASH_LEN, LARGE_IDLE_TIMEOUT};
use crate::clipboard::{FileStream, OfferId};

/// Blocks of [`CHUNK`] bytes that wait for the reader, at most (2 MiB per stream).
pub const STREAM_QUEUE: usize = 8;

/// From the pump (or an abort) to the reader.
enum Block {
    /// A full block of the file, with more to come.
    Data(Bytes),
    /// The file is validated: these are its last bytes (none if it is empty).
    Last(Bytes),
    /// Sent by an abort so that a blocked read looks at its cause.
    Wake,
}

/// What the reader, the abort handles and the pump share.
#[derive(Default)]
struct Shared {
    /// The first cause given to [`StreamAbort::abort`].
    aborted: OnceLock<FetchFailure>,
    /// Why the pump gave up; set before its end of the channel closes.
    failed: OnceLock<FetchFailure>,
    /// No network work is left to do.
    finished: AtomicBool,
    /// Stops the pump. Only the pump waits on it, so a `notify_one` made before
    /// it waits is kept for it.
    stop: Notify,
}

impl Shared {
    fn finish(&self) {
        self.finished.store(true, Ordering::Release);
    }
}

/// The blocking end of a [`file_stream`]. Dropping it stops the download.
pub struct FileStreamReader {
    blocks: mpsc::Receiver<Block>,
    shared: Arc<Shared>,
    /// What is left of the block being read.
    block: Bytes,
    /// The last block arrived: after it comes the end.
    validated: bool,
    /// The failure a read returned.
    failure: Option<FetchFailure>,
}

impl FileStreamReader {
    /// The next bytes of the file, waiting for them. `Ok(0)` only once the whole
    /// file was received and validated and all of it was read. After an error,
    /// every read returns the same error.
    ///
    /// `buf` must not be empty: `Ok(0)` says that the file is complete, so an
    /// empty read before that fails the stream (`Io`). A caller whose own
    /// callers may ask for nothing answers them itself.
    ///
    /// Blocking: panics if called on a runtime thread while it has to wait.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure> {
        loop {
            if let Some(failure) = self.failure {
                return Err(failure);
            }
            // Looked at again after every wait: nothing received is handed out
            // once the stream is aborted.
            if let Some(&cause) = self.shared.aborted.get() {
                return Err(self.fail(cause));
            }
            if self.validated && self.block.is_empty() {
                return Ok(0);
            }
            if buf.is_empty() {
                return Err(self.fail(FetchFailure::Io));
            }
            if !self.block.is_empty() {
                let n = buf.len().min(self.block.len());
                buf[..n].copy_from_slice(&self.block.split_to(n));
                return Ok(n);
            }
            match self.blocks.blocking_recv() {
                Some(Block::Data(block)) => self.block = block,
                Some(Block::Last(block)) => {
                    self.block = block;
                    self.validated = true;
                }
                Some(Block::Wake) => {}
                None => {
                    // Closed without the last block: the pump failed, or was
                    // dropped before it could say why.
                    let cause = self.shared.aborted.get().or(self.shared.failed.get());
                    let cause = cause.copied().unwrap_or(FetchFailure::SourceGone);
                    return Err(self.fail(cause));
                }
            }
        }
    }

    fn fail(&mut self, failure: FetchFailure) -> FetchFailure {
        self.failure = Some(failure);
        self.block = Bytes::new();
        failure
    }
}

impl FileStream for FileStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure> {
        // The inherent method: it takes precedence over this one.
        FileStreamReader::read(self, buf)
    }
}

impl Drop for FileStreamReader {
    fn drop(&mut self) {
        self.shared.finish();
        self.shared.stop.notify_one();
    }
}

// By hand: the blocks are file content.
impl fmt::Debug for FileStreamReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileStreamReader")
            .field("validated", &self.validated)
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}

/// Stops a [`file_stream`] from any thread. Never blocks.
#[derive(Clone)]
pub struct StreamAbort {
    shared: Arc<Shared>,
    /// Weak: the channel must close when the pump goes.
    wake: mpsc::WeakSender<Block>,
}

impl StreamAbort {
    /// Fails the stream with `failure`; the first call wins. The next read, or
    /// the one blocked now, returns it, unless a read already failed otherwise.
    /// Blocks still queued are not handed out. The pump drops its stream.
    pub fn abort(&self, failure: FetchFailure) {
        let first = self.shared.aborted.set(failure).is_ok();
        // In every call: finished once any of them returns.
        self.shared.finish();
        if !first {
            return;
        }
        self.shared.stop.notify_one();
        // A reader that waits has an empty queue, hence room (the one pump takes
        // at most one slot ahead of its send). With no room it does not wait, and
        // reads the cause before its next block.
        if let Some(blocks) = self.wake.upgrade() {
            let _ = blocks.try_send(Block::Wake);
        }
    }

    /// Whether no network work is left: the file was validated, or the stream
    /// failed, was aborted, or lost its reader or its pump. True before the last
    /// block can be read. A validated stream may still hold unread blocks.
    pub fn is_finished(&self) -> bool {
        self.shared.finished.load(Ordering::Acquire)
    }
}

impl fmt::Debug for StreamAbort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamAbort")
            .field("finished", &self.is_finished())
            .finish_non_exhaustive()
    }
}

/// A download of file `index` (files only, manifest order) of `offer`, `size`
/// bytes long, checked against `hash` if the offer carries one: its reader, its
/// abort handle and the pump, which does nothing until it is run. `connect` gives
/// the stream pair (over QUIC: [`open_file_stream`]). See the module doc.
pub fn file_stream<C, W, R>(
    connect: C,
    offer: OfferId,
    index: usize,
    size: u64,
    hash: Option<[u8; HASH_LEN]>,
) -> (
    FileStreamReader,
    StreamAbort,
    impl Future<Output = ()> + Send + 'static,
)
where
    C: Future<Output = Result<(W, R), FetchFailure>> + Send + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    file_stream_with_idle(connect, offer, index, size, hash, LARGE_IDLE_TIMEOUT)
}

/// [`file_stream`] with the idle bound of the status and of each read.
pub(crate) fn file_stream_with_idle<C, W, R>(
    connect: C,
    offer: OfferId,
    index: usize,
    size: u64,
    hash: Option<[u8; HASH_LEN]>,
    idle: Duration,
) -> (
    FileStreamReader,
    StreamAbort,
    impl Future<Output = ()> + Send + 'static,
)
where
    C: Future<Output = Result<(W, R), FetchFailure>> + Send + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    let (send, blocks) = mpsc::channel(STREAM_QUEUE);
    let shared = Arc::new(Shared::default());
    let abort = StreamAbort {
        shared: shared.clone(),
        wake: send.downgrade(),
    };
    let reader = FileStreamReader {
        blocks,
        shared: shared.clone(),
        block: Bytes::new(),
        validated: false,
        failure: None,
    };
    let pump = Pump {
        blocks: send,
        shared,
    };
    let request = Request {
        offer,
        index,
        size,
        hash,
        idle,
    };
    (reader, abort, pump.run(connect, request))
}

/// The pump's end. It lives in the pump's future from the start, so that a pump
/// dropped at any point, even before its first poll, is finished.
struct Pump {
    blocks: mpsc::Sender<Block>,
    shared: Arc<Shared>,
}

impl Drop for Pump {
    fn drop(&mut self) {
        // Before the field `blocks` is dropped: the reader sees the channel
        // close only once the stream is finished.
        self.shared.finish();
    }
}

/// What the pump asks for and what it checks.
struct Request {
    offer: OfferId,
    index: usize,
    size: u64,
    hash: Option<[u8; HASH_LEN]>,
    idle: Duration,
}

impl Pump {
    async fn run<C, W, R>(self, connect: C, request: Request)
    where
        C: Future<Output = Result<(W, R), FetchFailure>>,
        W: AsyncWrite + Unpin,
        R: AsyncRead + Unpin,
    {
        let relay = async {
            // The streams belong to `receive`: dropped when it returns.
            match receive(connect, request, &self.blocks).await {
                Ok(last) => {
                    // Finished before the last block can be read.
                    self.shared.finish();
                    // An error: the reader is gone.
                    let _ = self.blocks.send(Block::Last(last)).await;
                }
                Err(failure) => {
                    let _ = self.shared.failed.set(failure);
                }
            }
        };
        tokio::select! {
            // First, so that a pump stopped before it ran does nothing at all.
            biased;
            () = self.shared.stop.notified() => {}
            () = relay => {}
        }
    }
}

/// The network side: asks for the file and relays every block but the last,
/// which it returns once the file is validated.
async fn receive<C, W, R>(
    connect: C,
    request: Request,
    blocks: &mpsc::Sender<Block>,
) -> Result<Bytes, FetchFailure>
where
    C: Future<Output = Result<(W, R), FetchFailure>>,
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let item = Item::FileIndex(u32::try_from(request.index).map_err(|_| FetchFailure::Io)?);
    let (send, recv) = timeout(REQUEST_TIMEOUT, connect)
        .await
        .map_err(|_| FetchFailure::Timeout)??;
    let mut recv = Tracked::new(recv);
    timeout(request.idle, start(send, &mut recv, request.offer, item))
        .await
        .map_err(|_| FetchFailure::Timeout)??;
    let mut hasher = request.hash.map(|hash| (blake3::Hasher::new(), hash));
    let mut left = request.size;
    let last = loop {
        // At most CHUNK, whatever size was announced.
        let len = left.min(CHUNK as u64) as usize;
        let mut block = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            match read_some(&mut recv, &mut block[filled..], request.idle).await? {
                0 => return Err(FetchFailure::Corrupt),
                n => filled += n,
            }
        }
        if let Some((hasher, _)) = &mut hasher {
            hasher.update(&block);
        }
        left -= len as u64;
        if left == 0 {
            break Bytes::from(block);
        }
        // An error: the reader is gone, nobody sees this cause.
        blocks
            .send(Block::Data(Bytes::from(block)))
            .await
            .map_err(|_| FetchFailure::SourceGone)?;
    };
    // The source must end the stream here: its last check is that it does.
    if read_some(&mut recv, &mut [0u8; 1], request.idle).await? != 0 {
        return Err(FetchFailure::Corrupt);
    }
    match hasher {
        Some((hasher, hash)) if hasher.finalize().as_bytes() != &hash => Err(FetchFailure::Corrupt),
        _ => Ok(last),
    }
}

/// One read within `idle`; 0 is the clean end of the stream.
async fn read_some<R: AsyncRead + Unpin>(
    recv: &mut R,
    buf: &mut [u8],
    idle: Duration,
) -> Result<usize, FetchFailure> {
    match timeout(idle, recv.read(buf)).await {
        Ok(Ok(n)) => Ok(n),
        Ok(Err(_)) => Err(FetchFailure::SourceGone),
        Err(_) => Err(FetchFailure::Timeout),
    }
}

/// A stream pair for [`file_stream`] on `conn`, with the priority of downloads.
pub async fn open_file_stream(
    conn: &quinn::Connection,
) -> Result<(quinn::SendStream, quinn::RecvStream), FetchFailure> {
    open(conn).await
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use hyphen_proto::v1::{envelope::Body, fetch_request::Item, Envelope, FetchResponse};
    use hyphen_proto::write_frame;
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
    use tokio::io::{ReadHalf, WriteHalf};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use super::*;
    use crate::identity::Identity;
    use crate::transfer::fetch::{
        parse_request, read_request, refuse, serve_stream, FetchStatus, ServeJob, ServeLimit,
        ServeSlot, Wanted, RESET_CODE,
    };
    use crate::transfer::source::{scan, ScanLimits};
    use crate::transport::{Alpn, Transport};

    const OFFER: OfferId = OfferId([0x5a; 16]);
    const INDEX: usize = 3;
    /// An idle bound that never fires in a test that is not about it.
    const NO_HURRY: Duration = Duration::from_secs(60);

    type Side = (WriteHalf<DuplexStream>, ReadHalf<DuplexStream>);

    /// (client send, client recv), (server send, server recv).
    fn pipe() -> (Side, Side) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        ((aw, ar), (bw, br))
    }

    /// Multiplier for wall-clock bounds (`HYPHEN_TEST_TIME_SCALE`, at least 1).
    fn time_scale() -> u32 {
        std::env::var("HYPHEN_TEST_TIME_SCALE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
            .max(1)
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

    fn hash_of(bytes: &[u8]) -> Option<[u8; HASH_LEN]> {
        Some(*blake3::hash(bytes).as_bytes())
    }

    /// `step`, failing the test instead of hanging it.
    async fn within<T>(what: &str, step: impl Future<Output = T>) -> T {
        timeout(Duration::from_secs(10) * time_scale(), step)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    async fn eventually(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10) * time_scale();
        while !done() {
            assert!(Instant::now() < deadline, "never happened: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Reads the request, which must ask for `INDEX` of `OFFER`.
    async fn expect_request<R: AsyncRead + Unpin>(recv: &mut R) {
        let req = within("the request", read_request(recv)).await.unwrap();
        assert_eq!(req.offer_id, OFFER.0.to_vec());
        assert_eq!(req.item, Some(Item::FileIndex(INDEX as u32)));
    }

    async fn answer_ok<W: AsyncWrite + Unpin>(send: &mut W) {
        let env = Envelope {
            body: Some(Body::FetchResponse(FetchResponse {
                status: FetchStatus::Ok as u32,
            })),
        };
        write_frame(send, &env).await.unwrap();
    }

    /// A running download whose scripted source has read the request and
    /// answered `Ok`: the test writes the bytes.
    struct Started {
        reader: FileStreamReader,
        abort: StreamAbort,
        pump: JoinHandle<()>,
        source: Side,
    }

    async fn started(size: usize, hash: Option<[u8; HASH_LEN]>, idle: Duration) -> Started {
        let (client, (mut ss, mut sr)) = pipe();
        let (reader, abort, pump) = file_stream_with_idle(
            async move { Ok(client) },
            OFFER,
            INDEX,
            size as u64,
            hash,
            idle,
        );
        let pump = tokio::spawn(pump);
        expect_request(&mut sr).await;
        answer_ok(&mut ss).await;
        Started {
            reader,
            abort,
            pump,
            source: (ss, sr),
        }
    }

    /// Writes `bytes` on a task of its own, then finishes if `finish`. A failed
    /// write (the receiver gave up) is not an error of the test.
    fn feed<W>(mut send: W, bytes: Vec<u8>, finish: bool) -> JoinHandle<W>
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        tokio::spawn(async move {
            let _ = send.write_all(&bytes).await;
            if finish {
                let _ = send.shutdown().await;
            }
            send
        })
    }

    /// The source sees the receiver drop its stream: its writes fail.
    async fn assert_dropped<W: AsyncWrite + Unpin>(send: &mut W) {
        within("the stream dropped by the receiver", async {
            while send.write_all(&[0u8; 4096]).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    type Read = (FileStreamReader, Result<usize, FetchFailure>);

    /// One blocking read, off the runtime threads (as File Explorer's are).
    fn read_later(mut reader: FileStreamReader) -> JoinHandle<Read> {
        tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 4096];
            let got = reader.read(&mut buf);
            (reader, got)
        })
    }

    async fn read_once(reader: FileStreamReader) -> Read {
        within("a read", read_later(reader)).await.unwrap()
    }

    /// The read is still blocked after a while.
    async fn assert_blocked(read: &JoinHandle<Read>) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!read.is_finished(), "the read did not block");
    }

    /// Reads until the end or an error, in pieces that do not match the chunks.
    async fn drain(
        mut reader: FileStreamReader,
    ) -> (FileStreamReader, Vec<u8>, Result<(), FetchFailure>) {
        let reading = tokio::task::spawn_blocking(move || {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 100_000];
            let end = loop {
                match reader.read(&mut buf) {
                    Ok(0) => break Ok(()),
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(f) => break Err(f),
                }
            };
            (reader, got, end)
        });
        within("the whole stream", reading).await.unwrap()
    }

    /// Reads exactly `len` bytes.
    async fn take(mut reader: FileStreamReader, len: usize) -> (FileStreamReader, Vec<u8>) {
        let reading = tokio::task::spawn_blocking(move || {
            let mut got = vec![0u8; len];
            let mut filled = 0;
            while filled < len {
                let n = reader.read(&mut got[filled..]).expect("a block");
                assert!(n > 0, "ended after {filled} of {len} bytes");
                filled += n;
            }
            (reader, got)
        });
        within("the blocks", reading).await.unwrap()
    }

    /// The stream failed with `want`, and says so for good.
    async fn assert_stays_failed(reader: FileStreamReader, want: FetchFailure) {
        let (mut reader, got) = read_once(reader).await;
        assert_eq!(got, Err(want));
        for _ in 0..3 {
            let (back, got) = read_once(reader).await;
            assert_eq!(got, Err(want));
            reader = back;
        }
    }

    /// The whole of `data` is served; checks what the reader gets.
    async fn roundtrip(data: Vec<u8>, hash: Option<[u8; HASH_LEN]>) {
        let s = started(data.len(), hash, NO_HURRY).await;
        let source = feed(s.source.0, data.clone(), true);
        let (reader, got, end) = drain(s.reader).await;
        assert_eq!(end, Ok(()));
        assert_eq!(got.len(), data.len());
        assert!(got == data, "other bytes than the source's");
        assert!(s.abort.is_finished());
        // The end stays the end.
        let (_reader, again) = read_once(reader).await;
        assert_eq!(again, Ok(0));
        within("the pump", s.pump).await.unwrap();
        source.await.unwrap();
    }

    #[test]
    fn the_reader_and_the_abort_handle_cross_threads() {
        fn send<T: Send + 'static>() {}
        fn shared<T: Send + Sync + Clone + 'static>() {}
        send::<FileStreamReader>();
        shared::<StreamAbort>();
    }

    #[tokio::test]
    async fn whole_file_is_read_then_end() {
        let data = noise((1 << 20) + 17, 1);
        let hash = hash_of(&data);
        roundtrip(data, hash).await;
        // Sizes on the chunk boundary and next to it.
        for len in [1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK] {
            let data = noise(len, len as u64);
            let hash = hash_of(&data);
            roundtrip(data, hash).await;
        }
    }

    #[tokio::test]
    async fn unhashed_file_checks_the_size_only() {
        roundtrip(noise(3 * CHUNK + 5, 2), None).await;
    }

    #[tokio::test]
    async fn empty_file_reads_end_at_once() {
        for hash in [None, hash_of(b"")] {
            roundtrip(Vec::new(), hash).await;
        }
        // An empty file is validated like any other.
        let s = started(0, hash_of(b"x"), NO_HURRY).await;
        let _source = feed(s.source.0, Vec::new(), true);
        assert_stays_failed(s.reader, FetchFailure::Corrupt).await;
        let s = started(0, None, NO_HURRY).await;
        let _source = feed(s.source.0, vec![1], true);
        assert_stays_failed(s.reader, FetchFailure::Corrupt).await;
    }

    #[tokio::test]
    async fn last_chunk_is_held_until_the_end_is_checked() {
        let data = noise(2 * CHUNK + 100, 3);
        // With and without a hash: the end of the stream is awaited either way.
        for hash in [hash_of(&data), None] {
            let s = started(data.len(), hash, NO_HURRY).await;
            // The whole file, and the stream left open.
            let source = feed(s.source.0, data.clone(), false);
            let (reader, got) = take(s.reader, 2 * CHUNK).await;
            assert!(got == data[..2 * CHUNK]);
            let read = read_later(reader);
            assert_blocked(&read).await;
            assert!(!s.abort.is_finished(), "the end was not checked yet");
            let mut ss = source.await.unwrap();
            ss.write_all(&[0]).await.unwrap();
            let (reader, got) = within("the read", read).await.unwrap();
            assert_eq!(got, Err(FetchFailure::Corrupt));
            assert!(s.abort.is_finished());
            assert_stays_failed(reader, FetchFailure::Corrupt).await;
            within("the pump", s.pump).await.unwrap();
        }
    }

    #[tokio::test]
    async fn short_stream_is_corrupt() {
        for sent in [0, 10, CHUNK, CHUNK + 5, 2 * CHUNK - 1] {
            let data = noise(2 * CHUNK, 4);
            let s = started(data.len(), None, NO_HURRY).await;
            let _source = feed(s.source.0, data[..sent].to_vec(), true);
            let (reader, got, end) = drain(s.reader).await;
            assert_eq!(end, Err(FetchFailure::Corrupt), "{sent} bytes sent");
            // Whole blocks only, and never the last one.
            assert_eq!(got.len(), sent.min(CHUNK) / CHUNK * CHUNK);
            assert!(s.abort.is_finished());
            assert_stays_failed(reader, FetchFailure::Corrupt).await;
        }
    }

    #[tokio::test]
    async fn wrong_hash_is_corrupt_before_the_last_chunk() {
        let data = noise(CHUNK + 10, 5);
        let mut sent = data.clone();
        sent[CHUNK + 3] ^= 1;
        let s = started(data.len(), hash_of(&data), NO_HURRY).await;
        let _source = feed(s.source.0, sent, true);
        let (reader, got, end) = drain(s.reader).await;
        assert_eq!(end, Err(FetchFailure::Corrupt));
        assert!(got == data[..CHUNK], "the last chunk was handed out");
        assert_stays_failed(reader, FetchFailure::Corrupt).await;
    }

    /// Turns the clean end of `R` into a transport error, as a reset stream gives.
    struct ResetAtEnd<R>(R);

    impl<R: AsyncRead + Unpin> AsyncRead for ResetAtEnd<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let polled = Pin::new(&mut self.0).poll_read(cx, buf);
            if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() == before {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            polled
        }
    }

    #[tokio::test]
    async fn a_reset_stream_is_source_gone() {
        let data = noise(2 * CHUNK + 100, 6);
        // Cut before the status, in a block, between blocks, in the last block,
        // and after every byte (the source's re-check failed: no clean end).
        for sent in [
            None,
            Some(10),
            Some(CHUNK),
            Some(2 * CHUNK + 1),
            Some(data.len()),
        ] {
            let ((cs, cr), (mut ss, mut sr)) = pipe();
            let (reader, abort, pump) = file_stream_with_idle(
                async move { Ok((cs, ResetAtEnd(cr))) },
                OFFER,
                INDEX,
                data.len() as u64,
                hash_of(&data),
                NO_HURRY,
            );
            let pump = tokio::spawn(pump);
            expect_request(&mut sr).await;
            let bytes = data[..sent.unwrap_or(0)].to_vec();
            let source = tokio::spawn(async move {
                if sent.is_some() {
                    answer_ok(&mut ss).await;
                    ss.write_all(&bytes).await.unwrap();
                }
                ss.shutdown().await.unwrap();
                ss
            });
            let (reader, got, end) = drain(reader).await;
            assert_eq!(end, Err(FetchFailure::SourceGone), "cut at {sent:?}");
            assert!(got.len() <= 2 * CHUNK, "the last chunk was handed out");
            assert!(abort.is_finished());
            assert_stays_failed(reader, FetchFailure::SourceGone).await;
            within("the pump", pump).await.unwrap();
            source.await.unwrap();
        }
    }

    #[tokio::test]
    async fn refused_status_maps_to_the_failure() {
        for (status, want) in [
            (FetchStatus::Gone, FetchFailure::SourceGone),
            (FetchStatus::Changed, FetchFailure::Changed),
            (FetchStatus::Busy, FetchFailure::Busy),
            (FetchStatus::BadRequest, FetchFailure::SourceGone),
            (FetchStatus::Failed, FetchFailure::SourceGone),
        ] {
            // An empty file too: a refusal is never an end.
            for size in [0, 100] {
                let (client, (mut ss, mut sr)) = pipe();
                let (reader, abort, pump) =
                    file_stream(async move { Ok(client) }, OFFER, INDEX, size, None);
                let pump = tokio::spawn(pump);
                expect_request(&mut sr).await;
                refuse(&mut ss, status).await.unwrap();
                assert_stays_failed(reader, want).await;
                assert!(abort.is_finished());
                within("the pump", pump).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn silence_times_out() {
        // Long enough for the test to answer before it expires.
        let idle = Duration::from_millis(200) * time_scale();
        // No status.
        let (client, (_ss, mut sr)) = pipe();
        let began = Instant::now();
        let (reader, abort, pump) =
            file_stream_with_idle(async move { Ok(client) }, OFFER, INDEX, 10, None, idle);
        let pump = tokio::spawn(pump);
        expect_request(&mut sr).await;
        assert_stays_failed(reader, FetchFailure::Timeout).await;
        assert!(began.elapsed() >= idle, "gave up early");
        assert!(abort.is_finished());
        within("the pump", pump).await.unwrap();

        // No byte, silence within the file, then no end after the last byte.
        for sent in [0, 5, 10] {
            let s = started(10, None, idle).await;
            let source = feed(s.source.0, vec![7; sent], false);
            let (_reader, got, end) = drain(s.reader).await;
            assert_eq!(end, Err(FetchFailure::Timeout), "{sent} bytes sent");
            assert!(got.is_empty());
            assert!(s.abort.is_finished());
            within("the pump", s.pump).await.unwrap();
            assert_dropped(&mut source.await.unwrap()).await;
        }
    }

    /// The idle bound is on each wait, not on the whole transfer.
    #[tokio::test]
    async fn a_steady_source_has_no_total_deadline() {
        let idle = Duration::from_millis(500) * time_scale();
        let data = noise(60, 8);
        let s = started(data.len(), hash_of(&data), idle).await;
        let mut ss = s.source.0;
        let bytes = data.clone();
        let began = Instant::now();
        let source = tokio::spawn(async move {
            for piece in bytes.chunks(10) {
                tokio::time::sleep(idle / 4).await;
                ss.write_all(piece).await.unwrap();
            }
            ss.shutdown().await.unwrap();
        });
        let (_reader, got, end) = drain(s.reader).await;
        assert_eq!(end, Ok(()));
        assert_eq!(got, data);
        assert!(began.elapsed() > idle);
        source.await.unwrap();
    }

    /// A reader that stops for longer than the idle bound (a dialog of File
    /// Explorer) is not a silent source.
    #[tokio::test]
    async fn a_slow_reader_does_not_time_out() {
        let idle = Duration::from_millis(500) * time_scale();
        let data = noise((STREAM_QUEUE + 6) * CHUNK, 9);
        let s = started(data.len(), hash_of(&data), idle).await;
        let _source = feed(s.source.0, data.clone(), true);
        tokio::time::sleep(idle * 2).await;
        assert!(!s.abort.is_finished(), "the queue should be full");
        let (_reader, got, end) = drain(s.reader).await;
        assert_eq!(end, Ok(()));
        assert!(got == data);
    }

    /// What waits for the reader is bounded by the queue: the source is held back.
    #[tokio::test]
    async fn an_unread_stream_holds_the_source_back() {
        let size = 64 * CHUNK;
        let s = started(size, None, NO_HURRY).await;
        let source = feed(s.source.0, vec![1; size], true);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!source.is_finished(), "the whole file was taken in");
        drop(s.reader);
        within("the pump", s.pump).await.unwrap();
        within("the source", source).await.unwrap();
    }

    #[tokio::test]
    async fn a_connect_failure_is_the_first_read_error() {
        for want in [FetchFailure::SourceGone, FetchFailure::Io] {
            let (reader, abort, pump) =
                file_stream(async move { Err::<Side, _>(want) }, OFFER, INDEX, 0, None);
            let pump = tokio::spawn(pump);
            assert_stays_failed(reader, want).await;
            assert!(abort.is_finished());
            within("the pump", pump).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_connect_that_never_ends_times_out() {
        let began = Instant::now();
        let (reader, abort, pump) = file_stream(
            std::future::pending::<Result<Side, FetchFailure>>(),
            OFFER,
            INDEX,
            10,
            None,
        );
        let pump = tokio::spawn(pump);
        assert_stays_failed(reader, FetchFailure::Timeout).await;
        assert!(began.elapsed() >= REQUEST_TIMEOUT, "gave up early");
        assert!(abort.is_finished());
        within("the pump", pump).await.unwrap();
    }

    #[tokio::test]
    async fn abort_wakes_a_blocked_read_with_its_cause() {
        let s = started(100, None, NO_HURRY).await;
        let read = read_later(s.reader);
        assert_blocked(&read).await;
        assert!(!s.abort.is_finished());
        // From another thread; the first cause wins.
        let abort = s.abort.clone();
        std::thread::spawn(move || {
            abort.abort(FetchFailure::NoSpace);
            abort.abort(FetchFailure::Io);
        })
        .join()
        .unwrap();
        assert!(s.abort.is_finished());
        let (reader, got) = within("the blocked read", read).await.unwrap();
        assert_eq!(got, Err(FetchFailure::NoSpace));
        assert_stays_failed(reader, FetchFailure::NoSpace).await;
        // The pump leaves its network wait and lets go of the stream.
        within("the pump", s.pump).await.unwrap();
        let mut ss = s.source.0;
        assert_dropped(&mut ss).await;
    }

    #[tokio::test]
    async fn abort_during_connect_ends_the_pump() {
        let (reader, abort, pump) = file_stream(
            std::future::pending::<Result<Side, FetchFailure>>(),
            OFFER,
            INDEX,
            10,
            None,
        );
        let pump = tokio::spawn(pump);
        let read = read_later(reader);
        assert_blocked(&read).await;
        let began = Instant::now();
        abort.abort(FetchFailure::SourceGone);
        let (_reader, got) = within("the blocked read", read).await.unwrap();
        assert_eq!(got, Err(FetchFailure::SourceGone));
        within("the pump", pump).await.unwrap();
        assert!(began.elapsed() < REQUEST_TIMEOUT, "ended by the timeout");
    }

    #[tokio::test]
    async fn abort_drops_the_queued_blocks() {
        // Validated, every block queued, one block partly read.
        let data = noise(3 * CHUNK + 5, 10);
        let s = started(data.len(), hash_of(&data), NO_HURRY).await;
        let _source = feed(s.source.0, data.clone(), true);
        within("the pump", s.pump).await.unwrap();
        let (reader, got) = take(s.reader, 100).await;
        assert!(got == data[..100]);
        s.abort.abort(FetchFailure::SourceGone);
        assert_stays_failed(reader, FetchFailure::SourceGone).await;
    }

    /// Even the end of a validated file that was not read yet.
    #[tokio::test]
    async fn abort_after_validation_never_reads_as_the_end() {
        let s = started(0, None, NO_HURRY).await;
        let _source = feed(s.source.0, Vec::new(), true);
        within("the pump", s.pump).await.unwrap();
        s.abort.abort(FetchFailure::Busy);
        assert_stays_failed(s.reader, FetchFailure::Busy).await;
    }

    /// A failure already read is not replaced by a later abort.
    #[tokio::test]
    async fn a_failure_already_read_survives_an_abort() {
        let s = started(10, None, NO_HURRY).await;
        let _source = feed(s.source.0, vec![1; 3], true);
        let (reader, got) = read_once(s.reader).await;
        assert_eq!(got, Err(FetchFailure::Corrupt));
        s.abort.abort(FetchFailure::SourceGone);
        assert_stays_failed(reader, FetchFailure::Corrupt).await;
    }

    #[tokio::test]
    async fn abort_frees_a_pump_blocked_on_a_full_queue() {
        let size = 64 * CHUNK;
        let s = started(size, None, NO_HURRY).await;
        let source = feed(s.source.0, vec![1; size], false);
        eventually("the queue full", || s.reader.blocks.len() == STREAM_QUEUE).await;
        // And a little more, to be waiting for room.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!s.pump.is_finished());
        s.abort.abort(FetchFailure::Timeout);
        assert!(s.abort.is_finished());
        // Nothing is read: the pump must not wait for room in the queue.
        within("the pump", s.pump).await.unwrap();
        let mut ss = within("the source", source).await.unwrap();
        assert_dropped(&mut ss).await;
        assert_stays_failed(s.reader, FetchFailure::Timeout).await;
    }

    /// A stream whose pump is not run yet; the flag tells whether it connected.
    fn unrun() -> (
        FileStreamReader,
        StreamAbort,
        impl Future<Output = ()> + Send + 'static,
        Arc<AtomicBool>,
    ) {
        let connected = Arc::new(AtomicBool::new(false));
        let flag = connected.clone();
        let (reader, abort, pump) = file_stream(
            async move {
                flag.store(true, SeqCst);
                Err::<Side, _>(FetchFailure::Io)
            },
            OFFER,
            INDEX,
            10,
            None,
        );
        (reader, abort, pump, connected)
    }

    #[tokio::test]
    async fn abort_before_the_pump_ran() {
        let (reader, abort, pump, connected) = unrun();
        // A read blocked while nothing runs the pump is woken by the abort alone.
        let read = read_later(reader);
        assert_blocked(&read).await;
        abort.abort(FetchFailure::Timeout);
        assert!(abort.is_finished());
        let (reader, got) = within("the blocked read", read).await.unwrap();
        assert_eq!(got, Err(FetchFailure::Timeout));
        // Run at last, the pump does no network work at all.
        within("the pump", tokio::spawn(pump)).await.unwrap();
        assert!(!connected.load(SeqCst), "connected after the abort");
        assert_stays_failed(reader, FetchFailure::Timeout).await;

        // Many times over: it must not depend on which branch is looked at first.
        for _ in 0..64 {
            let (_reader, abort, pump, connected) = unrun();
            abort.abort(FetchFailure::Timeout);
            within("the pump", pump).await;
            assert!(!connected.load(SeqCst), "connected after the abort");

            let (reader, abort, pump, connected) = unrun();
            drop(reader);
            assert!(abort.is_finished());
            within("the pump", pump).await;
            assert!(!connected.load(SeqCst), "connected without a reader");
        }
    }

    #[tokio::test]
    async fn a_pump_dropped_unpolled_is_source_gone() {
        for blocked_first in [false, true] {
            // Even for an empty file: never the end.
            let (reader, abort, pump) = file_stream(
                std::future::pending::<Result<Side, _>>(),
                OFFER,
                INDEX,
                0,
                None,
            );
            assert!(!abort.is_finished());
            if blocked_first {
                let read = read_later(reader);
                assert_blocked(&read).await;
                drop(pump);
                assert!(abort.is_finished());
                let (reader, got) = within("the blocked read", read).await.unwrap();
                assert_eq!(got, Err(FetchFailure::SourceGone));
                assert_stays_failed(reader, FetchFailure::SourceGone).await;
            } else {
                drop(pump);
                assert!(abort.is_finished());
                assert_stays_failed(reader, FetchFailure::SourceGone).await;
            }
        }
    }

    /// The task running the pump is aborted at each of its waits: the blocks it
    /// queued are read, then `SourceGone`, never the end.
    #[tokio::test]
    async fn a_pump_dropped_while_running_is_source_gone() {
        let size = 64 * CHUNK;
        // Waiting for the status.
        let (client, (_ss, mut sr)) = pipe();
        let (reader, abort, pump) = file_stream(async move { Ok(client) }, OFFER, INDEX, 0, None);
        let pump = tokio::spawn(pump);
        expect_request(&mut sr).await;
        pump.abort();
        assert!(within("the pump", pump).await.unwrap_err().is_cancelled());
        assert!(abort.is_finished());
        assert_stays_failed(reader, FetchFailure::SourceGone).await;

        // (size, bytes sent, blocks queued): waiting for a block, for the end,
        // and for room in the queue.
        for (size, sent, queued) in [
            (2 * CHUNK, CHUNK + 5, 1),
            (2 * CHUNK, 2 * CHUNK, 1),
            (size, size, STREAM_QUEUE),
        ] {
            let s = started(size, None, NO_HURRY).await;
            let _source = feed(s.source.0, vec![1; sent], false);
            eventually("the blocks queued", || s.reader.blocks.len() == queued).await;
            // And a little more, to be waiting for what comes next.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!s.abort.is_finished());
            s.pump.abort();
            assert!(within("the pump", s.pump).await.unwrap_err().is_cancelled());
            assert!(s.abort.is_finished());
            let (reader, got, end) = drain(s.reader).await;
            assert_eq!(end, Err(FetchFailure::SourceGone));
            assert_eq!(got.len(), queued * CHUNK);
            assert_stays_failed(reader, FetchFailure::SourceGone).await;
        }
    }

    /// The last chunk waits for room in a full queue: the pump says it is
    /// finished before that chunk can be read.
    #[tokio::test]
    async fn finished_before_the_last_block_is_readable() {
        let data = noise(STREAM_QUEUE * CHUNK + 1, 11);
        let s = started(data.len(), hash_of(&data), NO_HURRY).await;
        let _source = feed(s.source.0, data.clone(), true);
        let abort = s.abort.clone();
        eventually("finished with nothing read", move || abort.is_finished()).await;
        assert!(!s.pump.is_finished(), "the last chunk should not fit");
        let (_reader, got, end) = drain(s.reader).await;
        assert_eq!(end, Ok(()));
        assert!(got == data);
        within("the pump", s.pump).await.unwrap();
    }

    #[tokio::test]
    async fn dropping_the_reader_stops_the_download() {
        // The pump waits on the network.
        let s = started(100, None, NO_HURRY).await;
        assert!(!s.abort.is_finished());
        drop(s.reader);
        assert!(s.abort.is_finished());
        within("the pump", s.pump).await.unwrap();
        let mut ss = s.source.0;
        assert_dropped(&mut ss).await;

        // The pump waits for room in the queue.
        let size = 64 * CHUNK;
        let s = started(size, None, NO_HURRY).await;
        let source = feed(s.source.0, vec![1; size], false);
        eventually("the queue full", || s.reader.blocks.len() == STREAM_QUEUE).await;
        // And a little more, to be waiting for room.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(s.reader);
        assert!(s.abort.is_finished());
        within("the pump", s.pump).await.unwrap();
        let mut ss = within("the source", source).await.unwrap();
        assert_dropped(&mut ss).await;
    }

    /// `Ok(0)` is a promise about the file: an empty buffer must not get it
    /// before the file was validated.
    #[tokio::test]
    async fn an_empty_buffer_never_reads_as_the_end() {
        let s = started(10, None, NO_HURRY).await;
        let mut reader = s.reader;
        let reading = tokio::task::spawn_blocking(move || {
            let got = reader.read(&mut []);
            (reader, got)
        });
        let (reader, got) = within("an empty read", reading).await.unwrap();
        assert_eq!(got, Err(FetchFailure::Io));
        assert_stays_failed(reader, FetchFailure::Io).await;

        // After the end it is the end, as for any buffer.
        let s = started(0, None, NO_HURRY).await;
        let _source = feed(s.source.0, Vec::new(), true);
        let (mut reader, _, end) = drain(s.reader).await;
        assert_eq!(end, Ok(()));
        assert_eq!(reader.read(&mut []), Ok(0));
    }

    /// What the clipboard reads a virtual file through: the same stream.
    #[tokio::test]
    async fn the_reader_is_a_file_stream() {
        let data = noise(CHUNK + 9, 13);
        let s = started(data.len(), hash_of(&data), NO_HURRY).await;
        let _source = feed(s.source.0, data.clone(), true);
        let mut file: Box<dyn FileStream> = Box::new(s.reader);
        let reading = tokio::task::spawn_blocking(move || {
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break Ok(got),
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(f) => break Err(f),
                }
            }
        });
        assert!(within("the file", reading).await.unwrap() == Ok(data));
    }

    /// Over QUIC, against the real source: a whole file, then a reset after
    /// every byte, then a reader dropped halfway.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_streams_of_a_large_file() {
        let tmp = tempfile::tempdir().unwrap();
        let data = noise(16 << 20, 12);
        let path = tmp.path().join("big");
        fs::write(&path, &data).unwrap();
        let files = Arc::new(scan(&[path], ScanLimits::V1).unwrap());

        let local = "127.0.0.1:0".parse().unwrap();
        let ta = Transport::bind(&Identity::generate("pc-a"), local).unwrap();
        let tb = Transport::bind(&Identity::generate("pc-b"), local).unwrap();
        let addr = tb.local_addr();
        let reset_bytes = data[..CHUNK + 7].to_vec();
        let server = tokio::spawn(async move {
            let inc = tb.accept().await.unwrap();
            let mut served = Vec::new();
            for round in 0..3 {
                let (mut send, mut recv) = inc.conn.accept_bi().await.unwrap();
                let req = read_request(&mut recv).await.unwrap();
                assert_eq!(parse_request(&req), Ok((OFFER, Wanted::File(0))));
                if round == 1 {
                    answer_ok(&mut send).await;
                    send.write_all(&reset_bytes).await.unwrap();
                    send.reset(RESET_CODE.into()).unwrap();
                    continue;
                }
                let serving = serve_stream(
                    send,
                    ServeJob::File(files.clone(), 0),
                    ServeLimit::Idle(NO_HURRY),
                    ServeSlot::new(()),
                );
                served.push(within("the serve", serving).await.is_ok());
            }
            (tb, inc.conn, served)
        });
        let (conn, _) = ta.connect(addr, Alpn::Sync, None).await.unwrap();
        let open = |size: usize, hash| {
            let conn = conn.clone();
            let connect = async move { open_file_stream(&conn).await };
            let (reader, abort, pump) = file_stream(connect, OFFER, 0, size as u64, hash);
            (reader, abort, tokio::spawn(pump))
        };

        let (reader, _abort, pump) = open(data.len(), hash_of(&data));
        let (_reader, got, end) = drain(reader).await;
        assert_eq!(end, Ok(()));
        assert!(got == data);
        within("the pump", pump).await.unwrap();

        // The reset may overtake the bytes: what matters is how it ends.
        let (reader, _abort, pump) = open(CHUNK + 7, None);
        let (_reader, got, end) = drain(reader).await;
        assert_eq!(end, Err(FetchFailure::SourceGone));
        assert!(got.len() <= CHUNK);
        within("the pump", pump).await.unwrap();

        let (reader, abort, pump) = open(data.len(), hash_of(&data));
        let (reader, got) = take(reader, CHUNK).await;
        assert!(got == data[..CHUNK]);
        drop(reader);
        assert!(abort.is_finished());
        within("the pump", pump).await.unwrap();

        let (_tb, _sconn, served) = within("the source", server).await.unwrap();
        assert_eq!(served, vec![true, false], "the source saw the drop");
    }
}
