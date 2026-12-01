//! In-memory clipboard for tests (feature `test-util`).
//!
//! It also plays the application that pastes: [`FakeClipboard::paste`] for file
//! lists and images, and for virtual files [`FakeClipboard::hold_virtual`], the
//! object File Explorer takes from the clipboard and may read after the content
//! changed ([`FakeClipboard::paste_virtual`] takes it and reads one file).

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, Weak};

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use super::{
    wiped_bytes, Clipboard, ClipboardContent, ClipboardSnapshot, FileDrop, FileStream, ImageGate,
    Markers, OfferId, OnDemand, OpenFile, Render, RenderKind, Rendered,
};
use crate::transfer::manifest::FileManifest;
use crate::transfer::FetchFailure;

/// The on-demand parts of the current content (written by `write_remote_on_demand`).
enum Stored {
    Files(Vec<PathBuf>),
    Deferred {
        files: bool,
        image: bool,
        render: Arc<dyn Render>,
        /// What each declared kind rendered to (a paste renders a kind once).
        files_done: Option<Rendered>,
        image_done: Option<Rendered>,
    },
    Virtual {
        manifest: FileManifest,
        open: Arc<dyn OpenFile>,
    },
}

impl Stored {
    fn unrendered(&self) -> bool {
        match self {
            Stored::Files(_) => false,
            // Reading a virtual file leaves nothing of it on the clipboard.
            Stored::Virtual { .. } => true,
            Stored::Deferred {
                files,
                image,
                files_done,
                image_done,
                ..
            } => (*files && files_done.is_none()) || (*image && image_done.is_none()),
        }
    }
}

struct State {
    seq: u32,
    content: ClipboardContent,
    origin: Option<OfferId>,
    /// On-demand parts of `content`, for its `origin`.
    on_demand: Option<Stored>,
    /// Bumped by every change of the stored on-demand parts: a render that finishes
    /// after a newer write does not mark that write rendered.
    on_demand_gen: u64,
    remote_writes: usize,
    /// Every `write_remote` fails with this kind (touching nothing) while set.
    write_error: Option<io::ErrorKind>,
    /// The last `copy`, raw image included (what a re-read finds), if it is still
    /// the clipboard content.
    last_copy: Option<ClipboardSnapshot>,
    /// The last local copy was reported with `image_deferred`: a re-read is due.
    reread_due: bool,
    images_delivered: usize,
    tx: UnboundedSender<ClipboardSnapshot>,
    rx: Option<UnboundedReceiver<ClipboardSnapshot>>,
}

/// Fake clipboard. Only one watcher is supported: `watch()` hands out the single
/// receiver and panics if called a second time. Raw images honour an [`ImageGate`]
/// like the Windows adapter: while one is alive, a copy with an image is delivered
/// deferred (no image) and delivered again with it once the node releases the gate.
pub struct FakeClipboard {
    state: Mutex<State>,
    gate: Arc<ImageGate>,
    /// See `hold_writes`.
    write_hold: (Mutex<WriteHold>, Condvar),
}

impl FakeClipboard {
    pub fn new() -> Arc<Self> {
        let (tx, rx) = unbounded_channel();
        Arc::new_cyclic(|me: &Weak<Self>| {
            let me = me.clone();
            Self {
                state: Mutex::new(State {
                    seq: 0,
                    content: ClipboardContent::default(),
                    origin: None,
                    on_demand: None,
                    on_demand_gen: 0,
                    remote_writes: 0,
                    write_error: None,
                    last_copy: None,
                    reread_due: false,
                    images_delivered: 0,
                    tx,
                    rx: Some(rx),
                }),
                gate: Arc::new(ImageGate::new(move || {
                    if let Some(me) = me.upgrade() {
                        me.reread();
                    }
                })),
                write_hold: (Mutex::new(WriteHold::default()), Condvar::new()),
            }
        })
    }

    /// Simulates the user copying `text` locally: fresh sequence number, no markers, no origin.
    pub fn copy_text(&self, text: &str) {
        let mut st = self.state.lock().unwrap();
        st.seq += 1;
        st.content = ClipboardContent::from_text(text);
        st.origin = None;
        set_on_demand(&mut st, None);
        st.last_copy = None;
        st.reread_due = false;
        let snapshot = ClipboardSnapshot {
            seq: st.seq,
            content: ClipboardContent::from_text(text),
            ..Default::default()
        };
        let _ = st.tx.send(snapshot);
    }

    /// Simulates an arbitrary local copy (markers, owner, ...). The snapshot is delivered
    /// as given (but see the image gate) and its `content` becomes the current clipboard
    /// state; a raw `image` is kept apart, for re-reads.
    pub fn copy(&self, snapshot: ClipboardSnapshot) {
        let st = self.state.lock().unwrap();
        self.copy_locked(st, snapshot);
    }

    /// `copy` with the state lock already held.
    fn copy_locked(
        &self,
        mut st: std::sync::MutexGuard<'_, State>,
        mut snapshot: ClipboardSnapshot,
    ) {
        st.seq = snapshot.seq;
        st.content = snapshot.content.clone();
        st.origin = snapshot.origin;
        set_on_demand(&mut st, None);
        st.last_copy = Some(snapshot.clone());
        st.reread_due = false;
        self.gate_image(&mut st, &mut snapshot);
        self.deliver(st, snapshot);
    }

    /// Simulates the user copying files in Explorer: a local snapshot whose
    /// `file_drop` lists `paths` (fresh sequence number, no content, no markers).
    pub fn copy_files(&self, paths: Vec<PathBuf>) {
        let st = self.state.lock().unwrap();
        let seq = st.seq + 1;
        self.copy_locked(
            st,
            ClipboardSnapshot {
                seq,
                file_drop: Some(FileDrop {
                    paths,
                    truncated: false,
                }),
                ..Default::default()
            },
        );
    }

    /// Simulates a paste of `kind` by another application. A delayed format is
    /// rendered through its `Render` (called without holding the lock) the first
    /// time, then the rendered data is returned again; immediate files are returned
    /// as written; an image is the stored `content.png`. Anything else (virtual
    /// files are not a file list: see `paste_virtual`): `SourceGone`.
    pub fn paste(&self, kind: RenderKind) -> Result<Rendered, FetchFailure> {
        let (offer, render, gen) = {
            let st = self.state.lock().unwrap();
            match (&st.on_demand, kind, st.origin) {
                (Some(Stored::Files(paths)), RenderKind::Files, _) => {
                    return Ok(Rendered::Files(paths.clone()));
                }
                (
                    Some(Stored::Deferred {
                        files,
                        image,
                        render,
                        files_done,
                        image_done,
                    }),
                    _,
                    Some(offer),
                ) if (kind == RenderKind::Files && *files)
                    || (kind == RenderKind::Image && *image) =>
                {
                    let done = match kind {
                        RenderKind::Files => files_done,
                        RenderKind::Image => image_done,
                    };
                    if let Some(done) = done {
                        return Ok(done.clone());
                    }
                    (offer, Arc::clone(render), st.on_demand_gen)
                }
                (_, RenderKind::Image, _) => {
                    return st
                        .content
                        .png
                        .clone()
                        .map(|png| Rendered::Png(wiped_bytes(png)))
                        .ok_or(FetchFailure::SourceGone);
                }
                _ => return Err(FetchFailure::SourceGone),
            }
        };
        let rendered = render.render(offer, kind)?;
        let mut st = self.state.lock().unwrap();
        if st.on_demand_gen == gen {
            if let Some(Stored::Deferred {
                files_done,
                image_done,
                ..
            }) = &mut st.on_demand
            {
                match kind {
                    RenderKind::Files => *files_done = Some(rendered.clone()),
                    RenderKind::Image => *image_done = Some(rendered.clone()),
                }
            }
        }
        Ok(rendered)
    }

    /// The virtual files on the clipboard, as an application that pastes takes
    /// them: what is returned stays readable whatever the clipboard holds next.
    pub fn hold_virtual(&self) -> Option<FakeVirtual> {
        let st = self.state.lock().unwrap();
        match (&st.on_demand, st.origin) {
            (Some(Stored::Virtual { manifest, open }), Some(offer)) => Some(FakeVirtual {
                offer,
                manifest: manifest.clone(),
                open: Arc::clone(open),
            }),
            _ => None,
        }
    }

    /// `hold_virtual` then `read`; `SourceGone` without virtual files. Blocking
    /// (see [`FakeVirtual::read`]).
    pub fn paste_virtual(&self, index: usize) -> Result<Vec<u8>, FetchFailure> {
        self.hold_virtual()
            .ok_or(FetchFailure::SourceGone)?
            .read(index)
    }

    /// `"files"`, `"deferred"`, `"virtual"` or `None`: the kind of on-demand parts
    /// the clipboard holds.
    pub fn on_demand_kind(&self) -> Option<&'static str> {
        match self.state.lock().unwrap().on_demand {
            Some(Stored::Files(_)) => Some("files"),
            Some(Stored::Deferred { .. }) => Some("deferred"),
            Some(Stored::Virtual { .. }) => Some("virtual"),
            None => None,
        }
    }

    /// Origin tag of the current content.
    pub fn origin(&self) -> Option<OfferId> {
        self.state.lock().unwrap().origin
    }

    /// Simulates received files a previous run wrote and left on the clipboard: the
    /// content is `paths` as plain files tagged with `offer`, and no snapshot is
    /// delivered (the change happened before anyone watched).
    pub fn left_by_previous_run(&self, offer: OfferId, paths: Vec<PathBuf>) {
        let mut st = self.state.lock().unwrap();
        st.seq += 1;
        st.content = ClipboardContent::default();
        st.origin = Some(offer);
        set_on_demand(&mut st, Some(Stored::Files(paths)));
        st.last_copy = None;
        st.reread_due = false;
    }

    /// Sends `snapshot` to the watcher. Like the Windows adapter, a raw image nobody
    /// can receive (watcher gone) frees the gate, outside the state lock (a release
    /// may re-read).
    fn deliver(&self, st: std::sync::MutexGuard<'_, State>, snapshot: ClipboardSnapshot) {
        if let Err(unsent) = st.tx.send(snapshot) {
            drop(st);
            if unsent.0.image.is_some() {
                drop(unsent);
                self.gate.release();
            }
        }
    }

    /// Delivers the raw image only through the gate, else marks the snapshot deferred.
    fn gate_image(&self, st: &mut State, snapshot: &mut ClipboardSnapshot) {
        if snapshot.image.is_none() {
            return;
        }
        if self.gate.acquire_or_defer() {
            st.images_delivered += 1;
        } else {
            snapshot.image = None;
            snapshot.image_deferred = true;
            st.reread_due = true;
        }
    }

    /// The node released the gate after a deferral: the current local copy is
    /// delivered again, with its image if the gate lets it through.
    fn reread(&self) {
        let mut st = self.state.lock().unwrap();
        if !st.reread_due {
            return; // superseded by a later change, already delivered
        }
        st.reread_due = false;
        let Some(mut snapshot) = st.last_copy.clone() else {
            return;
        };
        self.gate_image(&mut st, &mut snapshot);
        self.deliver(st, snapshot);
    }

    /// Number of raw images handed to the watcher so far.
    pub fn images_delivered(&self) -> usize {
        self.state.lock().unwrap().images_delivered
    }

    /// Delivers `snapshot` to the watcher without touching the clipboard state: a late
    /// adapter report (e.g. a snapshot read before a write, delivered after it).
    pub fn emit(&self, snapshot: ClipboardSnapshot) {
        let _ = self.state.lock().unwrap().tx.send(snapshot);
    }

    /// Current sequence number.
    pub fn seq(&self) -> u32 {
        self.state.lock().unwrap().seq
    }

    pub fn current_text(&self) -> Option<String> {
        self.state.lock().unwrap().content.text.clone()
    }

    /// The whole current content.
    pub fn current(&self) -> ClipboardContent {
        self.state.lock().unwrap().content.clone()
    }

    /// Number of `write_remote` calls so far.
    /// Makes every later `write_remote` fail with `kind` (`None`: writes succeed).
    pub fn fail_writes(&self, kind: Option<io::ErrorKind>) {
        self.state.lock().unwrap().write_error = kind;
    }

    pub fn remote_writes(&self) -> usize {
        self.state.lock().unwrap().remote_writes
    }

    /// While `held`, every remote write blocks (on its caller's thread) before touching
    /// anything: a write "in flight". Releasing lets the waiting ones go on.
    pub fn hold_writes(&self, held: bool) {
        let (lock, cv) = &self.write_hold;
        let mut hold = lock.lock().unwrap();
        hold.held = held;
        if !held {
            // The writes that timed out are performed now, in order, before any
            // write that was waiting (as the Windows thread runs its requests).
            for (offer, content, on_demand) in std::mem::take(&mut hold.late) {
                let _ = self.apply(offer, &content, on_demand);
            }
        }
        drop(hold);
        cv.notify_all();
    }

    /// While on, a remote write made while writes are held returns `TimedOut` at
    /// once (outcome unknown) and is still performed, in order, when the hold is
    /// released: the Windows adapter's request that outlives its timeout.
    pub fn time_out_held_writes(&self, on: bool) {
        self.write_hold.0.lock().unwrap().time_out = on;
    }

    /// Remote writes currently blocked by `hold_writes`.
    pub fn writes_waiting(&self) -> usize {
        self.write_hold.0.lock().unwrap().waiting
    }

    fn wait_while_held(&self) {
        let (lock, cv) = &self.write_hold;
        let mut hold = lock.lock().unwrap();
        hold.waiting += 1;
        while hold.held {
            hold = cv.wait(hold).unwrap();
        }
        hold.waiting -= 1;
    }
}

/// Virtual files held by a pasting application (see [`FakeClipboard::hold_virtual`]).
pub struct FakeVirtual {
    pub offer: OfferId,
    pub manifest: FileManifest,
    pub open: Arc<dyn OpenFile>,
}

impl FakeVirtual {
    /// Opens file `index` (files only, manifest order) and reads it to its end.
    ///
    /// Blocking, as [`OpenFile`] and [`FileStream`] are: an async test calls it
    /// through `spawn_blocking`.
    pub fn read(&self, index: usize) -> Result<Vec<u8>, FetchFailure> {
        let mut file: Box<dyn FileStream> = self.open.open(self.offer, index)?;
        let mut bytes = Vec::new();
        let mut block = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut block)? {
                0 => return Ok(bytes),
                n => bytes.extend_from_slice(&block[..n]),
            }
        }
    }
}

#[derive(Default)]
struct WriteHold {
    held: bool,
    waiting: usize,
    /// See `time_out_held_writes`.
    time_out: bool,
    /// Writes that timed out while held, performed in order on release.
    late: Vec<(OfferId, ClipboardContent, Option<Stored>)>,
}

impl Clipboard for FakeClipboard {
    fn watch(&self) -> UnboundedReceiver<ClipboardSnapshot> {
        self.state
            .lock()
            .unwrap()
            .rx
            .take()
            .expect("FakeClipboard::watch called more than once")
    }

    fn write_remote(&self, offer: OfferId, content: &ClipboardContent) -> io::Result<u32> {
        self.write(offer, content, None)
    }

    fn write_remote_on_demand(
        &self,
        offer: OfferId,
        content: &ClipboardContent,
        on_demand: OnDemand,
    ) -> io::Result<u32> {
        let stored = match on_demand {
            OnDemand::Files(paths) => Stored::Files(paths),
            OnDemand::Deferred {
                files,
                image,
                render,
            } => Stored::Deferred {
                files,
                image,
                render,
                files_done: None,
                image_done: None,
            },
            OnDemand::Virtual { manifest, open } => {
                // Refused before any hold, as the Windows adapter checks its
                // parts on the calling thread.
                if !content.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "virtual files carry no other content",
                    ));
                }
                Stored::Virtual { manifest, open }
            }
        };
        self.write(offer, content, Some(stored))
    }

    /// Empties the clipboard when it holds one of our offers with a declared delayed
    /// kind not rendered yet, or virtual files (an emptying is a change: watchers get
    /// an empty snapshot).
    fn clear_unrendered(&self) -> io::Result<bool> {
        self.clear_unrendered_of(None)
    }

    fn clear_unrendered_if_origin(&self, offer: OfferId) -> io::Result<bool> {
        self.clear_unrendered_of(Some(offer))
    }

    fn expire_text_if_origin(&self, offer: OfferId) -> io::Result<bool> {
        self.expire_text(Some(offer))
    }

    fn expire_text_if_any_origin(&self) -> io::Result<bool> {
        self.expire_text(None)
    }

    fn current_origin(&self) -> io::Result<Option<OfferId>> {
        Ok(self.state.lock().unwrap().origin)
    }

    fn image_gate(&self) -> Option<Arc<ImageGate>> {
        Some(self.gate.clone())
    }
}

impl FakeClipboard {
    /// `clear_unrendered` (`offer: None`: whatever our offer is) and
    /// `clear_unrendered_if_origin`.
    fn clear_unrendered_of(&self, offer: Option<OfferId>) -> io::Result<bool> {
        let mut st = self.state.lock().unwrap();
        let ours = match offer {
            Some(offer) => st.origin == Some(offer),
            None => st.origin.is_some(),
        };
        if !ours || !st.on_demand.as_ref().is_some_and(Stored::unrendered) {
            return Ok(false);
        }
        st.seq += 1;
        st.content = ClipboardContent::default();
        st.origin = None;
        set_on_demand(&mut st, None);
        let snapshot = ClipboardSnapshot {
            seq: st.seq,
            ..Default::default()
        };
        let _ = st.tx.send(snapshot);
        Ok(true)
    }
}

/// Replaces the stored on-demand parts (a render running for the old ones no longer
/// marks anything).
fn set_on_demand(st: &mut State, on_demand: Option<Stored>) {
    st.on_demand = on_demand;
    st.on_demand_gen += 1;
}

impl FakeClipboard {
    /// `write_remote` and `write_remote_on_demand`: one remote write, origin-tagged.
    fn write(
        &self,
        offer: OfferId,
        content: &ClipboardContent,
        on_demand: Option<Stored>,
    ) -> io::Result<u32> {
        {
            let mut hold = self.write_hold.0.lock().unwrap();
            if hold.held && hold.time_out {
                hold.late.push((offer, content.clone(), on_demand));
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fake write timed out (performed later)",
                ));
            }
        }
        self.wait_while_held();
        self.apply(offer, content, on_demand)
    }

    /// The write itself (after any hold).
    fn apply(
        &self,
        offer: OfferId,
        content: &ClipboardContent,
        on_demand: Option<Stored>,
    ) -> io::Result<u32> {
        let mut st = self.state.lock().unwrap();
        if let Some(kind) = st.write_error {
            return Err(io::Error::new(kind, "fake write failure"));
        }
        st.seq += 1;
        st.content = content.clone();
        st.origin = Some(offer);
        set_on_demand(&mut st, on_demand);
        st.last_copy = None;
        st.reread_due = false;
        st.remote_writes += 1;
        let snapshot = ClipboardSnapshot {
            seq: st.seq,
            content: content.clone(),
            origin: Some(offer),
            ..Default::default()
        };
        let seq = st.seq;
        let _ = st.tx.send(snapshot);
        Ok(seq)
    }

    /// Check and mutation under one lock. `offer`: `Some` requires that origin, `None`
    /// accepts any.
    ///
    /// On-demand parts: immediate files (`OnDemand::Files`) and virtual files, offers
    /// that carry no text, are never touched (`false`). With delayed formats, the
    /// text-like parts expire and the delayed formats stay, rendered or not, with the
    /// origin and the no-history / no-cloud markers; with no text-like part, nothing is
    /// touched. The stored on-demand parts are cleared only when the clipboard is
    /// emptied.
    fn expire_text(&self, offer: Option<OfferId>) -> io::Result<bool> {
        let mut st = self.state.lock().unwrap();
        let origin_ok = match offer {
            Some(o) => st.origin == Some(o),
            None => st.origin.is_some(),
        };
        if matches!(
            st.on_demand,
            Some(Stored::Files(_) | Stored::Virtual { .. })
        ) {
            debug_assert!(
                !st.content.has_text_like(),
                "an offer with files carries nothing else"
            );
            return Ok(false);
        }
        if !origin_ok || !st.content.has_text_like() {
            return Ok(false);
        }
        st.seq += 1;
        // Like Windows, expiring is itself a clipboard change: an image of the offer
        // (inline or delayed) stays (same origin, history and cloud sync disabled as
        // for received content), otherwise the clipboard is emptied.
        let kept = st.content.image_only();
        let mut markers = Markers::default();
        if kept.is_empty() && st.on_demand.is_none() {
            st.content = ClipboardContent::default();
            st.origin = None;
        } else {
            st.content = kept;
            markers.history_disabled = true;
            markers.cloud_disabled = true;
        }
        let snapshot = ClipboardSnapshot {
            seq: st.seq,
            content: st.content.clone(),
            origin: st.origin,
            markers,
            ..Default::default()
        };
        let _ = st.tx.send(snapshot);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::manifest::{EntryKind, FileEntry};

    fn text_and_png(text: &str, png: &[u8]) -> ClipboardContent {
        ClipboardContent {
            text: Some(text.into()),
            html: None,
            rtf: None,
            png: Some(png.to_vec()),
        }
    }

    fn png_only(png: &[u8]) -> ClipboardContent {
        ClipboardContent {
            text: None,
            html: None,
            rtf: None,
            png: Some(png.to_vec()),
        }
    }

    #[test]
    fn copy_text_emits_a_plain_snapshot() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        fake.copy_text("a");
        fake.copy_text("b");
        let s1 = rx.try_recv().unwrap();
        let s2 = rx.try_recv().unwrap();
        assert!(s2.seq > s1.seq);
        assert_eq!(s2.content.text.as_deref(), Some("b"));
        assert!(s2.origin.is_none() && !s2.markers.any());
        assert_eq!(fake.current_text().as_deref(), Some("b"));
        assert_eq!(fake.remote_writes(), 0);
    }

    #[test]
    fn copy_stores_the_content_but_not_the_raw_image() {
        use crate::clipboard::RawImage;
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        fake.copy(ClipboardSnapshot {
            seq: 5,
            content: ClipboardContent::from_text("t"),
            image: Some(RawImage::Dib(vec![1, 2, 3])),
            ..Default::default()
        });
        assert!(rx.try_recv().unwrap().image.is_some());
        assert_eq!(fake.current(), ClipboardContent::from_text("t"));
    }

    #[test]
    fn a_second_image_waits_for_the_gate_then_is_read_again() {
        use crate::clipboard::RawImage;
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let img = |seq, b| ClipboardSnapshot {
            seq,
            content: ClipboardContent::from_text("t"),
            image: Some(RawImage::Dib(vec![b; 4])),
            ..Default::default()
        };
        fake.copy(img(1, 1));
        fake.copy(img(2, 2));
        fake.copy(img(3, 3));
        let first = rx.try_recv().unwrap();
        assert!(first.image.is_some() && !first.image_deferred);
        for seq in [2, 3] {
            let s = rx.try_recv().unwrap();
            assert_eq!(s.seq, seq);
            assert!(s.image.is_none() && s.image_deferred);
        }
        assert_eq!(fake.images_delivered(), 1);
        // The node is done with the first image: the newest copy comes again, with
        // its image, once.
        drop(first);
        fake.image_gate().unwrap().release();
        let again = rx.try_recv().unwrap();
        assert_eq!(again.seq, 3);
        assert_eq!(again.image, Some(RawImage::Dib(vec![3; 4])));
        assert!(rx.try_recv().is_err());
        assert_eq!(fake.images_delivered(), 2);
        // A text copy supersedes a deferred image: no re-read after it.
        fake.copy(img(4, 4));
        fake.copy_text("later");
        fake.image_gate().unwrap().release();
        let rest: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(rest.iter().map(|s| s.seq).collect::<Vec<_>>(), vec![4, 5]);
        assert!(
            rest.iter().all(|s| s.image.is_none()),
            "superseded image re-read"
        );
    }

    #[test]
    fn expire_text_if_any_origin_only_expires_received_content() {
        let fake = FakeClipboard::new();
        fake.copy_text("local");
        assert!(!fake.expire_text_if_any_origin().unwrap());
        assert_eq!(fake.current_text().as_deref(), Some("local"));
        let content = ClipboardContent::from_text("yo");
        fake.write_remote(OfferId([9; 16]), &content).unwrap();
        assert!(fake.expire_text_if_any_origin().unwrap());
        assert_eq!(fake.current_text(), None);
    }

    #[test]
    fn write_remote_tags_origin_and_expiry_respects_it() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let offer = OfferId([3; 16]);
        let content = ClipboardContent::from_text("yo");
        let seq = fake.write_remote(offer, &content).unwrap();
        let snap = rx.try_recv().unwrap();
        assert_eq!((snap.seq, snap.origin), (seq, Some(offer)));
        assert_eq!(fake.remote_writes(), 1);

        assert!(!fake.expire_text_if_origin(OfferId([4; 16])).unwrap());
        assert_eq!(fake.current_text().as_deref(), Some("yo"));
        fake.copy_text("local");
        assert!(!fake.expire_text_if_origin(offer).unwrap());
        assert_eq!(fake.current_text().as_deref(), Some("local"));

        fake.write_remote(offer, &content).unwrap();
        while rx.try_recv().is_ok() {}
        assert!(fake.expire_text_if_origin(offer).unwrap());
        assert_eq!(fake.current_text(), None);
        let cleared = rx.try_recv().unwrap();
        assert!(cleared.content.text.is_none() && cleared.origin.is_none());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn expire_keeps_the_image_of_the_same_offer() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let o = OfferId([5; 16]);
        let wrote = fake
            .write_remote(o, &text_and_png("secret", b"png"))
            .unwrap();
        while rx.try_recv().is_ok() {}
        assert!(fake.expire_text_if_origin(o).unwrap());
        assert_eq!(fake.current(), png_only(b"png"));
        let snap = rx.try_recv().unwrap();
        assert!(snap.seq > wrote);
        assert_eq!(snap.origin, Some(o));
        assert!(snap.markers.history_disabled && snap.markers.cloud_disabled);
        assert!(!snap.markers.exclude_monitor && !snap.markers.viewer_ignore);
        assert_eq!(snap.content, png_only(b"png"));
        assert!(rx.try_recv().is_err());

        // Nothing text-like left: a second expiry touches nothing.
        assert!(!fake.expire_text_if_origin(o).unwrap());
        assert!(!fake.expire_text_if_any_origin().unwrap());
        assert_eq!(fake.current(), png_only(b"png"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn expire_of_text_only_content_empties_and_image_only_is_untouched() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let o = OfferId([6; 16]);
        let wrote = fake
            .write_remote(o, &ClipboardContent::from_text("t"))
            .unwrap();
        while rx.try_recv().is_ok() {}
        assert!(fake.expire_text_if_origin(o).unwrap());
        assert_eq!(fake.current(), ClipboardContent::default());
        let snap = rx.try_recv().unwrap();
        assert!(snap.seq > wrote);
        assert!(snap.origin.is_none() && snap.content.is_empty() && !snap.markers.any());
        assert!(!fake.expire_text_if_any_origin().unwrap());

        let p = OfferId([7; 16]);
        fake.write_remote(p, &png_only(b"img")).unwrap();
        while rx.try_recv().is_ok() {}
        assert!(!fake.expire_text_if_origin(p).unwrap());
        assert!(!fake.expire_text_if_any_origin().unwrap());
        assert_eq!(fake.current().png.as_deref(), Some(&b"img"[..]));
        assert!(rx.try_recv().is_err());
    }

    /// Counts its calls; returns `Files([path])` or a PNG.
    struct Counting {
        calls: std::sync::atomic::AtomicUsize,
        path: PathBuf,
    }

    impl Render for Counting {
        fn render(&self, _offer: OfferId, kind: RenderKind) -> Result<Rendered, FetchFailure> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(match kind {
                RenderKind::Files => Rendered::Files(vec![self.path.clone()]),
                RenderKind::Image => Rendered::Png(bytes::Bytes::from_static(b"png")),
            })
        }
    }

    fn counting(path: &str) -> Arc<Counting> {
        Arc::new(Counting {
            calls: Default::default(),
            path: PathBuf::from(path),
        })
    }

    fn calls(r: &Counting) -> usize {
        r.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[test]
    fn deferred_paste_calls_render_once_per_success_and_clear_unrendered() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let p = PathBuf::from(r"C:\recus\a.txt");
        let render = counting(r"C:\recus\a.txt");
        let o = OfferId([8; 16]);
        let seq = fake
            .write_remote_on_demand(
                o,
                &ClipboardContent::default(),
                OnDemand::Deferred {
                    files: true,
                    image: false,
                    render: render.clone(),
                },
            )
            .unwrap();
        let snap = rx.try_recv().unwrap();
        assert_eq!((snap.seq, snap.origin), (seq, Some(o)));
        assert_eq!(
            (fake.remote_writes(), fake.on_demand_kind()),
            (1, Some("deferred"))
        );
        assert_eq!(
            fake.paste(RenderKind::Files),
            Ok(Rendered::Files(vec![p.clone()]))
        );
        assert_eq!(
            fake.paste(RenderKind::Files),
            Ok(Rendered::Files(vec![p.clone()]))
        );
        assert_eq!(calls(&render), 1);
        // Not declared, no inline PNG.
        assert_eq!(fake.paste(RenderKind::Image), Err(FetchFailure::SourceGone));
        // Every declared kind rendered: nothing to clear.
        assert!(!fake.clear_unrendered().unwrap());
        assert_eq!(fake.origin(), Some(o));

        let o2 = OfferId([9; 16]);
        let render2 = counting(r"C:\recus\b");
        fake.write_remote_on_demand(
            o2,
            &ClipboardContent::default(),
            OnDemand::Deferred {
                files: true,
                image: true,
                render: render2.clone(),
            },
        )
        .unwrap();
        assert!(fake.paste(RenderKind::Files).is_ok());
        while rx.try_recv().is_ok() {}
        assert!(fake.clear_unrendered().unwrap());
        assert!(fake.current().is_empty());
        assert_eq!((fake.origin(), fake.on_demand_kind()), (None, None));
        let cleared = rx.try_recv().unwrap();
        assert!(cleared.content.is_empty() && cleared.origin.is_none());
        assert!(!fake.clear_unrendered().unwrap());
        assert_eq!(fake.paste(RenderKind::Files), Err(FetchFailure::SourceGone));
        assert_eq!(calls(&render2), 1);
    }

    #[test]
    fn clear_unrendered_if_origin_touches_only_that_offer() {
        let fake = FakeClipboard::new();
        let (o, other) = (OfferId([4; 16]), OfferId([5; 16]));
        fake.write_remote_on_demand(
            o,
            &ClipboardContent::default(),
            OnDemand::Deferred {
                files: true,
                image: false,
                render: counting("x"),
            },
        )
        .unwrap();
        assert!(!fake.clear_unrendered_if_origin(other).unwrap());
        assert_eq!(fake.origin(), Some(o));
        assert!(fake.clear_unrendered_if_origin(o).unwrap());
        assert_eq!((fake.origin(), fake.on_demand_kind()), (None, None));
    }

    #[test]
    fn held_writes_wait_until_released() {
        let fake = FakeClipboard::new();
        fake.hold_writes(true);
        let writer = {
            let fake = fake.clone();
            std::thread::spawn(move || {
                fake.write_remote(OfferId([6; 16]), &ClipboardContent::from_text("t"))
            })
        };
        while fake.writes_waiting() == 0 {
            std::thread::yield_now();
        }
        assert_eq!(fake.remote_writes(), 0);
        fake.hold_writes(false);
        writer.join().unwrap().unwrap();
        assert_eq!(fake.current_text().as_deref(), Some("t"));
    }

    #[test]
    fn a_failed_render_is_retried_and_a_stale_render_marks_nothing() {
        struct Failing;
        impl Render for Failing {
            fn render(&self, _: OfferId, _: RenderKind) -> Result<Rendered, FetchFailure> {
                Err(FetchFailure::Timeout)
            }
        }
        let fake = FakeClipboard::new();
        let o = OfferId([1; 16]);
        let deferred = |render: Arc<dyn Render>| OnDemand::Deferred {
            files: false,
            image: true,
            render,
        };
        fake.write_remote_on_demand(o, &ClipboardContent::default(), deferred(Arc::new(Failing)))
            .unwrap();
        assert_eq!(fake.paste(RenderKind::Image), Err(FetchFailure::Timeout));
        assert!(
            fake.clear_unrendered().unwrap(),
            "a failure renders nothing"
        );

        let render = counting("x");
        fake.write_remote_on_demand(o, &ClipboardContent::default(), deferred(render.clone()))
            .unwrap();
        assert_eq!(
            fake.paste(RenderKind::Image),
            Ok(Rendered::Png(bytes::Bytes::from_static(b"png")))
        );
        assert!(!fake.clear_unrendered().unwrap());
        // A plain write replaces the on-demand parts.
        fake.write_remote(o, &ClipboardContent::from_text("t"))
            .unwrap();
        assert_eq!(fake.on_demand_kind(), None);
        assert!(!fake.clear_unrendered().unwrap());
        // A local copy too.
        fake.write_remote_on_demand(o, &ClipboardContent::default(), deferred(render.clone()))
            .unwrap();
        fake.copy_text("local");
        assert_eq!(fake.on_demand_kind(), None);
        assert_eq!(fake.paste(RenderKind::Image), Err(FetchFailure::SourceGone));

        // A newer write lands while a render runs (the lock is not held): that render
        // does not mark the newer write rendered.
        struct Rewrites(Arc<FakeClipboard>, Arc<Counting>);
        impl Render for Rewrites {
            fn render(&self, offer: OfferId, kind: RenderKind) -> Result<Rendered, FetchFailure> {
                let newer = OnDemand::Deferred {
                    files: false,
                    image: true,
                    render: self.1.clone(),
                };
                self.0
                    .write_remote_on_demand(offer, &ClipboardContent::default(), newer)
                    .unwrap();
                Ok(match kind {
                    RenderKind::Files => Rendered::Files(vec![]),
                    RenderKind::Image => Rendered::Png(bytes::Bytes::from_static(b"old")),
                })
            }
        }
        let fake = FakeClipboard::new();
        let rewrites = Arc::new(Rewrites(fake.clone(), counting("x")));
        fake.write_remote_on_demand(o, &ClipboardContent::default(), deferred(rewrites))
            .unwrap();
        assert!(fake.paste(RenderKind::Image).is_ok());
        assert!(
            fake.clear_unrendered().unwrap(),
            "the newer write is unrendered"
        );
    }

    #[test]
    fn immediate_files_are_returned_without_render() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let p = PathBuf::from(r"C:\recus\x\a.txt");
        let o = OfferId([2; 16]);
        let seq = fake
            .write_remote_on_demand(
                o,
                &ClipboardContent::default(),
                OnDemand::Files(vec![p.clone()]),
            )
            .unwrap();
        assert_eq!(rx.try_recv().unwrap().origin, Some(o));
        assert_eq!(fake.on_demand_kind(), Some("files"));
        assert_eq!(fake.paste(RenderKind::Files), Ok(Rendered::Files(vec![p])));
        assert_eq!(fake.paste(RenderKind::Image), Err(FetchFailure::SourceGone));
        assert!(!fake.clear_unrendered().unwrap());
        // F7: a files-only offer is never expired.
        assert!(!fake.expire_text_if_origin(o).unwrap());
        assert!(!fake.expire_text_if_any_origin().unwrap());
        assert_eq!((fake.seq(), fake.origin()), (seq, Some(o)));
        assert_eq!(fake.on_demand_kind(), Some("files"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn expiry_keeps_delayed_image_formats_with_origin_and_markers() {
        // F4 (controller override): the text of an offer with an on-demand image
        // expires; the delayed image stays, still pasteable.
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let o = OfferId([3; 16]);
        let render = counting("x");
        fake.write_remote_on_demand(
            o,
            &ClipboardContent::from_text("caption"),
            OnDemand::Deferred {
                files: false,
                image: true,
                render: render.clone(),
            },
        )
        .unwrap();
        while rx.try_recv().is_ok() {}
        assert!(fake.expire_text_if_origin(o).unwrap());
        assert!(fake.current().is_empty());
        assert_eq!(
            (fake.origin(), fake.on_demand_kind()),
            (Some(o), Some("deferred"))
        );
        let snap = rx.try_recv().unwrap();
        assert_eq!(snap.origin, Some(o));
        assert!(snap.markers.history_disabled && snap.markers.cloud_disabled);
        assert!(snap.content.is_empty());
        // Nothing text-like left: untouched.
        assert!(!fake.expire_text_if_any_origin().unwrap());
        assert!(rx.try_recv().is_err());
        // The delayed image still renders, then nothing is unrendered.
        assert!(matches!(
            fake.paste(RenderKind::Image),
            Ok(Rendered::Png(_))
        ));
        assert_eq!(calls(&render), 1);
        assert!(!fake.clear_unrendered().unwrap());

        // Expired while still unrendered: clear_unrendered empties it.
        fake.write_remote_on_demand(
            o,
            &ClipboardContent::from_text("caption"),
            OnDemand::Deferred {
                files: false,
                image: true,
                render,
            },
        )
        .unwrap();
        assert!(fake.expire_text_if_any_origin().unwrap());
        assert!(fake.clear_unrendered().unwrap());
        assert_eq!((fake.origin(), fake.on_demand_kind()), (None, None));
    }

    /// The files of `virtual_manifest`, in manifest order (files only).
    const VIRTUAL_FILES: [&[u8]; 2] = [b"first file", b"and the second one"];

    /// A folder, a file inside it and a file next to it, without hashes.
    fn virtual_manifest() -> FileManifest {
        let entry = |path: &[&str], kind| FileEntry {
            path: path.iter().map(|c| c.to_string()).collect(),
            kind,
        };
        let file = |bytes: &[u8]| EntryKind::File {
            size: bytes.len() as u64,
            hash: None,
        };
        FileManifest::new(vec![
            entry(&["d"], EntryKind::Dir),
            entry(&["d", "a.bin"], file(VIRTUAL_FILES[0])),
            entry(&["b.bin"], file(VIRTUAL_FILES[1])),
        ])
        .unwrap()
    }

    /// Serves `VIRTUAL_FILES` a few bytes at a time and records what was opened.
    /// An index with no file is `SourceGone`.
    #[derive(Default)]
    struct Source {
        opened: Mutex<Vec<(OfferId, usize)>>,
        /// Every stream fails with this once its bytes are out, instead of ending.
        cut: Option<FetchFailure>,
    }

    impl OpenFile for Source {
        fn open(&self, offer: OfferId, index: usize) -> Result<Box<dyn FileStream>, FetchFailure> {
            self.opened.lock().unwrap().push((offer, index));
            let left = VIRTUAL_FILES.get(index).ok_or(FetchFailure::SourceGone)?;
            Ok(Box::new(Pieces {
                left,
                cut: self.cut,
            }))
        }
    }

    struct Pieces {
        left: &'static [u8],
        cut: Option<FetchFailure>,
    }

    impl FileStream for Pieces {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, FetchFailure> {
            assert!(!buf.is_empty(), "an empty read of a file stream");
            let n = buf.len().min(self.left.len()).min(3);
            if n == 0 {
                return self.cut.map_or(Ok(0), Err);
            }
            buf[..n].copy_from_slice(&self.left[..n]);
            self.left = &self.left[n..];
            Ok(n)
        }
    }

    fn virtual_files(source: &Arc<Source>) -> OnDemand {
        OnDemand::Virtual {
            manifest: virtual_manifest(),
            open: source.clone(),
        }
    }

    #[test]
    fn virtual_offer_is_read_through_open_file() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        assert!(fake.hold_virtual().is_none());
        assert_eq!(fake.paste_virtual(0), Err(FetchFailure::SourceGone));

        let source = Arc::new(Source::default());
        let o = OfferId([10; 16]);
        let seq = fake
            .write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
            .unwrap();
        let snap = rx.try_recv().unwrap();
        assert_eq!((snap.seq, snap.origin), (seq, Some(o)));
        assert!(snap.content.is_empty() && snap.file_drop.is_none());
        assert_eq!(
            (fake.remote_writes(), fake.on_demand_kind()),
            (1, Some("virtual"))
        );
        assert_eq!(fake.current_origin().unwrap(), Some(o));
        // Declaring the files opens none of them.
        assert!(source.opened.lock().unwrap().is_empty());

        let held = fake.hold_virtual().unwrap();
        assert_eq!((held.offer, held.manifest), (o, virtual_manifest()));
        // The index counts files only: the folder has none.
        assert_eq!(fake.paste_virtual(1), Ok(VIRTUAL_FILES[1].to_vec()));
        assert_eq!(fake.paste_virtual(0), Ok(VIRTUAL_FILES[0].to_vec()));
        // Every paste opens the file again.
        assert_eq!(fake.paste_virtual(0), Ok(VIRTUAL_FILES[0].to_vec()));
        assert_eq!(*source.opened.lock().unwrap(), [(o, 1), (o, 0), (o, 0)]);
        assert_eq!(fake.paste_virtual(2), Err(FetchFailure::SourceGone));
        // Virtual files are not a file list, nor an image.
        assert_eq!(fake.paste(RenderKind::Files), Err(FetchFailure::SourceGone));
        assert_eq!(fake.paste(RenderKind::Image), Err(FetchFailure::SourceGone));
        // A files-only offer is never expired.
        assert!(!fake.expire_text_if_origin(o).unwrap());
        assert!(!fake.expire_text_if_any_origin().unwrap());
        assert_eq!((fake.seq(), fake.origin()), (seq, Some(o)));
        assert_eq!(fake.on_demand_kind(), Some("virtual"));
        assert!(rx.try_recv().is_err());

        // A stream that fails never reads as a shorter file.
        let cut = Arc::new(Source {
            cut: Some(FetchFailure::Corrupt),
            ..Default::default()
        });
        fake.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&cut))
            .unwrap();
        assert_eq!(fake.paste_virtual(0), Err(FetchFailure::Corrupt));
    }

    #[test]
    fn held_virtual_offer_survives_a_new_copy() {
        let fake = FakeClipboard::new();
        let source = Arc::new(Source::default());
        let o = OfferId([11; 16]);
        fake.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
            .unwrap();
        let held = fake.hold_virtual().unwrap();

        fake.copy_text("local");
        assert_eq!(fake.on_demand_kind(), None);
        assert!(fake.hold_virtual().is_none());
        assert_eq!(fake.paste_virtual(0), Err(FetchFailure::SourceGone));
        // Whether the offer may still be read is for `OpenFile` to say.
        assert_eq!(held.read(0), Ok(VIRTUAL_FILES[0].to_vec()));

        // Another received offer, and an emptied clipboard, change nothing either.
        fake.write_remote(OfferId([12; 16]), &ClipboardContent::from_text("t"))
            .unwrap();
        assert_eq!(held.read(1), Ok(VIRTUAL_FILES[1].to_vec()));
        fake.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
            .unwrap();
        assert!(fake.clear_unrendered().unwrap());
        assert_eq!(held.read(0), Ok(VIRTUAL_FILES[0].to_vec()));
        assert_eq!(*source.opened.lock().unwrap(), [(o, 0), (o, 1), (o, 0)]);
    }

    #[test]
    fn virtual_offer_is_cleared_as_unrendered() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let source = Arc::new(Source::default());
        let (o, other) = (OfferId([13; 16]), OfferId([14; 16]));
        for if_origin in [false, true] {
            fake.write_remote_on_demand(o, &ClipboardContent::default(), virtual_files(&source))
                .unwrap();
            // Read to the end or not, the files only ever come through us.
            for index in 0..VIRTUAL_FILES.len() {
                assert!(fake.paste_virtual(index).is_ok());
            }
            while rx.try_recv().is_ok() {}
            assert!(!fake.clear_unrendered_if_origin(other).unwrap());
            assert_eq!(fake.current_origin().unwrap(), Some(o));
            let cleared = if if_origin {
                fake.clear_unrendered_if_origin(o)
            } else {
                fake.clear_unrendered()
            };
            assert!(cleared.unwrap());
            assert_eq!((fake.origin(), fake.on_demand_kind()), (None, None));
            assert_eq!(fake.current_origin().unwrap(), None);
            let emptied = rx.try_recv().unwrap();
            assert!(emptied.content.is_empty() && emptied.origin.is_none());
            assert!(!fake.clear_unrendered().unwrap());
        }
    }

    #[test]
    fn virtual_offer_with_content_is_refused() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        fake.copy_text("local");
        let _ = rx.try_recv().unwrap();
        let source = Arc::new(Source::default());
        for content in [ClipboardContent::from_text("caption"), png_only(b"img")] {
            let err = fake
                .write_remote_on_demand(OfferId([15; 16]), &content, virtual_files(&source))
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        // Nothing was touched.
        assert_eq!(fake.current_text().as_deref(), Some("local"));
        assert_eq!((fake.remote_writes(), fake.seq()), (0, 1));
        assert_eq!((fake.origin(), fake.on_demand_kind()), (None, None));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn copy_files_emits_a_local_file_drop() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        fake.copy_text("before");
        let p = PathBuf::from(r"C:\docs\a.txt");
        fake.copy_files(vec![p.clone()]);
        let _ = rx.try_recv().unwrap();
        let snap = rx.try_recv().unwrap();
        assert_eq!(snap.seq, 2);
        assert_eq!(snap.file_drop.unwrap().paths, vec![p]);
        assert!(snap.origin.is_none() && snap.content.is_empty());
        assert!(fake.current().is_empty());
    }
}
