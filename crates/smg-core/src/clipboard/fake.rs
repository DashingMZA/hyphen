//! In-memory clipboard for tests (feature `test-util`).

use std::io;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use super::{Clipboard, ClipboardContent, ClipboardSnapshot, OfferId};

struct State {
    seq: u32,
    text: Option<String>,
    origin: Option<OfferId>,
    remote_writes: usize,
    tx: UnboundedSender<ClipboardSnapshot>,
    rx: Option<UnboundedReceiver<ClipboardSnapshot>>,
}

/// Fake clipboard. Only one watcher is supported: `watch()` hands out the single
/// receiver and panics if called a second time.
pub struct FakeClipboard {
    state: Mutex<State>,
}

impl FakeClipboard {
    pub fn new() -> Arc<Self> {
        let (tx, rx) = unbounded_channel();
        Arc::new(Self {
            state: Mutex::new(State {
                seq: 0,
                text: None,
                origin: None,
                remote_writes: 0,
                tx,
                rx: Some(rx),
            }),
        })
    }

    /// Simulates the user copying `text` locally: fresh sequence number, no markers, no origin.
    pub fn copy_text(&self, text: &str) {
        let mut st = self.state.lock().unwrap();
        st.seq += 1;
        st.text = Some(text.to_string());
        st.origin = None;
        let snapshot = ClipboardSnapshot {
            seq: st.seq,
            content: ClipboardContent {
                text: Some(text.to_string()),
            },
            ..Default::default()
        };
        let _ = st.tx.send(snapshot);
    }

    /// Simulates an arbitrary local copy (markers, owner, ...). The snapshot is delivered
    /// as given and becomes the current clipboard state.
    pub fn copy(&self, snapshot: ClipboardSnapshot) {
        let mut st = self.state.lock().unwrap();
        st.seq = snapshot.seq;
        st.text = snapshot.content.text.clone();
        st.origin = snapshot.origin;
        let _ = st.tx.send(snapshot);
    }

    pub fn current_text(&self) -> Option<String> {
        self.state.lock().unwrap().text.clone()
    }

    /// Number of `write_remote` calls so far.
    pub fn remote_writes(&self) -> usize {
        self.state.lock().unwrap().remote_writes
    }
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
        let mut st = self.state.lock().unwrap();
        st.seq += 1;
        st.text = content.text.clone();
        st.origin = Some(offer);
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

    fn clear_if_origin(&self, offer: OfferId) -> io::Result<bool> {
        if self.state.lock().unwrap().origin != Some(offer) {
            return Ok(false);
        }
        self.clear_if_any_origin()
    }

    fn clear_if_any_origin(&self) -> io::Result<bool> {
        let mut st = self.state.lock().unwrap();
        if st.origin.is_none() {
            return Ok(false);
        }
        st.seq += 1;
        st.text = None;
        st.origin = None;
        // Like Windows, clearing the clipboard is itself a clipboard change.
        let snapshot = ClipboardSnapshot {
            seq: st.seq,
            ..Default::default()
        };
        let _ = st.tx.send(snapshot);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn clear_if_any_origin_only_clears_received_content() {
        let fake = FakeClipboard::new();
        fake.copy_text("local");
        assert!(!fake.clear_if_any_origin().unwrap());
        assert_eq!(fake.current_text().as_deref(), Some("local"));
        let content = ClipboardContent {
            text: Some("yo".into()),
        };
        fake.write_remote(OfferId([9; 16]), &content).unwrap();
        assert!(fake.clear_if_any_origin().unwrap());
        assert_eq!(fake.current_text(), None);
    }

    #[test]
    fn write_remote_tags_origin_and_clear_respects_it() {
        let fake = FakeClipboard::new();
        let mut rx = fake.watch();
        let offer = OfferId([3; 16]);
        let content = ClipboardContent {
            text: Some("yo".into()),
        };
        let seq = fake.write_remote(offer, &content).unwrap();
        let snap = rx.try_recv().unwrap();
        assert_eq!((snap.seq, snap.origin), (seq, Some(offer)));
        assert_eq!(fake.remote_writes(), 1);

        assert!(!fake.clear_if_origin(OfferId([4; 16])).unwrap());
        assert_eq!(fake.current_text().as_deref(), Some("yo"));
        fake.copy_text("local");
        assert!(!fake.clear_if_origin(offer).unwrap());
        assert_eq!(fake.current_text().as_deref(), Some("local"));

        fake.write_remote(offer, &content).unwrap();
        while rx.try_recv().is_ok() {}
        assert!(fake.clear_if_origin(offer).unwrap());
        assert_eq!(fake.current_text(), None);
        let cleared = rx.try_recv().unwrap();
        assert!(cleared.content.text.is_none() && cleared.origin.is_none());
        assert!(rx.try_recv().is_err());
    }
}
