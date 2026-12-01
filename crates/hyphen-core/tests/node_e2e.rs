//! End-to-end tests of the node runtime: real QUIC on localhost, fake clipboards.
//! Run with `cargo test -p hyphen-core --features test-util --test node_e2e`.
#![cfg(feature = "test-util")]

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyphen_core::clipboard::fake::{FakeClipboard, FakeVirtual};
use hyphen_core::clipboard::image::{decode_png, encode_png, rgba_to_dibv5, Rgba};
use hyphen_core::clipboard::{
    Clipboard, ClipboardContent, ClipboardSnapshot, FileStream, Html, Markers, OfferId, RawImage,
    RenderKind, Rendered,
};
use hyphen_core::config::{Config, FileTransfer};
use hyphen_core::identity::{DeviceId, Identity};
use hyphen_core::membership::{entry_id, EntryId, LoadOutcome, Membership, MembershipError};
use hyphen_core::node::{Applied, Node, NodeError, NodeEvent, NodeHandle, NodeOptions};
use hyphen_core::pairing::PairError;
use hyphen_core::store::PlainProtector;
use hyphen_core::sync::SkipReason;
use hyphen_core::transfer::fetch::MAX_REQUEST_FRAME;
use hyphen_core::transfer::receive::{offer_dir, offer_dirs, offer_of_dir_name};
use hyphen_core::transfer::{FetchFailure, MAX_TRANSFER_BYTES};
use hyphen_core::transport::{
    raw, Alpn, Transport, ALPN_PAIR, ALPN_PAIR_V1, ALPN_SYNC, CLOSE_INCOMPATIBLE, CLOSE_NOT_MEMBER,
    CLOSE_PAIRING_CLOSED, CLOSE_REVOKED,
};
use hyphen_proto::v1::{
    envelope::Body, fetch_request::Item, Envelope, FetchRequest, Hello, MembershipSync, Offer,
    SignedEntry,
};
use quinn::ConnectionError;
use tempfile::TempDir;
use tokio::sync::broadcast;

/// The log stored in `dir` (`group.pb`), evaluated for `me`.
fn load_log(dir: &Path, me: DeviceId) -> Membership {
    match Membership::load(dir, me).unwrap() {
        LoadOutcome::Loaded(m) => m,
        other => panic!("group.pb not loaded: {other:?}"),
    }
}

fn localhost() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn config(name: &str) -> Config {
    Config {
        device_name: name.to_string(),
        ..Config::default()
    }
}

async fn start_at(
    name: &str,
    dir: &Path,
    bind: SocketAddr,
    config: Config,
) -> (NodeHandle, Arc<FakeClipboard>) {
    start_with_clipboard(name, dir, bind, config, FakeClipboard::new()).await
}

async fn start_with_clipboard(
    name: &str,
    dir: &Path,
    bind: SocketAddr,
    config: Config,
    clipboard: Arc<FakeClipboard>,
) -> (NodeHandle, Arc<FakeClipboard>) {
    // A just-released port can take a moment to become bindable again.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let opts = NodeOptions {
            data_dir: dir.to_path_buf(),
            config: config.clone(),
            bind,
            port_overridden: false,
            large_files_blocked: false,
            mdns: false,
            protector: Arc::new(PlainProtector),
            clipboard: clipboard.clone(),
        };
        match Node::start(opts).await {
            Ok(node) => return (node, clipboard),
            Err(NodeError::Transport(_)) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("node {name} failed to start: {e:?}"),
        }
    }
}

async fn spawn_with(name: &str, config: Config) -> (NodeHandle, Arc<FakeClipboard>, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let (node, clipboard) = start_at(name, dir.path(), localhost(), config).await;
    (node, clipboard, dir)
}

async fn spawn(name: &str) -> (NodeHandle, Arc<FakeClipboard>, TempDir) {
    spawn_with(name, config(name)).await
}

async fn pair(a: &NodeHandle, b: &NodeHandle) {
    let code = a.open_pairing().await.unwrap();
    b.join(a.local_addr(), code.as_str()).await.unwrap();
}

async fn eventually<F, Fut>(d: Duration, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + d;
    loop {
        if cond().await {
            return;
        }
        assert!(Instant::now() < deadline, "condition not met within {d:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Waits for an event matching `pred`, skipping others.
async fn expect_event(
    rx: &mut broadcast::Receiver<NodeEvent>,
    d: Duration,
    pred: impl Fn(&NodeEvent) -> bool,
) -> NodeEvent {
    tokio::time::timeout(d, async {
        loop {
            match rx.recv().await {
                Ok(ev) if pred(&ev) => return ev,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => panic!("event channel closed"),
            }
        }
    })
    .await
    .expect("expected event did not arrive")
}

async fn connected_to(node: &NodeHandle, peer: DeviceId) -> bool {
    node.members()
        .await
        .iter()
        .any(|m| m.info.id == peer && m.connected)
}

fn sync_env(entries: Vec<SignedEntry>) -> Envelope {
    Envelope {
        body: Some(Body::Membership(MembershipSync { entries })),
    }
}

/// Connects a raw client with `identity` to `node`, presents `entries` as its first
/// frame and returns how the node closed the connection and whether the node ever
/// opened a stream towards the client (it must send nothing before accepting).
async fn present(identity: &Identity, node: &NodeHandle, entries: Vec<SignedEntry>) -> (u32, bool) {
    let raw = Transport::bind(identity, localhost()).unwrap();
    let (conn, _) = raw
        .connect(node.local_addr(), Alpn::Sync, Some(node.device_id()))
        .await
        .unwrap();
    let watcher = conn.clone();
    let streams = tokio::spawn(async move {
        tokio::select! {
            bi = watcher.accept_bi() => bi.is_ok(),
            uni = watcher.accept_uni() => uni.is_ok(),
        }
    });
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    hyphen_proto::write_frame(&mut send, &sync_env(entries))
        .await
        .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(8), conn.closed())
        .await
        .expect("connection not closed");
    (close_code(err), streams.await.unwrap())
}

fn close_code(err: ConnectionError) -> u32 {
    match err {
        ConnectionError::ApplicationClosed(close) => close.error_code.into_inner() as u32,
        other => panic!("unexpected close: {other:?}"),
    }
}

/// Three nodes a, b, c in one group, all connected to each other.
async fn three_connected() -> [(NodeHandle, Arc<FakeClipboard>, TempDir); 3] {
    let (a, ca, da) = spawn("a").await;
    let (b, cb, db) = spawn("b").await;
    let (c, cc, dc) = spawn("c").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    pair(&a, &c).await;
    c.add_manual_peer(b.local_addr()).await;
    eventually(Duration::from_secs(5), || async {
        connected_to(&c, a.device_id()).await
            && connected_to(&c, b.device_id()).await
            && connected_to(&a, c.device_id()).await
            && connected_to(&b, c.device_id()).await
            && connected_to(&b, a.device_id()).await
    })
    .await;
    [(a, ca, da), (b, cb, db), (c, cc, dc)]
}

#[tokio::test]
async fn pair_then_text_flows_under_300ms() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || async {
        b.members().await.iter().any(|m| m.connected)
    })
    .await;
    let t = Instant::now();
    ca.copy_text("hello");
    eventually(Duration::from_millis(300), || async {
        cb.current_text().as_deref() == Some("hello")
    })
    .await;
    assert!(t.elapsed() < Duration::from_millis(300));
    assert_eq!(cb.remote_writes(), 1);
    assert_eq!(ca.remote_writes(), 0); // no echo
}

#[tokio::test]
async fn wrong_code_does_not_join() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    let code = a.open_pairing().await.unwrap();
    let wrong = if code.as_str() == "000000" {
        "000001"
    } else {
        "000000"
    };
    let r = b.join(a.local_addr(), wrong).await;
    assert!(
        matches!(r, Err(NodeError::Pair(PairError::WrongCode))),
        "{r:?}"
    );
    assert!(b.members().await.is_empty());
}

#[tokio::test]
async fn third_machine_joins_by_introduction() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    let (c, cc, _dc) = spawn("c").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&b, a.device_id())).await;
    let mut b_events = b.events();
    pair(&a, &c).await;
    c.add_manual_peer(b.local_addr()).await;
    let (c_id, a_id) = (c.device_id(), a.device_id());
    expect_event(&mut b_events, Duration::from_secs(5), |e| {
        matches!(e, NodeEvent::MemberJoined { member, via, .. } if *member == c_id && *via == a_id)
    })
    .await;
    let t = Instant::now();
    // c may have to retry b once (b may not have known c at c's first attempt).
    eventually(Duration::from_secs(5), || async {
        connected_to(&c, a.device_id()).await && connected_to(&c, b.device_id()).await
    })
    .await;
    cc.copy_text("from c");
    let left = Duration::from_secs(5).saturating_sub(t.elapsed()) + Duration::from_millis(500);
    eventually(left, || async {
        ca.current_text().as_deref() == Some("from c")
            && cb.current_text().as_deref() == Some("from c")
    })
    .await;
}

#[tokio::test]
async fn stranger_is_rejected_before_any_data() {
    let (a, ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    let stranger = Transport::bind(&Identity::generate("x"), localhost()).unwrap();
    let (conn, _) = stranger
        .connect(a.local_addr(), Alpn::Sync, Some(a.device_id()))
        .await
        .unwrap();
    // A stranger that presents nothing is closed once the presentation delay (5 s) ends.
    let err = tokio::time::timeout(Duration::from_secs(8), conn.closed())
        .await
        .expect("connection not closed");
    assert_eq!(close_code(err), CLOSE_NOT_MEMBER);
    assert_eq!(ca.remote_writes(), 0);
}

/// Opens an incoming connection to `node` as `identity`, presenting nothing.
async fn silent_conn(raw: &Transport, node: &NodeHandle) -> quinn::Connection {
    raw.connect(node.local_addr(), Alpn::Sync, Some(node.device_id()))
        .await
        .unwrap()
        .0
}

/// Waits (bounded) for `conn` to be closed and returns the close code.
async fn closed_quickly(conn: &quinn::Connection) -> u32 {
    let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("connection kept open");
    close_code(err)
}

#[tokio::test]
async fn excess_unauthorized_connections_are_closed_at_once() {
    let (a, _ca, _da) = spawn("a").await;
    a.open_pairing().await.unwrap(); // a group: unknown peers may present
                                     // Strangers that never present hold every presentation slot of their address
                                     // (all test peers share 127.0.0.1: MAX_PRESENTING_PER_ADDR = 2)...
    let mut silent = Vec::new();
    let mut raws = Vec::new();
    for _ in 0..2 {
        let raw = Transport::bind(&Identity::generate("x"), localhost()).unwrap();
        silent.push(silent_conn(&raw, &a).await);
        raws.push(raw);
    }
    // ...so a third is closed right away, not after the 5 s presentation delay.
    let third = Transport::bind(&Identity::generate("y"), localhost()).unwrap();
    let started = Instant::now();
    let conn = silent_conn(&third, &a).await;
    assert_eq!(closed_quickly(&conn).await, CLOSE_NOT_MEMBER);
    assert!(started.elapsed() < Duration::from_secs(3));
    // The silent ones are still open (until their own delay ends).
    assert!(silent.iter().all(|c| c.close_reason().is_none()));
}

#[tokio::test]
async fn one_unknown_identity_holds_one_presentation_slot() {
    let (a, _ca, _da) = spawn("a").await;
    a.open_pairing().await.unwrap();
    let stranger = Transport::bind(&Identity::generate("x"), localhost()).unwrap();
    let first = silent_conn(&stranger, &a).await;
    // Every further connection of the same identity is refused at once...
    for _ in 0..3 {
        let again = silent_conn(&stranger, &a).await;
        assert_eq!(closed_quickly(&again).await, CLOSE_NOT_MEMBER);
    }
    assert!(first.close_reason().is_none());
    // ...so another identity still gets a slot.
    let other = Transport::bind(&Identity::generate("y"), localhost()).unwrap();
    let conn = silent_conn(&other, &a).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(conn.close_reason().is_none(), "second identity refused");
}

/// `entry` signed as Hyphen 0.2.0 signs membership entries (`hyphen-entry/2`).
fn v2_signed(identity: &Identity, entry: &hyphen_proto::v1::Entry) -> SignedEntry {
    signed_with(b"hyphen-entry/2", identity, entry)
}

/// `entry` signed as Hyphen 0.1.x signed membership entries (`hyphen-entry/1`).
fn old_signed(identity: &Identity, entry: &hyphen_proto::v1::Entry) -> SignedEntry {
    signed_with(b"hyphen-entry/1", identity, entry)
}

fn signed_with(
    context: &[u8],
    identity: &Identity,
    entry: &hyphen_proto::v1::Entry,
) -> SignedEntry {
    use prost::Message;
    let payload = entry.encode_to_vec();
    let mut msg = context.to_vec();
    msg.extend_from_slice(&payload);
    SignedEntry {
        signature: identity.sign(&msg).to_vec(),
        signer: identity.device_id().0.to_vec(),
        payload,
    }
}

/// `n` well-signed Adds of the group `gid` by an outsider (no Add makes it a
/// member): they change nothing but each costs a signature check. They form one
/// chain after `after` (each names the previous one), so they add one head only.
fn outsider_padding(gid: &[u8], after: EntryId, n: usize) -> Vec<SignedEntry> {
    let x = Identity::generate("outsider");
    let mut parent = after;
    (0..n)
        .map(|i| {
            let mut subject = [0x5Au8; 32];
            subject[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let signed = v2_signed(
                &x,
                &hyphen_proto::v1::Entry {
                    group_id: gid.to_vec(),
                    created_ms: 100 + i as u64,
                    kind: Some(hyphen_proto::v1::entry::Kind::Add(hyphen_proto::v1::Add {
                        subject: subject.to_vec(),
                        subject_name: "p".into(),
                    })),
                    parents: vec![parent.to_vec()],
                },
            );
            parent = entry_id(&signed);
            signed
        })
        .collect()
}

/// `n` valid checkpoints of the group `gid` signed by `signer` (a member), one
/// chain after `after` (each names the previous one): one head.
fn checkpoint_padding(signer: &Identity, gid: &[u8], after: EntryId, n: usize) -> Vec<SignedEntry> {
    let mut parent = after;
    (0..n)
        .map(|i| {
            let signed = v2_signed(
                signer,
                &hyphen_proto::v1::Entry {
                    group_id: gid.to_vec(),
                    created_ms: 100 + i as u64,
                    kind: Some(hyphen_proto::v1::entry::Kind::Checkpoint(
                        hyphen_proto::v1::Checkpoint {},
                    )),
                    parents: vec![parent.to_vec()],
                },
            );
            parent = entry_id(&signed);
            signed
        })
        .collect()
}

/// A presenting raw client `d`, admitted by `a`'s log: sends its log, then
/// `frames`, the log padded with `padding` outsider entries (slower to verify).
async fn present_then(
    a: &NodeHandle,
    da: &Path,
    d: &Identity,
    frames: Vec<Envelope>,
    padding: usize,
) -> (Transport, quinn::Connection, quinn::SendStream) {
    let a_identity = Identity::load_or_create(da, &PlainProtector, "a").unwrap();
    let mut log = load_log(da, a_identity.device_id());
    log.add(&a_identity, d.device_id(), "d", 10).unwrap();
    let raw = Transport::bind(d, localhost()).unwrap();
    let conn = silent_conn(&raw, a).await;
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let mut entries = log.entries();
    entries.extend(outsider_padding(
        &log.group_id().unwrap(),
        log.heads()[0],
        padding,
    ));
    hyphen_proto::write_frame(&mut send, &sync_env(entries))
        .await
        .unwrap();
    for env in frames {
        hyphen_proto::write_frame(&mut send, &env).await.unwrap();
    }
    (raw, conn, send)
}

fn hello_named(name: String) -> Envelope {
    Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR,
            proto_minor: 1,
            device_name: name,
            clock: 0,
        })),
    }
}

#[tokio::test]
async fn presenting_peer_cannot_send_a_large_frame_before_hello() {
    let (a, _ca, da) = spawn("a").await;
    a.open_pairing().await.unwrap();
    // Control: the same flow with a small Hello connects.
    let ok = Identity::generate("ok");
    let (_raw_ok, _conn_ok, _send_ok) =
        present_then(&a, da.path(), &ok, vec![hello_named("ok".into())], 0).await;
    eventually(Duration::from_secs(5), || connected_to(&a, ok.device_id())).await;
    // A Hello padded to 100 KiB: above the pre-admission frame limit.
    let d = Identity::generate("d");
    let (_raw, conn, _send) = present_then(
        &a,
        da.path(),
        &d,
        vec![hello_named("d".repeat(100 * 1024))],
        0,
    )
    .await;
    let err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("oversized pre-admission frame accepted");
    assert_eq!(close_code(err), CLOSE_NOT_MEMBER);
    assert!(!connected_to(&a, d.device_id()).await);
}

#[tokio::test]
async fn small_hello_does_not_lift_the_limit_before_admission() {
    let (a, _ca, da) = spawn("a").await;
    a.open_pairing().await.unwrap();
    // Control: the same padded presentation with a small Hello alone connects.
    let ok = Identity::generate("ok");
    let (_raw_ok, _conn_ok, _send_ok) =
        present_then(&a, da.path(), &ok, vec![hello_named("ok".into())], 900).await;
    eventually(Duration::from_secs(10), || connected_to(&a, ok.device_id())).await;
    // A small Hello first, then a large frame, all sent before the node could
    // have admitted the log: the Hello alone must not lift the small limit.
    let d = Identity::generate("d");
    let (_raw, conn, _send) = present_then(
        &a,
        da.path(),
        &d,
        vec![hello_named("d".into()), hello_named("d".repeat(100 * 1024))],
        // About 900 signature checks: admission comes well after both frames.
        900,
    )
    .await;
    let err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("large frame after a small Hello accepted before admission");
    assert_eq!(close_code(err), CLOSE_NOT_MEMBER);
}

#[tokio::test]
async fn unadmitted_peer_announcing_more_than_max_frame_is_not_a_member() {
    let (a, _ca, da) = spawn("a").await;
    a.open_pairing().await.unwrap();
    let d = Identity::generate("d");
    // Padded log: still being verified when the oversized prefix arrives.
    let (_raw, conn, mut send) = present_then(&a, da.path(), &d, vec![], 900).await;
    send.write_all(&((hyphen_proto::MAX_FRAME_LEN as u32 + 1).to_be_bytes()))
        .await
        .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("oversized announcement accepted");
    assert_eq!(close_code(err), CLOSE_NOT_MEMBER);
}

#[tokio::test]
async fn stranger_presenting_foreign_log_is_rejected() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    let x = Identity::generate("x");
    let foreign = Membership::create_group(&x, "x", 1);
    let (code, opened) = present(&x, &a, foreign.entries()).await;
    assert_eq!(code, CLOSE_NOT_MEMBER);
    assert!(!opened, "the node wrote to a stranger");
    assert_eq!(a.members().await.len(), 2);
}

#[tokio::test]
async fn presented_log_that_revokes_us_members_is_rejected() {
    let [(_a, _ca, da), (b, _cb, _db), (c, _cc, _dc)] = three_connected().await;
    // A log of the right group that adds d but also revokes c, signed by a.
    let a_identity = Identity::load_or_create(da.path(), &PlainProtector, "a").unwrap();
    let d = Identity::generate("d");
    let mut log = load_log(da.path(), a_identity.device_id());
    log.add(&a_identity, d.device_id(), "d", 10).unwrap();
    log.revoke(&a_identity, c.device_id(), 11).unwrap();
    let (code, opened) = present(&d, &b, log.entries()).await;
    assert_eq!(code, CLOSE_NOT_MEMBER);
    assert!(!opened, "the node wrote before accepting the log");
    let members = b.members().await;
    assert!(members.iter().any(|m| m.info.id == c.device_id()));
    assert!(!members.iter().any(|m| m.info.id == d.device_id()));
}

#[tokio::test]
async fn member_introduced_while_offline_is_reached_later() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (c, cc, _dc) = spawn("c").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    let (b_id, b_addr) = (b.device_id(), b.local_addr());
    b.shutdown().await;
    // c joins while b is offline: b never hears of c from a.
    pair(&a, &c).await;
    eventually(Duration::from_secs(3), || connected_to(&c, a.device_id())).await;
    a.shutdown().await;
    let (b, cb) = start_at("b", db.path(), b_addr, config("b")).await;
    assert!(!b.members().await.iter().any(|m| m.info.id == c.device_id()));
    c.add_manual_peer(b_addr).await;
    eventually(Duration::from_secs(5), || async {
        connected_to(&c, b_id).await && connected_to(&b, c.device_id()).await
    })
    .await;
    cc.copy_text("from c");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("from c")
    })
    .await;
}

#[tokio::test]
async fn pair_alpn_is_refused_when_no_code_is_shown() {
    let (a, _ca, _da) = spawn("a").await;
    let raw = Transport::bind(&Identity::generate("x"), localhost()).unwrap();
    let (conn, _) = raw.connect(a.local_addr(), Alpn::Pair, None).await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("connection not closed");
    assert_eq!(close_code(err), CLOSE_PAIRING_CLOSED);
}

// --- The break with Hyphen 0.1.x (ALPNs, old group set aside) ---

/// A raw QUIC client presenting `identity` and offering only `alpns` (another
/// version's client); the endpoint must outlive the connection.
async fn raw_client(
    addr: SocketAddr,
    identity: &Identity,
    alpns: &[&[u8]],
) -> (quinn::Endpoint, Result<quinn::Connection, ConnectionError>) {
    raw_client_from(localhost(), addr, identity, alpns).await
}

/// [`raw_client`] bound to `bind` (another loopback address plays another machine).
async fn raw_client_from(
    bind: SocketAddr,
    addr: SocketAddr,
    identity: &Identity,
    alpns: &[&[u8]],
) -> (quinn::Endpoint, Result<quinn::Connection, ConnectionError>) {
    let mut endpoint = quinn::Endpoint::client(bind).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(raw::client_config(
        identity, alpns,
    ))));
    let conn = endpoint.connect(addr, raw::SERVER_NAME).unwrap().await;
    (endpoint, conn)
}

/// A raw QUIC server presenting `identity` and accepting only `alpns`.
fn raw_server(identity: &Identity, alpns: &[&[u8]]) -> quinn::Endpoint {
    quinn::Endpoint::server(raw::server_config(identity, alpns), localhost()).unwrap()
}

/// True if the peer opened a stream on `conn` before it closed.
async fn any_stream_opened(conn: quinn::Connection) -> bool {
    tokio::select! {
        bi = conn.accept_bi() => bi.is_ok(),
        uni = conn.accept_uni() => uni.is_ok(),
    }
}

#[tokio::test]
async fn old_version_joiner_is_refused_and_reported() {
    use hyphen_core::pairing::MAX_ATTEMPTS;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let (a, _ca, _da) = spawn("a").await;
    let mut events = a.events();
    let code = a.open_pairing().await.unwrap();
    let old = Identity::generate("old");
    let (_ep, conn) = raw_client(a.local_addr(), &old, &[ALPN_PAIR_V1]).await;
    let conn = conn.expect("hyphen-pair/1 is still negotiated, to be recognised");
    let streams = tokio::spawn(any_stream_opened(conn.clone()));
    let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("connection not closed");
    assert_eq!(close_code(err), CLOSE_INCOMPATIBLE);
    assert!(!streams.await.unwrap(), "the node opened a stream");
    expect_event(&mut events, Duration::from_secs(3), |e| {
        *e == NodeEvent::OutdatedPairingAttempt
    })
    .await;
    // 50 more in a row: no second notice for this window.
    for _ in 0..50 {
        let (_ep, conn) = raw_client(a.local_addr(), &old, &[ALPN_PAIR_V1]).await;
        let conn = conn.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
            .await
            .expect("connection not closed");
        assert_eq!(close_code(err), CLOSE_INCOMPATIBLE);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    while let Ok(ev) = events.try_recv() {
        assert_ne!(ev, NodeEvent::OutdatedPairingAttempt, "a second notice");
    }
    // No attempt was consumed.
    assert_eq!(a.pairing_attempts_left().await, Some(MAX_ATTEMPTS));
    // A real joiner pairs with the same code while 20 old clients reconnect.
    // They come from another machine (127.0.0.2), as real 0.1.x machines would:
    // from the joiner's own address they would fill its per-address handshake
    // quota (transport.rs) and get the joiner itself refused.
    let stop = Arc::new(AtomicBool::new(false));
    let refused = Arc::new(AtomicUsize::new(0));
    let addr = a.local_addr();
    let other_machine: SocketAddr = "127.0.0.2:0".parse().unwrap();
    let mut noise = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let (stop, refused) = (stop.clone(), refused.clone());
        let old = Identity::generate("old");
        noise.spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let (_ep, conn) = raw_client_from(other_machine, addr, &old, &[ALPN_PAIR_V1]).await;
                if let Ok(conn) = conn {
                    let closed = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await;
                    if closed.is_ok_and(|e| close_code(e) == CLOSE_INCOMPATIBLE) {
                        refused.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
    }
    // The old clients are being turned away when the joiner starts.
    eventually(Duration::from_secs(3), || async {
        refused.load(Ordering::SeqCst) >= 20
    })
    .await;
    let (b, _cb, _db) = spawn("b").await;
    let joined = b.join(a.local_addr(), code.as_str()).await;
    stop.store(true, Ordering::SeqCst);
    while noise.join_next().await.is_some() {}
    joined.unwrap();
    assert!(a.members().await.iter().any(|m| m.info.id == b.device_id()));
    // Still a single notice for the window, the reconnecting clients included.
    while let Ok(ev) = events.try_recv() {
        assert_ne!(ev, NodeEvent::OutdatedPairingAttempt, "a second notice");
    }
}

#[tokio::test]
async fn joining_an_old_version_host_is_reported() {
    let host = Identity::generate("old-host");
    // The server ALPN list of Hyphen 0.1.x.
    let server = raw_server(&host, &[b"hyphen/1", ALPN_PAIR_V1]);
    let addr = server.local_addr().unwrap();
    let accepted = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let opened = any_stream_opened(conn).await;
        (opened, server)
    });
    let (b, _cb, _db) = spawn("b").await;
    let r = b.join(addr, "123456").await;
    assert!(
        matches!(r, Err(NodeError::Pair(PairError::OutdatedPeer))),
        "{r:?}"
    );
    let (opened, _server) = tokio::time::timeout(Duration::from_secs(5), accepted)
        .await
        .expect("connection not closed by the joiner")
        .unwrap();
    assert!(!opened, "the joiner opened a stream");
    assert!(b.members().await.is_empty());
}

#[tokio::test]
async fn new_peers_negotiate_the_v2_protocols() {
    assert_eq!(ALPN_SYNC, b"hyphen/2");
    assert_eq!(ALPN_PAIR, b"hyphen-pair/2");
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    for node in [&a, &b] {
        let seen = node.negotiated_alpns().await;
        assert!(seen.contains(&ALPN_PAIR), "{seen:?}");
        assert!(seen.contains(&ALPN_SYNC), "{seen:?}");
        assert!(
            seen.iter().all(|p| *p == ALPN_SYNC || *p == ALPN_PAIR),
            "{seen:?}"
        );
    }
}

#[tokio::test]
async fn old_version_member_fails_at_the_handshake() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    let b_id = b.device_id();
    b.shutdown().await;
    eventually(Duration::from_secs(5), || async {
        !connected_to(&a, b_id).await
    })
    .await;
    let identity = Identity::load_or_create(db.path(), &PlainProtector, "b").unwrap();
    assert_eq!(identity.device_id(), b_id);
    let (_ep, conn) = raw_client(a.local_addr(), &identity, &[b"hyphen/1"]).await;
    match conn {
        Err(_) => {}
        // TLS 1.3: the client may finish first; the refusal then arrives as a close.
        Ok(conn) => {
            let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
                .await
                .expect("connection kept open");
            assert!(
                matches!(
                    err,
                    ConnectionError::TransportError(_) | ConnectionError::ConnectionClosed(_)
                ),
                "{err:?}"
            );
        }
    }
    // The node is unaffected: the real b connects again.
    let (b, _cb) = start_at("b", db.path(), localhost(), config("b")).await;
    b.add_manual_peer(a.local_addr()).await;
    eventually(Duration::from_secs(5), || connected_to(&a, b_id)).await;
}

/// A 0.1.x `membership.pb` for {a, b} in `dir` (entries signed under
/// `hyphen-entry/1`), and a `config.toml` that disables sharing with `a`. Returns
/// the bytes of the old file.
fn old_group_dir(dir: &Path, a: &Identity, b: &Identity) -> Vec<u8> {
    use hyphen_proto::v1::{entry::Kind, Add, Entry, Genesis};
    use prost::Message;
    let gid = vec![7u8; 16];
    let genesis = old_signed(
        a,
        &Entry {
            group_id: gid.clone(),
            created_ms: 1,
            kind: Some(Kind::Genesis(Genesis {
                founder_name: "a".into(),
            })),
            parents: Vec::new(),
        },
    );
    let add = old_signed(
        a,
        &Entry {
            group_id: gid,
            created_ms: 2,
            kind: Some(Kind::Add(Add {
                subject: b.device_id().0.to_vec(),
                subject_name: "b".into(),
            })),
            parents: Vec::new(),
        },
    );
    let bytes = MembershipSync {
        entries: vec![genesis, add],
    }
    .encode_to_vec();
    std::fs::write(dir.join("membership.pb"), &bytes).unwrap();
    let mut cfg = config("b");
    cfg.disabled_peers = vec![a.device_id().to_hex()];
    cfg.save(dir).unwrap();
    bytes
}

#[tokio::test]
async fn old_group_is_reported_at_first_start() {
    let db = tempfile::tempdir().unwrap();
    let ia = Identity::generate("a");
    let ib = Identity::load_or_create(db.path(), &PlainProtector, "b").unwrap();
    let old_bytes = old_group_dir(db.path(), &ia, &ib);
    let (b, _cb) = start_at("b", db.path(), localhost(), Config::load(db.path())).await;
    assert_eq!(b.device_id(), ib.device_id());
    assert!(b.members().await.is_empty(), "the old group was read");
    assert!(b.old_group_closed().await);
    assert!(!db.path().join("membership.pb").exists());
    assert_eq!(
        std::fs::read(db.path().join("membership-0.1.pb.old")).unwrap(),
        old_bytes
    );
    assert!(b.config().await.disabled_peers.is_empty());
    assert!(
        Config::load(db.path()).disabled_peers.is_empty(),
        "not saved"
    );
    // A new group: the old one is forgotten.
    b.open_pairing().await.unwrap();
    assert!(!b.old_group_closed().await);
    assert!(!db.path().join("membership-0.1.pb.old").exists());
    b.shutdown().await;
    let (b, _cb) = start_at("b", db.path(), localhost(), Config::load(db.path())).await;
    assert!(!b.old_group_closed().await);
    assert_eq!(b.members().await.len(), 1);
}

/// A 0.1.x file next to a 0.2.0 group (a downgrade then upgrade round trip):
/// device ids survive the format change, so the sharing switched off for them
/// stays off.
#[tokio::test]
async fn an_old_file_next_to_a_group_keeps_disabled_peers() {
    let db = tempfile::tempdir().unwrap();
    let (b, _cb) = start_at("b", db.path(), localhost(), config("b")).await;
    b.open_pairing().await.unwrap();
    let ib = Identity::load_or_create(db.path(), &PlainProtector, "b").unwrap();
    b.shutdown().await;
    let ia = Identity::generate("a");
    old_group_dir(db.path(), &ia, &ib);
    let off = vec![ia.device_id().to_hex()];
    assert_eq!(Config::load(db.path()).disabled_peers, off);
    let (b, _cb) = start_at("b", db.path(), localhost(), Config::load(db.path())).await;
    assert_eq!(b.members().await.len(), 1, "the 0.2.0 group is kept");
    assert!(!b.old_group_closed().await);
    assert!(
        !db.path().join("membership.pb").exists(),
        "the 0.1.x file was left in place instead of being set aside"
    );
    assert_eq!(b.config().await.disabled_peers, off);
    assert_eq!(Config::load(db.path()).disabled_peers, off);
}

#[tokio::test]
async fn old_group_is_reported_when_the_rename_fails() {
    let db = tempfile::tempdir().unwrap();
    let ia = Identity::generate("a");
    let ib = Identity::load_or_create(db.path(), &PlainProtector, "b").unwrap();
    let old_bytes = old_group_dir(db.path(), &ia, &ib);
    // A directory where the old file would be set aside: the rename fails.
    std::fs::create_dir(db.path().join("membership-0.1.pb.old")).unwrap();
    let (b, _cb) = start_at("b", db.path(), localhost(), Config::load(db.path())).await;
    assert!(b.members().await.is_empty(), "the old group was read");
    // What the app shows its notification and banner for.
    assert!(b.old_group_closed().await);
    assert_eq!(
        std::fs::read(db.path().join("membership.pb")).unwrap(),
        old_bytes,
        "the old file was changed"
    );
    assert!(b.config().await.disabled_peers.is_empty());
    assert!(
        Config::load(db.path()).disabled_peers.is_empty(),
        "not saved"
    );
}

#[tokio::test]
async fn incompatible_major_version_is_refused() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    let b_id = b.device_id();
    b.shutdown().await;
    let mut a_events = a.events();
    let identity = Identity::load_or_create(db.path(), &PlainProtector, "b").unwrap();
    assert_eq!(identity.device_id(), b_id);
    let raw = Transport::bind(&identity, localhost()).unwrap();
    let (conn, _) = raw
        .connect(a.local_addr(), Alpn::Sync, Some(a.device_id()))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let hello = Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR + 1,
            proto_minor: 0,
            device_name: "b".into(),
            clock: 0,
        })),
    };
    hyphen_proto::write_frame(&mut send, &hello).await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("connection not closed");
    assert_eq!(close_code(err), CLOSE_INCOMPATIBLE);
    expect_event(&mut a_events, Duration::from_secs(3), |e| {
        *e == NodeEvent::IncompatiblePeer(b_id)
    })
    .await;
}

#[tokio::test]
async fn revoking_connected_peer_drops_connection() {
    let [(a, ca, _da), (b, cb, _db), (c, cc, _dc)] = three_connected().await;
    let mut c_events = c.events();
    let c_id = c.device_id();
    a.revoke(c_id).await.unwrap();
    expect_event(&mut c_events, Duration::from_secs(2), |e| {
        *e == NodeEvent::SelfRevoked
    })
    .await;
    eventually(Duration::from_secs(2), || async {
        !a.members().await.iter().any(|m| m.info.id == c_id)
            && !b.members().await.iter().any(|m| m.info.id == c_id)
    })
    .await;
    let c_writes = cc.remote_writes();
    ca.copy_text("after revocation");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("after revocation")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(cc.remote_writes(), c_writes);
    assert_ne!(cc.current_text().as_deref(), Some("after revocation"));
}

#[tokio::test]
async fn simultaneous_dials_leave_one_connection() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    let (a_id, b_id) = (a.device_id(), b.device_id());
    let (a_addr, b_addr) = (a.local_addr(), b.local_addr());
    tokio::join!(a.shutdown(), b.shutdown());
    // Both restart at once, each knowing the other's address: both dial on
    // their first tick, so two connections cross.
    let config_a = Config {
        manual_peers: vec![b_addr],
        ..config("a")
    };
    let config_b = Config {
        manual_peers: vec![a_addr],
        ..config("b")
    };
    let ((a, ca), (b, cb)) = tokio::join!(
        start_at("a", da.path(), a_addr, config_a),
        start_at("b", db.path(), b_addr, config_b)
    );
    eventually(Duration::from_secs(5), || async {
        connected_to(&a, b_id).await
            && connected_to(&b, a_id).await
            && a.connection_count(b_id).await == 1
            && b.connection_count(a_id).await == 1
    })
    .await;
    ca.copy_text("once");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("once")
    })
    .await;
    // No second delivery shortly after the first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(cb.remote_writes(), 1);
    assert_eq!(a.connection_count(b_id).await, 1);
    assert_eq!(b.connection_count(a_id).await, 1);
}

#[tokio::test]
async fn revocation_closes_a_peer_that_stops_reading() {
    let [(a, ca, _da), (_b, cb, _db), (c, _cc, dc)] = three_connected().await;
    let c_id = c.device_id();
    c.shutdown().await;
    // c comes back as a raw client that says Hello and then never reads.
    let identity = Identity::load_or_create(dc.path(), &PlainProtector, "c").unwrap();
    let raw = Transport::bind(&identity, localhost()).unwrap();
    let (conn, _) = raw
        .connect(a.local_addr(), Alpn::Sync, Some(a.device_id()))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let hello = Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR,
            proto_minor: 0,
            device_name: "c".into(),
            clock: 0,
        })),
    };
    hyphen_proto::write_frame(&mut send, &hello).await.unwrap();
    eventually(Duration::from_secs(3), || connected_to(&a, c_id)).await;
    // 20 MiB of offers exceed what QUIC buffers for a peer that does not read:
    // a's writer to c stalls (b, which reads, receives them).
    for i in 0..20u8 {
        ca.copy_text(&char::from(b'a' + i).to_string().repeat(1024 * 1024));
    }
    // Revoke as soon as the offers are flowing (b has a few), not once b has all
    // of them: on a slow machine that could take longer than the 5 s write
    // timeout, and c would then be closed as slow before being revoked.
    eventually(Duration::from_secs(10), || async {
        cb.remote_writes() >= 3
    })
    .await;
    a.revoke(c_id).await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("revoked peer still connected");
    assert_eq!(close_code(err), CLOSE_REVOKED);
}

#[tokio::test]
async fn offers_from_revoked_peer_are_refused() {
    let [(a, _ca, _da), (b, cb, _db), (c, _cc, dc)] = three_connected().await;
    let c_id = c.device_id();
    c.shutdown().await;
    // c comes back as a raw client connected to b, which it can drive frame by frame.
    let identity = Identity::load_or_create(dc.path(), &PlainProtector, "c").unwrap();
    let raw = Transport::bind(&identity, localhost()).unwrap();
    let (conn, _) = raw
        .connect(b.local_addr(), Alpn::Sync, Some(b.device_id()))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let hello = Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR,
            proto_minor: 1,
            device_name: "c".into(),
            clock: 0,
        })),
    };
    hyphen_proto::write_frame(&mut send, &hello).await.unwrap();
    eventually(Duration::from_secs(3), || connected_to(&b, c_id)).await;
    let b_writes = cb.remote_writes();
    a.revoke(c_id).await.unwrap();
    eventually(Duration::from_secs(2), || async {
        !b.members().await.iter().any(|m| m.info.id == c_id)
    })
    .await;
    // Right after b learned the revocation, c still sends an offer.
    let offer = Envelope {
        body: Some(Body::Offer(Offer {
            id: vec![7; 16],
            // Newer than anything b holds, and within the skew bound.
            clock: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                + 60_000,
            text: Some("from the revoked machine".into()),
            ..Default::default()
        })),
    };
    let _ = hyphen_proto::write_frame(&mut send, &offer).await;
    let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("revoked peer still connected");
    assert_eq!(close_code(err), CLOSE_REVOKED);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(cb.remote_writes(), b_writes);
    assert_ne!(
        cb.current_text().as_deref(),
        Some("from the revoked machine")
    );
}

/// A revocation learned from a peer that brings the log to exactly its entry cap
/// (nothing is dropped below saturation) must still be saved, propagated and
/// enforced (connections closed, no more offers).
#[tokio::test]
async fn revocation_learned_at_the_entry_cap_is_enforced() {
    use hyphen_core::membership::MAX_ENTRIES;
    let dirs: Vec<TempDir> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let ids: Vec<Identity> = ["a", "b", "c"]
        .iter()
        .zip(&dirs)
        .map(|(name, dir)| Identity::load_or_create(dir.path(), &PlainProtector, name).unwrap())
        .collect();
    // One group of a, b, c, padded with a chain of the founder's checkpoints to
    // MAX_ENTRIES - 1 entries (outsider entries are not stored): a's revocation
    // of c makes it exactly MAX_ENTRIES.
    let mut log = Membership::create_group(&ids[0], "a", 1);
    log.add(&ids[0], ids[1].device_id(), "b", 2).unwrap();
    log.add(&ids[0], ids[2].device_id(), "c", 3).unwrap();
    let padding = checkpoint_padding(
        &ids[0],
        &log.group_id().unwrap(),
        log.heads()[0],
        MAX_ENTRIES - 1 - log.entries().len(),
    );
    log.merge(padding);
    assert_eq!(log.entries().len(), MAX_ENTRIES - 1);
    assert_eq!(log.heads().len(), 1);
    for dir in &dirs {
        log.save(dir.path()).unwrap();
    }
    let (a, ca) = start_at("a", dirs[0].path(), localhost(), config("a")).await;
    let (b, cb) = start_at("b", dirs[1].path(), localhost(), config("b")).await;
    let (c, cc) = start_at("c", dirs[2].path(), localhost(), config("c")).await;
    b.add_manual_peer(a.local_addr()).await;
    c.add_manual_peer(a.local_addr()).await;
    c.add_manual_peer(b.local_addr()).await;
    let (a_id, b_id, c_id) = (a.device_id(), b.device_id(), c.device_id());
    eventually(Duration::from_secs(5), || async {
        connected_to(&a, b_id).await
            && connected_to(&a, c_id).await
            && connected_to(&b, c_id).await
            && connected_to(&c, b_id).await
    })
    .await;
    let (mut b_events, mut c_events) = (b.events(), c.events());
    a.revoke(c_id).await.unwrap();
    // c learns it from a (a log of unchanged length): it must stop.
    expect_event(&mut c_events, Duration::from_secs(3), |e| {
        *e == NodeEvent::SelfRevoked
    })
    .await;
    // b learns it from a too: it reports it and closes its connection to c.
    expect_event(&mut b_events, Duration::from_secs(3), |e| {
        *e == NodeEvent::MemberRevoked(c_id)
    })
    .await;
    eventually(Duration::from_secs(3), || async {
        !connected_to(&c, b_id).await && !connected_to(&c, a_id).await
    })
    .await;
    // b saved the revocation.
    let saved = load_log(dirs[1].path(), ids[1].device_id());
    assert!(!saved.is_active(&c_id), "revocation not saved by b");
    assert!(saved.is_active(&b_id));
    assert_eq!(saved.entries().len(), MAX_ENTRIES);
    assert!(!saved.is_saturated());
    // b's copies no longer reach c.
    let c_writes = cc.remote_writes();
    cb.copy_text("after revocation");
    eventually(Duration::from_secs(2), || async {
        ca.current_text().as_deref() == Some("after revocation")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(cc.remote_writes(), c_writes);
    assert_ne!(cc.current_text().as_deref(), Some("after revocation"));
}

#[tokio::test]
async fn reconnects_after_peer_restart() {
    let (a, ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    // `join` recorded the host's address as a manual peer, in config.toml.
    assert_eq!(Config::load(db.path()).manual_peers, vec![a.local_addr()]);
    let b_addr = b.local_addr();
    b.shutdown().await;
    let (b, cb) = start_at("b", db.path(), b_addr, config("b")).await;
    a.add_manual_peer(b_addr).await;
    assert_eq!(Config::load(da.path()).manual_peers, vec![b_addr]);
    let t = Instant::now();
    eventually(Duration::from_secs(5), || connected_to(&a, b.device_id())).await;
    ca.copy_text("again");
    let left = Duration::from_secs(5).saturating_sub(t.elapsed()) + Duration::from_millis(500);
    eventually(left, || async {
        cb.current_text().as_deref() == Some("again")
    })
    .await;
}

#[tokio::test]
async fn idle_nodes_do_not_spin() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (a0, b0) = (a.loop_turns().await, b.loop_turns().await);
    tokio::time::sleep(Duration::from_secs(10)).await;
    // QUIC keep-alives are handled by quinn's own tasks, not the central loop.
    let (a1, b1) = (a.loop_turns().await, b.loop_turns().await);
    assert!(a1 - a0 <= 5, "a woke {} times in 10 s", a1 - a0);
    assert!(b1 - b0 <= 5, "b woke {} times in 10 s", b1 - b0);
}

/// Distinct QUIC connection attempts seen by `sock` (the Destination Connection ID
/// of each long-header packet: retransmitted Initials reuse theirs).
async fn count_attempts(sock: &tokio::net::UdpSocket, seen: &mut Vec<Vec<u8>>) {
    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).await.unwrap();
    let p = &buf[..n];
    if n > 6 && p[0] & 0x80 != 0 {
        let len = usize::from(p[5]);
        if let Some(dcid) = p.get(6..6 + len) {
            if !seen.iter().any(|d| d == dcid) {
                seen.push(dcid.to_vec());
            }
        }
    }
}

#[tokio::test]
async fn redial_after_failed_attempts_needs_no_tick() {
    // F14: b stays away for two failed dials (each one silent, so it times out),
    // then comes back: a's next dial, due after the backoff, reaches it.
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    pair(&a, &b).await;
    let b_id = b.device_id();
    let b_addr = b.local_addr();
    a.add_manual_peer(b_addr).await;
    eventually(Duration::from_secs(3), || async {
        connected_to(&a, b_id).await && a.connection_count(b_id).await == 1
    })
    .await;
    b.shutdown().await;
    // A silent stand-in on b's port: a's attempts are seen and none is answered.
    let sock = {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match tokio::net::UdpSocket::bind(b_addr).await {
                Ok(s) => break s,
                Err(e) => {
                    assert!(Instant::now() < deadline, "cannot bind {b_addr}: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    };
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), async {
        while seen.len() < 2 {
            count_attempts(&sock, &mut seen).await;
        }
    })
    .await
    .expect("two dial attempts expected");
    // Assumes CONNECT_TIMEOUT 5 s and backoff 1 s doubling (reset at disconnect):
    // attempt 2 fails 5 s after its first packet, attempt 3 is due 2 s after that.
    tokio::time::sleep(Duration::from_millis(5_500)).await;
    drop(sock);
    // Restarted with no manual peer and no mDNS: b never dials a itself.
    let (b, _cb) = start_at("b", db.path(), b_addr, config("b")).await;
    eventually(secs(4), || connected_to(&a, b.device_id())).await;
}

#[tokio::test]
async fn received_text_expires_only_on_receiver() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn_with(
        "b",
        config("b").with_text_expiry(Duration::from_millis(200)),
    )
    .await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    ca.copy_text("x");
    // The text lands on b (one remote write), then expires there within 1 s.
    eventually(Duration::from_secs(2), || async { cb.remote_writes() == 1 }).await;
    eventually(Duration::from_secs(1), || async {
        cb.current_text().is_none()
    })
    .await;
    assert_eq!(ca.current_text().as_deref(), Some("x"));
}

#[tokio::test]
async fn stale_local_snapshot_after_a_remote_write_neither_shares_nor_stops_expiry() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn_with(
        "b",
        config("b").with_text_expiry(Duration::from_millis(300)),
    )
    .await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    ca.copy_text("x");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("x")
    })
    .await;
    // A snapshot b read before that write, reported only now (older sequence number).
    let written = cb.seq();
    cb.emit(ClipboardSnapshot {
        seq: written - 1,
        content: ClipboardContent::from_text("old"),
        ..Default::default()
    });
    eventually(Duration::from_secs(2), || async {
        cb.current_text().is_none()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ca.current_text().as_deref(), Some("x"), "stale copy shared");
}

#[tokio::test]
async fn shutdown_clears_live_received_text_only() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    ca.copy_text("x");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("x")
    })
    .await;
    b.shutdown().await;
    assert_eq!(cb.current_text(), None, "received text left after quit");
    a.shutdown().await;
    assert_eq!(ca.current_text().as_deref(), Some("x"), "local copy erased");
}

#[tokio::test]
async fn shutdown_clears_received_text_left_by_a_failed_write() {
    // x is written; y replaces it logically but its write fails without touching the
    // clipboard: x is still there, and quitting must still remove it.
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    let mut events = b.events();
    let a_id = a.device_id();
    ca.copy_text("x");
    expect_event(&mut events, Duration::from_secs(2), |e| {
        *e == NodeEvent::Received { from: a_id }
    })
    .await;
    assert_eq!(cb.current_text().as_deref(), Some("x"));
    cb.hold_writes(true);
    ca.copy_text("y");
    eventually(Duration::from_secs(2), || async {
        cb.writes_waiting() == 1
    })
    .await;
    cb.fail_writes(Some(std::io::ErrorKind::InvalidData));
    cb.hold_writes(false);
    eventually(Duration::from_secs(2), || async {
        cb.writes_waiting() == 0
    })
    .await;
    assert_eq!(cb.current_text().as_deref(), Some("x"));
    b.shutdown().await;
    assert_eq!(cb.current_text(), None, "received text left after quit");
}

#[tokio::test]
async fn start_clears_leftover_received_text_only() {
    let leftover = FakeClipboard::new();
    let content = hyphen_core::clipboard::ClipboardContent::from_text("left by a crash");
    leftover
        .write_remote(hyphen_core::clipboard::OfferId([4; 16]), &content)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (node, cb) =
        start_with_clipboard("b", dir.path(), localhost(), config("b"), leftover).await;
    assert_eq!(cb.current_text(), None);
    node.shutdown().await;

    let local = FakeClipboard::new();
    local.copy_text("mine");
    let dir = tempfile::tempdir().unwrap();
    let (node, cl) = start_with_clipboard("c", dir.path(), localhost(), config("c"), local).await;
    assert_eq!(cl.current_text().as_deref(), Some("mine"));
    node.shutdown().await;
    assert_eq!(cl.current_text().as_deref(), Some("mine"));
}

#[tokio::test]
async fn paused_node_neither_sends_nor_receives() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    b.set_paused(true).await.unwrap();
    ca.copy_text("to b");
    cb.copy_text("to a");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(cb.remote_writes(), 0);
    assert_eq!(ca.remote_writes(), 0);
    assert_eq!(cb.current_text().as_deref(), Some("to a"));
    // Resuming restores both directions.
    b.set_paused(false).await.unwrap();
    ca.copy_text("resumed");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("resumed")
    })
    .await;
}

#[tokio::test]
async fn leaving_erases_the_log_but_keeps_the_identity() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    let b_id = b.device_id();
    b.leave_group().await.unwrap();
    assert!(b.members().await.is_empty());
    assert!(!db.path().join("group.pb").exists());
    eventually(Duration::from_secs(3), || async {
        !connected_to(&a, b_id).await
    })
    .await;
    // Still the same machine: it can pair again (as a joiner, since it has no group).
    pair(&a, &b).await;
    assert_eq!(b.device_id(), b_id);
    eventually(Duration::from_secs(3), || connected_to(&a, b_id)).await;
}

#[tokio::test]
async fn membership_survives_restart() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    let a_id = a.device_id();
    a.shutdown().await;
    let (a, _ca) = start_at("a", da.path(), localhost(), config("a")).await;
    assert_eq!(a.device_id(), a_id);
    let members = a.members().await;
    assert!(members
        .iter()
        .any(|m| m.info.id == b.device_id() && !m.is_self));
    assert!(members.iter().any(|m| m.info.id == a_id && m.is_self));
}

/// A protector whose stored secrets can no longer be read (other Windows account,
/// files copied from another PC).
struct BrokenProtector;

impl hyphen_core::store::Protector for BrokenProtector {
    fn protect(&self, plain: &[u8]) -> std::io::Result<Vec<u8>> {
        Ok(plain.to_vec())
    }
    fn unprotect(&self, _blob: &[u8]) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::other("cannot decrypt"))
    }
}

#[tokio::test]
async fn unreadable_identity_of_a_group_member_fails_start() {
    let (a, _ca, da) = spawn("a").await;
    a.open_pairing().await.unwrap(); // creates the group: group.pb exists
    let a_id = a.device_id();
    a.shutdown().await;
    let opts = NodeOptions {
        data_dir: da.path().to_path_buf(),
        config: config("a"),
        bind: localhost(),
        port_overridden: false,
        large_files_blocked: false,
        mdns: false,
        protector: Arc::new(BrokenProtector),
        clipboard: FakeClipboard::new(),
    };
    match Node::start(opts).await {
        Err(NodeError::Io(e)) => {
            assert!(hyphen_core::identity::is_unreadable_identity(&e), "{e}");
        }
        Err(e) => panic!("unexpected error: {e:?}"),
        Ok(_) => panic!("started with a replaced identity"),
    }
    // The identity was kept: with a working protector the same machine comes back.
    let (a, _ca) = start_at("a", da.path(), localhost(), config("a")).await;
    assert_eq!(a.device_id(), a_id);
}

#[tokio::test]
async fn dropping_every_handle_stops_the_node() {
    let (a, _ca, _da) = spawn("a").await;
    let mut events = a.events();
    let b = a.clone();
    drop(a);
    drop(b);
    // The central task ends and drops the last event sender.
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Err(broadcast::error::RecvError::Closed) = events.recv().await {
                return;
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "node still running after its handles were dropped"
    );
}

#[tokio::test]
async fn deleted_identity_of_a_group_member_fails_start() {
    let (a, _ca, da) = spawn("a").await;
    a.open_pairing().await.unwrap(); // creates the group: group.pb exists
    a.shutdown().await;
    std::fs::remove_file(da.path().join("identity.key")).unwrap();
    std::fs::remove_file(da.path().join("identity.crt")).unwrap();
    let opts = NodeOptions {
        data_dir: da.path().to_path_buf(),
        config: config("a"),
        bind: localhost(),
        port_overridden: false,
        large_files_blocked: false,
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: FakeClipboard::new(),
    };
    match Node::start(opts).await {
        Err(NodeError::Io(e)) => {
            assert!(hyphen_core::identity::is_unreadable_identity(&e), "{e}");
        }
        Err(e) => panic!("unexpected error: {e:?}"),
        Ok(_) => panic!("started with a silently regenerated identity"),
    }
    assert!(!da.path().join("identity.key").exists());
}

#[tokio::test]
async fn pairing_a_revoked_machine_reports_revoked_then_reset_identity_rejoins() {
    use hyphen_core::membership::MembershipError;
    let [(a, _ca, _da), (_b, _cb, _db), (c, _cc, dc)] = three_connected().await;
    let mut c_events = c.events();
    let c_id = c.device_id();
    a.revoke(c_id).await.unwrap();
    expect_event(&mut c_events, Duration::from_secs(2), |e| {
        *e == NodeEvent::SelfRevoked
    })
    .await;
    c.leave_group().await.unwrap();
    let code = a.open_pairing().await.unwrap();
    let r = c.join(a.local_addr(), code.as_str()).await;
    assert!(
        matches!(r, Err(NodeError::Membership(MembershipError::Revoked))),
        "{r:?}"
    );
    // A new identity is the way back.
    let new_id = c.reset_identity().await.unwrap();
    assert_ne!(new_id, c_id);
    let r = c.join(a.local_addr(), "123456").await;
    assert!(r.is_err(), "the old identity must not be used any more");
    c.shutdown().await;
    let (c, _cc) = start_at("c", dc.path(), localhost(), config("c")).await;
    assert_eq!(c.device_id(), new_id);
    pair(&a, &c).await;
    eventually(Duration::from_secs(3), || connected_to(&a, new_id)).await;
}

#[tokio::test]
async fn disk_error_on_the_host_is_reported_as_internal_not_wrong_code() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    let code = a.open_pairing().await.unwrap();
    // The host can no longer save its log: a directory now sits where it goes.
    let log = da.path().join("group.pb");
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    let r = b.join(a.local_addr(), code.as_str()).await;
    assert!(
        matches!(r, Err(NodeError::Pair(PairError::Internal))),
        "{r:?}"
    );
    assert!(b.members().await.is_empty());
    assert_eq!(a.members().await.len(), 1, "b was not added on the host");
}

#[tokio::test]
async fn pairing_into_a_full_group_reports_group_full() {
    use hyphen_core::membership::{MembershipError, MAX_MEMBERS};
    let (a, _ca, da) = spawn("a").await;
    a.open_pairing().await.unwrap();
    a.shutdown().await;
    // Fill the group offline, signed by a.
    let a_identity = Identity::load_or_create(da.path(), &PlainProtector, "a").unwrap();
    let mut log = load_log(da.path(), a_identity.device_id());
    for i in 1..MAX_MEMBERS {
        let id = Identity::generate("x").device_id();
        log.add(&a_identity, id, "x", 10 + i as u64).unwrap();
    }
    log.save(da.path()).unwrap();
    let (a, _ca) = start_at("a", da.path(), localhost(), config("a")).await;
    let (b, _cb, _db) = spawn("b").await;
    let code = a.open_pairing().await.unwrap();
    let r = b.join(a.local_addr(), code.as_str()).await;
    assert!(
        matches!(r, Err(NodeError::Membership(MembershipError::GroupFull))),
        "{r:?}"
    );
    assert!(b.members().await.is_empty());
}

// --- Rich formats (plan 2) ---

/// Deterministic opaque RGBA image (xorshift noise, alpha 255).
fn noise_image(width: u32, height: u32, seed: u32) -> Rgba {
    let mut x = seed.max(1);
    let mut pixels = Vec::with_capacity((width * height * 4) as usize);
    for _ in 0..width * height {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let [r, g, b, _] = x.to_le_bytes();
        pixels.extend_from_slice(&[r, g, b, 255]);
    }
    Rgba {
        width,
        height,
        pixels,
    }
}

/// A valid 1x1 PNG padded with an ancillary chunk past `MAX_TRANSFER_BYTES` (the
/// pass-through path checks chunk lengths only, not CRCs).
fn png_over_transfer_cap() -> Vec<u8> {
    let tiny = Rgba {
        width: 1,
        height: 1,
        pixels: vec![1, 2, 3, 255],
    };
    let png = encode_png(&tiny, usize::MAX).unwrap();
    let (body, iend) = png.split_at(png.len() - 12);
    let pad = MAX_TRANSFER_BYTES as usize + 1 - png.len();
    let mut out = body.to_vec();
    out.extend_from_slice(&(pad as u32).to_be_bytes());
    out.extend_from_slice(b"zPAD");
    out.resize(out.len() + pad, b'x');
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(iend);
    out
}

/// A local copy of `text` (if any) with a raw DIB of `img`, as the Windows adapter
/// would report it before normalization.
fn dib_snapshot(seq: u32, text: Option<&str>, img: &Rgba) -> ClipboardSnapshot {
    ClipboardSnapshot {
        seq,
        content: ClipboardContent {
            text: text.map(Into::into),
            html: None,
            rtf: None,
            png: None,
        },
        image: Some(RawImage::Dib(rgba_to_dibv5(img))),
        ..Default::default()
    }
}

#[tokio::test]
async fn rich_copy_arrives_with_every_part() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    let img = noise_image(4, 4, 7);
    let html = Html {
        markup: "<html><body><b>t</b></body></html>".into(),
        fragment: 12..20,
        source_url: Some("https://example.test/page".into()),
    };
    let rtf = b"{\\rtf1 {\\b t}}".to_vec();
    let mut snap = dib_snapshot(100, Some("t"), &img);
    snap.content.html = Some(html.clone());
    snap.content.rtf = Some(rtf.clone());
    ca.copy(snap);
    eventually(Duration::from_secs(2), || async { cb.remote_writes() == 1 }).await;
    let got = cb.current();
    assert_eq!(got.text.as_deref(), Some("t"));
    assert_eq!(got.html, Some(html));
    assert_eq!(got.rtf, Some(rtf));
    let png = got.png.as_deref().expect("no image received");
    assert!(decode_png(png).unwrap() == img, "image differs");
}

#[tokio::test]
async fn received_image_survives_text_expiry_and_shutdown() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn_with(
        "b",
        config("b").with_text_expiry(Duration::from_millis(200)),
    )
    .await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;

    // Text and image: the text expires on b, the image stays.
    ca.copy(dib_snapshot(100, Some("t"), &noise_image(4, 4, 1)));
    eventually(Duration::from_secs(2), || async {
        let c = cb.current();
        c.text.as_deref() == Some("t") && c.png.is_some()
    })
    .await;
    eventually(Duration::from_secs(1), || async {
        let c = cb.current();
        c.text.is_none() && c.html.is_none() && c.png.is_some()
    })
    .await;

    // An image alone: never expired, not erased at shutdown.
    let img = noise_image(3, 5, 2);
    ca.copy(dib_snapshot(101, None, &img));
    let same = |c: &ClipboardContent| {
        c.text.is_none()
            && c.png
                .as_deref()
                .is_some_and(|p| decode_png(p).unwrap() == img)
    };
    eventually(Duration::from_secs(2), || async { same(&cb.current()) }).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(same(&cb.current()), "received image expired");
    b.shutdown().await;
    assert!(same(&cb.current()), "received image erased at shutdown");

    // A received image left by a previous run stays when a node starts.
    let leftover = FakeClipboard::new();
    let png_only = ClipboardContent {
        text: None,
        html: None,
        rtf: None,
        png: cb.current().png.clone(),
    };
    leftover.write_remote(OfferId([4; 16]), &png_only).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (node, cl) =
        start_with_clipboard("c", dir.path(), localhost(), config("c"), leftover).await;
    assert_eq!(cl.current(), png_only);
    node.shutdown().await;
    assert_eq!(cl.current(), png_only);
}

#[tokio::test]
async fn legacy_peer_gets_text_only_offers() {
    let (a, ca, _da) = spawn("a").await;
    let (c, _cc, dc) = spawn("c").await;
    pair(&a, &c).await;
    let c_id = c.device_id();
    eventually(Duration::from_secs(3), || connected_to(&a, c_id)).await;
    c.shutdown().await;
    eventually(Duration::from_secs(3), || async {
        !connected_to(&a, c_id).await
    })
    .await;
    // c comes back as a raw member client speaking protocol 1.1 (no rich formats).
    let identity = Identity::load_or_create(dc.path(), &PlainProtector, "c").unwrap();
    let raw = Transport::bind(&identity, localhost()).unwrap();
    let (conn, _) = raw
        .connect(a.local_addr(), Alpn::Sync, Some(a.device_id()))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let hello = Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR,
            proto_minor: 1,
            device_name: "c".into(),
            clock: 0,
        })),
    };
    hyphen_proto::write_frame(&mut send, &hello).await.unwrap();
    // Every offer a sends on the stream it opens, in order.
    let (offers_tx, mut offers) = tokio::sync::mpsc::unbounded_channel();
    let reader_conn = conn.clone();
    let reader = tokio::spawn(async move {
        let (_send, mut recv) = reader_conn.accept_bi().await.unwrap();
        while let Ok(env) = hyphen_proto::read_frame(&mut recv).await {
            if let Some(Body::Offer(offer)) = env.body {
                let _ = offers_tx.send(offer);
            }
        }
    });
    eventually(Duration::from_secs(3), || connected_to(&a, c_id)).await;

    // Text, HTML, RTF and an image: only the text reaches the legacy peer.
    let mut rich = dib_snapshot(100, Some("t"), &noise_image(4, 4, 3));
    rich.content.html = Some(Html {
        markup: "<b>t</b>".into(),
        fragment: 0..8,
        source_url: None,
    });
    rich.content.rtf = Some(b"{\\rtf1 t}".to_vec());
    ca.copy(rich);
    let offer = tokio::time::timeout(Duration::from_secs(2), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    assert_eq!(offer.text.as_deref(), Some("t"));
    assert!(offer.html.is_none() && offer.rtf.is_none() && offer.png.is_none());

    ca.copy(dib_snapshot(101, None, &noise_image(4, 4, 4)));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), offers.recv())
            .await
            .is_err(),
        "an image-only offer reached the legacy peer"
    );
    ca.copy_text("after");
    let offer = tokio::time::timeout(Duration::from_secs(2), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    assert_eq!(offer.text.as_deref(), Some("after"));
    assert!(offer.png.is_none());
    reader.abort();
}

#[tokio::test]
async fn text_after_oversized_image_still_flows() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    let mut a_events = a.events();
    // A PNG over MAX_TRANSFER_BYTES (a PNG over the 2 MiB inline budget but within it is
    // now sent on demand). (A copy made while it is normalized would replace it: the
    // text is copied after the notice.)
    ca.copy(ClipboardSnapshot {
        seq: 100,
        image: Some(RawImage::Png(png_over_transfer_cap())),
        ..Default::default()
    });
    expect_event(&mut a_events, Duration::from_secs(5), |e| {
        *e == NodeEvent::Skipped(SkipReason::ImageTooLarge)
    })
    .await;
    ca.copy_text("next");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("next")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(cb.remote_writes(), 1);
    assert!(cb.current().png.is_none());
}

/// Opaque single-color image: its PNG is tiny however large it is, so normalizing it
/// is all CPU (about 1.5 s unoptimized at 3072 x 3072).
fn flat_image(side: u32, shade: u8) -> Rgba {
    Rgba {
        width: side,
        height: side,
        pixels: [shade, 20, 30, 255].repeat((side * side) as usize),
    }
}

#[tokio::test]
async fn rapid_image_copies_hold_one_raw_image_and_the_last_one_wins() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    let images: Vec<Rgba> = (0..10).map(|i| flat_image(512, i * 10)).collect();
    for (i, img) in images.iter().enumerate() {
        ca.copy(dib_snapshot(100 + i as u32, Some("t"), img));
    }
    let last = images.last().unwrap().clone();
    eventually(Duration::from_secs(5), || async {
        cb.current()
            .png
            .as_deref()
            .is_some_and(|p| decode_png(p).unwrap() == last)
    })
    .await;
    // The gate let at most the first raw image and the newest one through (the
    // others were reported deferred, without their image), so at most two were
    // normalized and at most one was alive at a time.
    let delivered = ca.images_delivered();
    assert!(
        (1..=2).contains(&delivered),
        "{delivered} raw images delivered"
    );
}

#[tokio::test]
async fn text_copied_during_a_long_image_normalization_flows_at_once() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    ca.copy(dib_snapshot(100, None, &flat_image(3072, 1)));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let copied = Instant::now();
    ca.copy_text("next");
    eventually(Duration::from_secs(3), || async {
        cb.current_text().as_deref() == Some("next")
    })
    .await;
    let lag = copied.elapsed();
    // HYPHEN_TEST_TIME_SCALE (CI) widens the bound on slower shared runners.
    let scale = std::env::var("HYPHEN_TEST_TIME_SCALE")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(1)
        .max(1);
    assert!(lag < Duration::from_secs(1) * scale, "text took {lag:?}");
    // The obsolete image was cancelled, never shared.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(cb.remote_writes(), 1);
    assert!(cb.current().png.is_none());
}

// --- Files and large images (plan 3) ---

/// Deterministic noise bytes (xorshift).
fn noise_bytes(len: usize, seed: u64) -> Vec<u8> {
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

const PHOTO_A: &[u8] = b"photo a";
const NOTE: &[u8] = b"note";
const B_BIN_LEN: usize = 2 * 1024 * 1024;

/// `dir/Photos/{a.txt, sub/b.bin (2 MiB of noise)}` and `dir/note.txt`; returns the
/// two top-level paths, as Explorer would drop them.
fn tree(dir: &Path) -> Vec<PathBuf> {
    let photos = dir.join("Photos");
    std::fs::create_dir_all(photos.join("sub")).unwrap();
    std::fs::write(photos.join("a.txt"), PHOTO_A).unwrap();
    std::fs::write(photos.join("sub").join("b.bin"), noise_bytes(B_BIN_LEN, 5)).unwrap();
    std::fs::write(dir.join("note.txt"), NOTE).unwrap();
    vec![photos, dir.join("note.txt")]
}

/// Total size of the files of `tree`.
fn tree_bytes() -> usize {
    PHOTO_A.len() + B_BIN_LEN + NOTE.len()
}

/// Asserts `got` (a received file or folder) has the same content as `src`.
fn assert_same(src: &Path, got: &Path) {
    if src.is_dir() {
        assert!(got.is_dir(), "{got:?} is not a folder");
        let list = |d: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let names = list(src);
        assert_eq!(names, list(got));
        for n in names {
            assert_same(&src.join(&n), &got.join(&n));
        }
    } else {
        assert!(
            std::fs::read(src).unwrap() == std::fs::read(got).unwrap(),
            "{got:?} differs"
        );
    }
}

/// A paste of `kind` by another application (blocks in the render, off the runtime).
async fn paste(fake: &Arc<FakeClipboard>, kind: RenderKind) -> Result<Rendered, FetchFailure> {
    let fake = Arc::clone(fake);
    tokio::task::spawn_blocking(move || fake.paste(kind))
        .await
        .unwrap()
}

/// A local copy of a raw DIB of `side` x `side` noise: its PNG is over the 2 MiB
/// inline budget, so it is offered on demand.
fn noise_dib(side: u32, seq: u32, text: Option<&str>) -> ClipboardSnapshot {
    dib_snapshot(seq, text, &noise_image(side, side, 9))
}

fn immediat(name: &str) -> Config {
    Config {
        file_transfer: FileTransfer::Immediat,
        ..config(name)
    }
}

type Spawned = (NodeHandle, Arc<FakeClipboard>, TempDir);

async fn paired(b_config: Config) -> (Spawned, Spawned) {
    paired_with(config("a"), b_config).await
}

/// `paired`, with `a`'s settings too.
async fn paired_with(a_config: Config, b_config: Config) -> (Spawned, Spawned) {
    let (a, ca, da) = spawn_with("a", a_config).await;
    let (b, cb, db) = spawn_with("b", b_config).await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || async {
        connected_to(&a, b.device_id()).await && connected_to(&b, a.device_id()).await
    })
    .await;
    ((a, ca, da), (b, cb, db))
}

/// Waits until `fake` holds a received offer with delayed formats other than `not`.
async fn deferred_write(
    fake: &Arc<FakeClipboard>,
    within: Duration,
    not: Option<OfferId>,
) -> OfferId {
    eventually(within, || async {
        fake.on_demand_kind() == Some("deferred") && fake.origin().is_some() && fake.origin() != not
    })
    .await;
    fake.origin().unwrap()
}

/// Waits until `fake` holds received virtual files other than `not`.
async fn virtual_write(
    fake: &Arc<FakeClipboard>,
    within: Duration,
    not: Option<OfferId>,
) -> OfferId {
    eventually(within, || async {
        fake.on_demand_kind() == Some("virtual") && fake.origin().is_some() && fake.origin() != not
    })
    .await;
    fake.origin().unwrap()
}

/// The received folder of `offer` in `dir`'s receive folder.
fn received_folder(dir: &TempDir, offer: OfferId) -> PathBuf {
    offer_dir(&dir.path().join("recus"), offer)
}

fn files_of(r: Result<Rendered, FetchFailure>) -> Vec<PathBuf> {
    match r {
        Ok(Rendered::Files(paths)) => paths,
        other => panic!("expected files, got {other:?}"),
    }
}

#[tokio::test]
async fn folder_is_downloaded_only_when_pasted() {
    let ((a, ca, _da), (_b, cb, db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    let paths = tree(src.path());
    ca.copy_files(paths.clone());
    let offer = deferred_write(&cb, Duration::from_secs(1), None).await;
    let folder = received_folder(&db, offer);
    assert!(!folder.exists(), "downloaded before the paste");
    assert_eq!(a.serves_started().await, 0);

    let got = files_of(paste(&cb, RenderKind::Files).await);
    assert_eq!(got.len(), 2);
    let folder = received_folder(&db, offer);
    for (g, p) in got.iter().zip(&paths) {
        assert!(g.starts_with(&folder), "{g:?}");
        assert_eq!(g.file_name(), p.file_name());
        assert_same(p, g);
    }
    let zone = folder.join("Photos").join("a.txt:Zone.Identifier");
    assert!(std::fs::read(&zone).is_ok(), "no Mark-of-the-Web");
    assert_eq!(a.serves_started().await, 1);
}

/// C5 follow-up: a newer offer whose write fails without touching the clipboard
/// leaves the pasted files of the previous one there: their folder is kept until a
/// replacement is actually written.
#[tokio::test]
async fn a_failed_replacement_keeps_the_folder_still_on_the_clipboard() {
    let ((_a, ca, _da), (_b, cb, db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    let offer = deferred_write(&cb, Duration::from_secs(2), None).await;
    let got = files_of(paste(&cb, RenderKind::Files).await);
    let folder = received_folder(&db, offer);
    assert!(got[0].starts_with(&folder) && folder.exists());

    // B's write fails (e.g. an undecodable PNG): the clipboard keeps A's files.
    cb.hold_writes(true);
    ca.copy_text("b");
    eventually(Duration::from_secs(2), || async {
        cb.writes_waiting() == 1
    })
    .await;
    cb.fail_writes(Some(std::io::ErrorKind::InvalidData));
    cb.hold_writes(false);
    eventually(Duration::from_secs(2), || async {
        cb.writes_waiting() == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(cb.origin(), Some(offer));
    assert!(
        got[0].exists(),
        "the pasted files were removed from under the clipboard"
    );

    // C written: A's folder goes.
    cb.fail_writes(None);
    ca.copy_text("c");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("c")
    })
    .await;
    eventually(Duration::from_secs(3), || async { !folder.exists() }).await;
}

/// Received files a previous run left on the clipboard keep their folder after a
/// restart: the first placement's purge spares it when that write fails, and it
/// goes once a write succeeds.
#[tokio::test]
async fn files_left_on_the_clipboard_by_a_previous_run_survive_a_failed_write() {
    let s = time_scale();
    let (a, ca, _da) = spawn("a").await;
    let db = tempfile::tempdir().unwrap();
    let previous = OfferId([7; 16]);
    let folder = received_folder(&db, previous);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("rapport.txt");
    std::fs::write(&file, "contenu").unwrap();
    let cb = FakeClipboard::new();
    cb.left_by_previous_run(previous, vec![file.clone()]);
    let (b, cb) = start_with_clipboard("b", db.path(), localhost(), config("b"), cb).await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3 * u64::from(s)), || async {
        connected_to(&a, b.device_id()).await && connected_to(&b, a.device_id()).await
    })
    .await;

    // The first offer of this run cannot be written: the clipboard keeps the files.
    cb.hold_writes(true);
    ca.copy_text("x");
    eventually(Duration::from_secs(2 * u64::from(s)), || async {
        cb.writes_waiting() == 1
    })
    .await;
    cb.fail_writes(Some(std::io::ErrorKind::InvalidData));
    cb.hold_writes(false);
    eventually(Duration::from_secs(2 * u64::from(s)), || async {
        cb.writes_waiting() == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(cb.origin(), Some(previous));
    assert!(
        file.exists(),
        "the pasted files were removed from under the clipboard"
    );

    // Written: the previous run's folder goes.
    cb.fail_writes(None);
    ca.copy_text("y");
    eventually(Duration::from_secs(2 * u64::from(s)), || async {
        cb.current_text().as_deref() == Some("y")
    })
    .await;
    eventually(Duration::from_secs(3 * u64::from(s)), || async {
        !folder.exists()
    })
    .await;
}

/// C5 follow-up: the files of an offer whose write is still in flight when a newer
/// offer is placed keep their folder (that write lands first; the newer one may
/// fail); it goes once the newer write is reported done.
#[tokio::test]
async fn a_placement_keeps_the_folder_of_a_write_in_flight() {
    let ((_a, ca, _da), (_b, cb, db)) = paired(immediat("b")).await;
    let src = tempfile::tempdir().unwrap();
    cb.hold_writes(true);
    ca.copy_files(tree(src.path()));
    // Downloaded, its write held in the worker.
    eventually(Duration::from_secs(3), || async {
        cb.writes_waiting() == 1
    })
    .await;
    let recus = db.path().join("recus");
    let folders: Vec<PathBuf> = std::fs::read_dir(&recus)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(folders.len(), 1, "{folders:?}");
    let folder = folders[0].clone();

    ca.copy_text("b");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let kept = folder.exists();
    // Released before asserting: a held write would block the runtime's end.
    cb.hold_writes(false);
    assert!(kept, "the folder of the write in flight was purged");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("b")
    })
    .await;
    eventually(Duration::from_secs(3), || async { !folder.exists() }).await;
}

/// The folder of an offer whose write surely failed (the clipboard never held it)
/// is not kept by the next placement: it goes at once, not after that next write.
#[tokio::test]
async fn the_folder_of_a_failed_write_goes_with_the_next_placement() {
    let s = u64::from(time_scale());
    let ((_a, ca, _da), (_b, cb, db)) = paired(immediat("b")).await;
    let src = tempfile::tempdir().unwrap();
    cb.hold_writes(true);
    ca.copy_files(tree(src.path()));
    eventually(Duration::from_secs(3 * s), || async {
        cb.writes_waiting() == 1
    })
    .await;
    let recus = db.path().join("recus");
    let folders: Vec<PathBuf> = std::fs::read_dir(&recus)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(folders.len(), 1, "{folders:?}");
    let folder = folders[0].clone();
    // Its write fails without touching the clipboard.
    cb.fail_writes(Some(std::io::ErrorKind::InvalidData));
    cb.hold_writes(false);
    eventually(Duration::from_secs(2 * s), || async {
        cb.writes_waiting() == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(cb.origin(), None);

    // The next offer's write is held: its placement's purge already removed it.
    cb.fail_writes(None);
    cb.hold_writes(true);
    ca.copy_text("b");
    eventually(Duration::from_secs(2 * s), || async {
        cb.writes_waiting() == 1
    })
    .await;
    let deadline = Instant::now() + Duration::from_secs(2 * s);
    while folder.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let kept = folder.exists();
    // Released before asserting: a held write would block the runtime's end.
    cb.hold_writes(false);
    assert!(
        !kept,
        "the folder of the failed write waited for the next write"
    );
    eventually(Duration::from_secs(2 * s), || async {
        cb.current_text().as_deref() == Some("b")
    })
    .await;
}

/// The scan follows the user's cap, at start and after a settings change: with
/// large files off, a copy over it is refused, and shared once the cap is raised
/// over it.
#[tokio::test]
async fn a_raised_file_cap_applies_to_the_next_copy() {
    let (a, ca, _da) = spawn_with(
        "a",
        Config {
            file_cap_mib: 1,
            large_files: false,
            ..config("a")
        },
    )
    .await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || async {
        connected_to(&a, b.device_id()).await && connected_to(&b, a.device_id()).await
    })
    .await;
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("two.bin");
    std::fs::write(&file, vec![7u8; 2 * 1024 * 1024]).unwrap();

    let mut events = a.events();
    ca.copy_files(vec![file.clone()]);
    expect_event(&mut events, Duration::from_secs(3), |e| {
        matches!(e, NodeEvent::Skipped(SkipReason::FilesTooLarge))
    })
    .await;
    assert_eq!(cb.on_demand_kind(), None);

    a.apply_config(Config {
        file_cap_mib: 50,
        ..a.config().await
    })
    .await
    .unwrap();
    ca.copy_files(vec![file.clone()]);
    deferred_write(&cb, Duration::from_secs(3), None).await;
    let got = files_of(paste(&cb, RenderKind::Files).await);
    assert_same(&file, &got[0]);
}

#[tokio::test]
async fn immediate_mode_downloads_at_reception() {
    let ((a, ca, _da), (_b, cb, db)) = paired(immediat("b")).await;
    let src = tempfile::tempdir().unwrap();
    let paths = tree(src.path());
    ca.copy_files(paths.clone());
    eventually(Duration::from_secs(3), || async {
        cb.on_demand_kind() == Some("files")
    })
    .await;
    assert_eq!(a.serves_started().await, 1);
    let folder = received_folder(&db, cb.origin().unwrap());
    // Written as plain files: no render, no new transfer.
    let got = files_of(paste(&cb, RenderKind::Files).await);
    assert_eq!(got.len(), 2);
    for (g, p) in got.iter().zip(&paths) {
        assert!(g.starts_with(&folder), "{g:?}");
        assert_eq!(g.file_name(), p.file_name());
        assert_same(p, g);
    }
    assert_eq!(a.serves_started().await, 1);
}

#[tokio::test]
async fn large_image_in_both_modes() {
    let ((a, ca, _da), (_b, cb, _db)) = paired(config("b")).await;
    let (c, cc, _dc) = spawn_with("c", immediat("c")).await;
    pair(&a, &c).await;
    eventually(Duration::from_secs(3), || connected_to(&a, c.device_id())).await;
    let img = noise_image(1500, 1500, 9);
    ca.copy(noise_dib(1500, 100, None));
    // b (differe): the image is declared, fetched on paste.
    deferred_write(&cb, Duration::from_secs(20), None).await;
    assert!(cb.current().png.is_none());
    let png = match paste(&cb, RenderKind::Image).await {
        Ok(Rendered::Png(png)) => png,
        other => panic!("expected a PNG, got {other:?}"),
    };
    assert!(png.len() > 2 * 1024 * 1024);
    assert!(decode_png(&png).unwrap() == img, "image differs");
    // c (immediat): written as the offer's PNG without a paste.
    eventually(Duration::from_secs(10), || async {
        cc.current().png.is_some()
    })
    .await;
    assert!(
        decode_png(cc.current().png.as_deref().unwrap()).unwrap() == img,
        "image differs on c"
    );
    assert_eq!(cc.on_demand_kind(), None);
}

#[tokio::test]
async fn second_paste_reuses_the_download() {
    let ((a, ca, _da), (_b, cb, _db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    deferred_write(&cb, Duration::from_secs(2), None).await;
    let (first, second) =
        tokio::join!(paste(&cb, RenderKind::Files), paste(&cb, RenderKind::Files));
    let (first, second) = (files_of(first), files_of(second));
    let third = files_of(paste(&cb, RenderKind::Files).await);
    assert_eq!(first, second);
    assert_eq!(first, third);
    assert_eq!(a.serves_started().await, 1);
}

#[tokio::test]
async fn paste_after_source_moved_on_fails_fast() {
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    let offer = deferred_write(&cb, Duration::from_secs(2), None).await;
    let mut events = b.events();
    // A filtered copy on a: not broadcast (b keeps the files offer), but a no
    // longer serves it.
    ca.copy(ClipboardSnapshot {
        seq: ca.seq() + 1,
        content: ClipboardContent::from_text("secret"),
        markers: Markers {
            exclude_monitor: true,
            ..Markers::default()
        },
        ..Default::default()
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(cb.origin(), Some(offer));
    let t = Instant::now();
    assert_eq!(
        paste(&cb, RenderKind::Files).await,
        Err(FetchFailure::SourceGone)
    );
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    expect_event(&mut events, Duration::from_secs(1), |e| {
        *e == NodeEvent::TransferFailed(FetchFailure::SourceGone)
    })
    .await;
    // The source is gone altogether.
    a.shutdown().await;
    let t = Instant::now();
    assert_eq!(
        paste(&cb, RenderKind::Files).await,
        Err(FetchFailure::SourceGone)
    );
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    expect_event(&mut events, Duration::from_secs(1), |e| {
        *e == NodeEvent::TransferFailed(FetchFailure::SourceGone)
    })
    .await;
}

#[tokio::test]
async fn source_changes_are_reported() {
    let ((_a, ca, _da), (b, cb, db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("x.bin");
    std::fs::write(&file, noise_bytes(100 * 1024, 3)).unwrap();
    ca.copy_files(vec![file.clone()]);
    let offer = deferred_write(&cb, Duration::from_secs(2), None).await;
    let mut appended = std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap();
    std::io::Write::write_all(&mut appended, b"!").unwrap();
    drop(appended);
    let mut events = b.events();
    assert_eq!(
        paste(&cb, RenderKind::Files).await,
        Err(FetchFailure::Changed)
    );
    expect_event(&mut events, Duration::from_secs(1), |e| {
        *e == NodeEvent::TransferFailed(FetchFailure::Changed)
    })
    .await;
    assert!(!received_folder(&db, offer).exists());
}

#[tokio::test]
async fn text_flows_during_a_large_transfer() {
    let ((a, ca, _da), (_b, cb, _db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("big.bin");
    std::fs::write(&file, noise_bytes(40 * 1024 * 1024, 11)).unwrap();
    ca.copy_files(vec![file.clone()]);
    deferred_write(&cb, Duration::from_secs(10), None).await;
    let pasting = {
        let cb = Arc::clone(&cb);
        tokio::spawn(async move {
            let got = paste(&cb, RenderKind::Files).await;
            (got, Instant::now())
        })
    };
    // The text is copied as soon as the source has started serving (not after a
    // fixed delay that a fast transfer could outlast).
    eventually(Duration::from_secs(5), || async {
        a.serves_started().await == 1
    })
    .await;
    let copied = Instant::now();
    ca.copy_text("vite");
    eventually(Duration::from_millis(500), || async {
        cb.current_text().as_deref() == Some("vite")
    })
    .await;
    let arrived = Instant::now();
    let (got, done) = pasting.await.unwrap();
    // The transfer itself goes on (a paste started before the new copy completes).
    let got = files_of(got);
    assert_same(&file, &got[0]);
    assert!(
        arrived < done,
        "the text ({:?}) came after the transfer ({:?})",
        arrived - copied,
        done - copied
    );
}

#[tokio::test]
async fn replacement_purges_received_files_and_shutdown_clears_unrendered() {
    let ((_a, ca, _da), (b, cb, db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    let paths = tree(src.path());
    ca.copy_files(paths.clone());
    let offer = deferred_write(&cb, Duration::from_secs(2), None).await;
    files_of(paste(&cb, RenderKind::Files).await);
    let folder = received_folder(&db, offer);
    assert!(folder.exists());
    ca.copy_text("next");
    eventually(Duration::from_secs(2), || async { !folder.exists() }).await;

    ca.copy_files(paths);
    let second = deferred_write(&cb, Duration::from_secs(2), Some(offer)).await;
    let before = cb.seq();
    b.shutdown().await;
    // Emptied by the final clear (a files offer has no text to expire): the clipboard
    // changed, and nothing of the unrendered offer is left.
    assert!(cb.seq() > before, "the clipboard was not cleared");
    assert!(cb.current().is_empty());
    assert_eq!(cb.on_demand_kind(), None);
    assert_eq!(cb.origin(), None);
    assert_ne!(cb.origin(), Some(second));
}

#[tokio::test]
async fn received_files_copied_again_keep_their_folder() {
    // F13: the user copies the files just received: they are served from the
    // receive folder, which this local copy must not purge.
    let ((_a, ca, _da), (_b, cb, db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    let paths = tree(src.path());
    ca.copy_files(paths.clone());
    let offer = deferred_write(&cb, Duration::from_secs(2), None).await;
    let got = files_of(paste(&cb, RenderKind::Files).await);
    let folder = received_folder(&db, offer);
    cb.copy_files(got);
    deferred_write(&ca, Duration::from_secs(3), None).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(folder.exists(), "the folder being served was purged");
    let back = files_of(paste(&ca, RenderKind::Files).await);
    assert_eq!(back.len(), 2);
    for (g, p) in back.iter().zip(&paths) {
        assert_same(p, g);
    }
}

/// F13 with C5: received files copied again locally are what the clipboard holds;
/// a later placement whose write fails leaves them there, so their folder is kept
/// until a write succeeds.
#[tokio::test]
async fn received_files_copied_again_survive_a_failed_placement() {
    let s = u64::from(time_scale());
    let ((_a, ca, _da), (_b, cb, db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    let offer = deferred_write(&cb, Duration::from_secs(2 * s), None).await;
    let got = files_of(paste(&cb, RenderKind::Files).await);
    let folder = received_folder(&db, offer);
    assert!(got[0].starts_with(&folder));

    // Fails `b`'s write (held until it is in the worker, then refused).
    let fail_next_write = |text: &'static str| {
        let (ca, cb) = (ca.clone(), cb.clone());
        async move {
            cb.hold_writes(true);
            ca.copy_text(text);
            eventually(Duration::from_secs(2 * s), || async {
                cb.writes_waiting() == 1
            })
            .await;
            cb.fail_writes(Some(std::io::ErrorKind::InvalidData));
            cb.hold_writes(false);
            eventually(Duration::from_secs(2 * s), || async {
                cb.writes_waiting() == 0
            })
            .await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            cb.fail_writes(None);
        }
    };
    // A first failed write: nothing of the received offer is in flight any more.
    fail_next_write("b").await;
    assert!(folder.exists());

    // The user copies the received files again: shared from the receive folder.
    cb.copy_files(got.clone());
    deferred_write(&ca, Duration::from_secs(3 * s), None).await;
    // The next placement's write fails: the clipboard still lists those files.
    fail_next_write("c").await;
    assert!(
        got[0].exists(),
        "the re-copied files were removed from under the clipboard"
    );

    // Written: their folder goes.
    ca.copy_text("d");
    eventually(Duration::from_secs(2 * s), || async {
        cb.current_text().as_deref() == Some("d")
    })
    .await;
    eventually(Duration::from_secs(3 * s), || async { !folder.exists() }).await;
}

/// `c`, a member of `a`'s group, comes back as a raw client speaking protocol
/// `1.minor`: returns `a`, the raw connection (with its transport and identity),
/// and every offer `a` sends on it.
async fn raw_member(
    minor: u32,
) -> (
    Spawned,
    (Transport, quinn::Connection, Identity),
    tokio::sync::mpsc::UnboundedReceiver<Offer>,
) {
    raw_member_with(minor, 0, false).await
}

/// Like `raw_member`, with the `Hello` clock the raw client announces and whether
/// `a` switched sharing with it off before it came back.
async fn raw_member_with(
    minor: u32,
    clock: u64,
    disabled: bool,
) -> (
    Spawned,
    (Transport, quinn::Connection, Identity),
    tokio::sync::mpsc::UnboundedReceiver<Offer>,
) {
    raw_member_of(config("a"), minor, clock, disabled).await
}

/// Like `raw_member_with`, `a` started with `a_config`.
async fn raw_member_of(
    a_config: Config,
    minor: u32,
    clock: u64,
    disabled: bool,
) -> (
    Spawned,
    (Transport, quinn::Connection, Identity),
    tokio::sync::mpsc::UnboundedReceiver<Offer>,
) {
    let (a, ca, da) = spawn_with("a", a_config).await;
    let (c, _cc, dc) = spawn("c").await;
    pair(&a, &c).await;
    let c_id = c.device_id();
    eventually(Duration::from_secs(3), || connected_to(&a, c_id)).await;
    c.shutdown().await;
    eventually(Duration::from_secs(3), || async {
        !connected_to(&a, c_id).await
    })
    .await;
    if disabled {
        a.set_peer_sharing(c_id, false).await.unwrap();
    }
    let identity = Identity::load_or_create(dc.path(), &PlainProtector, "c").unwrap();
    let raw = Transport::bind(&identity, localhost()).unwrap();
    let (conn, _) = raw
        .connect(a.local_addr(), Alpn::Sync, Some(a.device_id()))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let hello = Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR,
            proto_minor: minor,
            device_name: "c".into(),
            clock,
        })),
    };
    hyphen_proto::write_frame(&mut send, &hello).await.unwrap();
    let (offers_tx, offers) = tokio::sync::mpsc::unbounded_channel();
    let reader_conn = conn.clone();
    tokio::spawn(async move {
        // The control stream stays open for the whole test.
        let _send = send;
        let (_s, mut recv) = reader_conn.accept_bi().await.unwrap();
        while let Ok(env) = hyphen_proto::read_frame(&mut recv).await {
            if let Some(Body::Offer(offer)) = env.body {
                let _ = offers_tx.send(offer);
            }
        }
    });
    eventually(Duration::from_secs(3), || connected_to(&a, c_id)).await;
    ((a, ca, da), (raw, conn, identity), offers)
}

fn fetch_env(offer_id: &[u8], item: Item) -> Envelope {
    Envelope {
        body: Some(Body::FetchRequest(FetchRequest {
            offer_id: offer_id.to_vec(),
            item: Some(item),
        })),
    }
}

/// Opens a fetch stream, sends the request, returns the status and the byte
/// count after it.
async fn raw_fetch(conn: &quinn::Connection, offer_id: &[u8], item: Item) -> (u32, usize) {
    fetch_answer(open_fetch(conn, offer_id, item).await).await
}

/// Opens a fetch stream and sends the request, without waiting for the answer.
async fn open_fetch(conn: &quinn::Connection, offer_id: &[u8], item: Item) -> quinn::RecvStream {
    let (mut send, recv) = conn.open_bi().await.unwrap();
    hyphen_proto::write_frame(&mut send, &fetch_env(offer_id, item))
        .await
        .unwrap();
    send.finish().unwrap();
    recv
}

/// The status of a fetch stream's answer and the byte count after it.
async fn fetch_answer(mut recv: quinn::RecvStream) -> (u32, usize) {
    let status = tokio::time::timeout(
        Duration::from_secs(5),
        hyphen_proto::read_frame_max(&mut recv, MAX_REQUEST_FRAME),
    )
    .await
    .expect("no status")
    .unwrap();
    let Some(Body::FetchResponse(resp)) = status.body else {
        panic!("not a fetch response");
    };
    let rest = recv.read_to_end(64 * 1024 * 1024).await.unwrap();
    (resp.status, rest.len())
}

#[tokio::test]
async fn fetches_are_refused_unless_for_the_current_offer() {
    let ((a, ca, _da), (raw, conn, identity), mut offers) = raw_member(3).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    let offer = tokio::time::timeout(Duration::from_secs(3), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    assert!(offer.files.is_some());
    assert_eq!(
        raw_fetch(&conn, &[0x42; 16], Item::AllFiles(true)).await,
        (1, 0)
    );
    assert_eq!(
        raw_fetch(&conn, &offer.id, Item::FileIndex(99)).await,
        (4, 0)
    );
    assert_eq!(
        raw_fetch(&conn, &offer.id, Item::AllFiles(true)).await,
        (0, tree_bytes())
    );
    assert_eq!(raw_fetch(&conn, &offer.id, Item::Image(true)).await, (1, 0));
    assert_eq!(a.serves_started().await, 1);

    // A second connection of the same member whose Hello has not come (F9: its
    // control stream carries a log only): not its live connection.
    let raw2 = Transport::bind(&identity, localhost()).unwrap();
    let (conn2, _) = raw2
        .connect(a.local_addr(), Alpn::Sync, Some(a.device_id()))
        .await
        .unwrap();
    let (mut ctl, _ctl_recv) = conn2.open_bi().await.unwrap();
    hyphen_proto::write_frame(&mut ctl, &sync_env(Vec::new()))
        .await
        .unwrap();
    assert_eq!(
        raw_fetch(&conn2, &offer.id, Item::AllFiles(true)).await,
        (1, 0)
    );
    assert_eq!(a.serves_started().await, 1);

    // Streams that never send their request: only a few wait for it (one past them
    // is reset at once), and each is dropped after REQUEST_TIMEOUT. The cap,
    // MAX_FETCH_STREAMS_PER_CONN: MAX_SERVES_PER_PEER + MAX_LARGE_SERVES_PER_PEER + 2.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut stalled = Vec::new();
    for _ in 0..6 {
        let (mut send, recv) = conn.open_bi().await.unwrap();
        send.write_all(&[0, 0]).await.unwrap(); // half a length prefix
        stalled.push((send, recv));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let opened = Instant::now();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[0, 0]).await.unwrap();
    let over = tokio::time::timeout(Duration::from_secs(1), recv.read_to_end(1024))
        .await
        .expect("the stream past the cap was not refused at once");
    assert!(over.is_err(), "{over:?}");
    for (_send, mut recv) in stalled {
        let end = tokio::time::timeout(Duration::from_secs(8), recv.read_to_end(1024))
            .await
            .expect("a stalled fetch stream was kept");
        assert!(end.map_or(true, |b| b.is_empty()));
    }
    assert!(
        opened.elapsed() > Duration::from_secs(3),
        "{:?}",
        opened.elapsed()
    );
    drop((raw, raw2, send));
}

/// Connects `raw` to `node` with a current `Hello` and keeps reading the stream the
/// node opens (dropping it would stop it: the node's next write would fail and
/// close the connection). Returns the connection and its control stream.
async fn raw_conn_reading(
    raw: &Transport,
    node: &NodeHandle,
) -> (quinn::Connection, quinn::SendStream) {
    let (conn, _) = raw
        .connect(node.local_addr(), Alpn::Sync, Some(node.device_id()))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    hyphen_proto::write_frame(&mut send, &hello_now())
        .await
        .unwrap();
    let reader = conn.clone();
    tokio::spawn(async move {
        if let Ok((_s, mut recv)) = reader.accept_bi().await {
            while hyphen_proto::read_frame(&mut recv).await.is_ok() {}
        }
    });
    (conn, send)
}

/// Lifts `stall_serve_io` when dropped (also on a failed assertion), so the
/// runtime never waits forever for a stalled blocking job.
struct LiftStall(NodeHandle);

impl Drop for LiftStall {
    fn drop(&mut self) {
        self.0.stall_serve_io(false);
    }
}

/// C3: a member asks for a file of a source whose disk stopped answering, drops
/// its connection (the serve is cancelled, its blocking job is not) and asks
/// again, many times. The blocking jobs left running never exceed its serve
/// quota: past it the source answers `Busy`. A membership merge still runs on the
/// (small) blocking pool, and the quota comes back once the disk answers again.
#[test]
fn stuck_serves_cannot_pile_up_blocking_jobs() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(stuck_serves_body());
    rt.shutdown_timeout(Duration::from_secs(10));
}

async fn stuck_serves_body() {
    use hyphen_core::transfer::MAX_SERVES_PER_PEER;
    const ROUNDS: usize = 10;
    let ((a, ca, da), (raw, conn0, identity), mut offers) = raw_member(3).await;
    let c_id = identity.device_id();
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    let offer = tokio::time::timeout(Duration::from_secs(3), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    conn0.close(0u32.into(), b"");
    eventually(secs(3), || async { !connected_to(&a, c_id).await }).await;

    let _lift = LiftStall(a.clone());
    a.stall_serve_io(true);
    let (mut stuck, mut busy) = (0usize, 0usize);
    for round in 0..ROUNDS {
        let (conn, _ctl) = raw_conn_reading(&raw, &a).await;
        eventually(secs(3), || connected_to(&a, c_id)).await;
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        hyphen_proto::write_frame(&mut send, &fetch_env(&offer.id, Item::AllFiles(true)))
            .await
            .unwrap();
        send.finish().unwrap();
        let status = tokio::time::timeout(
            Duration::from_secs(1),
            hyphen_proto::read_frame_max(&mut recv, MAX_REQUEST_FRAME),
        )
        .await;
        match status {
            Err(_) => stuck += 1, // granted, its pre-check hangs
            Ok(Ok(Envelope {
                body: Some(Body::FetchResponse(r)),
            })) if r.status == 3 => busy += 1,
            Ok(Ok(_)) => panic!("round {round}: not a Busy answer"),
            Ok(Err(e)) => panic!(
                "round {round}: stuck {stuck}, busy {busy}, stream failed: {e} ({:?})",
                conn.close_reason()
            ),
        }
        // The member goes away: the serve is cancelled with its connection.
        conn.close(0u32.into(), b"");
        eventually(secs(3), || async { !connected_to(&a, c_id).await }).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let stalled = a.serve_io_stalled();
    assert!(
        stalled <= MAX_SERVES_PER_PEER,
        "{stalled} blocking jobs left running (stuck {stuck}, busy {busy})"
    );
    assert_eq!(stuck, MAX_SERVES_PER_PEER, "busy {busy}");
    assert_eq!(busy, ROUNDS - MAX_SERVES_PER_PEER);
    assert_eq!(a.serving(c_id).await, MAX_SERVES_PER_PEER);

    // A member's log is still merged on the blocking pool.
    let (conn, mut ctl) = raw_conn_reading(&raw, &a).await;
    eventually(secs(3), || connected_to(&a, c_id)).await;
    let before = jobs_run(&a).await;
    let log = load_log(da.path(), a.device_id()).entries();
    hyphen_proto::write_frame(&mut ctl, &sync_env(log))
        .await
        .unwrap();
    job_started(&a, before).await;
    merges_idle(&a).await;

    // The disk answers again: the jobs end, the quota comes back.
    a.stall_serve_io(false);
    eventually(secs(5), || async {
        a.serve_io_stalled() == 0 && a.serving(c_id).await == 0
    })
    .await;
    assert_eq!(
        raw_fetch(&conn, &offer.id, Item::AllFiles(true)).await,
        (0, tree_bytes())
    );
    drop((raw, ctl));
}

/// Lifts `stall_serve_closes` when dropped.
struct LiftCloses(NodeHandle);

impl Drop for LiftCloses {
    fn drop(&mut self) {
        self.0.stall_serve_closes(false);
    }
}

/// R2: a share where opens and reads work but closes hang. A member asks for an
/// offer of many files, drops its connection and asks again, many times: each
/// serve waits for its one close before opening the next file, so the closes left
/// running stay within the serve quota (then `Busy`), and a merge still runs on
/// the (small) blocking pool.
#[test]
fn hung_closes_cannot_pile_up_blocking_jobs() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(hung_closes_body());
    rt.shutdown_timeout(Duration::from_secs(10));
}

async fn hung_closes_body() {
    use hyphen_core::transfer::MAX_SERVES_PER_PEER;
    const ROUNDS: usize = 6;
    let ((a, ca, da), (raw, conn0, identity), mut offers) = raw_member(3).await;
    let c_id = identity.device_id();
    let src = tempfile::tempdir().unwrap();
    let files: Vec<PathBuf> = (0..6)
        .map(|i| {
            let f = src.path().join(format!("f{i}.txt"));
            std::fs::write(&f, format!("contenu {i}")).unwrap();
            f
        })
        .collect();
    ca.copy_files(files);
    let offer = tokio::time::timeout(Duration::from_secs(3), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    conn0.close(0u32.into(), b"");
    eventually(secs(3), || async { !connected_to(&a, c_id).await }).await;

    let _lift = LiftCloses(a.clone());
    a.stall_serve_closes(true);
    let (mut granted, mut busy) = (0usize, 0usize);
    for round in 0..ROUNDS {
        let (conn, _ctl) = raw_conn_reading(&raw, &a).await;
        eventually(secs(3), || connected_to(&a, c_id)).await;
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        hyphen_proto::write_frame(&mut send, &fetch_env(&offer.id, Item::AllFiles(true)))
            .await
            .unwrap();
        send.finish().unwrap();
        let status = tokio::time::timeout(
            Duration::from_secs(2),
            hyphen_proto::read_frame_max(&mut recv, MAX_REQUEST_FRAME),
        )
        .await
        .unwrap_or_else(|_| panic!("round {round}: no status"))
        .unwrap();
        match status.body {
            Some(Body::FetchResponse(r)) if r.status == 0 => granted += 1,
            Some(Body::FetchResponse(r)) if r.status == 3 => busy += 1,
            _ => panic!("round {round}: unexpected answer"),
        }
        // Let the serve reach its hung close, then the member goes away.
        tokio::time::sleep(Duration::from_millis(300)).await;
        conn.close(0u32.into(), b"");
        eventually(secs(3), || async { !connected_to(&a, c_id).await }).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stalled = a.serve_closes_stalled();
    assert!(
        stalled <= MAX_SERVES_PER_PEER,
        "{stalled} closes left running (granted {granted}, busy {busy})"
    );
    assert_eq!(granted, MAX_SERVES_PER_PEER, "busy {busy}");
    assert_eq!(busy, ROUNDS - MAX_SERVES_PER_PEER);

    // A member's log is still merged on the blocking pool.
    let (conn, mut ctl) = raw_conn_reading(&raw, &a).await;
    eventually(secs(3), || connected_to(&a, c_id)).await;
    let before = jobs_run(&a).await;
    let log = load_log(da.path(), a.device_id()).entries();
    hyphen_proto::write_frame(&mut ctl, &sync_env(log))
        .await
        .unwrap();
    job_started(&a, before).await;
    merges_idle(&a).await;

    // The closes return: the quota comes back.
    a.stall_serve_closes(false);
    eventually(secs(5), || async {
        a.serve_closes_stalled() == 0 && a.serving(c_id).await == 0
    })
    .await;
    drop((raw, conn, ctl));
}

/// The user's pause cancels a serve whose file check is stuck on the disk: the
/// stream ends at once for the member, but the serve slot stays taken until the
/// blocking work really returns (then it is freed).
#[tokio::test]
async fn a_pause_cancels_a_stuck_serve_whose_slot_waits_for_its_disk_work() {
    let ((a, ca, _da), (_raw, conn, identity), mut offers) = raw_member(3).await;
    let c_id = identity.device_id();
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    let offer = tokio::time::timeout(Duration::from_secs(3), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    let _lift = LiftStall(a.clone());
    a.stall_serve_io(true);
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    hyphen_proto::write_frame(&mut send, &fetch_env(&offer.id, Item::AllFiles(true)))
        .await
        .unwrap();
    send.finish().unwrap();
    eventually(secs(3), || async { a.serve_io_stalled() == 1 }).await;
    a.set_paused(true).await.unwrap();
    // The serve is aborted: its stream is reset, nothing was sent.
    let end = tokio::time::timeout(secs(3), recv.read_to_end(1024))
        .await
        .expect("the serve went on after the pause");
    assert!(end.is_err(), "{end:?}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(a.serving(c_id).await, 1, "freed while its disk work runs");
    a.stall_serve_io(false);
    eventually(secs(3), || async {
        a.serve_io_stalled() == 0 && a.serving(c_id).await == 0
    })
    .await;
    a.set_paused(false).await.unwrap();
}

#[tokio::test]
async fn older_peers_get_no_file_parts() {
    let ((_a, ca, _da), (_raw, _conn, _identity), mut offers) = raw_member(2).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), offers.recv())
            .await
            .is_err(),
        "a files offer reached a 1.2 peer"
    );
    ca.copy(noise_dib(1500, ca.seq() + 1, Some("t")));
    let offer = tokio::time::timeout(Duration::from_secs(20), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    assert_eq!(offer.text.as_deref(), Some("t"));
    assert!(offer.image.is_none() && offer.png.is_none() && offer.files.is_none());
}

#[tokio::test]
async fn revoking_a_peer_stops_its_running_transfer() {
    let [(a, ca, _da), (_b, _cb, _db), (c, cc, _dc)] = three_connected().await;
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("big.bin");
    std::fs::write(&file, noise_bytes(48 * 1024 * 1024, 13)).unwrap();
    ca.copy_files(vec![file]);
    deferred_write(&cc, Duration::from_secs(10), None).await;
    let pasting = {
        let cc = Arc::clone(&cc);
        tokio::spawn(async move { paste(&cc, RenderKind::Files).await })
    };
    eventually(Duration::from_secs(5), || async {
        a.serves_started().await == 1
    })
    .await;
    let revoked = Instant::now();
    a.revoke(c.device_id()).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), pasting)
        .await
        .expect("the transfer went on after the revocation")
        .unwrap();
    assert!(got.is_err(), "a revoked peer got the files: {got:?}");
    assert!(revoked.elapsed() < Duration::from_secs(3));
}

// --- Large file offers ---

/// `config(name)` with the smallest user cap: a copy over 1 MiB is a large one.
fn small_cap(name: &str) -> Config {
    Config {
        file_cap_mib: 1,
        ..config(name)
    }
}

/// `dir/big.bin`, 2 MiB of noise.
fn big_file(dir: &Path) -> PathBuf {
    let big = dir.join("big.bin");
    std::fs::write(&big, noise_bytes(B_BIN_LEN, 5)).unwrap();
    big
}

async fn next_offer(offers: &mut tokio::sync::mpsc::UnboundedReceiver<Offer>) -> Offer {
    tokio::time::timeout(secs(5), offers.recv())
        .await
        .expect("no offer")
        .unwrap()
}

/// Asks twice for file 0 of `offer` while `a` holds its serves, and waits until
/// both are granted (`granted`: the serves `a` has granted in all, then).
async fn two_held_serves(
    a: &NodeHandle,
    conn: &quinn::Connection,
    offer: &Offer,
    granted: usize,
) -> [quinn::RecvStream; 2] {
    let first = open_fetch(conn, &offer.id, Item::FileIndex(0)).await;
    let second = open_fetch(conn, &offer.id, Item::FileIndex(0)).await;
    eventually(secs(3), || async { a.serves_started().await == granted }).await;
    [first, second]
}

/// Both answers: served whole, `len` bytes each (read together).
async fn served_whole([first, second]: [quinn::RecvStream; 2], len: usize) {
    let got = tokio::join!(fetch_answer(first), fetch_answer(second));
    assert_eq!(got, ((0, len), (0, len)));
}

/// A granted serve of a large offer's file takes a slot of the large quota and
/// gives that one back when it ends: it neither takes nor frees a v1 slot.
#[tokio::test]
async fn large_serves_take_and_free_slots_of_their_own_quota() {
    use hyphen_core::transfer::{MAX_LARGE_SERVES_PER_PEER, MAX_SERVES_PER_PEER};
    const _: () = assert!(MAX_LARGE_SERVES_PER_PEER == 2 && MAX_SERVES_PER_PEER == 2);
    const BUSY: (u32, usize) = (3, 0);
    // The cap is there from the start: the first scan already lists the copy as
    // a large one.
    let ((a, ca, _da), (_raw, conn, identity), mut offers) =
        raw_member_of(small_cap("a"), 3, 0, false).await;
    let c_id = identity.device_id();
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(vec![big_file(src.path())]);
    let large = next_offer(&mut offers).await;
    let list = large.files.as_ref().expect("files");
    assert!(list.entries.iter().all(|f| f.blake3.is_empty()));
    // The whole of it is never served.
    assert_eq!(
        raw_fetch(&conn, &large.id, Item::AllFiles(true)).await,
        (4, 0)
    );

    // Two large serves held: a third is Busy. They end: their slots come back.
    a.hold_serves(true).await;
    let held = two_held_serves(&a, &conn, &large, 2).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(0)).await, BUSY);
    a.hold_serves(false).await;
    served_whole(held, B_BIN_LEN).await;
    eventually(secs(3), || async { a.serving(c_id).await == 0 }).await;
    a.hold_serves(true).await;
    let held_large = two_held_serves(&a, &conn, &large, 4).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(0)).await, BUSY);

    // With both large slots taken (by serves that outlive their offer), the v1
    // quota is untouched.
    let note = src.path().join("note.txt");
    std::fs::write(&note, NOTE).unwrap();
    ca.copy_files(vec![note]);
    let v1 = next_offer(&mut offers).await;
    let held_v1 = two_held_serves(&a, &conn, &v1, 6).await;
    assert_eq!(raw_fetch(&conn, &v1.id, Item::FileIndex(0)).await, BUSY);
    assert_eq!(a.serving(c_id).await, 4);
    a.hold_serves(false).await;
    served_whole(held_large, B_BIN_LEN).await;
    served_whole(held_v1, NOTE.len()).await;
    eventually(secs(3), || async { a.serving(c_id).await == 0 }).await;
    // The v1 slots came back too.
    a.hold_serves(true).await;
    let held = two_held_serves(&a, &conn, &v1, 8).await;
    a.hold_serves(false).await;
    served_whole(held, NOTE.len()).await;
}

// --- Large file offers on the receiver: virtual files ---

/// A paste of file `index` of the virtual files on `fake`, read to its end by
/// another application (blocking, off the runtime).
async fn paste_virtual(fake: &Arc<FakeClipboard>, index: usize) -> Result<Vec<u8>, FetchFailure> {
    let fake = Arc::clone(fake);
    tokio::task::spawn_blocking(move || fake.paste_virtual(index))
        .await
        .unwrap()
}

/// File `index` of virtual files an application holds, read to its end
/// (blocking, off the runtime).
async fn read_held(held: &Arc<FakeVirtual>, index: usize) -> Result<Vec<u8>, FetchFailure> {
    let held = Arc::clone(held);
    tokio::task::spawn_blocking(move || held.read(index))
        .await
        .unwrap()
}

/// Opens file `index` of `held` and reads its first bytes: the paste is then
/// under way, its stream left open.
async fn start_reading(held: &Arc<FakeVirtual>, index: usize) -> Box<dyn FileStream> {
    let held = Arc::clone(held);
    tokio::task::spawn_blocking(move || {
        let mut file = held.open.open(held.offer, index).expect("open");
        let mut block = vec![0u8; 64 * 1024];
        assert!(file.read(&mut block).expect("first read") > 0);
        file
    })
    .await
    .unwrap()
}

/// The rest of a stream `start_reading` opened, to its end: the bytes read.
async fn read_rest(mut file: Box<dyn FileStream>) -> Result<usize, FetchFailure> {
    tokio::task::spawn_blocking(move || {
        let mut block = vec![0u8; 64 * 1024];
        let mut total = 0;
        loop {
            match file.read(&mut block)? {
                0 => return Ok(total),
                n => total += n,
            }
        }
    })
    .await
    .unwrap()
}

/// `dir/huge.bin`: 16 MiB of noise, far more than a stream and QUIC buffer, so
/// that a serve of it is still running while its reader waits.
fn huge_file(dir: &Path) -> PathBuf {
    let huge = dir.join("huge.bin");
    std::fs::write(&huge, noise_bytes(16 * 1024 * 1024, 23)).unwrap();
    huge
}

/// `a` (sharing `file`, over the cap of both sides) and `b` (holding it as virtual
/// files, held by an application), paired with these settings.
async fn held_large_offer(
    b_config: Config,
    file: impl FnOnce(&Path) -> PathBuf,
) -> (Spawned, Spawned, TempDir, Arc<FakeVirtual>) {
    let ((a, ca, da), (b, cb, db)) = paired_with(small_cap("a"), b_config).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(vec![file(src.path())]);
    virtual_write(&cb, secs(5), None).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    ((a, ca, da), (b, cb, db), src, held)
}

/// A received offer over the cap of both sides is placed as virtual files: pasted
/// as a stream, byte for byte, nothing downloaded before nor under `recus`.
#[tokio::test]
async fn large_file_is_pasted_as_a_virtual_file() {
    let ((a, ca, _da), (_b, cb, db)) = paired_with(small_cap("a"), small_cap("b")).await;
    let src = tempfile::tempdir().unwrap();
    let big = src.path().join("big.bin");
    std::fs::write(&big, noise_bytes(3 * 1024 * 1024, 11)).unwrap();
    ca.copy_files(vec![big.clone()]);
    virtual_write(&cb, secs(5), None).await;
    assert_eq!(cb.on_demand_kind(), Some("virtual"));
    assert_eq!(a.serves_started().await, 0, "fetched before the paste");

    let got = paste_virtual(&cb, 0).await.unwrap();
    assert!(got == std::fs::read(&big).unwrap(), "pasted bytes differ");
    assert_eq!(a.serves_started().await, 1);
    assert_eq!(offer_folders(&db), 0);
}

/// A large folder is listed whole (folders, subfolders, files) and each file is
/// read on its own.
#[tokio::test]
async fn large_folder_is_read_file_by_file() {
    use hyphen_core::transfer::manifest::EntryKind;
    let ((a, ca, _da), (_b, cb, db)) = paired_with(small_cap("a"), small_cap("b")).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    virtual_write(&cb, secs(5), None).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    let dirs: Vec<&[String]> = held
        .manifest
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::Dir)
        .map(|e| e.path.as_slice())
        .collect();
    assert_eq!(
        dirs,
        [
            &["Photos".to_string()][..],
            &["Photos".into(), "sub".into()][..]
        ]
    );
    let files: Vec<PathBuf> = held
        .manifest
        .files()
        .map(|(path, _, _)| path.iter().fold(src.path().to_path_buf(), |p, c| p.join(c)))
        .collect();
    assert_eq!(files.len(), 3);
    for (index, path) in files.iter().enumerate() {
        let got = read_held(&held, index).await.unwrap();
        assert!(got == std::fs::read(path).unwrap(), "file {index} differs");
    }
    assert_eq!(a.serves_started().await, 3);
    assert_eq!(offer_folders(&db), 0);
}

/// `immediat` downloads nothing of a large offer: it is placed as virtual files.
#[tokio::test]
async fn large_offer_is_virtual_even_in_immediate_mode() {
    let b_config = Config {
        file_transfer: FileTransfer::Immediat,
        ..small_cap("b")
    };
    let ((a, ca, _da), (_b, cb, db)) = paired_with(small_cap("a"), b_config).await;
    let src = tempfile::tempdir().unwrap();
    let big = big_file(src.path());
    ca.copy_files(vec![big.clone()]);
    virtual_write(&cb, secs(5), None).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(a.serves_started().await, 0, "downloaded at reception");
    assert_eq!(offer_folders(&db), 0);
    let got = paste_virtual(&cb, 0).await.unwrap();
    assert!(got == std::fs::read(&big).unwrap(), "pasted bytes differ");
}

/// With large files off, a receiver ignores a large offer as over its cap.
#[tokio::test]
async fn large_files_off_on_the_receiver_skips_the_offer() {
    let b_config = Config {
        large_files: false,
        ..small_cap("b")
    };
    let ((a, ca, _da), (b, cb, db)) = paired_with(small_cap("a"), b_config).await;
    let mut events = b.events();
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(vec![big_file(src.path())]);
    expect_event(&mut events, secs(5), |e| {
        *e == NodeEvent::Skipped(SkipReason::OverUserCap)
    })
    .await;
    assert_eq!(cb.on_demand_kind(), None);
    assert_eq!(a.serves_started().await, 0);
    assert_eq!(offer_folders(&db), 0);
}

/// A file changed on the source since the copy is not pasted: `Changed`, and the
/// receiver says so.
#[tokio::test]
async fn source_change_fails_the_paste() {
    let ((_a, ca, _da), (b, cb, _db)) = paired_with(small_cap("a"), small_cap("b")).await;
    let src = tempfile::tempdir().unwrap();
    let big = big_file(src.path());
    ca.copy_files(vec![big.clone()]);
    virtual_write(&cb, secs(5), None).await;
    std::fs::write(&big, noise_bytes(B_BIN_LEN + 1, 6)).unwrap();
    let mut events = b.events();
    assert_eq!(
        paste_virtual(&cb, 0).await.err(),
        Some(FetchFailure::Changed)
    );
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::TransferFailed(FetchFailure::Changed)
    })
    .await;
}

/// Up to the cap, files keep the version 1 path (delayed formats, downloaded).
#[tokio::test]
async fn small_files_keep_the_v1_path() {
    let ((_a, ca, _da), (_b, cb, _db)) = paired_with(small_cap("a"), small_cap("b")).await;
    let src = tempfile::tempdir().unwrap();
    let note = src.path().join("note.txt");
    std::fs::write(&note, NOTE).unwrap();
    ca.copy_files(vec![note.clone()]);
    deferred_write(&cb, secs(5), None).await;
    assert_eq!(cb.on_demand_kind(), Some("deferred"));
    let got = files_of(paste(&cb, RenderKind::Files).await);
    assert_same(&note, &got[0]);
}

/// The receiver's pause cuts a paste under way: `SourceGone`, said once, and the
/// source's serve ends.
#[tokio::test]
async fn receiver_pause_fails_a_virtual_paste() {
    let ((a, _ca, _da), (b, _cb, _db), _src, held) =
        held_large_offer(small_cap("b"), huge_file).await;
    let file = start_reading(&held, 0).await;
    let b_id = b.device_id();
    eventually(secs(3), || async { a.serving(b_id).await == 1 }).await;
    let mut events = b.events();
    b.set_paused(true).await.unwrap();
    assert_eq!(read_rest(file).await, Err(FetchFailure::SourceGone));
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::TransferFailed(FetchFailure::SourceGone)
    })
    .await;
    eventually(secs(5), || async { a.serving(b_id).await == 0 }).await;
}

/// Virtual files an application still holds open nothing while the receiver is
/// paused: nothing is asked of the source.
#[tokio::test]
async fn a_receiver_pause_refuses_a_held_object() {
    let ((a, _ca, _da), (b, _cb, _db), _src, held) =
        held_large_offer(small_cap("b"), big_file).await;
    let before = a.serves_started().await;
    b.set_paused(true).await.unwrap();
    assert_eq!(
        read_held(&held, 0).await.err(),
        Some(FetchFailure::SourceGone)
    );
    assert_eq!(a.serves_started().await, before);
}

/// Nor once the receiver switched sharing with the source off.
#[tokio::test]
async fn a_source_switched_off_cannot_be_read() {
    let ((a, _ca, _da), (b, _cb, _db), _src, held) =
        held_large_offer(small_cap("b"), big_file).await;
    let before = a.serves_started().await;
    b.set_peer_sharing(a.device_id(), false).await.unwrap();
    assert_eq!(
        read_held(&held, 0).await.err(),
        Some(FetchFailure::SourceGone)
    );
    assert_eq!(a.serves_started().await, before);
}

/// Virtual files of an author revoked while it is not connected leave the
/// clipboard, as a v1 offer of it would.
#[tokio::test]
async fn a_revoked_disconnected_source_is_withdrawn() {
    let [(a, ca, _da), (b, cb, _db), (c, _cc, _dc)] = three_connected().await;
    for node in [&a, &b] {
        let capped = Config {
            file_cap_mib: 1,
            ..node.config().await
        };
        node.apply_config(capped).await.unwrap();
    }
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(vec![big_file(src.path())]);
    virtual_write(&cb, secs(5), None).await;
    let a_id = a.device_id();
    b.block_peer(a_id, true).await;
    eventually(secs(3), || async { !connected_to(&b, a_id).await }).await;
    assert_eq!(cb.on_demand_kind(), Some("virtual"));
    c.revoke(a_id).await.unwrap();
    eventually(secs(5), || async { cb.on_demand_kind().is_none() }).await;
}

/// Switching large files off cuts a paste under way: `SourceGone`.
#[tokio::test]
async fn large_files_switched_off_cuts_a_running_virtual_read() {
    let ((a, _ca, _da), (b, _cb, _db), _src, held) =
        held_large_offer(small_cap("b"), huge_file).await;
    let file = start_reading(&held, 0).await;
    let b_id = b.device_id();
    eventually(secs(3), || async { a.serving(b_id).await == 1 }).await;
    let off = Config {
        large_files: false,
        ..b.config().await
    };
    b.apply_config(off).await.unwrap();
    assert_eq!(read_rest(file).await, Err(FetchFailure::SourceGone));
    eventually(secs(5), || async { a.serving(b_id).await == 0 }).await;
    // Nor is anything opened any more.
    assert_eq!(
        read_held(&held, 0).await.err(),
        Some(FetchFailure::SourceGone)
    );
}

/// Virtual files an application holds stay readable once another offer
/// replaced them on the clipboard of the receiver (the source, whose own offer
/// is unchanged since it takes nothing from `c`, still serves them). A source
/// whose offer was replaced too: see the "protected paste" tests below.
#[tokio::test]
async fn a_held_virtual_object_reads_after_a_new_copy() {
    let [(a, ca, _da), (b, cb, _db), (c, cc, _dc)] = three_connected().await;
    for node in [&a, &b] {
        let capped = Config {
            file_cap_mib: 1,
            ..node.config().await
        };
        node.apply_config(capped).await.unwrap();
    }
    // a takes nothing from c: its offer stays the one a serves.
    a.set_peer_sharing(c.device_id(), false).await.unwrap();
    let src = tempfile::tempdir().unwrap();
    let big = big_file(src.path());
    ca.copy_files(vec![big.clone()]);
    virtual_write(&cb, secs(5), None).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    cc.copy_text("newer");
    eventually(secs(5), || async {
        cb.current_text().as_deref() == Some("newer")
    })
    .await;
    assert_eq!(cb.on_demand_kind(), None);
    let got = read_held(&held, 0).await.unwrap();
    assert!(got == std::fs::read(&big).unwrap(), "pasted bytes differ");
}

// --- Protected paste on the source: a replaced large offer, still pulled ---

/// Fetch status `Gone`.
const GONE: (u32, usize) = (1, 0);
/// A file of `big_files`, WHOLE whole.
const WHOLE: (u32, usize) = (0, B_BIN_LEN);

/// `n` files `dir/big<i>.bin`, 2 MiB of noise each (over a 1 MiB cap together).
fn big_files(dir: &Path, n: usize) -> Vec<PathBuf> {
    (0..n)
        .map(|i| {
            let path = dir.join(format!("big{i}.bin"));
            std::fs::write(&path, noise_bytes(B_BIN_LEN, 31 + i as u64)).unwrap();
            path
        })
        .collect()
}

/// Asserts file `index` of `held` reads as `path`'s content.
async fn reads_as(held: &Arc<FakeVirtual>, index: usize, path: &Path) {
    let got = read_held(held, index).await;
    let got = got.unwrap_or_else(|e| panic!("file {index} not read: {e:?}"));
    assert!(got == std::fs::read(path).unwrap(), "file {index} differs");
}

/// `a` (cap 1 MiB, sharing `n` files of 2 MiB: a large offer) and a raw member
/// `c`; `c` has pulled file 0, then `a` copied text: the large offer is
/// replaced, and protected for `c` only.
async fn retired_for_raw_member(
    n: usize,
) -> (
    Spawned,
    (Transport, quinn::Connection, Identity),
    tokio::sync::mpsc::UnboundedReceiver<Offer>,
    TempDir,
    Offer,
) {
    let ((a, ca, da), (raw, conn, identity), mut offers) =
        raw_member_of(small_cap("a"), 3, 0, false).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(big_files(src.path(), n));
    let large = next_offer(&mut offers).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(0)).await, WHOLE);
    ca.copy_text("newer");
    // a handled the copy: its offer reached c.
    let text = next_offer(&mut offers).await;
    assert_eq!(text.text.as_deref(), Some("newer"));
    ((a, ca, da), (raw, conn, identity), offers, src, large)
}

/// A copy on the source while a large paste is under way: the receiver still
/// gets the next files of the paste.
#[tokio::test]
async fn copy_on_the_source_during_a_paste_lets_it_finish() {
    let ((_a, ca, _da), (_b, cb, _db)) = paired_with(small_cap("a"), small_cap("b")).await;
    let src = tempfile::tempdir().unwrap();
    let files = big_files(src.path(), 2);
    ca.copy_files(files.clone());
    virtual_write(&cb, secs(5), None).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    reads_as(&held, 0, &files[0]).await;
    ca.copy_text("newer");
    eventually(secs(5), || async {
        cb.current_text().as_deref() == Some("newer")
    })
    .await;
    reads_as(&held, 1, &files[1]).await;
}

/// The source's large offer replaced by a received offer, of a third member or
/// of the receiver itself: the paste goes on.
#[tokio::test]
async fn copy_on_the_receiver_or_a_third_peer_lets_the_paste_finish() {
    let [(a, ca, _da), (b, cb, _db), (c, cc, _dc)] = three_connected().await;
    for node in [&a, &b, &c] {
        let capped = Config {
            file_cap_mib: 1,
            ..node.config().await
        };
        node.apply_config(capped).await.unwrap();
    }
    let src = tempfile::tempdir().unwrap();
    // A third member's copy.
    std::fs::create_dir_all(src.path().join("first")).unwrap();
    let first = big_files(&src.path().join("first"), 2);
    ca.copy_files(first.clone());
    let offer = virtual_write(&cb, secs(5), None).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    reads_as(&held, 0, &first[0]).await;
    cc.copy_text("third");
    eventually(secs(5), || async {
        ca.current_text().as_deref() == Some("third")
    })
    .await;
    reads_as(&held, 1, &first[1]).await;

    // The receiver's own copy.
    std::fs::create_dir_all(src.path().join("second")).unwrap();
    let second = big_files(&src.path().join("second"), 2);
    ca.copy_files(second.clone());
    virtual_write(&cb, secs(5), Some(offer)).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    reads_as(&held, 0, &second[0]).await;
    cb.copy_text("mine");
    eventually(secs(5), || async {
        ca.current_text().as_deref() == Some("mine")
    })
    .await;
    reads_as(&held, 1, &second[1]).await;
}

/// The protection is for the member pulling the replaced offer only: another
/// member asking for it gets `Gone`, as in version 1.
#[tokio::test]
async fn another_peer_cannot_use_a_retired_offer() {
    let [(a, ca, _da), (b, cb, _db), (c, cc, _dc)] = three_connected().await;
    for node in [&a, &b, &c] {
        let capped = Config {
            file_cap_mib: 1,
            ..node.config().await
        };
        node.apply_config(capped).await.unwrap();
    }
    let src = tempfile::tempdir().unwrap();
    let files = big_files(src.path(), 2);
    ca.copy_files(files.clone());
    virtual_write(&cb, secs(5), None).await;
    virtual_write(&cc, secs(5), None).await;
    let held_b = Arc::new(cb.hold_virtual().expect("virtual files on b"));
    let held_c = Arc::new(cc.hold_virtual().expect("virtual files on c"));
    reads_as(&held_b, 0, &files[0]).await;
    ca.copy_text("newer");
    eventually(secs(5), || async {
        cb.current_text().as_deref() == Some("newer")
            && cc.current_text().as_deref() == Some("newer")
    })
    .await;
    assert_eq!(
        read_held(&held_c, 1).await.err(),
        Some(FetchFailure::SourceGone)
    );
    reads_as(&held_b, 1, &files[1]).await;
}

/// The protection lasts while the member pulls: past the grace after its last
/// serve, the replaced offer is `Gone`.
#[tokio::test]
async fn a_retired_offer_expires_after_the_grace() {
    let grace = secs(2);
    let ((a, _ca, _da), (_raw, conn, _identity), _offers, _src, large) =
        retired_for_raw_member(3).await;
    a.set_pull_grace(grace).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(1)).await, WHOLE);
    tokio::time::sleep(grace * 2).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(2)).await, GONE);
}

/// The source's pause cuts a large serve under way (regression guard: every
/// stop of sharing already aborts the serves).
#[tokio::test]
async fn pause_cuts_a_running_large_serve() {
    let ((a, _ca, _da), (b, _cb, _db), _src, held) =
        held_large_offer(small_cap("b"), huge_file).await;
    let file = start_reading(&held, 0).await;
    let b_id = b.device_id();
    eventually(secs(3), || async { a.serving(b_id).await == 1 }).await;
    a.set_paused(true).await.unwrap();
    assert_eq!(read_rest(file).await, Err(FetchFailure::SourceGone));
    eventually(secs(5), || async { a.serving(b_id).await == 0 }).await;
}

/// A pause ends the protection: resuming within the grace does not make the
/// replaced offer servable again.
#[tokio::test]
async fn pause_then_resume_does_not_revive_a_retired_offer() {
    let ((a, _ca, _da), (_raw, conn, _identity), _offers, _src, large) =
        retired_for_raw_member(3).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(1)).await, WHOLE);
    a.set_paused(true).await.unwrap();
    a.set_paused(false).await.unwrap();
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(2)).await, GONE);
}

/// Switching sharing with the pulling member off ends its protection: switched
/// back on within the grace, it gets `Gone`.
#[tokio::test]
async fn switching_a_puller_off_drops_its_protection() {
    let ((a, _ca, _da), (_raw, conn, identity), _offers, _src, large) =
        retired_for_raw_member(3).await;
    let c_id = identity.device_id();
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(1)).await, WHOLE);
    a.set_peer_sharing(c_id, false).await.unwrap();
    a.set_peer_sharing(c_id, true).await.unwrap();
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(2)).await, GONE);
}

/// Switching large files off on the source cuts a large serve under way (the
/// receiver stays shareable).
#[tokio::test]
async fn large_files_off_on_the_source_cuts_a_running_large_serve() {
    let ((a, _ca, _da), (b, _cb, _db), _src, held) =
        held_large_offer(small_cap("b"), huge_file).await;
    let file = start_reading(&held, 0).await;
    let b_id = b.device_id();
    eventually(secs(3), || async { a.serving(b_id).await == 1 }).await;
    let off = Config {
        large_files: false,
        ..a.config().await
    };
    a.apply_config(off).await.unwrap();
    assert_eq!(read_rest(file).await, Err(FetchFailure::SourceGone));
    eventually(secs(5), || async { a.serving(b_id).await == 0 }).await;
}

/// And ends the protection: switched back on within the grace, the replaced
/// offer is `Gone`.
#[tokio::test]
async fn large_files_off_on_the_source_drops_a_retired_offer() {
    let ((a, _ca, _da), (_raw, conn, _identity), _offers, _src, large) =
        retired_for_raw_member(3).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(1)).await, WHOLE);
    for on in [false, true] {
        let changed = Config {
            large_files: on,
            ..a.config().await
        };
        a.apply_config(changed).await.unwrap();
    }
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(2)).await, GONE);
}

/// Text-only mode on the source ends the protection too: switched back off
/// within the grace, the replaced offer is `Gone`.
#[tokio::test]
async fn text_only_on_the_source_drops_a_retired_offer() {
    let ((a, _ca, _da), (_raw, conn, _identity), _offers, _src, large) =
        retired_for_raw_member(3).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(1)).await, WHOLE);
    for on in [true, false] {
        let changed = Config {
            text_only: on,
            ..a.config().await
        };
        a.apply_config(changed).await.unwrap();
    }
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(2)).await, GONE);
}

/// The protection ends with the member's last connection: once it reconnects,
/// within the grace, the replaced offer is `Gone`.
#[tokio::test]
async fn the_last_connection_closing_drops_a_retired_offer() {
    let ((a, _ca, _da), (raw, conn, identity), _offers, _src, large) =
        retired_for_raw_member(3).await;
    let c_id = identity.device_id();
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(1)).await, WHOLE);
    conn.close(0u32.into(), b"");
    eventually(secs(3), || async { !connected_to(&a, c_id).await }).await;
    let (conn, _ctl) = raw_conn_reading(&raw, &a).await;
    eventually(secs(3), || connected_to(&a, c_id)).await;
    assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(2)).await, GONE);
}

/// At most `MAX_RETIRED_OFFERS` (8) replaced offers are kept for their pastes:
/// a ninth drops the oldest, the others are still served.
#[tokio::test]
async fn only_the_newest_retired_offers_are_kept() {
    const MAX_RETIRED_OFFERS: usize = 8;
    let ((_a, ca, _da), (_raw, conn, _identity), mut offers) =
        raw_member_of(small_cap("a"), 3, 0, false).await;
    let src = tempfile::tempdir().unwrap();
    let mut pulled = Vec::new();
    for i in 0..=MAX_RETIRED_OFFERS {
        // Each large offer, pulled, is replaced by the next copy.
        let dir = src.path().join(i.to_string());
        std::fs::create_dir(&dir).unwrap();
        ca.copy_files(big_files(&dir, 2));
        let large = next_offer(&mut offers).await;
        assert!(large.files.is_some(), "copy {i}");
        assert_eq!(raw_fetch(&conn, &large.id, Item::FileIndex(0)).await, WHOLE);
        pulled.push(large);
    }
    ca.copy_text("newer");
    let text = next_offer(&mut offers).await;
    assert_eq!(text.text.as_deref(), Some("newer"));
    assert_eq!(
        raw_fetch(&conn, &pulled[0].id, Item::FileIndex(1)).await,
        GONE
    );
    for (i, large) in pulled.iter().enumerate().skip(1) {
        let got = raw_fetch(&conn, &large.id, Item::FileIndex(1)).await;
        assert_eq!(got, WHOLE, "retired offer {i}");
    }
}

/// The receiver's shutdown fails every virtual file being read, also one whose
/// bytes all arrived but were not all read yet, and opens nothing afterwards.
#[tokio::test]
async fn shutdown_cuts_the_virtual_files_being_read() {
    let ((a, _ca, _da), (b, _cb, _db), _src, held) = held_large_offer(small_cap("b"), |dir| {
        let folder = dir.join("Folder");
        std::fs::create_dir(&folder).unwrap();
        // Over b's 1 MiB cap, within a stream's queue.
        std::fs::write(folder.join("small.bin"), noise_bytes(1536 * 1024, 61)).unwrap();
        huge_file(&folder);
        folder
    })
    .await;
    let index = |name: &str| {
        held.manifest
            .files()
            .position(|(path, _, _)| path.last().map(String::as_str) == Some(name))
            .unwrap()
    };
    let (small, huge) = (index("small.bin"), index("huge.bin"));
    let b_id = b.device_id();
    let huge_file = start_reading(&held, huge).await;
    let small_file = start_reading(&held, small).await;
    // The small file's serve is over: all its bytes went out, only the huge
    // file's serve still waits for its reader.
    eventually(secs(5), || async { a.serving(b_id).await == 1 }).await;
    tokio::time::sleep(secs(1) / 2).await;
    tokio::time::timeout(secs(10), b.shutdown())
        .await
        .expect("the shutdown hung");
    assert_eq!(read_rest(small_file).await, Err(FetchFailure::SourceGone));
    assert_eq!(read_rest(huge_file).await, Err(FetchFailure::SourceGone));
    assert_eq!(
        read_held(&held, small).await.err(),
        Some(FetchFailure::SourceGone)
    );
}

/// The receiver opens at most `MAX_LARGE_SERVES_PER_PEER` unfinished virtual
/// streams per source, whatever the offer: one more is `Busy` at once, without
/// asking the source (whose quota for it would still have room here).
#[tokio::test]
async fn the_receiver_caps_its_virtual_streams_per_source() {
    use hyphen_core::transfer::MAX_LARGE_SERVES_PER_PEER;
    const _: () = assert!(MAX_LARGE_SERVES_PER_PEER == 2);
    // Within `a`'s cap, over `b`'s: an ordinary offer for `a` (version 1 quota),
    // virtual files for `b`.
    let ((a, ca, _da), (b, cb, _db)) = paired_with(config("a"), small_cap("b")).await;
    let src = tempfile::tempdir().unwrap();
    let folder = src.path().join("Huge");
    std::fs::create_dir(&folder).unwrap();
    for i in 0..2 {
        let path = folder.join(format!("huge{i}.bin"));
        std::fs::write(&path, noise_bytes(16 * 1024 * 1024, 40 + i)).unwrap();
    }
    ca.copy_files(vec![folder]);
    let first_offer = virtual_write(&cb, secs(10), None).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    let first = start_reading(&held, 0).await;
    let second = start_reading(&held, 1).await;
    let b_id = b.device_id();
    eventually(secs(3), || async { a.serving(b_id).await == 2 }).await;

    // A large offer of `a` now (its cap lowered): the source's large quota is
    // free, but the receiver already reads two streams of `a`.
    let capped = Config {
        file_cap_mib: 1,
        ..a.config().await
    };
    a.apply_config(capped).await.unwrap();
    ca.copy_files(vec![big_file(src.path())]);
    virtual_write(&cb, secs(5), Some(first_offer)).await;
    let large = Arc::new(cb.hold_virtual().expect("virtual files"));
    let asked = a.serves_started().await;
    assert_eq!(read_held(&large, 0).await.err(), Some(FetchFailure::Busy));
    assert_eq!(a.serves_started().await, asked, "the source was asked");
    // One ends: room for another.
    drop(first);
    eventually(secs(5), || async { a.serving(b_id).await == 1 }).await;
    reads_as(&large, 0, &src.path().join("big.bin")).await;
    drop(second);
}

/// Virtual files an application holds belong to the group they were placed in:
/// after the receiver left it and paired with the source again, they open
/// nothing (`SourceGone`) and nothing is asked of the source.
#[tokio::test]
async fn a_held_virtual_object_is_refused_after_leaving_and_rejoining() {
    let ((a, _ca, _da), (b, _cb, _db), _src, held) =
        held_large_offer(small_cap("b"), big_file).await;
    let b_id = b.device_id();
    b.leave_group().await.unwrap();
    eventually(secs(3), || async { !connected_to(&a, b_id).await }).await;
    pair(&a, &b).await;
    eventually(secs(3), || async {
        connected_to(&a, b_id).await && connected_to(&b, a.device_id()).await
    })
    .await;
    let before = a.serves_started().await;
    assert_eq!(
        read_held(&held, 0).await.err(),
        Some(FetchFailure::SourceGone)
    );
    assert_eq!(a.serves_started().await, before);
}

/// A serve cancelled while its file close hangs reports its end late: by then
/// its member pulls again (a new pull), and that late end neither ends nor
/// shortens the new pull's protection.
#[tokio::test]
async fn a_late_serve_done_does_not_shorten_a_new_pull() {
    let grace = secs(1);
    let ((a, ca, _da), (_raw, conn, identity), mut offers) =
        raw_member_of(small_cap("a"), 3, 0, false).await;
    let c_id = identity.device_id();
    a.set_pull_grace(grace).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(big_files(src.path(), 3));
    let large = next_offer(&mut offers).await;

    // File 0's serve hangs on its close, then is cancelled: its slot (and its
    // report) waits for the close.
    let _lift = LiftCloses(a.clone());
    a.stall_serve_closes(true);
    let mut first = open_fetch(&conn, &large.id, Item::FileIndex(0)).await;
    let reading = tokio::spawn(async move {
        let _ = first.read_to_end(64 * 1024 * 1024).await;
    });
    eventually(secs(5), || async { a.serve_closes_stalled() == 1 }).await;
    a.set_peer_sharing(c_id, false).await.unwrap();
    a.set_peer_sharing(c_id, true).await.unwrap();
    tokio::time::timeout(secs(3), reading)
        .await
        .expect("the cancelled serve went on")
        .unwrap();
    assert_eq!(a.serving(c_id).await, 1, "freed before its close returned");

    // A new pull: file 1, held. Then the old serve's close returns.
    a.hold_serves(true).await;
    let started = a.serves_started().await;
    let second = open_fetch(&conn, &large.id, Item::FileIndex(1)).await;
    eventually(secs(3), || async {
        a.serves_started().await == started + 1
    })
    .await;
    a.stall_serve_closes(false);
    eventually(secs(5), || async {
        a.serve_closes_stalled() == 0 && a.serving(c_id).await == 1
    })
    .await;

    // The offer is replaced while file 1 is still WHOLE; well past the grace,
    // the next file is still WHOLE to the member pulling it.
    ca.copy_text("newer");
    let text = next_offer(&mut offers).await;
    assert_eq!(text.text.as_deref(), Some("newer"));
    tokio::time::sleep(grace * 3).await;
    let third = open_fetch(&conn, &large.id, Item::FileIndex(2)).await;
    a.hold_serves(false).await;
    let got = tokio::join!(fetch_answer(second), fetch_answer(third));
    assert_eq!(got, (WHOLE, WHOLE));
}

/// Item B: received files copied again as a large offer are served from the
/// receive folder; a local copy and a received offer replacing it while a member
/// pulls it purge received folders, but not that one, while the protection
/// lasts. Once it ended, the next purge removes it.
#[tokio::test]
async fn a_protected_paste_of_received_files_keeps_their_folder() {
    let s = time_scale();
    let ((a, ca, da), (b, cb, _db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    let files = big_files(src.path(), 3);
    // Through the version 1 path first: within both caps, hashed, downloaded.
    cb.copy_files(files.clone());
    let offer = deferred_write(&ca, secs(5), None).await;
    let got = files_of(paste(&ca, RenderKind::Files).await);
    let folder = received_folder(&da, offer);
    assert!(got.iter().all(|p| p.starts_with(&folder)));

    // `a` lowers its cap and copies the received files again: a large offer.
    let capped = Config {
        file_cap_mib: 1,
        ..a.config().await
    };
    a.apply_config(capped).await.unwrap();
    let grace = secs(2) * s;
    a.set_pull_grace(grace).await;
    ca.copy_files(got.clone());
    virtual_write(&cb, secs(5), None).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    reads_as(&held, 0, &files[0]).await;

    // A local copy on `a`, then a received one (from `b`): each purges.
    ca.copy_text("newer");
    eventually(secs(5), || async {
        cb.current_text().as_deref() == Some("newer")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(folder.exists(), "purged under a protected paste");
    reads_as(&held, 1, &files[1]).await;
    cb.copy_text("mine");
    eventually(secs(5), || async {
        ca.current_text().as_deref() == Some("mine")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(folder.exists(), "purged under a protected paste");
    reads_as(&held, 2, &files[2]).await;

    // The protection ends with the grace: the next purge takes the folder.
    tokio::time::sleep(grace + secs(1)).await;
    ca.copy_text("later");
    eventually(secs(5), || async { !folder.exists() }).await;
    drop(b);
}

/// `a` (started with `a_config`) shares three small notes (an ordinary, hashed
/// offer) with a raw member `c`, which pulls file 0; then `a` copies text.
async fn ordinary_offer_replaced(
    a_config: Config,
) -> (
    Spawned,
    (Transport, quinn::Connection, Identity),
    TempDir,
    Offer,
) {
    let ((a, ca, da), (raw, conn, identity), mut offers) =
        raw_member_of(a_config, 3, 0, false).await;
    let src = tempfile::tempdir().unwrap();
    let notes: Vec<PathBuf> = (0..3)
        .map(|i| {
            let path = src.path().join(format!("note{i}.txt"));
            std::fs::write(&path, NOTE).unwrap();
            path
        })
        .collect();
    ca.copy_files(notes);
    let small = next_offer(&mut offers).await;
    assert!(small
        .files
        .as_ref()
        .expect("files")
        .entries
        .iter()
        .all(|f| !f.blake3.is_empty()));
    assert_eq!(
        raw_fetch(&conn, &small.id, Item::FileIndex(0)).await,
        (0, NOTE.len())
    );
    ca.copy_text("newer");
    let text = next_offer(&mut offers).await;
    assert_eq!(text.text.as_deref(), Some("newer"));
    ((a, ca, da), (raw, conn, identity), src, small)
}

/// Item D: an ordinary offer pulled file by file (by a receiver whose own cap
/// makes it virtual files) is protected for that member like a large one; a
/// request for all its files after the replacement is `Gone`, as in version 1.
#[tokio::test]
async fn a_per_file_puller_of_an_ordinary_offer_is_protected() {
    let (_a, (_raw, conn, _identity), _src, small) = ordinary_offer_replaced(config("a")).await;
    assert_eq!(
        raw_fetch(&conn, &small.id, Item::FileIndex(1)).await,
        (0, NOTE.len())
    );
    assert_eq!(
        raw_fetch(&conn, &small.id, Item::AllFiles(true)).await,
        GONE
    );
    assert_eq!(
        raw_fetch(&conn, &small.id, Item::FileIndex(2)).await,
        (0, NOTE.len())
    );
}

/// Item D: the protection of an ordinary offer is for its puller only: another
/// member reading it after the replacement gets `Gone` (`SourceGone`).
#[tokio::test]
async fn another_peer_cannot_use_a_retired_ordinary_offer() {
    let [(a, ca, _da), (b, cb, _db), (c, cc, _dc)] = three_connected().await;
    // Only the receivers have a small cap: the offer is an ordinary one for `a`.
    for node in [&b, &c] {
        let capped = Config {
            file_cap_mib: 1,
            ..node.config().await
        };
        node.apply_config(capped).await.unwrap();
    }
    let src = tempfile::tempdir().unwrap();
    let files = big_files(src.path(), 2);
    ca.copy_files(files.clone());
    virtual_write(&cb, secs(5), None).await;
    virtual_write(&cc, secs(5), None).await;
    let held_b = Arc::new(cb.hold_virtual().expect("virtual files on b"));
    let held_c = Arc::new(cc.hold_virtual().expect("virtual files on c"));
    reads_as(&held_b, 0, &files[0]).await;
    ca.copy_text("newer");
    eventually(secs(5), || async {
        cb.current_text().as_deref() == Some("newer")
            && cc.current_text().as_deref() == Some("newer")
    })
    .await;
    assert_eq!(
        read_held(&held_c, 1).await.err(),
        Some(FetchFailure::SourceGone)
    );
    reads_as(&held_b, 1, &files[1]).await;
    drop(a);
}

/// Item D: with large files off on the source, the version 1 rule holds: once
/// replaced, an offer is `Gone`, even for the member pulling it file by file.
#[tokio::test]
async fn large_files_off_on_the_source_protects_no_paste() {
    let off = Config {
        large_files: false,
        ..config("a")
    };
    let (_a, (_raw, conn, _identity), _src, small) = ordinary_offer_replaced(off).await;
    assert_eq!(raw_fetch(&conn, &small.id, Item::FileIndex(1)).await, GONE);
}

/// Item D: a retired ordinary offer loses its protection when the cap is
/// lowered below its size (as the current offer stops being served then).
#[tokio::test]
async fn a_lowered_cap_drops_the_protection_of_an_ordinary_offer() {
    let ((a, ca, _da), (_raw, conn, _identity), mut offers) =
        raw_member_of(config("a"), 3, 0, false).await;
    let src = tempfile::tempdir().unwrap();
    // 4 MiB in all: within the default cap, over 1 MiB.
    ca.copy_files(big_files(src.path(), 2));
    let ordinary = next_offer(&mut offers).await;
    assert_eq!(
        raw_fetch(&conn, &ordinary.id, Item::FileIndex(0)).await,
        WHOLE
    );
    ca.copy_text("newer");
    let text = next_offer(&mut offers).await;
    assert_eq!(text.text.as_deref(), Some("newer"));
    let capped = Config {
        file_cap_mib: 1,
        ..a.config().await
    };
    a.apply_config(capped).await.unwrap();
    assert_eq!(
        raw_fetch(&conn, &ordinary.id, Item::FileIndex(1)).await,
        GONE
    );
}

/// Item D, mixed caps: the source has the default cap, the receiver 1 MiB. A
/// hashed offer over the receiver's cap is pasted as virtual files, byte for
/// byte, and a copy on the receiver during a folder paste does not stop it.
#[tokio::test]
async fn mixed_caps_a_folder_paste_survives_a_copy_on_the_receiver() {
    let ((_a, ca, _da), (_b, cb, _db)) = paired_with(config("a"), small_cap("b")).await;
    let src = tempfile::tempdir().unwrap();
    let folder = src.path().join("Folder");
    std::fs::create_dir(&folder).unwrap();
    let files = big_files(&folder, 3);
    ca.copy_files(vec![folder]);
    virtual_write(&cb, secs(5), None).await;
    let held = Arc::new(cb.hold_virtual().expect("virtual files"));
    assert!(
        held.manifest.files().all(|(_, _, hash)| hash.is_some()),
        "not a hashed offer"
    );
    reads_as(&held, 0, &files[0]).await;
    cb.copy_text("mine");
    eventually(secs(5), || async {
        ca.current_text().as_deref() == Some("mine")
    })
    .await;
    reads_as(&held, 1, &files[1]).await;
    reads_as(&held, 2, &files[2]).await;
}

/// Item D, mixed caps: a source file rewritten with the same size and time
/// before the paste is never presented as complete (the receiver checks the
/// hash: `Corrupt`).
#[tokio::test]
async fn mixed_caps_a_file_rewritten_with_the_same_size_and_time_fails() {
    let ((_a, ca, _da), (_b, cb, _db)) = paired_with(config("a"), small_cap("b")).await;
    let src = tempfile::tempdir().unwrap();
    let big = big_file(src.path());
    ca.copy_files(vec![big.clone()]);
    virtual_write(&cb, secs(5), None).await;
    let modified = std::fs::metadata(&big).unwrap().modified().unwrap();
    let f = std::fs::OpenOptions::new().write(true).open(&big).unwrap();
    std::io::Write::write_all(&mut &f, &noise_bytes(B_BIN_LEN, 77)).unwrap();
    f.set_modified(modified).unwrap();
    drop(f);
    let m = std::fs::metadata(&big).unwrap();
    assert_eq!(
        (m.len(), m.modified().unwrap()),
        (B_BIN_LEN as u64, modified)
    );
    let got = paste_virtual(&cb, 0).await;
    assert!(
        matches!(got, Err(FetchFailure::Corrupt) | Err(FetchFailure::Changed)),
        "{:?}",
        got.map(|b| b.len())
    );
}

/// A node whose organization's policy switches large files off.
async fn spawn_large_files_blocked(config: Config) -> Spawned {
    let dir = tempfile::tempdir().unwrap();
    let clipboard = FakeClipboard::new();
    let node = Node::start(NodeOptions {
        data_dir: dir.path().to_path_buf(),
        config,
        bind: localhost(),
        port_overridden: false,
        large_files_blocked: true,
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: clipboard.clone(),
    })
    .await
    .unwrap();
    (node, clipboard, dir)
}

/// The organization's policy switches large files off on both sides whatever the
/// settings say, also after they change; so does the user's setting, from the
/// moment it is saved.
#[tokio::test]
async fn large_files_off_by_policy_or_setting_keeps_the_v1_rules() {
    let (a, ca, _da) = spawn_with("a", small_cap("a")).await;
    let (b, cb, _db) = spawn_large_files_blocked(small_cap("b")).await;
    pair(&a, &b).await;
    eventually(secs(3), || async {
        connected_to(&a, b.device_id()).await && connected_to(&b, a.device_id()).await
    })
    .await;
    let src = tempfile::tempdir().unwrap();
    let big = big_file(src.path());
    let mut a_events = a.events();
    let mut b_events = b.events();
    let refused_here = |e: &NodeEvent| *e == NodeEvent::Skipped(SkipReason::FilesTooLarge);
    let refused_there = |e: &NodeEvent| *e == NodeEvent::Skipped(SkipReason::OverUserCap);
    for round in 0..2 {
        // a's large offer is refused by b, which shares none of its own.
        ca.copy_files(vec![big.clone()]);
        expect_event(&mut b_events, secs(5), refused_there).await;
        cb.copy_files(vec![big.clone()]);
        expect_event(&mut b_events, secs(5), refused_here).await;
        // A settings change, the user's switch on: the policy still holds.
        let changed = Config {
            large_files: true,
            notify_received: round == 0,
            ..b.config().await
        };
        b.apply_config(changed).await.unwrap();
    }
    let off = Config {
        large_files: false,
        ..a.config().await
    };
    a.apply_config(off).await.unwrap();
    ca.copy_files(vec![big]);
    expect_event(&mut a_events, secs(5), refused_here).await;
}

/// Received offer folders in `dir`'s receive folder.
fn offer_folders(dir: &TempDir) -> usize {
    std::fs::read_dir(dir.path().join("recus")).map_or(0, |list| {
        list.flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| offer_of_dir_name(n).is_some())
            })
            .count()
    })
}

#[tokio::test]
async fn replaced_content_is_not_downloaded_and_raises_no_notice() {
    // Plan decision 6: an immediate download stops when the content is replaced,
    // silently (nobody pasted anything).
    let ((_a, ca, _da), (b, cb, db)) = paired(immediat("b")).await;
    let mut events = b.events();
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("big.bin");
    std::fs::write(&file, noise_bytes(40 * 1024 * 1024, 17)).unwrap();
    ca.copy_files(vec![file]);
    // The download has started on b (its folder exists).
    eventually(Duration::from_secs(10), || async {
        offer_folders(&db) == 1
    })
    .await;
    ca.copy_text("vite");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("vite")
    })
    .await;
    // The partial folder goes, the files are never written, no failure is shown.
    eventually(Duration::from_secs(3), || async { offer_folders(&db) == 0 }).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Aborted, not merely left unwritten: the download never ended.
    assert_eq!(b.downloads_done().await, 0, "the download ran to its end");
    assert_eq!(cb.on_demand_kind(), None);
    assert_eq!(cb.current_text().as_deref(), Some("vite"));
    loop {
        match events.try_recv() {
            Ok(ev @ (NodeEvent::TransferFailed(_) | NodeEvent::ReceptionFailed { .. })) => {
                panic!("spurious failure notice: {ev:?}")
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
}

#[tokio::test]
async fn immediate_text_and_image_survive_an_expiry_shorter_than_the_download() {
    // The text expiry is armed when the deferred write is sent: an expiry far
    // shorter than the download no longer loses the offer. The text is written with
    // the image, then expires; the image stays.
    let config = immediat("b").with_text_expiry(Duration::from_millis(1));
    let ((_a, ca, _da), (_b, cb, _db)) = paired(config).await;
    let img = noise_image(1500, 1500, 9);
    ca.copy(noise_dib(1500, 100, Some("legend")));
    eventually(Duration::from_secs(20), || async {
        cb.current().png.is_some()
    })
    .await;
    eventually(Duration::from_secs(1), || async {
        cb.current().text.is_none()
    })
    .await;
    assert_eq!(cb.remote_writes(), 1, "text and image in one write");
    assert!(
        decode_png(cb.current().png.as_deref().unwrap()).unwrap() == img,
        "image differs"
    );
}

#[tokio::test]
async fn a_new_offer_does_not_cut_a_paste_in_progress() {
    // M3: the replaced offer is kept for the paste waiting on it, which completes;
    // the new offer then pastes as usual.
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    let mut events = b.events();
    let src = tempfile::tempdir().unwrap();
    let big = src.path().join("big.bin");
    std::fs::write(&big, noise_bytes(40 * 1024 * 1024, 19)).unwrap();
    ca.copy_files(vec![big.clone()]);
    let first = deferred_write(&cb, Duration::from_secs(10), None).await;
    let pasting = {
        let cb = Arc::clone(&cb);
        tokio::spawn(async move { paste(&cb, RenderKind::Files).await })
    };
    eventually(Duration::from_secs(5), || async {
        a.serves_started().await == 1
    })
    .await;
    let other = tempfile::tempdir().unwrap();
    let paths = tree(other.path());
    ca.copy_files(paths.clone());
    deferred_write(&cb, Duration::from_secs(5), Some(first)).await;
    let got = files_of(pasting.await.unwrap());
    assert_same(&big, &got[0]);
    let second = files_of(paste(&cb, RenderKind::Files).await);
    for (g, p) in second.iter().zip(&paths) {
        assert_same(p, g);
    }
    while let Ok(ev) = events.try_recv() {
        assert!(
            !matches!(ev, NodeEvent::TransferFailed(_)),
            "unexpected failure notice: {ev:?}"
        );
    }
}

#[tokio::test]
async fn a_local_copy_during_an_immediate_download_wins() {
    let ((_a, ca, _da), (b, cb, db)) = paired(immediat("b")).await;
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("big.bin");
    std::fs::write(&file, noise_bytes(40 * 1024 * 1024, 23)).unwrap();
    ca.copy_files(vec![file]);
    eventually(Duration::from_secs(10), || async {
        offer_folders(&db) == 1
    })
    .await;
    // The user copies on b while the files download.
    cb.copy_text("mine");
    eventually(Duration::from_secs(2), || async {
        ca.current_text().as_deref() == Some("mine")
    })
    .await;
    eventually(Duration::from_secs(3), || async { offer_folders(&db) == 0 }).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.downloads_done().await, 0, "the download was not aborted");
    assert_eq!(cb.remote_writes(), 0, "the files overwrote the local copy");
    assert_eq!(cb.current_text().as_deref(), Some("mine"));
}

#[tokio::test]
async fn an_immediate_write_waits_for_a_local_copy_being_prepared() {
    // M9: b's own copy is still being prepared (a long image normalization) when
    // the files finish downloading: it goes first and wins; the files are not
    // written over it.
    let ((_a, ca, _da), (_b, cb, _db)) = paired(immediat("b")).await;
    let img = flat_image(3072, 7);
    cb.copy(dib_snapshot(100, None, &img));
    let src = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("small.txt"), b"small").unwrap();
    ca.copy_files(vec![src.path().join("small.txt")]);
    eventually(Duration::from_secs(10), || async {
        ca.current()
            .png
            .as_deref()
            .is_some_and(|p| decode_png(p).unwrap() == img)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        cb.remote_writes(),
        0,
        "the files were written over the copy"
    );
    assert_eq!(cb.on_demand_kind(), None);
}

#[tokio::test]
async fn pausing_abandons_an_immediate_download() {
    let ((_a, ca, _da), (b, cb, db)) = paired(immediat("b")).await;
    let mut events = b.events();
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("big.bin");
    std::fs::write(&file, noise_bytes(40 * 1024 * 1024, 29)).unwrap();
    ca.copy_files(vec![file]);
    eventually(Duration::from_secs(10), || async {
        offer_folders(&db) == 1
    })
    .await;
    b.set_paused(true).await.unwrap();
    eventually(Duration::from_secs(3), || async { offer_folders(&db) == 0 }).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        b.downloads_done().await,
        0,
        "the download went on while paused"
    );
    assert_eq!(cb.remote_writes(), 0);
    while let Ok(ev) = events.try_recv() {
        assert!(
            !matches!(
                ev,
                NodeEvent::TransferFailed(_) | NodeEvent::ReceptionFailed { .. }
            ),
            "spurious failure notice: {ev:?}"
        );
    }
    // After resume, a new copy arrives normally.
    b.set_paused(false).await.unwrap();
    ca.copy_text("after");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("after")
    })
    .await;
}

/// The user's pause on the source cuts a serve it already granted: the held
/// serve is aborted, so its bytes never reach the paste.
#[tokio::test]
async fn a_user_pause_cuts_a_serve_already_granted() {
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    let b_id = b.device_id();
    a.hold_serves(true).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    deferred_write(&cb, secs(3), None).await;
    let pasting = {
        let cb = Arc::clone(&cb);
        tokio::spawn(async move { paste(&cb, RenderKind::Files).await })
    };
    eventually(secs(3), || async { a.serving(b_id).await == 1 }).await;
    a.set_paused(true).await.unwrap();
    a.hold_serves(false).await;
    let got = tokio::time::timeout(secs(3), pasting)
        .await
        .expect("the paste kept waiting")
        .unwrap();
    assert!(got.is_err(), "the paused source served its files: {got:?}");
    eventually(secs(3), || async { a.serving(b_id).await == 0 }).await;
    assert!(
        connected_to(&a, b_id).await,
        "the pause closed the connection"
    );
}

/// The user's pause on the receiver withdraws a `differe` offer already placed:
/// nothing of it is downloaded while paused, and its unpasted parts leave the
/// clipboard (a later paste finds nothing to fetch).
#[tokio::test]
async fn a_user_pause_withdraws_a_placed_deferred_offer() {
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    deferred_write(&cb, secs(3), None).await;
    b.set_paused(true).await.unwrap();
    let got = paste(&cb, RenderKind::Files).await;
    assert!(got.is_err(), "a paused machine downloaded: {got:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(a.serves_started().await, 0, "a paused machine fetched");
    eventually(secs(2), || async { cb.on_demand_kind().is_none() }).await;
    // Resuming does not bring the withdrawn offer back; new copies flow again.
    b.set_paused(false).await.unwrap();
    assert_eq!(cb.on_demand_kind(), None);
    ca.copy_text("after");
    eventually(secs(2), || async {
        cb.current_text().as_deref() == Some("after")
    })
    .await;
}

/// The user's pause on the receiver fails a paste waiting on its download: the
/// download is aborted, the paste answered `SourceGone` and the user told.
#[tokio::test]
async fn a_user_pause_fails_a_paste_waiting_on_its_download() {
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    a.hold_serves(true).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    deferred_write(&cb, secs(3), None).await;
    let mut events = b.events();
    let pasting = {
        let cb = Arc::clone(&cb);
        tokio::spawn(async move { paste(&cb, RenderKind::Files).await })
    };
    eventually(secs(3), || async { a.serves_started().await == 1 }).await;
    b.set_paused(true).await.unwrap();
    a.hold_serves(false).await;
    let got = tokio::time::timeout(secs(3), pasting)
        .await
        .expect("the paste kept waiting")
        .unwrap();
    assert_eq!(got, Err(FetchFailure::SourceGone));
    expect_event(&mut events, secs(2), |e| {
        *e == NodeEvent::TransferFailed(FetchFailure::SourceGone)
    })
    .await;
    assert_eq!(cb.remote_writes(), 1, "only the placement was written");
}

/// An offer already queued for a peer when the user pauses is never delivered;
/// the connection stays up and resuming shares again.
#[tokio::test]
async fn a_user_pause_drops_an_offer_already_queued() {
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    let a_id = a.device_id();
    b.stall_writer(a_id, true).await;
    let queued = b.queued_frames(a_id).await;
    cb.copy_text("queued");
    eventually(secs(3), || async { b.queued_frames(a_id).await > queued }).await;
    b.set_paused(true).await.unwrap();
    b.stall_writer(a_id, false).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(ca.current_text().as_deref(), Some("queued"));
    assert!(
        connected_to(&b, a_id).await,
        "the pause closed the connection"
    );
    b.set_paused(false).await.unwrap();
    cb.copy_text("resumed");
    eventually(secs(2), || async {
        ca.current_text().as_deref() == Some("resumed")
    })
    .await;
}

/// The user's pause stops sharing only: logs are still exchanged (a member
/// added meanwhile is learnt), pairing still works, and the first copy made
/// after resuming, past offers dropped while paused, is taken.
#[tokio::test]
async fn a_user_pause_keeps_the_group_running() {
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    b.set_paused(true).await.unwrap();
    for i in 0..5 {
        ca.copy_text(&format!("while paused {i}"));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (c, _cc, _dc) = spawn("c").await;
    pair(&a, &c).await;
    eventually(secs(3), || async {
        b.members().await.iter().any(|m| m.info.id == c.device_id())
    })
    .await;
    b.open_pairing()
        .await
        .expect("pairing refused while paused");
    assert_eq!(cb.remote_writes(), 0);
    b.set_paused(false).await.unwrap();
    cb.copy_text("mine");
    eventually(secs(2), || async {
        ca.current_text().as_deref() == Some("mine")
    })
    .await;
}

// --- Live settings, per-peer sharing, direct pairing, received notice ---

/// Waits `d` and tells whether an event matching `pred` arrived meanwhile.
async fn saw_event(
    rx: &mut broadcast::Receiver<NodeEvent>,
    d: Duration,
    pred: impl Fn(&NodeEvent) -> bool,
) -> bool {
    tokio::time::timeout(d, async {
        loop {
            match rx.recv().await {
                Ok(ev) if pred(&ev) => return,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
            }
        }
    })
    .await
    .is_ok()
}

fn text_and_html(seq: u32, text: &str) -> ClipboardSnapshot {
    ClipboardSnapshot {
        seq,
        content: ClipboardContent {
            text: Some(text.into()),
            html: Some(Html {
                markup: "<html><body><b>t</b></body></html>".into(),
                fragment: 12..20,
                source_url: None,
            }),
            rtf: None,
            png: None,
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn apply_config_is_live_and_saved() {
    let ((a, ca, _da), (b, cb, db)) = paired(config("b")).await;
    let applied = b
        .apply_config(Config {
            text_only: true,
            ..b.config().await
        })
        .await
        .unwrap();
    assert_eq!(
        applied,
        Applied {
            restart_required: false
        }
    );
    ca.copy(text_and_html(ca.seq() + 1, "t"));
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("t")
    })
    .await;
    assert_eq!(cb.current().html, None);
    let saved = Config::load(db.path());
    assert!(saved.text_only);
    // The address the join added is kept.
    assert_eq!(saved.manual_peers, vec![a.local_addr()]);

    let addr = b.local_addr();
    let applied = b
        .apply_config(Config {
            port: 47_601,
            ..b.config().await
        })
        .await
        .unwrap();
    assert!(applied.restart_required);
    assert_eq!(b.local_addr(), addr);
    assert_eq!(Config::load(db.path()).port, 47_601);
    assert_eq!(b.config().await.port, 47_601);
    // Compared with the port in use since start: still pending on a later change...
    let applied = b
        .apply_config(Config {
            text_only: false,
            ..b.config().await
        })
        .await
        .unwrap();
    assert!(applied.restart_required);
    // ...and no longer once undone.
    let applied = b
        .apply_config(Config {
            port: 47_600,
            ..b.config().await
        })
        .await
        .unwrap();
    assert!(!applied.restart_required);
}

#[tokio::test]
async fn apply_config_keeps_node_owned_fields() {
    // F3: a configuration read before the node changed its own fields never
    // overwrites them.
    let ((a, _ca, _da), (b, _cb, db)) = paired(config("b")).await;
    let stale = b.config().await;
    b.set_peer_sharing(a.device_id(), false).await.unwrap();
    b.mark_deskflow_reminder_shown().await.unwrap();
    b.apply_config(Config {
        text_only: true,
        manual_peers: Vec::new(),
        disabled_peers: Vec::new(),
        deskflow_reminder_shown: false,
        ..stale
    })
    .await
    .unwrap();
    for c in [b.config().await, Config::load(db.path())] {
        assert!(c.text_only);
        assert_eq!(c.manual_peers, vec![a.local_addr()]);
        assert_eq!(c.disabled_peers, vec![a.device_id().to_hex()]);
        assert!(c.deskflow_reminder_shown);
    }
    b.set_peer_sharing(a.device_id(), true).await.unwrap();
    assert!(Config::load(db.path()).disabled_peers.is_empty());
}

#[tokio::test]
async fn apply_config_refuses_invalid_file_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "port = \"abc\"").unwrap();
    let loaded = Config::load(dir.path());
    assert!(loaded.invalid_on_disk);
    let (b, _cb) = start_at(
        "b",
        dir.path(),
        localhost(),
        Config {
            device_name: "b".into(),
            ..loaded
        },
    )
    .await;
    let r = b
        .apply_config(Config {
            text_only: true,
            ..b.config().await
        })
        .await;
    assert!(matches!(r, Err(NodeError::Io(_))), "{r:?}");
    // A configuration claiming the file is fine does not bypass it.
    let r = b
        .apply_config(Config {
            text_only: true,
            ..config("b")
        })
        .await;
    assert!(matches!(r, Err(NodeError::Io(_))), "{r:?}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "port = \"abc\"");
    assert!(!b.config().await.text_only);
}

#[tokio::test]
async fn rename_refused_inside_a_group() {
    let ((a, _ca, _da), (_b, _cb, _db)) = paired(config("b")).await;
    let r = a
        .apply_config(Config {
            device_name: "autre".into(),
            ..a.config().await
        })
        .await;
    assert!(
        matches!(
            r,
            Err(NodeError::Membership(MembershipError::AlreadyInGroup))
        ),
        "{r:?}"
    );
    assert_eq!(a.config().await.device_name, "a");
    let (c, _cc, dc) = spawn("c").await;
    let applied = c
        .apply_config(Config {
            device_name: "autre".into(),
            ..c.config().await
        })
        .await
        .unwrap();
    assert!(applied.restart_required);
    assert_eq!(Config::load(dc.path()).device_name, "autre");
    // Pairing waits for the restart that applies the new name.
    let r = c.open_pairing().await;
    assert!(r.as_ref().is_err_and(NodeError::is_rename_pending), "{r:?}");
    let code = a.open_pairing().await.unwrap();
    let r = c.join(a.local_addr(), code.as_str()).await;
    assert!(r.as_ref().is_err_and(NodeError::is_rename_pending), "{r:?}");
    assert!(c.members().await.is_empty());
    // Renamed back: nothing pending any more.
    let applied = c
        .apply_config(Config {
            device_name: "c".into(),
            ..c.config().await
        })
        .await
        .unwrap();
    assert!(!applied.restart_required);
    c.open_pairing().await.unwrap();
}

#[tokio::test]
async fn peer_sharing_is_only_for_other_members() {
    let ((a, _ca, da), (_b, _cb, _db)) = paired(config("b")).await;
    let stranger = Identity::generate("x").device_id();
    for id in [a.device_id(), stranger] {
        for enabled in [false, true] {
            let r = a.set_peer_sharing(id, enabled).await;
            assert!(
                matches!(r, Err(NodeError::Membership(MembershipError::NotMember))),
                "{r:?}"
            );
        }
    }
    assert!(a.config().await.disabled_peers.is_empty());
    assert!(Config::load(da.path()).disabled_peers.is_empty());
}

#[tokio::test]
async fn disabled_peer_gets_nothing_and_is_ignored() {
    let [(a, ca, da), (_b, cb, _db), (c, cc, _dc)] = three_connected().await;
    a.set_peer_sharing(c.device_id(), false).await.unwrap();
    assert_eq!(
        Config::load(da.path()).disabled_peers,
        vec![c.device_id().to_hex()]
    );
    ca.copy_text("x");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("x")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(cc.current_text().as_deref(), Some("x"));
    cc.copy_text("y");
    // b still gets c's copy; a ignores it.
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("y")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ca.current_text().as_deref(), Some("x"));
    assert!(connected_to(&a, c.device_id()).await);

    a.set_peer_sharing(c.device_id(), true).await.unwrap();
    ca.copy_text("z");
    eventually(Duration::from_secs(2), || async {
        cc.current_text().as_deref() == Some("z")
    })
    .await;
}

#[tokio::test]
async fn disabled_peer_fetches_are_refused() {
    let ((a, ca, _da), (raw, conn, identity), mut offers) = raw_member(3).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    let offer = tokio::time::timeout(Duration::from_secs(3), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    a.set_peer_sharing(identity.device_id(), false)
        .await
        .unwrap();
    // Gone, as for an offer no longer current.
    assert_eq!(
        raw_fetch(&conn, &offer.id, Item::AllFiles(true)).await,
        (1, 0)
    );
    assert_eq!(a.serves_started().await, 0);
    drop(raw);
}

#[tokio::test]
async fn disabled_peer_clock_is_ignored() {
    let ahead = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 7 * 24 * 3600 * 1000;
    let ((a, ca, _da), (raw, _conn, identity), mut offers) = raw_member_with(3, ahead, true).await;
    a.set_peer_sharing(identity.device_id(), true)
        .await
        .unwrap();
    ca.copy_text("k");
    let offer = tokio::time::timeout(Duration::from_secs(3), offers.recv())
        .await
        .expect("no offer")
        .unwrap();
    assert!(offer.clock < ahead, "the disabled peer's clock was taken");
    drop(raw);
}

#[tokio::test]
async fn direct_pairing_required_disables_introduced_members() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    let (c, cc, dc) = spawn_with(
        "c",
        Config {
            require_direct_pairing: true,
            ..config("c")
        },
    )
    .await;
    pair(&a, &b).await;
    eventually(Duration::from_secs(3), || connected_to(&a, b.device_id())).await;
    pair(&a, &c).await;
    // b came with the log: sharing off; a, the host, is not disabled (F2).
    assert_eq!(
        Config::load(dc.path()).disabled_peers,
        vec![b.device_id().to_hex()]
    );
    c.add_manual_peer(b.local_addr()).await;
    eventually(Duration::from_secs(5), || async {
        connected_to(&c, a.device_id()).await && connected_to(&c, b.device_id()).await
    })
    .await;
    cb.copy_text("t");
    eventually(Duration::from_secs(2), || async {
        ca.current_text().as_deref() == Some("t")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_ne!(cc.current_text().as_deref(), Some("t"));
    ca.copy_text("u");
    eventually(Duration::from_secs(2), || async {
        cc.current_text().as_deref() == Some("u")
    })
    .await;
}

#[tokio::test]
async fn introduced_member_is_announced_with_sharing_off() {
    // a requires direct pairing; c joins through b: a learns it by a merge.
    let (a, _ca, da) = spawn_with(
        "a",
        Config {
            require_direct_pairing: true,
            ..config("a")
        },
    )
    .await;
    let (b, _cb, _db) = spawn("b").await;
    let (c, _cc, _dc) = spawn("c").await;
    let mut events = a.events();
    pair(&a, &b).await;
    let b_id = b.device_id();
    expect_event(&mut events, Duration::from_secs(3), |e| {
        matches!(e, NodeEvent::MemberJoined { member, sharing_enabled: true, .. } if *member == b_id)
    })
    .await;
    eventually(Duration::from_secs(3), || connected_to(&b, a.device_id())).await;
    pair(&b, &c).await;
    let c_id = c.device_id();
    expect_event(&mut events, Duration::from_secs(5), |e| {
        matches!(e, NodeEvent::MemberJoined { member, sharing_enabled: false, .. } if *member == c_id)
    })
    .await;
    assert_eq!(Config::load(da.path()).disabled_peers, vec![c_id.to_hex()]);
}

#[tokio::test]
async fn received_event_once_per_offer() {
    let ((a, ca, _da), (b, _cb, _db)) = paired(config("b")).await;
    let (mut a_events, mut b_events) = (a.events(), b.events());
    ca.copy_text("x");
    let a_id = a.device_id();
    expect_event(&mut b_events, Duration::from_secs(1), |e| {
        *e == NodeEvent::Received { from: a_id }
    })
    .await;
    let is_received = |e: &NodeEvent| matches!(e, NodeEvent::Received { .. });
    assert!(
        !saw_event(&mut b_events, Duration::from_millis(500), is_received).await,
        "a second Received for one offer"
    );
    assert!(
        !saw_event(&mut a_events, Duration::from_millis(10), is_received).await,
        "Received for our own copy"
    );
}

#[tokio::test]
async fn disabling_the_source_withdraws_its_unpasted_files() {
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    deferred_write(&cb, Duration::from_secs(2), None).await;
    b.set_peer_sharing(a.device_id(), false).await.unwrap();
    eventually(Duration::from_secs(2), || async {
        cb.on_demand_kind().is_none()
    })
    .await;
    assert_eq!(cb.origin(), None);
    assert_eq!(a.serves_started().await, 0);
}

#[tokio::test]
async fn a_paste_in_progress_fails_when_its_source_is_disabled() {
    let ((a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    a.hold_serves(true).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    deferred_write(&cb, Duration::from_secs(2), None).await;
    let mut events = b.events();
    let pasting = {
        let cb = Arc::clone(&cb);
        tokio::spawn(async move { paste(&cb, RenderKind::Files).await })
    };
    // The source granted the serve and holds it: the paste is waiting.
    eventually(Duration::from_secs(3), || async {
        a.serves_started().await == 1
    })
    .await;
    b.set_peer_sharing(a.device_id(), false).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), pasting)
        .await
        .expect("the paste kept waiting")
        .unwrap();
    assert_eq!(got, Err(FetchFailure::SourceGone));
    expect_event(&mut events, Duration::from_secs(1), |e| {
        *e == NodeEvent::TransferFailed(FetchFailure::SourceGone)
    })
    .await;
    a.hold_serves(false).await;
}

#[tokio::test]
async fn a_withdrawn_write_in_flight_is_still_reported() {
    let ((_a, ca, _da), (b, cb, _db)) = paired(config("b")).await;
    let mut events = b.events();
    cb.hold_writes(true);
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    eventually(Duration::from_secs(2), || async {
        cb.writes_waiting() == 1
    })
    .await;
    b.apply_config(Config {
        text_only: true,
        ..b.config().await
    })
    .await
    .unwrap();
    cb.hold_writes(false);
    // The write lands, then its delayed formats (never pasted) are cleared.
    eventually(Duration::from_secs(2), || async {
        cb.remote_writes() == 1 && cb.on_demand_kind().is_none()
    })
    .await;
    // Its report reached the engine: a local copy is not held behind it.
    cb.copy_text("local");
    eventually(Duration::from_secs(2), || async {
        ca.current_text().as_deref() == Some("local")
    })
    .await;
    // Withdrawn: not announced as received.
    let is_received = |e: &NodeEvent| matches!(e, NodeEvent::Received { .. });
    assert!(!saw_event(&mut events, Duration::from_millis(10), is_received).await);
}

#[tokio::test]
async fn text_only_withdraws_an_immediate_download() {
    let ((a, ca, _da), (b, cb, _db)) = paired(immediat("b")).await;
    // The source holds the serve: the download is running when the setting changes.
    a.hold_serves(true).await;
    let src = tempfile::tempdir().unwrap();
    ca.copy_files(tree(src.path()));
    eventually(Duration::from_secs(3), || async {
        a.serves_started().await == 1
    })
    .await;
    b.apply_config(Config {
        text_only: true,
        ..b.config().await
    })
    .await
    .unwrap();
    a.hold_serves(false).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.downloads_done().await, 0, "the download went on");
    assert_eq!(cb.remote_writes(), 0, "the withdrawn offer was written");
    // Text still flows.
    ca.copy_text("after");
    eventually(Duration::from_secs(2), || async {
        cb.current_text().as_deref() == Some("after")
    })
    .await;
}

#[tokio::test]
async fn pause_state_is_reported() {
    let (a, _ca, _da) = spawn("a").await;
    assert!(!a.is_paused().await);
    a.set_paused(true).await.unwrap();
    assert!(a.is_paused().await);
    a.set_paused(false).await.unwrap();
    assert!(!a.is_paused().await);
}

/// A10: an unreadable `config.toml` (its `disabled_peers`, text-only mode and
/// direct-pairing requirement lost) starts the node paused; a first run (no file)
/// does not.
#[tokio::test]
async fn an_unreadable_config_starts_paused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "text_only = \"oui\"").unwrap();
    let loaded = Config::load(dir.path());
    assert!(loaded.invalid_on_disk);
    let (b, _cb) = start_at(
        "b",
        dir.path(),
        localhost(),
        Config {
            device_name: "b".into(),
            ..loaded
        },
    )
    .await;
    assert!(b.is_paused().await, "sharing resumed with default settings");
    assert!(b.config().await.invalid_on_disk);
    // The file is still invalid: resuming would share with the defaults.
    let refused = b.set_paused(false).await.unwrap_err();
    assert!(refused.is_config_still_unreadable(), "{refused:?}");
    assert!(b.is_paused().await, "resumed on an invalid config.toml");
    assert!(b.config().await.invalid_on_disk);
    // Deleted: the defaults are then the user's choice.
    std::fs::remove_file(dir.path().join("config.toml")).unwrap();
    b.set_paused(false).await.unwrap();
    assert!(!b.is_paused().await);
    assert!(!b.config().await.invalid_on_disk);

    let fresh = tempfile::tempdir().unwrap();
    let loaded = Config::load(fresh.path());
    assert!(!loaded.invalid_on_disk);
    let (c, _cc) = start_at(
        "c",
        fresh.path(),
        localhost(),
        Config {
            device_name: "c".into(),
            ..loaded
        },
    )
    .await;
    assert!(!c.is_paused().await);
}

/// A10 follow-up: resuming after the user repaired `config.toml` puts the repaired
/// settings in use (not the defaults loaded at start) and settings can be saved again.
#[tokio::test]
async fn resuming_after_repairing_the_config_applies_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "text_only = \"oui\"").unwrap();
    let (b, _cb) = start_at(
        "b",
        dir.path(),
        localhost(),
        Config {
            device_name: "b".into(),
            ..Config::load(dir.path())
        },
    )
    .await;
    assert!(b.is_paused().await);
    assert!(!b.config().await.text_only);

    std::fs::write(&path, "device_name = \"b\"\ntext_only = true\n").unwrap();
    assert_eq!(
        b.set_paused(false).await.unwrap(),
        Some(Applied {
            restart_required: false
        })
    );
    assert!(!b.is_paused().await, "resume refused after the repair");
    let config = b.config().await;
    assert!(
        config.text_only,
        "sharing resumed with the default settings"
    );
    assert!(!config.invalid_on_disk);
    // Saving settings works again.
    b.apply_config(Config {
        notify_received: true,
        ..config
    })
    .await
    .unwrap();
    let saved = Config::load(dir.path());
    assert!(saved.text_only && saved.notify_received);
    // Pausing and resuming again reads nothing.
    assert_eq!(b.set_paused(true).await.unwrap(), None);
    assert_eq!(b.set_paused(false).await.unwrap(), None);
}

/// Resuming never rewrites the repaired `config.toml` (its comments stay): with
/// nothing of this run to keep, and also when this run added a manual address,
/// which stays in use and is saved with the next settings change.
#[tokio::test]
async fn resuming_leaves_the_repaired_config_file_as_written() {
    let repaired = "# Hyphen settings, edited by hand\n\
                    device_name = \"b\" # this PC\n\
                    \n\
                    # Text only on this machine\n\
                    text_only = true\n";
    for add_during_run in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "text_only = \"oui\"").unwrap();
        let (b, _cb) = start_at(
            "b",
            dir.path(),
            localhost(),
            Config {
                device_name: "b".into(),
                ..Config::load(dir.path())
            },
        )
        .await;
        let added: SocketAddr = "10.0.0.9:47600".parse().unwrap();
        if add_during_run {
            b.add_manual_peer(added).await;
        }
        std::fs::write(&path, repaired).unwrap();
        b.set_paused(false).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            repaired,
            "resume rewrote config.toml (add_during_run: {add_during_run})"
        );
        let config = b.config().await;
        assert!(config.text_only);
        assert_eq!(config.manual_peers.contains(&added), add_during_run);
        // The next settings change saves everything in use, this run's address too.
        b.apply_config(Config {
            notify_received: true,
            ..config
        })
        .await
        .unwrap();
        let saved = Config::load(dir.path());
        assert!(saved.text_only && saved.notify_received);
        assert_eq!(saved.manual_peers.contains(&added), add_during_run);
    }
}

/// A repaired `config.toml` naming this device otherwise (or another port) needs a
/// restart, reported like a settings change; in a group too (the running name was
/// only the default), and pairing waits for that restart.
#[tokio::test]
async fn a_repaired_config_with_another_name_requires_a_restart() {
    let (a, _ca, _da) = spawn("a").await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let (b, _cb) = start_at("b", dir.path(), localhost(), config("b")).await;
    pair(&a, &b).await;
    b.shutdown().await;
    std::fs::write(&path, "text_only = \"oui\"").unwrap();
    let (b, _cb) = start_at(
        "b",
        dir.path(),
        localhost(),
        Config {
            device_name: "b".into(),
            ..Config::load(dir.path())
        },
    )
    .await;
    assert!(b.is_paused().await);
    std::fs::write(&path, "device_name = \"pc-bureau\"\n").unwrap();
    assert_eq!(
        b.set_paused(false).await.unwrap(),
        Some(Applied {
            restart_required: true
        })
    );
    assert!(!b.is_paused().await);
    assert_eq!(b.config().await.device_name, "pc-bureau");
    assert!(b.open_pairing().await.unwrap_err().is_rename_pending());
}

/// A port chosen for the run only (CLI `--port`) is kept by a restart: a port in
/// `config.toml` that differs, read again at resume or set later, needs none; a new
/// name still does.
#[tokio::test]
async fn an_overridden_port_never_requires_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "text_only = \"oui\"").unwrap();
    let b = Node::start(NodeOptions {
        data_dir: dir.path().to_path_buf(),
        config: Config {
            device_name: "b".into(),
            ..Config::load(dir.path())
        },
        bind: localhost(),
        port_overridden: true,
        large_files_blocked: false,
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: FakeClipboard::new(),
    })
    .await
    .unwrap();
    std::fs::write(&path, "device_name = \"b\"\nport = 47611\n").unwrap();
    assert_eq!(
        b.set_paused(false).await.unwrap(),
        Some(Applied {
            restart_required: false
        })
    );
    assert_eq!(b.config().await.port, 47_611);
    let applied = b
        .apply_config(Config {
            port: 47_612,
            ..b.config().await
        })
        .await
        .unwrap();
    assert!(!applied.restart_required);
    assert_eq!(Config::load(dir.path()).port, 47_612);
    let applied = b
        .apply_config(Config {
            device_name: "autre".into(),
            ..b.config().await
        })
        .await
        .unwrap();
    assert!(applied.restart_required);
}

/// A host scripted by the test for `joiner`: it accepts the pairing and checks the
/// code at once, then holds its answer (the group log admitting the joiner) until
/// `go` fires. Returns the host address, the code, a signal once the code was
/// checked, and `go`.
async fn held_host() -> (
    SocketAddr,
    String,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    use hyphen_core::pairing::{host_finish, host_handshake, PairingWindow};
    let host = Identity::generate("h");
    let raw = Transport::bind(&host, localhost()).unwrap();
    let addr = raw.local_addr();
    let mut window = PairingWindow::open(Instant::now());
    let code = window.code().as_str().to_string();
    let (checked_tx, checked_rx) = tokio::sync::oneshot::channel();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let inc = raw.accept().await.unwrap();
        let (mut send, mut recv) = inc.conn.accept_bi().await.unwrap();
        let req = host_handshake(
            &mut recv,
            &mut send,
            &mut window,
            Instant::now(),
            host.device_id(),
            inc.peer,
        )
        .await
        .unwrap();
        let _ = checked_tx.send(());
        let _ = go_rx.await;
        let mut log = Membership::create_group(&host, "h", 1);
        log.add(&host, inc.peer, "b", 2).unwrap();
        let _ = host_finish(&mut send, &req, log.entries()).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), inc.conn.closed()).await;
    });
    (addr, code, checked_rx, go_tx, task)
}

/// Final review A1 (replaces C7's cancellation): while a join waits for its
/// host's answer, nothing that would make its result unusable is allowed:
/// opening pairing (creating a group, then adopting a machine the join would
/// not keep: a phantom member on the host), a second join, leaving, resetting
/// or rotating the identity are refused; the join then completes normally.
#[tokio::test]
async fn group_changes_are_refused_while_a_join_is_in_progress() {
    let (b, _cb, db) = spawn("b").await;
    let (addr, code, checked, go, host) = held_host().await;
    let join = tokio::spawn({
        let (b, code) = (b.clone(), code.clone());
        async move { b.join(addr, &code).await }
    });
    tokio::time::timeout(secs(5), checked)
        .await
        .expect("the host never checked the code")
        .unwrap();
    let refused = |r: Result<(), NodeError>, what: &str| {
        assert!(
            r.as_ref().is_err_and(NodeError::is_join_in_progress),
            "{what} not refused: {r:?}"
        );
    };
    refused(b.open_pairing().await.map(drop), "open_pairing");
    refused(b.join(addr, &code).await, "a second join");
    refused(b.leave_group().await, "leave");
    refused(b.reset_identity().await.map(drop), "reset_identity");
    refused(b.rotate_identity().await.map(drop), "rotate_identity");
    assert!(!Membership::is_stored(db.path()), "a group was created");
    go.send(()).unwrap();
    let r = tokio::time::timeout(secs(10), join)
        .await
        .expect("join never answered")
        .unwrap();
    assert!(r.is_ok(), "{r:?}");
    assert!(Membership::is_stored(db.path()));
    let _ = host.await;
    // The join is over: the group can be used.
    b.open_pairing().await.unwrap();
    b.shutdown().await;
}

/// A join is bounded as a whole: a hostile host that completes the handshake but
/// never lets the joiner open a stream ends it with the timeout error, and the
/// join no longer blocks pairing (nor leave, reset or rotation).
#[tokio::test]
async fn a_join_to_a_host_granting_no_stream_times_out() {
    let (b, _cb, _db) = spawn("b").await;
    let host = Identity::generate("h");
    let raw = Transport::bind_granting_no_streams(&host, localhost()).unwrap();
    let addr = raw.local_addr();
    let holder = tokio::spawn(async move {
        // Accepted and kept open, never a stream.
        let inc = raw.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(600)).await;
        drop(inc);
    });
    b.set_join_timeout(secs(1)).await;
    let r = tokio::time::timeout(secs(5), b.join(addr, "123456"))
        .await
        .expect("the join never ended");
    assert!(
        matches!(
            r,
            Err(NodeError::Transport(
                hyphen_core::transport::TransportError::TimedOut
            ))
        ),
        "{r:?}"
    );
    b.open_pairing().await.unwrap();
    holder.abort();
}

/// Every end of a join clears its "in progress" state: a failed join (wrong
/// code), then pairing works.
#[tokio::test]
async fn a_failed_join_no_longer_blocks_pairing() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    let code = a.open_pairing().await.unwrap();
    let wrong = if code.as_str() == "000000" {
        "111111"
    } else {
        "000000"
    };
    let r = b.join(a.local_addr(), wrong).await;
    assert!(r.is_err(), "{r:?}");
    assert!(!r.as_ref().is_err_and(NodeError::is_join_in_progress));
    b.open_pairing().await.unwrap();
}

/// Opens a raw connection of `raw` to `node` and writes `first` on its control
/// stream; waits (bounded) until `node` either sends its own first frames (the
/// connection is registered) or closes it.
async fn raw_conn_with(
    raw: &Transport,
    node: &NodeHandle,
    first: &Envelope,
) -> (quinn::Connection, quinn::SendStream) {
    let (conn, _) = raw
        .connect(node.local_addr(), Alpn::Sync, Some(node.device_id()))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    hyphen_proto::write_frame(&mut send, first).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), conn.accept_bi()).await;
    (conn, send)
}

/// C4: a member opening connection after connection, each with a valid `Hello`,
/// never keeps more than one in use and one standby; connections that never send
/// their `Hello` are capped too.
#[tokio::test]
async fn a_member_cannot_pile_up_connections() {
    let ((a, _ca, _da), (raw, _conn, identity), _offers) = raw_member(1).await;
    let c_id = identity.device_id();
    let hello = Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR,
            proto_minor: 1,
            device_name: "c".into(),
            clock: 0,
        })),
    };
    let mut kept = Vec::new();
    for _ in 0..6 {
        kept.push(raw_conn_with(&raw, &a, &hello).await);
    }
    eventually(Duration::from_secs(5), || async {
        a.connection_count(c_id).await <= 2
    })
    .await;
    assert!(connected_to(&a, c_id).await);
    // Connections that stop before their `Hello` (each waits up to 10 s for it).
    let mut silent = Vec::new();
    for _ in 0..6 {
        silent.push(raw_conn_with(&raw, &a, &sync_env(Vec::new())).await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let n = a.connection_count(c_id).await;
    assert!(n <= 4, "{n} connections of one member kept open");
    assert!(connected_to(&a, c_id).await);
}

/// Reads through `inner` but holds what it read until `open` fires; `arrived`
/// fires once the first bytes are there.
struct GatedReader<R> {
    inner: R,
    stash: Vec<u8>,
    pos: usize,
    arrived: Option<tokio::sync::oneshot::Sender<()>>,
    open: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for GatedReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        use std::task::Poll;
        let this = &mut *self;
        if let Some(open) = this.open.as_mut() {
            if this.stash.is_empty() {
                let mut tmp = [0u8; 4096];
                let mut rb = tokio::io::ReadBuf::new(&mut tmp);
                match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) if rb.filled().is_empty() => return Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())) => this.stash.extend_from_slice(rb.filled()),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
                if let Some(arrived) = this.arrived.take() {
                    let _ = arrived.send(());
                }
            }
            match std::pin::Pin::new(open).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => this.open = None,
            }
        }
        if this.pos < this.stash.len() {
            let n = buf.remaining().min(this.stash.len() - this.pos);
            buf.put_slice(&this.stash[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

/// A host pairing still running when its machine leaves the group and creates a
/// new one never adds its joiner to the new group.
#[tokio::test]
async fn an_old_pairing_cannot_add_its_joiner_to_a_new_group() {
    use hyphen_core::pairing::{join_handshake, PairingCode};
    let (a, _ca, _da) = spawn("a").await;
    let code = a.open_pairing().await.unwrap();
    let joiner = Identity::generate("j");
    let j_id = joiner.device_id();
    let raw = Transport::bind(&joiner, localhost()).unwrap();
    let (conn, host) = raw.connect(a.local_addr(), Alpn::Pair, None).await.unwrap();
    let (mut send, recv) = conn.open_bi().await.unwrap();
    let (arrived_tx, arrived) = tokio::sync::oneshot::channel();
    let (open, open_rx) = tokio::sync::oneshot::channel();
    let mut gated = GatedReader {
        inner: recv,
        stash: Vec::new(),
        pos: 0,
        arrived: Some(arrived_tx),
        open: Some(open_rx),
    };
    let code = PairingCode::parse(code.as_str()).unwrap();
    let join = tokio::spawn(async move {
        let r = join_handshake(&mut gated, &mut send, &code, j_id, "j", host).await;
        drop(conn);
        r
    });
    // The host answered the joiner's first message: its pairing task runs.
    tokio::time::timeout(Duration::from_secs(5), arrived)
        .await
        .expect("no answer from the host")
        .unwrap();
    a.leave_group().await.unwrap();
    a.open_pairing().await.unwrap(); // a new group
    open.send(()).unwrap();
    let r = tokio::time::timeout(Duration::from_secs(10), join)
        .await
        .expect("the joiner never got an answer")
        .unwrap();
    assert!(r.is_err(), "the old pairing went through");
    assert!(
        !a.members().await.iter().any(|m| m.info.id == j_id),
        "the old pairing added its joiner to the new group"
    );
}

/// Multiplier for wall-clock bounds (`HYPHEN_TEST_TIME_SCALE`, at least 1).
fn time_scale() -> u32 {
    std::env::var("HYPHEN_TEST_TIME_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1)
}

/// An unused standby connection is closed once its deadline passes, counted from
/// when it last became a standby: one promoted then made a standby again is not
/// closed at its first deadline.
#[tokio::test]
async fn a_standby_expires_from_when_it_last_became_one() {
    let s = time_scale();
    let timeout = Duration::from_secs(4) * s;
    let ((a, _ca, _da), (raw, conn0, identity), _offers) = raw_member(1).await;
    let c_id = identity.device_id();
    a.set_standby_timeout(timeout).await;
    let hello = Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR,
            proto_minor: 1,
            device_name: "c".into(),
            clock: 0,
        })),
    };
    // conn1 in use, conn0 its standby.
    let (conn1, _send1) = raw_conn_with(&raw, &a, &hello).await;
    eventually(Duration::from_secs(3), || async {
        a.connection_count(c_id).await == 2
    })
    .await;
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(2) * s).await;
    // conn1 goes: conn0 is in use again, then a standby again behind conn2.
    conn1.close(0u32.into(), b"");
    eventually(Duration::from_secs(3), || async {
        a.connection_count(c_id).await == 1
    })
    .await;
    let (_conn2, _send2) = raw_conn_with(&raw, &a, &hello).await;
    eventually(Duration::from_secs(3), || async {
        a.connection_count(c_id).await == 2
    })
    .await;
    // Past its first deadline, before its second one.
    tokio::time::sleep(
        (t0 + timeout + Duration::from_secs(1) * s).saturating_duration_since(Instant::now()),
    )
    .await;
    assert!(
        conn0.close_reason().is_none(),
        "closed at the deadline of an earlier standby"
    );
    // Its own deadline closes it; conn2 stays in use.
    let err = tokio::time::timeout(timeout * 2, conn0.closed())
        .await
        .expect("standby never closed");
    assert_eq!(close_code(err), hyphen_core::transport::CLOSE_DUPLICATE);
    assert_eq!(a.connection_count(c_id).await, 1);
    assert!(connected_to(&a, c_id).await);
}

// --- Group membership on the node (Task 10): trust, pauses, saturation, saves ---

use hyphen_core::membership::{PendingKind, MAX_STORED_ENTRIES};
use hyphen_core::node::CrashPoint;
use hyphen_core::transport::CLOSE_SATURATED;
use std::sync::atomic::{AtomicUsize, Ordering};

/// `s` seconds, scaled by `HYPHEN_TEST_TIME_SCALE`.
fn secs(s: u64) -> Duration {
    Duration::from_secs(s) * time_scale()
}

fn strict(name: &str) -> Config {
    Config {
        require_direct_pairing: true,
        ..config(name)
    }
}

/// The identity a node stored in `dir` (or a new one stored there).
fn identity_of(dir: &Path, name: &str) -> Identity {
    Identity::load_or_create(dir, &PlainProtector, name).unwrap()
}

/// A `Hello` of the current protocol.
fn hello_now() -> Envelope {
    Envelope {
        body: Some(Body::Hello(Hello {
            proto_major: hyphen_proto::PROTO_MAJOR,
            proto_minor: hyphen_proto::PROTO_MINOR,
            device_name: "raw".into(),
            clock: 0,
        })),
    }
}

fn now_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 60_000
}

fn text_offer(id: u8, text: &str) -> Envelope {
    Envelope {
        body: Some(Body::Offer(Offer {
            id: vec![id; 16],
            clock: now_clock() + u64::from(id),
            text: Some(text.into()),
            ..Default::default()
        })),
    }
}

/// An offer with a large image on demand (fetched at reception in `immediat`).
fn image_offer(id: u8) -> Envelope {
    Envelope {
        body: Some(Body::Offer(Offer {
            id: vec![id; 16],
            clock: now_clock() + u64::from(id),
            text: Some("img".into()),
            image: Some(hyphen_proto::v1::ImageRef {
                size: 4096,
                width: 32,
                height: 32,
                blake3: vec![7; 32],
            }),
            ..Default::default()
        })),
    }
}

/// The offer id of the only received folder in `dir`.
fn received_offer_id(dir: &TempDir) -> Vec<u8> {
    let mut names: Vec<String> = std::fs::read_dir(dir.path().join("recus"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    let name = names.pop().unwrap();
    // `<offer hex>-<local part>`: the offer id part only.
    offer_of_dir_name(&name)
        .unwrap_or_else(|| panic!("not an offer folder: {name}"))
        .0
        .to_vec()
}

/// P (a node) and A (`a_config`) in one group with Q, a member that comes back to
/// A as a raw client (it can send any offer and never answers a fetch).
async fn id_reuse_fixture(a_config: Config) -> (Spawned, Spawned, (RawPeer, TempDir)) {
    let (p, cp, dp) = spawn("p").await;
    let (a, ca, da) = spawn_with("a", a_config).await;
    let (q, _cq, dq) = spawn("q").await;
    pair(&p, &a).await;
    pair(&p, &q).await;
    let q_id = q.device_id();
    eventually(secs(3), || async {
        a.members().await.iter().any(|m| m.info.id == q_id)
    })
    .await;
    q.shutdown().await;
    eventually(secs(3), || async { !connected_to(&a, q_id).await }).await;
    let raw_q = RawPeer::connect(&identity_of(dq.path(), "q"), &a, &[hello_now()]).await;
    eventually(secs(3), || connected_to(&a, q_id)).await;
    eventually(secs(3), || connected_to(&a, p.device_id())).await;
    ((p, cp, dp), (a, ca, da), (raw_q, dq))
}

/// An offer of one file under the offer id `id` (another machine's), newer than
/// anything offered so far.
fn files_offer_reusing(id: Vec<u8>) -> Envelope {
    Envelope {
        body: Some(Body::Offer(Offer {
            id,
            clock: now_clock() + 1_000,
            files: Some(hyphen_proto::v1::FileList {
                entries: vec![hyphen_proto::v1::FileEntry {
                    path: vec!["q.txt".into()],
                    dir: false,
                    size: 5,
                    blake3: vec![1; 32],
                }],
            }),
            ..Default::default()
        })),
    }
}

/// Final review C2: a render asks for the placement it was made for. Q reuses
/// the id of P's offer placed on A (`differe`); while Q's write waits, the
/// clipboard still holds P's placement: a paste of it is answered `SourceGone`,
/// never with a download of Q's offer.
#[tokio::test]
async fn a_paste_of_a_replaced_placement_never_fetches_an_offer_reusing_its_id() {
    let ((_p, cp, _dp), (_a, ca, _da), (mut raw_q, _dq)) = id_reuse_fixture(config("a")).await;
    let src = tempfile::tempdir().unwrap();
    cp.copy_files(tree(src.path()));
    let id = deferred_write(&ca, secs(3), None).await;
    ca.hold_writes(true);
    let fetches = raw_q.fetches.load(Ordering::SeqCst);
    raw_q.send(&files_offer_reusing(id.0.to_vec())).await;
    eventually(secs(3), || async { ca.writes_waiting() == 1 }).await;
    let got = tokio::time::timeout(secs(2), paste(&ca, RenderKind::Files))
        .await
        .expect("the paste waited on another offer's download");
    assert_eq!(got, Err(FetchFailure::SourceGone));
    assert_eq!(
        raw_q.fetches.load(Ordering::SeqCst),
        fetches,
        "Q was fetched from"
    );
    ca.hold_writes(false);
}

/// Final review C2: a download's result is used only by the download it belongs
/// to. Q, a member, reuses the id of P's offer with a higher clock: the result of
/// P's download, already on its way when Q's offer replaced P's, is never taken
/// for Q's offer (whose source never served anything), so nothing is written.
#[tokio::test]
async fn a_late_download_result_never_completes_an_offer_reusing_its_id() {
    let ((p, cp, _dp), (a, ca, da), (mut raw_q, _dq)) = id_reuse_fixture(immediat("a")).await;
    let a_id = a.device_id();

    // P's files are downloaded at reception; the result is held on its way.
    a.hold_download_reports(true).await;
    let src = tempfile::tempdir().unwrap();
    cp.copy_files(tree(src.path()));
    eventually(secs(5), || async {
        a.download_reports_waiting().await == 1
    })
    .await;
    assert_eq!(p.serving(a_id).await, 0);
    let id = received_offer_id(&da);

    // Q offers other files under the same id, newer: A starts fetching them
    // from Q, which never answers.
    let fetches = raw_q.fetches.load(Ordering::SeqCst);
    raw_q.send(&files_offer_reusing(id)).await;
    eventually(secs(3), || async {
        raw_q.fetches.load(Ordering::SeqCst) > fetches
    })
    .await;

    // P's late result arrives: it is not Q's download.
    a.hold_download_reports(false).await;
    eventually(secs(3), || async {
        a.download_reports_waiting().await == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ca.remote_writes(), 0, "P's files were written as Q's offer");
    assert_eq!(ca.on_demand_kind(), None);
}

/// The file every `serving_peer` serves.
const SERVED: &[u8] = b"hello";

/// An offer of one file (`q.txt`, `SERVED`) under the offer id `id`, at `clock`.
fn served_offer(id: &[u8], clock: u64) -> Envelope {
    Envelope {
        body: Some(Body::Offer(Offer {
            id: id.to_vec(),
            clock,
            files: Some(hyphen_proto::v1::FileList {
                entries: vec![hyphen_proto::v1::FileEntry {
                    path: vec!["q.txt".into()],
                    dir: false,
                    size: SERVED.len() as u64,
                    blake3: blake3::hash(SERVED).as_bytes().to_vec(),
                }],
            }),
            ..Default::default()
        })),
    }
}

/// `identity` connected to `node` as a raw member that answers every fetch with
/// `SERVED` (status Ok); returns its control stream (kept open).
async fn serving_peer(
    identity: &Identity,
    node: &NodeHandle,
) -> (Transport, quinn::Connection, quinn::SendStream) {
    let raw = Transport::bind(identity, localhost()).unwrap();
    let (conn, _) = raw
        .connect(node.local_addr(), Alpn::Sync, Some(node.device_id()))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    hyphen_proto::write_frame(&mut send, &hello_now())
        .await
        .unwrap();
    let reader = conn.clone();
    tokio::spawn(async move {
        let Ok((_s, mut control)) = reader.accept_bi().await else {
            return;
        };
        let fetches = reader.clone();
        tokio::spawn(async move {
            while let Ok((mut s, mut r)) = fetches.accept_bi().await {
                tokio::spawn(async move {
                    if hyphen_proto::read_frame_max(&mut r, MAX_REQUEST_FRAME)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let ok = Envelope {
                        body: Some(Body::FetchResponse(hyphen_proto::v1::FetchResponse {
                            status: 0,
                        })),
                    };
                    let _ = hyphen_proto::write_frame(&mut s, &ok).await;
                    let _ = s.write_all(SERVED).await;
                    let _ = s.finish();
                    let _ = s.stopped().await;
                });
            }
        });
        while hyphen_proto::read_frame(&mut control).await.is_ok() {}
    });
    (raw, conn, send)
}

/// A (immediate mode) with Q, a member back as a raw client that serves `SERVED`
/// for any offer; returns A and Q's control stream (and what must stay alive).
async fn serving_fixture() -> (Spawned, quinn::SendStream, (Transport, quinn::Connection)) {
    let (a, ca, da) = spawn_with("a", immediat("a")).await;
    let (q, _cq, dq) = spawn("q").await;
    pair(&a, &q).await;
    let q_id = q.device_id();
    eventually(secs(3), || connected_to(&a, q_id)).await;
    q.shutdown().await;
    eventually(secs(3), || async { !connected_to(&a, q_id).await }).await;
    let (raw, conn, control) = serving_peer(&identity_of(dq.path(), "q"), &a).await;
    eventually(secs(3), || connected_to(&a, q_id)).await;
    ((a, ca, da), control, (raw, conn))
}

/// Waits until `n` folders of `id` exist in `recus`.
async fn folders_of(recus: &Path, id: [u8; 16], n: usize) -> Vec<PathBuf> {
    eventually(secs(5), || async {
        offer_dirs(recus, OfferId(id)).len() == n
    })
    .await;
    offer_dirs(recus, OfferId(id))
}

/// I1: two writes of one offer id are in flight, the first is skipped by the
/// clipboard worker and the second lands. Its report must be matched to the
/// second write (not to the first one of that id): after a surely failed write
/// and another placement, the folder of the files on the clipboard is still there.
#[tokio::test]
async fn a_skipped_write_never_lends_its_folder_to_a_later_write_of_its_id() {
    let ((_a, ca, da), mut control, _keep) = serving_fixture().await;
    let recus = da.path().join("recus");
    let base = now_clock() + 1_000;
    let (x, i, r, s) = ([0x11; 16], [0x22; 16], [0x33; 16], [0x44; 16]);
    // X's write is in progress (held); I twice behind it: the first I is skipped.
    ca.hold_writes(true);
    hyphen_proto::write_frame(&mut control, &served_offer(&x, base + 1))
        .await
        .unwrap();
    eventually(secs(5), || async { ca.writes_waiting() == 1 }).await;
    hyphen_proto::write_frame(&mut control, &served_offer(&i, base + 2))
        .await
        .unwrap();
    folders_of(&recus, i, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    hyphen_proto::write_frame(&mut control, &served_offer(&i, base + 3))
        .await
        .unwrap();
    folders_of(&recus, i, 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    ca.hold_writes(false);
    eventually(secs(5), || async { ca.remote_writes() == 2 }).await;
    let on_clipboard = files_of(paste(&ca, RenderKind::Files).await);
    assert!(on_clipboard[0].exists());

    // R's write fails for sure; S's write is held while its purge has run.
    ca.fail_writes(Some(std::io::ErrorKind::InvalidData));
    hyphen_proto::write_frame(&mut control, &served_offer(&r, base + 4))
        .await
        .unwrap();
    folders_of(&recus, r, 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    ca.fail_writes(None);
    ca.hold_writes(true);
    hyphen_proto::write_frame(&mut control, &served_offer(&s, base + 5))
        .await
        .unwrap();
    eventually(secs(5), || async { ca.writes_waiting() == 1 }).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let still = on_clipboard[0].exists();
    ca.hold_writes(false);
    assert!(still, "the folder of the files on the clipboard was purged");
}

/// U1: writes that time out may still be performed by the clipboard later (in
/// order). Their folders stay while that can happen: after two timed-out writes, a
/// third placement does not purge the first one's folder, and once a later write
/// is reported done they go as usual.
#[tokio::test]
async fn a_timed_out_write_keeps_its_folder_until_a_later_write_lands() {
    let ((_a, ca, da), mut control, _keep) = serving_fixture().await;
    let recus = da.path().join("recus");
    let base = now_clock() + 1_000;
    let ids = [[0x61; 16], [0x62; 16], [0x63; 16], [0x64; 16]];
    ca.time_out_held_writes(true);
    ca.hold_writes(true);
    let mut first = None;
    for (n, id) in ids[..3].iter().enumerate() {
        hyphen_proto::write_frame(&mut control, &served_offer(id, base + n as u64))
            .await
            .unwrap();
        let folder = folders_of(&recus, *id, 1).await.remove(0);
        first.get_or_insert(folder);
        // Its write times out at once (performed later).
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    let first = first.unwrap();
    let kept = first.exists();
    // The clipboard performs the three writes now, in order.
    ca.hold_writes(false);
    ca.time_out_held_writes(false);
    assert!(kept, "the folder of a write that may still land was purged");
    assert!(first.exists());
    // A later write is reported done: the earlier ones can no longer land.
    hyphen_proto::write_frame(&mut control, &served_offer(&ids[3], base + 3))
        .await
        .unwrap();
    eventually(secs(5), || async {
        ids[..3]
            .iter()
            .all(|id| offer_dirs(&recus, OfferId(*id)).is_empty())
            && offer_dirs(&recus, OfferId(ids[3])).len() == 1
    })
    .await;
    let got = files_of(paste(&ca, RenderKind::Files).await);
    assert_eq!(std::fs::read(&got[0]).unwrap(), SERVED);
}

/// C1: a write blocked in the clipboard, then two more offers of the same member
/// under one id: while the first write may still land, its folder stays.
#[tokio::test]
async fn a_write_still_in_flight_keeps_its_folder() {
    let ((_a, ca, da), mut control, _keep) = serving_fixture().await;
    let recus = da.path().join("recus");
    let base = now_clock() + 1_000;
    let i = [0x55; 16];
    ca.hold_writes(true);
    hyphen_proto::write_frame(&mut control, &served_offer(&i, base + 1))
        .await
        .unwrap();
    eventually(secs(5), || async { ca.writes_waiting() == 1 }).await;
    let first = folders_of(&recus, i, 1).await.remove(0);
    for round in 2..=5 {
        hyphen_proto::write_frame(&mut control, &served_offer(&i, base + round))
            .await
            .unwrap();
        eventually(secs(5), || async {
            offer_dirs(&recus, OfferId(i)).len() >= 2
        })
        .await;
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    let kept = first.exists();
    // At most the write in progress, the last write sent and the latest
    // placement's: no pile-up either (the writes queued between are skipped).
    let count = offer_dirs(&recus, OfferId(i)).len();
    ca.hold_writes(false);
    assert!(kept, "the folder of a write still in flight was purged");
    assert!(count <= 3, "{count} folders kept");
    eventually(secs(5), || async { ca.remote_writes() == 2 }).await;
    let got = files_of(paste(&ca, RenderKind::Files).await);
    assert_eq!(std::fs::read(&got[0]).unwrap(), SERVED);
}

/// R1: a member sends offer after offer under one offer id (immediate mode),
/// waiting for each to be received. Each download has its own folder; the purges
/// keep folders by name, so the superseded ones go and their number stays
/// bounded, while the files on the clipboard stay pasteable.
#[tokio::test]
async fn a_reused_offer_id_cannot_pile_up_received_folders() {
    let (a, ca, da) = spawn_with("a", immediat("a")).await;
    let (q, _cq, dq) = spawn("q").await;
    pair(&a, &q).await;
    let q_id = q.device_id();
    eventually(secs(3), || connected_to(&a, q_id)).await;
    q.shutdown().await;
    eventually(secs(3), || async { !connected_to(&a, q_id).await }).await;
    let (_raw, _conn, mut control) = serving_peer(&identity_of(dq.path(), "q"), &a).await;
    eventually(secs(3), || connected_to(&a, q_id)).await;
    let id = [0x5c; 16];
    let base = now_clock() + 1_000;
    let recus = da.path().join("recus");
    for round in 1..=6u64 {
        hyphen_proto::write_frame(&mut control, &served_offer(&id, base + round))
            .await
            .unwrap();
        eventually(secs(5), || async { ca.remote_writes() == round as usize }).await;
        // The previous round's folder goes once this round's write landed.
        eventually(secs(3), || async {
            offer_dirs(&recus, OfferId(id)).len() <= 2
        })
        .await;
    }
    eventually(secs(3), || async {
        offer_dirs(&recus, OfferId(id)).len() == 1
    })
    .await;
    let got = files_of(paste(&ca, RenderKind::Files).await);
    assert_eq!(
        std::fs::read(&got[0]).unwrap(),
        SERVED,
        "the pasted folder went"
    );
}

/// A raw client connected to a node: it writes `first` on its control stream, then
/// forwards every frame the node sends and counts the other streams the node
/// opens (fetches).
struct RawPeer {
    _raw: Transport,
    conn: quinn::Connection,
    send: quinn::SendStream,
    frames: tokio::sync::mpsc::UnboundedReceiver<Envelope>,
    fetches: Arc<AtomicUsize>,
}

impl RawPeer {
    async fn connect(identity: &Identity, node: &NodeHandle, first: &[Envelope]) -> RawPeer {
        let raw = Transport::bind(identity, localhost()).unwrap();
        let (conn, _) = raw
            .connect(node.local_addr(), Alpn::Sync, Some(node.device_id()))
            .await
            .unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        for env in first {
            hyphen_proto::write_frame(&mut send, env).await.unwrap();
        }
        let (tx, frames) = tokio::sync::mpsc::unbounded_channel();
        let fetches = Arc::new(AtomicUsize::new(0));
        let (reader, counted) = (conn.clone(), Arc::clone(&fetches));
        tokio::spawn(async move {
            let Ok((_s, mut recv)) = reader.accept_bi().await else {
                return;
            };
            let others = reader.clone();
            tokio::spawn(async move {
                // Kept open (never answered): the node's download waits.
                let mut held = Vec::new();
                while let Ok(stream) = others.accept_bi().await {
                    counted.fetch_add(1, Ordering::SeqCst);
                    held.push(stream);
                }
            });
            while let Ok(env) = hyphen_proto::read_frame(&mut recv).await {
                if tx.send(env).is_err() {
                    return;
                }
            }
        });
        RawPeer {
            _raw: raw,
            conn,
            send,
            frames,
            fetches,
        }
    }

    async fn send(&mut self, env: &Envelope) {
        hyphen_proto::write_frame(&mut self.send, env)
            .await
            .unwrap();
    }

    /// Frames received so far.
    fn drain(&mut self) -> Vec<Envelope> {
        let mut out = Vec::new();
        while let Ok(env) = self.frames.try_recv() {
            out.push(env);
        }
        out
    }

    /// Texts of the offers received so far.
    fn offered_texts(&mut self) -> Vec<String> {
        self.drain()
            .into_iter()
            .filter_map(|env| match env.body {
                Some(Body::Offer(o)) => Some(o.text.unwrap_or_default()),
                _ => None,
            })
            .collect()
    }

    /// Whether a log frame holding `id` arrived (drains).
    fn got_log_with(&mut self, id: EntryId) -> bool {
        self.drain().into_iter().any(|env| match env.body {
            Some(Body::Membership(m)) => m.entries.iter().any(|e| entry_id(e) == id),
            _ => false,
        })
    }
}

/// Events received so far.
fn drained(rx: &mut broadcast::Receiver<NodeEvent>) -> Vec<NodeEvent> {
    let mut out = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(ev) => out.push(ev),
            Err(broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(_) => return out,
        }
    }
}

fn is_removal(e: &NodeEvent) -> bool {
    matches!(
        e,
        NodeEvent::MemberRevoked(_) | NodeEvent::SelfRevoked | NodeEvent::AdmissionLost { .. }
    )
}

fn decoded(e: &SignedEntry) -> hyphen_proto::v1::Entry {
    use prost::Message;
    hyphen_proto::v1::Entry::decode(e.payload.as_slice()).unwrap()
}

fn signer_of(e: &SignedEntry) -> DeviceId {
    DeviceId::from_slice(&e.signer).unwrap()
}

fn is_checkpoint(e: &SignedEntry) -> bool {
    matches!(
        decoded(e).kind,
        Some(hyphen_proto::v1::entry::Kind::Checkpoint(_))
    )
}

/// Adds of `log` signed by `who`.
fn adds_by(log: &[SignedEntry], who: DeviceId) -> Vec<SignedEntry> {
    log.iter()
        .filter(|e| {
            signer_of(e) == who
                && matches!(decoded(e).kind, Some(hyphen_proto::v1::entry::Kind::Add(_)))
        })
        .cloned()
        .collect()
}

/// Checkpoints of `log` signed by `who`.
fn checkpoints_by(log: &[SignedEntry], who: DeviceId) -> Vec<SignedEntry> {
    log.iter()
        .filter(|e| signer_of(e) == who && is_checkpoint(e))
        .cloned()
        .collect()
}

/// `past(id)` in `log` (the transitive parents).
fn past_of(log: &[SignedEntry], id: EntryId) -> std::collections::BTreeSet<EntryId> {
    let by_id: std::collections::BTreeMap<EntryId, &SignedEntry> =
        log.iter().map(|e| (entry_id(e), e)).collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut stack = vec![id];
    while let Some(x) = stack.pop() {
        for p in &decoded(by_id[&x]).parents {
            let p = EntryId::try_from(p.as_slice()).unwrap();
            if seen.insert(p) {
                stack.push(p);
            }
        }
    }
    seen
}

/// Entries of `after` not in `before`.
fn new_entries(before: &[SignedEntry], after: &[SignedEntry]) -> Vec<SignedEntry> {
    let old: std::collections::BTreeSet<EntryId> = before.iter().map(entry_id).collect();
    after
        .iter()
        .filter(|e| !old.contains(&entry_id(e)))
        .cloned()
        .collect()
}

/// `n` checkpoints of `signer` (a member) in one chain, the first naming `heads`.
fn chain_after(signer: &Identity, gid: &[u8], heads: &[EntryId], n: usize) -> Vec<SignedEntry> {
    let mut parents: Vec<Vec<u8>> = heads.iter().map(|h| h.to_vec()).collect();
    (0..n)
        .map(|i| {
            let signed = v2_signed(
                signer,
                &hyphen_proto::v1::Entry {
                    group_id: gid.to_vec(),
                    created_ms: 500 + i as u64,
                    kind: Some(hyphen_proto::v1::entry::Kind::Checkpoint(
                        hyphen_proto::v1::Checkpoint {},
                    )),
                    parents: parents.clone(),
                },
            );
            parents = vec![entry_id(&signed).to_vec()];
            signed
        })
        .collect()
}

/// The log of `log` grown to `MAX_STORED_ENTRIES` valid entries (saturated) with a
/// chain of `member`'s checkpoints.
fn saturating(log: &Membership, member: &Identity) -> Vec<SignedEntry> {
    let mut entries = log.entries();
    let n = MAX_STORED_ENTRIES - entries.len();
    entries.extend(chain_after(
        member,
        &log.group_id().unwrap(),
        &log.heads(),
        n,
    ));
    let check = Membership::from_entries(entries.clone());
    assert!(check.is_saturated(), "the fixture must saturate");
    entries
}

/// A hosts B (with `b_config`) and C; C is connected to B (so B knows C only
/// through A: introduced). Then A stops and comes back as a raw client with its
/// identity, connected to B (it sends `Hello` and applies nothing).
struct RawHost {
    a_id: DeviceId,
    b: NodeHandle,
    cb: Arc<FakeClipboard>,
    db: TempDir,
    c: NodeHandle,
    c_id: DeviceId,
    raw_a: RawPeer,
    _keep: (Arc<FakeClipboard>, TempDir, TempDir),
}

async fn strict_b_with_raw_a(b_config: Config) -> RawHost {
    let (a, _ca, da) = spawn("a").await;
    let (b, cb, db) = spawn_with("b", b_config).await;
    let (c, cc, dc) = spawn("c").await;
    let (a_id, b_id, c_id) = (a.device_id(), b.device_id(), c.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    pair(&a, &c).await;
    c.add_manual_peer(b.local_addr()).await;
    eventually(secs(5), || async {
        connected_to(&b, c_id).await && connected_to(&c, b_id).await
    })
    .await;
    a.shutdown().await;
    eventually(secs(3), || async { !connected_to(&b, a_id).await }).await;
    let raw_a = RawPeer::connect(&identity_of(da.path(), "a"), &b, &[hello_now()]).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    RawHost {
        a_id,
        b,
        cb,
        db,
        c,
        c_id,
        raw_a,
        _keep: (cc, da, dc),
    }
}

/// Waits for B's `PendingChange` of C's revocation of A, and checks its fields.
async fn pending_revocation_of_a(f: &RawHost, events: &mut broadcast::Receiver<NodeEvent>) {
    let (a_id, c_id) = (f.a_id, f.c_id);
    let ev = expect_event(events, secs(5), |e| {
        matches!(e, NodeEvent::PendingChange(_))
    })
    .await;
    let NodeEvent::PendingChange(change) = ev else {
        unreachable!()
    };
    assert_eq!(change.signer, c_id);
    assert_eq!(change.kind, PendingKind::Revoke { subject: a_id });
    assert_eq!(change.waits_for, [c_id].into_iter().collect());
}

#[tokio::test]
async fn introduced_member_under_strict_mode_cannot_revoke() {
    let mut f = strict_b_with_raw_a(strict("b")).await;
    let a_id = f.a_id;
    // Before: B shares with A both ways.
    f.cb.copy_text("before");
    eventually(secs(3), || {
        let got = f.raw_a.offered_texts().contains(&"before".to_string());
        async move { got }
    })
    .await;
    let disabled = f.b.config().await.disabled_peers;
    let mut events = f.b.events();
    f.c.revoke(a_id).await.unwrap();
    pending_revocation_of_a(&f, &mut events).await;
    // A still active and connected at B, paused.
    let members = f.b.members().await;
    let a = members
        .iter()
        .find(|m| m.info.id == a_id)
        .expect("A no longer listed");
    assert!(a.connected && a.paused, "{a:?}");
    // Nothing offered to A, nothing accepted from it.
    f.raw_a.drain();
    f.cb.copy_text("after");
    let writes = f.cb.remote_writes();
    f.raw_a.send(&text_offer(9, "from a")).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(f.raw_a.offered_texts().is_empty(), "an offer reached A");
    assert_eq!(f.cb.remote_writes(), writes);
    assert_eq!(f.cb.current_text().as_deref(), Some("after"));
    // The pause is not in the user's switches.
    assert_eq!(f.b.config().await.disabled_peers, disabled);
    assert!(!drained(&mut events).iter().any(is_removal));
}

#[tokio::test]
async fn approving_the_signer_applies_its_pending_change() {
    let f = strict_b_with_raw_a(strict("b")).await;
    let a_id = f.a_id;
    let mut events = f.b.events();
    f.c.revoke(a_id).await.unwrap();
    pending_revocation_of_a(&f, &mut events).await;
    f.b.set_peer_sharing(f.c_id, true).await.unwrap();
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(a_id)
    })
    .await;
    assert!(!f.b.members().await.iter().any(|m| m.info.id == a_id));
    let err = tokio::time::timeout(secs(3), f.raw_a.conn.closed())
        .await
        .expect("A still connected");
    assert_eq!(close_code(err), CLOSE_REVOKED);
}

#[tokio::test]
async fn pending_revocation_pause_survives_reenable_and_restart() {
    let b_config = Config {
        file_transfer: FileTransfer::Immediat,
        ..strict("b")
    };
    let mut f = strict_b_with_raw_a(b_config).await;
    let (a_id, c_id) = (f.a_id, f.c_id);
    // Before: an image offered by A is fetched at once (immediat).
    f.raw_a.send(&image_offer(1)).await;
    eventually(secs(3), || {
        let n = f.raw_a.fetches.load(Ordering::SeqCst);
        async move { n >= 1 }
    })
    .await;
    let mut events = f.b.events();
    f.c.revoke(a_id).await.unwrap();
    pending_revocation_of_a(&f, &mut events).await;
    // Switching sharing on with A does not lift the pause: the "Paused peer" error.
    let err = f.b.set_peer_sharing(a_id, true).await.unwrap_err();
    let paused = err.peer_paused().expect("not reported as paused");
    assert!(paused.named);
    // C, unapproved, asked for the removal itself.
    for list in [&paused.authors, &paused.waits_for] {
        assert_eq!(list.iter().map(|(d, _)| *d).collect::<Vec<_>>(), vec![c_id]);
    }
    // Still nothing offered, accepted or fetched.
    f.raw_a.drain();
    let fetches = f.raw_a.fetches.load(Ordering::SeqCst);
    f.cb.copy_text("from b");
    f.raw_a.send(&text_offer(2, "from a")).await;
    f.raw_a.send(&image_offer(3)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(f.raw_a.offered_texts().is_empty(), "an offer reached A");
    assert_eq!(f.cb.current_text().as_deref(), Some("from b"));
    assert_eq!(
        f.raw_a.fetches.load(Ordering::SeqCst),
        fetches,
        "a fetch started"
    );
    // Restart B: still paused (derived from the stored log and trust).
    let b_addr = f.b.local_addr();
    f.b.shutdown().await;
    let saved = Config {
        device_name: "b".into(),
        ..Config::load(f.db.path())
    };
    let (b, _cb) = start_at("b", f.db.path(), b_addr, saved).await;
    let a = b.members().await.into_iter().find(|m| m.info.id == a_id);
    assert!(
        a.is_some_and(|a| a.paused),
        "A not paused after the restart"
    );
    // Approving C applies its revocation.
    b.set_peer_sharing(c_id, true).await.unwrap();
    assert!(!b.members().await.iter().any(|m| m.info.id == a_id));
}

#[tokio::test]
async fn no_approval_is_removed_when_its_signer_is_revoked() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn_with("b", strict("b")).await;
    let (c, _cc, _dc) = spawn("c").await;
    let (v, _cv, _dv) = spawn("v").await;
    let (b_id, c_id, v_id) = (b.device_id(), c.device_id(), v.device_id());
    // V first: B's join pin then accepts V's own pin (an entry of a machine B
    // does not approve; changes built on it would wait at B).
    pair(&a, &v).await;
    eventually(secs(3), || connected_to(&a, v_id)).await;
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    pair(&a, &c).await;
    eventually(secs(5), || async {
        let m = b.members().await;
        m.iter().any(|x| x.info.id == c_id) && m.iter().any(|x| x.info.id == v_id)
    })
    .await;
    // B approves C (and A, its host): C's pin and changes count at B.
    b.set_peer_sharing(c_id, true).await.unwrap();
    eventually(secs(3), || connected_to(&a, c_id)).await;
    c.revoke(v_id).await.unwrap();
    eventually(secs(5), || async {
        !b.members().await.iter().any(|m| m.info.id == v_id)
    })
    .await;
    a.revoke(c_id).await.unwrap();
    eventually(secs(5), || async {
        !b.members().await.iter().any(|m| m.info.id == c_id)
    })
    .await;
    let check = |dir: &Path| {
        let log = load_log(dir, b_id);
        assert!(log.revoked().contains(&v_id), "V's revocation un-applied");
        assert!(!log.is_active(&v_id));
        assert!(log.trust().approved.contains(&c_id), "C's approval removed");
        assert!(log.trust().approved.contains(&a.device_id()));
    };
    check(db.path());
    let addr = b.local_addr();
    b.shutdown().await;
    let saved = Config {
        device_name: "b".into(),
        ..Config::load(db.path())
    };
    let (b, _cb) = start_at("b", db.path(), addr, saved).await;
    assert!(!b.members().await.iter().any(|m| m.info.id == v_id));
    check(db.path());
}

#[tokio::test]
async fn joiner_pins_the_received_history() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn_with("b", strict("b")).await;
    pair(&a, &b).await;
    // A saved its log before answering: what B received (B's own pin may have
    // reached A since).
    let at_join: Vec<EntryId> = load_log(da.path(), a.device_id())
        .entries()
        .iter()
        .filter(|e| signer_of(e) != b.device_id())
        .map(entry_id)
        .collect();
    let log = load_log(db.path(), b.device_id()).entries();
    let mine: Vec<SignedEntry> = log
        .iter()
        .filter(|e| signer_of(e) == b.device_id())
        .cloned()
        .collect();
    assert_eq!(mine.len(), 1, "B signed one pin, nothing else");
    assert!(is_checkpoint(&mine[0]));
    let past = past_of(&log, entry_id(&mine[0]));
    assert_eq!(
        past,
        at_join.iter().copied().collect(),
        "the pin names exactly the history B received"
    );
    let trust = load_log(db.path(), b.device_id()).trust().clone();
    assert!(trust.strict);
    assert_eq!(trust.approved, [a.device_id()].into_iter().collect());
}

/// A scripted pairing host (identity `host`) that answers `make_log(joiner)`.
async fn scripted_host(
    host: Identity,
    make_log: impl FnOnce(DeviceId) -> Vec<SignedEntry> + Send + 'static,
) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    use hyphen_core::pairing::{host_finish, host_handshake, PairingWindow};
    let raw = Transport::bind(&host, localhost()).unwrap();
    let addr = raw.local_addr();
    let mut window = PairingWindow::open(Instant::now());
    let code = window.code().as_str().to_string();
    let task = tokio::spawn(async move {
        let inc = raw.accept().await.unwrap();
        let (mut send, mut recv) = inc.conn.accept_bi().await.unwrap();
        let req = host_handshake(
            &mut recv,
            &mut send,
            &mut window,
            Instant::now(),
            host.device_id(),
            inc.peer,
        )
        .await
        .unwrap();
        let _ = host_finish(&mut send, &req, make_log(inc.peer)).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), inc.conn.closed()).await;
    });
    (addr, code, task)
}

#[tokio::test]
async fn the_host_is_the_authenticated_pairing_peer() {
    // Z, a member, already signed an Add of X; then X really pairs with H.
    let (x, _cx, dx) = spawn("x").await;
    let x_id = x.device_id();
    let (dh, dz) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (h_identity, z_identity) = (identity_of(dh.path(), "h"), identity_of(dz.path(), "z"));
    let mut log = Membership::create_group(&h_identity, "h", 1);
    log.add(&h_identity, z_identity.device_id(), "z", 2)
        .unwrap();
    log.add(&z_identity, x_id, "x", 3).unwrap();
    log.save(dh.path()).unwrap();
    log.save(dz.path()).unwrap();
    let (h, _ch) = start_at("h", dh.path(), localhost(), config("h")).await;
    let (_z, _cz) = start_at(
        "z",
        dz.path(),
        localhost(),
        Config {
            manual_peers: vec![h.local_addr()],
            ..config("z")
        },
    )
    .await;
    pair(&h, &x).await;
    let saved = load_log(dx.path(), x_id);
    assert_eq!(
        saved.trust().approved,
        [h.device_id()].into_iter().collect(),
        "approved Z (the Add signer) instead of the TLS host"
    );
    assert_eq!(checkpoints_by(&saved.entries(), x_id).len(), 1, "no pin");

    // A host whose log admits the joiner but not itself is refused.
    let (y, _cy, dy) = spawn("y").await;
    let founder = Identity::generate("f");
    let (addr, code, task) = scripted_host(Identity::generate("h2"), move |joiner| {
        let mut log = Membership::create_group(&founder, "f", 1);
        log.add(&founder, joiner, "y", 2).unwrap();
        log.entries()
    })
    .await;
    let r = y.join(addr, &code).await;
    assert!(
        matches!(r, Err(NodeError::Pair(PairError::Protocol))),
        "{r:?}"
    );
    assert!(!Membership::is_stored(dy.path()));
    let _ = task.await;
}

#[tokio::test]
async fn direct_pairing_approval_survives_restart() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (d, _cd, _dd) = spawn("d").await;
    let (a_id, b_id, d_id) = (a.device_id(), b.device_id(), d.device_id());
    pair(&a, &b).await;
    let addr = b.local_addr();
    b.shutdown().await;
    let (b, _cb) = start_at(
        "b",
        db.path(),
        addr,
        Config {
            require_direct_pairing: true,
            ..Config::load(db.path())
        },
    )
    .await;
    eventually(secs(5), || async {
        connected_to(&b, a_id).await && connected_to(&a, b_id).await
    })
    .await;
    let mut events = b.events();
    pair(&a, &d).await;
    expect_event(&mut events, secs(5), |e| {
        matches!(e, NodeEvent::MemberJoined { member, sharing_enabled: false, .. } if *member == d_id)
    })
    .await;
    let trust = load_log(db.path(), b_id).trust().clone();
    assert!(trust.strict);
    assert_eq!(trust.approved, [a_id].into_iter().collect());
}

#[tokio::test]
async fn enabling_strict_mode_keeps_members_and_pins() {
    let [(a, _ca, da), (b, _cb, _db), (c, _cc, _dc)] = three_connected().await;
    let (a_id, b_id, c_id) = (a.device_id(), b.device_id(), c.device_id());
    let ids = |m: Vec<hyphen_core::node::MemberStatus>| {
        m.into_iter()
            .map(|m| m.info.id)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = ids(b.members().await);
    let pins = checkpoints_by(&load_log(da.path(), a_id).entries(), b_id).len();
    b.apply_config(Config {
        require_direct_pairing: true,
        ..b.config().await
    })
    .await
    .unwrap();
    assert_eq!(ids(b.members().await), before);
    eventually(secs(5), || async {
        checkpoints_by(&load_log(da.path(), a_id).entries(), b_id).len() > pins
    })
    .await;
    assert!(
        b.config().await.sharing_disabled(&c_id),
        "C not switched off"
    );
    assert!(!b.config().await.sharing_disabled(&a_id));
}

#[tokio::test]
async fn unreadable_config_keeps_the_stored_trust() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn_with("b", strict("b")).await;
    let (c, _cc, _dc) = spawn("c").await;
    let (v, _cv, _dv) = spawn("v").await;
    let (a_id, b_id, v_id) = (a.device_id(), b.device_id(), v.device_id());
    // V first (B's join pin accepts V's own pin), then B; A revokes V before C
    // joins: nothing of an unapproved machine is in that revocation's past.
    pair(&a, &v).await;
    eventually(secs(3), || connected_to(&a, v_id)).await;
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    eventually(secs(5), || async {
        b.members().await.iter().any(|m| m.info.id == v_id)
    })
    .await;
    a.revoke(v_id).await.unwrap();
    eventually(secs(5), || async {
        !b.members().await.iter().any(|m| m.info.id == v_id)
    })
    .await;
    assert!(load_log(db.path(), b_id).revoked().contains(&v_id));
    pair(&a, &c).await;
    c.add_manual_peer(b.local_addr()).await;
    eventually(secs(5), || connected_to(&c, b_id)).await;
    let addr = b.local_addr();
    b.shutdown().await;
    std::fs::write(db.path().join("config.toml"), "text_only = \"oui\"").unwrap();
    let (b, _cb) = start_at(
        "b",
        db.path(),
        addr,
        Config {
            device_name: "b".into(),
            ..Config::load(db.path())
        },
    )
    .await;
    assert!(b.is_paused().await);
    let trust = load_log(db.path(), b_id).trust().clone();
    assert!(trust.strict, "an unreadable config turned strict mode off");
    assert_eq!(trust.approved, [a_id].into_iter().collect());
    assert!(!b.members().await.iter().any(|m| m.info.id == v_id));
    assert!(load_log(db.path(), b_id).revoked().contains(&v_id));
    // C (not approved) revokes A meanwhile: no effect at B.
    eventually(secs(10), || connected_to(&c, b_id)).await;
    let mut events = b.events();
    c.revoke(a_id).await.unwrap();
    expect_event(&mut events, secs(5), |e| {
        matches!(e, NodeEvent::PendingChange(_))
    })
    .await;
    assert!(b.members().await.iter().any(|m| m.info.id == a_id));
    assert!(load_log(db.path(), b_id).trust().strict);

    // Non-strict before such a restart: still non-strict.
    let (e, _ce, de) = spawn("e").await;
    let (g, _cg, _dg) = spawn("g").await;
    pair(&g, &e).await;
    let e_id = e.device_id();
    e.shutdown().await;
    std::fs::write(de.path().join("config.toml"), "require_direct_pairing = 7").unwrap();
    let (_e, _ce) = start_at(
        "e",
        de.path(),
        localhost(),
        Config {
            device_name: "e".into(),
            ..Config::load(de.path())
        },
    )
    .await;
    assert!(!load_log(de.path(), e_id).trust().strict);
}

/// Amendment 3: resuming after repairing `config.toml` applies its
/// `require_direct_pairing` through `set_strict` only (a pin when turning it on),
/// keeps the approvals, and does not rewrite the file.
#[tokio::test]
async fn repaired_config_applies_its_strict_setting_monotonically() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (a_id, b_id) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    let addr = b.local_addr();
    b.shutdown().await;
    let path = db.path().join("config.toml");
    std::fs::write(&path, "text_only = \"oui\"").unwrap();
    let (b, _cb) = start_at(
        "b",
        db.path(),
        addr,
        Config {
            device_name: "b".into(),
            ..Config::load(db.path())
        },
    )
    .await;
    let before = load_log(db.path(), b_id);
    assert!(!before.trust().strict);
    let repaired = "device_name = \"b\"\nrequire_direct_pairing = true\n";
    std::fs::write(&path, repaired).unwrap();
    b.set_paused(false).await.unwrap();
    let after = load_log(db.path(), b_id);
    assert!(after.trust().strict);
    assert_eq!(after.trust().approved, [a_id].into_iter().collect());
    assert_eq!(
        checkpoints_by(&after.entries(), b_id).len(),
        checkpoints_by(&before.entries(), b_id).len() + 1,
        "turning it on pins"
    );
    // Nothing stored before is lost.
    let kept: std::collections::BTreeSet<EntryId> = after.entries().iter().map(entry_id).collect();
    assert!(before.entries().iter().all(|e| kept.contains(&entry_id(e))));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), repaired);
}

/// The repaired file turns the option on but `group.pb` cannot be saved: the retry
/// that adopts it later still does not rewrite the file (the members switched off
/// are kept in memory until the next save of the settings).
#[tokio::test]
async fn a_repaired_strict_setting_saved_by_a_retry_does_not_rewrite_the_file() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (c, _cc, _dc) = spawn("c").await;
    let (b_id, c_id) = (b.device_id(), c.device_id());
    pair(&a, &b).await;
    pair(&a, &c).await;
    eventually(secs(5), || async {
        b.members().await.iter().any(|m| m.info.id == c_id)
    })
    .await;
    let addr = b.local_addr();
    b.shutdown().await;
    let path = db.path().join("config.toml");
    std::fs::write(&path, "text_only = \"oui\"").unwrap();
    let (b, _cb) = start_at(
        "b",
        db.path(),
        addr,
        Config {
            device_name: "b".into(),
            ..Config::load(db.path())
        },
    )
    .await;
    let repaired = "device_name = \"b\"\nrequire_direct_pairing = true\n";
    std::fs::write(&path, repaired).unwrap();
    b.fail_next_saves(1).await;
    let err = b.set_paused(false).await.unwrap_err();
    assert!(err.group_stopped().is_some(), "{err:?}");
    assert!(!load_log(db.path(), b_id).trust().strict);
    b.retry_save_now().await;
    eventually(secs(3), || async { !b.group_status().await.storage_failed }).await;
    assert!(load_log(db.path(), b_id).trust().strict);
    assert!(
        b.config().await.sharing_disabled(&c_id),
        "C not switched off"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), repaired);
}

#[tokio::test]
async fn leaving_the_group_clears_approvals() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (c, _cc, _dc) = spawn("c").await;
    pair(&a, &b).await;
    assert!(load_log(db.path(), b.device_id())
        .trust()
        .approved
        .contains(&a.device_id()));
    b.leave_group().await.unwrap();
    assert!(!Membership::is_stored(db.path()));
    pair(&c, &b).await;
    assert_eq!(
        load_log(db.path(), b.device_id()).trust().approved,
        [c.device_id()].into_iter().collect()
    );
}

/// Codex's entries: H hosts X (strict), `aX=H:+X[g]`, `p=X:PIN[aX]`; then
/// `aZ=H:+Z[p]` (Z unapproved at X, a raw client) and `r=Z:−H[aZ]`, signed, not
/// sent. H is strict too, so `r` waits at H as well (H keeps running).
struct PauseFixture {
    h: NodeHandle,
    ch: Arc<FakeClipboard>,
    x: NodeHandle,
    cx: Arc<FakeClipboard>,
    dx: TempDir,
    raw_z: RawPeer,
    r_log: Vec<SignedEntry>,
    _keep: TempDir,
}

async fn pause_fixture() -> PauseFixture {
    let (h, ch, dh) = spawn_with("h", strict("h")).await;
    let (x, cx, dx) = spawn_with("x", strict("x")).await;
    let (h_id, x_id) = (h.device_id(), x.device_id());
    pair(&h, &x).await;
    eventually(secs(3), || async {
        connected_to(&h, x_id).await && connected_to(&x, h_id).await
    })
    .await;
    let h_identity = identity_of(dh.path(), "h");
    let z = Identity::generate("z");
    // H's log as X saved it (the pin included), H's Add of Z on it.
    let mut lh = Membership::from_entries(load_log(dx.path(), x_id).entries());
    lh.add(&h_identity, z.device_id(), "z", 10).unwrap();
    let mut lr = Membership::from_entries(lh.entries());
    lr.revoke(&z, h_id, 11).unwrap();
    // Z presents H's log admitting it, then says Hello.
    let raw_z = RawPeer::connect(&z, &x, &[sync_env(lh.entries()), hello_now()]).await;
    eventually(secs(3), || connected_to(&x, z.device_id())).await;
    PauseFixture {
        h,
        ch,
        x,
        cx,
        dx,
        raw_z,
        r_log: lr.entries(),
        _keep: dh,
    }
}

/// A change that waits only in the unsaved state (`StorageFailed`) is not listed,
/// but the status says one waits there: turning the option off would apply it at
/// the first successful save.
#[tokio::test]
async fn a_change_waiting_in_the_unsaved_state_is_reported() {
    let mut f = pause_fixture().await;
    let mut events = f.x.events();
    assert!(!f.x.group_status().await.pending_unsaved);
    f.x.fail_next_saves(usize::MAX).await;
    f.raw_z.send(&sync_env(f.r_log.clone())).await;
    expect_event(&mut events, secs(3), |e| *e == NodeEvent::StorageFailed).await;
    let status = f.x.group_status().await;
    assert!(status.pending.is_empty(), "an unsaved change listed");
    assert!(status.pending_unsaved, "the unsaved change not reported");
    f.x.fail_next_saves(0).await;
    f.x.retry_save_now().await;
    eventually(secs(3), || async {
        let s = f.x.group_status().await;
        !s.storage_failed && !s.pending.is_empty() && !s.pending_unsaved
    })
    .await;
}

#[tokio::test]
async fn a_pause_stops_transfers_already_running() {
    // 1. H's current offer with files on X's clipboard: X's download is aborted.
    let mut f = pause_fixture().await;
    let h_id = f.h.device_id();
    let src = tempfile::tempdir().unwrap();
    f.h.hold_serves(true).await;
    f.ch.copy_files(tree(src.path()));
    deferred_write(&f.cx, secs(3), None).await;
    let writes = f.cx.remote_writes();
    let pasting = {
        let cx = Arc::clone(&f.cx);
        tokio::spawn(async move { paste(&cx, RenderKind::Files).await })
    };
    eventually(secs(3), || async { f.h.serves_started().await == 1 }).await;
    f.raw_z.send(&sync_env(f.r_log.clone())).await;
    let got = tokio::time::timeout(secs(3), pasting)
        .await
        .expect("X's download went on")
        .unwrap();
    assert!(got.is_err(), "{got:?}");
    assert_eq!(f.cx.remote_writes(), writes, "something was written");
    assert!(f
        .x
        .members()
        .await
        .iter()
        .any(|m| m.info.id == h_id && m.paused));
    f.h.hold_serves(false).await;

    // 2. X's serve to H held, an offer queued to H, then the pause.
    let mut f = pause_fixture().await;
    let (h_id, x_id) = (f.h.device_id(), f.x.device_id());
    let src = tempfile::tempdir().unwrap();
    f.x.hold_serves(true).await;
    f.cx.copy_files(tree(src.path()));
    deferred_write(&f.ch, secs(3), None).await;
    let mut h_events = f.h.events();
    let pasting = {
        let ch = Arc::clone(&f.ch);
        tokio::spawn(async move { paste(&ch, RenderKind::Files).await })
    };
    eventually(secs(3), || async { f.x.serving(h_id).await == 1 }).await;
    f.x.stall_writer(h_id, true).await;
    let queued = f.x.queued_frames(h_id).await;
    f.cx.copy_text("queued");
    eventually(secs(3), || async { f.x.queued_frames(h_id).await > queued }).await;
    f.raw_z.send(&sync_env(f.r_log.clone())).await;
    // The held serve is aborted: H's paste fails, X serves H nothing any more.
    let got = tokio::time::timeout(secs(3), pasting)
        .await
        .expect("the serve to H went on")
        .unwrap();
    assert!(got.is_err(), "{got:?}");
    expect_event(&mut h_events, secs(3), |e| {
        matches!(e, NodeEvent::TransferFailed(_))
    })
    .await;
    eventually(secs(3), || async { f.x.serving(h_id).await == 0 }).await;
    // The offer queued before the pause is never delivered; a new copy is not offered.
    f.x.stall_writer(h_id, false).await;
    f.x.hold_serves(false).await;
    f.cx.copy_text("after");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let text = f.ch.current_text();
    assert_ne!(text.as_deref(), Some("queued"));
    assert_ne!(text.as_deref(), Some("after"));
    assert!(
        connected_to(&f.x, h_id).await,
        "the pause closed the connection"
    );
    // Restart X: H still paused.
    f.x.shutdown().await;
    let saved = Config {
        device_name: "x".into(),
        ..Config::load(f.dx.path())
    };
    let (x, _cx) = start_at("x", f.dx.path(), localhost(), saved).await;
    assert_eq!(x.device_id(), x_id);
    let h = x.members().await.into_iter().find(|m| m.info.id == h_id);
    assert!(
        h.is_some_and(|h| h.paused),
        "H not paused after the restart"
    );
}

// --- Persistence before anything is observable (Codex review 4, B) ---

/// X with saved `aX=H:+X[g]`, `p=X:PIN[aX]`, `aV=H:+V[p]`; H and V are raw members
/// connected to X; `r=H:−V[aV]` is signed, not sent (`r_log`: H's log with it).
struct SavedFixture {
    x: NodeHandle,
    cx: Arc<FakeClipboard>,
    dx: TempDir,
    h: Identity,
    v_id: DeviceId,
    raw_h: RawPeer,
    raw_v: RawPeer,
    r: EntryId,
    r_log: Vec<SignedEntry>,
}

async fn saved_fixture() -> SavedFixture {
    let dx = tempfile::tempdir().unwrap();
    let x_identity = identity_of(dx.path(), "x");
    let x_id = x_identity.device_id();
    let (h, v) = (Identity::generate("h"), Identity::generate("v"));
    let mut lh = Membership::create_group(&h, "h", 1);
    lh.add(&h, x_id, "x", 2).unwrap();
    let mut lx = Membership::from_entries(lh.entries());
    assert!(lx.set_me(x_id));
    lx.join_pin(&x_identity, h.device_id(), false, 3).unwrap();
    lh.merge(lx.entries());
    lh.add(&h, v.device_id(), "v", 4).unwrap();
    lx.merge(lh.entries());
    lx.save(dx.path()).unwrap();
    let mut lr = Membership::from_entries(lh.entries());
    lr.revoke(&h, v.device_id(), 5).unwrap();
    let fresh = new_entries(&lh.entries(), &lr.entries());
    assert_eq!(fresh.len(), 1);
    let (x, cx) = start_at("x", dx.path(), localhost(), config("x")).await;
    let raw_h = RawPeer::connect(&h, &x, &[hello_now()]).await;
    let raw_v = RawPeer::connect(&v, &x, &[hello_now()]).await;
    eventually(secs(3), || async {
        connected_to(&x, h.device_id()).await && connected_to(&x, v.device_id()).await
    })
    .await;
    SavedFixture {
        x,
        cx,
        dx,
        v_id: v.device_id(),
        h,
        raw_h,
        raw_v,
        r: entry_id(&fresh[0]),
        r_log: lr.entries(),
    }
}

#[tokio::test]
async fn a_revocation_is_observable_only_once_saved() {
    let mut f = saved_fixture().await;
    let v_id = f.v_id;
    let mut events = f.x.events();
    f.x.fail_next_saves(usize::MAX).await;
    f.raw_h.send(&sync_env(f.r_log.clone())).await;
    expect_event(&mut events, secs(3), |e| *e == NodeEvent::StorageFailed).await;
    assert!(!drained(&mut events).iter().any(is_removal));
    assert!(f.x.members().await.iter().any(|m| m.info.id == v_id));
    // Nothing shared with anybody; V's connection not closed by the revocation.
    f.raw_h.drain();
    f.cx.copy_text("stopped");
    let writes = f.cx.remote_writes();
    f.raw_v.send(&text_offer(5, "from v")).await;
    f.raw_h.send(&text_offer(6, "from h")).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(f.raw_h.offered_texts().is_empty());
    assert!(f.raw_v.offered_texts().is_empty());
    assert_eq!(f.cx.remote_writes(), writes);
    assert!(f.raw_v.conn.close_reason().is_none());
    assert!(!f.raw_v.got_log_with(f.r), "an unsaved log was sent");
    assert!(f.x.group_status().await.storage_failed);
    // The save works again: the retry saves, then V is revoked and sharing resumes.
    f.x.fail_next_saves(0).await;
    f.x.retry_save_now().await;
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(v_id)
    })
    .await;
    let err = tokio::time::timeout(secs(3), f.raw_v.conn.closed())
        .await
        .expect("V still connected");
    assert_eq!(close_code(err), CLOSE_REVOKED);
    assert!(!f.x.group_status().await.storage_failed);
    f.cx.copy_text("resumed");
    eventually(secs(3), || {
        let got = f.raw_h.offered_texts().contains(&"resumed".to_string());
        async move { got }
    })
    .await;
}

#[tokio::test]
async fn a_crash_before_adoption_leaves_a_consistent_state() {
    let mut f = saved_fixture().await;
    let (v_id, x_id) = (f.v_id, f.x.device_id());
    let mut events = f.x.events();
    f.x.crash_at(Some(CrashPoint::BeforeSave)).await;
    f.raw_h.send(&sync_env(f.r_log.clone())).await;
    tokio::time::timeout(secs(5), f.raw_v.conn.closed())
        .await
        .expect("no crash");
    assert!(!drained(&mut events).iter().any(is_removal));
    assert!(!f.raw_v.got_log_with(f.r));
    f.x.shutdown().await;
    let saved = load_log(f.dx.path(), x_id);
    assert!(saved.is_active(&v_id));
    assert!(!saved.entries().iter().any(|e| entry_id(e) == f.r));
    // Restarted, the next exchange with H brings `r` back.
    let (x, _cx) = start_at("x", f.dx.path(), localhost(), config("x")).await;
    assert!(x.members().await.iter().any(|m| m.info.id == v_id));
    let mut events = x.events();
    let mut raw_h = RawPeer::connect(&f.h, &x, &[hello_now()]).await;
    raw_h.send(&sync_env(f.r_log.clone())).await;
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(v_id)
    })
    .await;
}

#[tokio::test]
async fn a_crash_after_the_save_keeps_the_revocation() {
    let mut f = saved_fixture().await;
    let (v_id, x_id) = (f.v_id, f.x.device_id());
    let mut events = f.x.events();
    f.x.crash_at(Some(CrashPoint::AfterSave)).await;
    f.raw_h.send(&sync_env(f.r_log.clone())).await;
    tokio::time::timeout(secs(5), f.raw_v.conn.closed())
        .await
        .expect("no crash");
    assert!(!drained(&mut events).iter().any(is_removal));
    f.x.shutdown().await;
    assert!(!load_log(f.dx.path(), x_id).is_active(&v_id));
    let (x, _cx) = start_at("x", f.dx.path(), localhost(), config("x")).await;
    assert!(!x.members().await.iter().any(|m| m.info.id == v_id));
}

#[tokio::test]
async fn an_unsaved_approval_is_not_applied() {
    // X strict, approving H; `r=Z:−H[aZ]` by Z (not approved) waits at X.
    let dx = tempfile::tempdir().unwrap();
    let x_identity = identity_of(dx.path(), "x");
    let x_id = x_identity.device_id();
    let (h, z) = (Identity::generate("h"), Identity::generate("z"));
    let mut lh = Membership::create_group(&h, "h", 1);
    lh.add(&h, x_id, "x", 2).unwrap();
    let mut lx = Membership::from_entries(lh.entries());
    assert!(lx.set_me(x_id));
    lx.join_pin(&x_identity, h.device_id(), true, 3).unwrap();
    lh.merge(lx.entries());
    lh.add(&h, z.device_id(), "z", 4).unwrap();
    let mut lz = Membership::from_entries(lh.entries());
    lz.revoke(&z, h.device_id(), 5).unwrap();
    lx.merge(lz.entries());
    lx.save(dx.path()).unwrap();
    let (x, _cx) = start_at("x", dx.path(), localhost(), strict("x")).await;
    assert_eq!(x.group_status().await.pending.len(), 1);
    // A device that signed nothing cannot be approved.
    let stranger = Identity::generate("s").device_id();
    assert!(matches!(
        x.approve_signer(stranger).await,
        Err(NodeError::Membership(MembershipError::NotMember))
    ));
    x.fail_next_saves(1).await;
    let err = x.approve_signer(z.device_id()).await.unwrap_err();
    assert!(err.is_group_not_saved(), "{err:?}");
    assert_eq!(x.group_status().await.pending.len(), 1);
    assert!(x
        .members()
        .await
        .iter()
        .any(|m| m.info.id == h.device_id() && m.paused));
    assert_eq!(
        load_log(dx.path(), x_id).trust().approved,
        [h.device_id()].into_iter().collect()
    );
    // Saved this time: applied.
    x.approve_signer(z.device_id()).await.unwrap();
    assert!(!x.members().await.iter().any(|m| m.info.id == h.device_id()));
    assert!(load_log(dx.path(), x_id)
        .trust()
        .approved
        .contains(&z.device_id()));
}

#[tokio::test]
async fn a_retirement_ack_is_a_saved_state() {
    // A (a node) with raw members B and C; B retires (Task 13 signs this entry).
    let da = tempfile::tempdir().unwrap();
    let a_identity = identity_of(da.path(), "a");
    let (b, c) = (Identity::generate("b"), Identity::generate("c"));
    let mut la = Membership::create_group(&a_identity, "a", 1);
    la.add(&a_identity, b.device_id(), "b", 2).unwrap();
    la.add(&a_identity, c.device_id(), "c", 3).unwrap();
    la.save(da.path()).unwrap();
    let mut lb = Membership::from_entries(la.entries());
    let retire = entry_id(&lb.retire(&b, 4).unwrap());
    let (a, _ca) = start_at("a", da.path(), localhost(), config("a")).await;
    let mut raw_b = RawPeer::connect(&b, &a, &[hello_now()]).await;
    let mut raw_c = RawPeer::connect(&c, &a, &[hello_now()]).await;
    eventually(secs(3), || async {
        connected_to(&a, b.device_id()).await && connected_to(&a, c.device_id()).await
    })
    .await;
    let mut events = a.events();
    a.fail_next_saves(usize::MAX).await;
    raw_b.send(&sync_env(lb.entries())).await;
    expect_event(&mut events, secs(3), |e| *e == NodeEvent::StorageFailed).await;
    // A member that just connected gets the saved log, without the retirement.
    let mut raw_c2 = RawPeer::connect(&c, &a, &[hello_now()]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !raw_c.got_log_with(retire),
        "an unsaved state acknowledged it"
    );
    assert!(!raw_c2.got_log_with(retire));
    a.fail_next_saves(0).await;
    a.retry_save_now().await;
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(b.device_id())
    })
    .await;
    eventually(secs(3), || {
        let got = raw_c.got_log_with(retire) || raw_c2.got_log_with(retire);
        async move { got }
    })
    .await;
}

#[tokio::test]
async fn a_pairing_answer_is_sent_only_after_the_save() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let code = a.open_pairing().await.unwrap();
    a.fail_next_saves(1).await;
    let r = b.join(a.local_addr(), code.as_str()).await;
    assert!(
        matches!(r, Err(NodeError::Pair(PairError::Internal))),
        "{r:?}"
    );
    assert_eq!(
        a.members().await.len(),
        1,
        "the host adopted the new member"
    );
    assert!(!load_log(da.path(), a.device_id()).is_active(&b.device_id()));
    assert!(!Membership::is_stored(db.path()));
}

#[tokio::test]
async fn a_damaged_group_file_is_reported_and_recovered_by_pairing() {
    let [(a, _ca, _da), (b, _cb, db), (c, _cc, _dc)] = three_connected().await;
    let (a_id, b_id, c_id) = (a.device_id(), b.device_id(), c.device_id());
    a.revoke(c_id).await.unwrap();
    eventually(secs(3), || async {
        !b.members().await.iter().any(|m| m.info.id == c_id)
    })
    .await;
    b.shutdown().await;
    let path = db.path().join("group.pb");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    let (b, _cb) = start_at("b", db.path(), localhost(), config("b")).await;
    let mut first = b.events_since_start();
    expect_event(&mut first, secs(3), |e| *e == NodeEvent::GroupFileCorrupt).await;
    assert!(b.group_file_corrupt().await);
    assert!(b.members().await.is_empty());
    let set_aside = std::fs::read_dir(db.path()).unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with("group.pb.corrupt-")
    });
    assert!(set_aside);
    // Paired again from A: B pins the group's history, every revocation applied.
    pair(&a, &b).await;
    assert!(!b.group_file_corrupt().await);
    let log = load_log(db.path(), b_id);
    assert!(log.revoked().contains(&c_id));
    assert!(log.is_active(&a_id) && log.is_active(&b_id));
    assert!(!checkpoints_by(&log.entries(), b_id).is_empty());
    assert!(!b.members().await.iter().any(|m| m.info.id == c_id));
}

#[tokio::test]
async fn saturated_log_stops_sharing_and_spreads() {
    let [(a, ca, da), (b, cb, _db), (c, cc, dc)] = three_connected().await;
    let a_id = a.device_id();
    let (mut a_events, mut b_events, mut c_events) = (a.events(), b.events(), c.events());
    // A raw connection of member C sends a valid log of MAX_STORED_ENTRIES entries.
    let c_identity = identity_of(dc.path(), "c");
    let full = saturating(&load_log(da.path(), a_id), &c_identity);
    let raw = RawPeer::connect(&c_identity, &a, &[sync_env(full)]).await;
    expect_event(&mut a_events, secs(5), |e| *e == NodeEvent::GroupSaturated).await;
    let err = tokio::time::timeout(secs(5), raw.conn.closed())
        .await
        .expect("still connected");
    assert_eq!(close_code(err), CLOSE_SATURATED);
    assert!(matches!(
        a.open_pairing().await,
        Err(NodeError::Membership(MembershipError::LogFull))
    ));
    // B and C receive the log and saturate in turn.
    expect_event(&mut b_events, secs(10), |e| *e == NodeEvent::GroupSaturated).await;
    expect_event(&mut c_events, secs(10), |e| *e == NodeEvent::GroupSaturated).await;
    // Saturation is not reported as revocations (every member stops being active).
    for events in [&mut a_events, &mut b_events, &mut c_events] {
        assert!(!drained(events).iter().any(is_removal));
    }
    assert!(a.members().await.is_empty());
    ca.copy_text("after");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(cb.current_text().as_deref(), Some("after"));
    assert_ne!(cc.current_text().as_deref(), Some("after"));
    // Still saturated after a restart.
    a.shutdown().await;
    let (a, _ca) = start_at("a", da.path(), localhost(), config("a")).await;
    let mut first = a.events_since_start();
    expect_event(&mut first, secs(3), |e| *e == NodeEvent::GroupSaturated).await;
    assert!(a.group_status().await.saturated);
    assert!(a.members().await.is_empty());
    // A new group works.
    a.leave_group().await.unwrap();
    let (d, _cd, _dd) = spawn("d").await;
    pair(&a, &d).await;
    eventually(secs(3), || connected_to(&a, d.device_id())).await;
}

#[tokio::test]
async fn a_known_revoked_machine_cannot_saturate_directly() {
    let [(a, _ca, da), (b, _cb, _db), (c, _cc, dc)] = three_connected().await;
    let (a_id, c_id) = (a.device_id(), c.device_id());
    a.revoke(c_id).await.unwrap();
    c.shutdown().await;
    let c_identity = identity_of(dc.path(), "c");
    let full = saturating(&load_log(da.path(), a_id), &c_identity);
    let (code, sent) = present(&c_identity, &a, full).await;
    assert_eq!(code, CLOSE_NOT_MEMBER);
    assert!(!sent);
    assert!(!a.group_status().await.saturated);
    assert!(a.members().await.iter().any(|m| m.info.id == b.device_id()));
}

#[tokio::test]
async fn overfull_group_shares_nothing_until_machines_are_removed() {
    use hyphen_core::membership::OVERFULL_MEMBERS;
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a_identity, b_identity) = (identity_of(da.path(), "a"), identity_of(db.path(), "b"));
    let mut log = Membership::create_group(&a_identity, "a", 1);
    log.add(&a_identity, b_identity.device_id(), "b", 2)
        .unwrap();
    let gid = log.group_id().unwrap();
    let head = log.heads();
    // 15 concurrent admissions on the same past (2 active < 10 there): 17 active.
    let others: Vec<DeviceId> = (0..15)
        .map(|_| Identity::generate("o").device_id())
        .collect();
    let adds: Vec<SignedEntry> = others
        .iter()
        .enumerate()
        .map(|(i, o)| {
            v2_signed(
                &a_identity,
                &hyphen_proto::v1::Entry {
                    group_id: gid.to_vec(),
                    created_ms: 10 + i as u64,
                    kind: Some(hyphen_proto::v1::entry::Kind::Add(hyphen_proto::v1::Add {
                        subject: o.0.to_vec(),
                        subject_name: "o".into(),
                    })),
                    parents: head.iter().map(|h| h.to_vec()).collect(),
                },
            )
        })
        .collect();
    log.merge(adds);
    assert_eq!(log.active_members().len(), OVERFULL_MEMBERS + 1);
    log.save(da.path()).unwrap();
    log.save(db.path()).unwrap();
    let (a, ca) = start_at("a", da.path(), localhost(), config("a")).await;
    let (b, cb) = start_at(
        "b",
        db.path(),
        localhost(),
        Config {
            manual_peers: vec![a.local_addr()],
            ..config("b")
        },
    )
    .await;
    let mut first = a.events_since_start();
    expect_event(&mut first, secs(3), |e| *e == NodeEvent::GroupOverfull).await;
    assert!(a.group_status().await.overfull);
    eventually(secs(5), || connected_to(&a, b.device_id())).await;
    ca.copy_text("overfull");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(cb.current_text().as_deref(), Some("overfull"));
    assert!(a
        .open_pairing()
        .await
        .unwrap_err()
        .group_stopped()
        .is_some());
    // A removes one machine (allowed while overfull): sharing resumes on both.
    a.revoke(others[0]).await.unwrap();
    eventually(secs(5), || async {
        !b.group_status().await.overfull && !a.group_status().await.overfull
    })
    .await;
    ca.copy_text("next");
    eventually(secs(3), || async {
        cb.current_text().as_deref() == Some("next")
    })
    .await;
}

/// Local trust rule 13 on the node: X was added by Z; Z retires on a past without
/// that addition, so X is no longer admitted (not revoked): `AdmissionLost`, its
/// connections closed, as for `SelfRevoked`.
#[tokio::test]
async fn admission_lost_is_handled_like_a_revocation() {
    let dx = tempfile::tempdir().unwrap();
    let x_identity = identity_of(dx.path(), "x");
    let x_id = x_identity.device_id();
    let (h, z) = (Identity::generate("h"), Identity::generate("z"));
    let mut lh = Membership::create_group(&h, "h", 1);
    lh.add(&h, z.device_id(), "z", 2).unwrap();
    // Z's retirement, signed before Z adds X: X's admission is not in its past.
    let mut lr = Membership::from_entries(lh.entries());
    lr.retire(&z, 3).unwrap();
    lh.add(&z, x_id, "x", 4).unwrap();
    let mut lx = Membership::from_entries(lh.entries());
    assert!(lx.set_me(x_id));
    lx.join_pin(&x_identity, z.device_id(), false, 5).unwrap();
    lx.save(dx.path()).unwrap();
    let (x, _cx) = start_at("x", dx.path(), localhost(), config("x")).await;
    let mut raw_h = RawPeer::connect(&h, &x, &[hello_now()]).await;
    eventually(secs(3), || connected_to(&x, h.device_id())).await;
    let mut events = x.events();
    raw_h.send(&sync_env(lr.entries())).await;
    let z_id = z.device_id();
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::AdmissionLost {
            introducer: Some(z_id),
        }
    })
    .await;
    assert!(!drained(&mut events).contains(&NodeEvent::SelfRevoked));
    let err = tokio::time::timeout(secs(3), raw_h.conn.closed())
        .await
        .expect("still connected");
    assert_eq!(close_code(err), CLOSE_REVOKED);
    let saved = load_log(dx.path(), x_id);
    assert!(!saved.is_active(&x_id) && !saved.revoked().contains(&x_id));
    // Shown from the state, long after the event: also after a restart (no
    // event then), until the group is left.
    let lost = Some(Exclusion::AdmissionLost {
        introducer: Some((z_id, "z".to_string())),
    });
    assert_eq!(x.group_status().await.excluded, lost);
    x.shutdown().await;
    let (x, _cx) = start_at("x", dx.path(), localhost(), config("x")).await;
    assert_eq!(x.group_status().await.excluded, lost);
    x.leave_group().await.unwrap();
    assert_eq!(x.group_status().await.excluded, None);
}

/// A stored group that never names this machine (a `group.pb` copied from
/// elsewhere): it is out of it, and nobody added it, least of all itself.
#[tokio::test]
async fn a_group_that_never_added_this_machine_names_no_introducer() {
    let dx = tempfile::tempdir().unwrap();
    identity_of(dx.path(), "x");
    let h = Identity::generate("h");
    let mut log = Membership::create_group(&h, "h", 1);
    let z = Identity::generate("z").device_id();
    log.add(&h, z, "z", 2).unwrap();
    log.save(dx.path()).unwrap();
    let (x, _cx) = start_at("x", dx.path(), localhost(), config("x")).await;
    let excluded = x.group_status().await.excluded;
    assert_eq!(
        excluded,
        Some(Exclusion::AdmissionLost { introducer: None })
    );
}

use hyphen_core::node::Exclusion;

// --- Review fixes of Task 10 (I1–I3, M1) ---

use hyphen_core::node::GroupStopped;

/// I1: a local revocation that cannot be saved is kept unsaved: nothing is shared
/// with anybody (the machine being removed included) until a retry saves it.
#[tokio::test]
async fn a_failed_local_revocation_stops_sharing_until_saved() {
    let mut f = saved_fixture().await;
    let v_id = f.v_id;
    let mut events = f.x.events();
    f.x.fail_next_saves(1).await;
    let err = f.x.revoke(v_id).await.unwrap_err();
    assert_eq!(
        err.group_stopped(),
        Some(GroupStopped::StorageFailed),
        "{err:?}"
    );
    expect_event(&mut events, secs(3), |e| *e == NodeEvent::StorageFailed).await;
    assert!(f.x.group_status().await.storage_failed);
    assert!(!drained(&mut events).iter().any(is_removal));
    f.raw_h.drain();
    f.raw_v.drain();
    f.cx.copy_text("pending");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(f.raw_h.offered_texts().is_empty());
    assert!(
        f.raw_v.offered_texts().is_empty(),
        "the machine being removed got the copy"
    );
    assert!(f.raw_v.conn.close_reason().is_none());
    f.x.retry_save_now().await;
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(v_id)
    })
    .await;
    let err = tokio::time::timeout(secs(3), f.raw_v.conn.closed())
        .await
        .expect("V still connected");
    assert_eq!(close_code(err), CLOSE_REVOKED);
    assert!(!f.x.group_status().await.storage_failed);
    f.cx.copy_text("resumed");
    eventually(secs(3), || {
        let got = f.raw_h.offered_texts().contains(&"resumed".to_string());
        async move { got }
    })
    .await;
}

/// I1: an approval that cannot be saved changes nothing (`GroupNotSaved`), and
/// sharing goes on as before.
#[tokio::test]
async fn a_failed_approval_changes_nothing_and_sharing_goes_on() {
    let mut f = saved_fixture().await;
    let v_id = f.v_id;
    let mut events = f.x.events();
    f.x.fail_next_saves(1).await;
    let err = f.x.set_peer_sharing(v_id, true).await.unwrap_err();
    assert!(err.is_group_not_saved(), "{err:?}");
    assert!(!f.x.group_status().await.storage_failed);
    assert!(!load_log(f.dx.path(), f.x.device_id())
        .trust()
        .approved
        .contains(&v_id));
    f.cx.copy_text("still shared");
    eventually(secs(3), || {
        let got = f
            .raw_h
            .offered_texts()
            .contains(&"still shared".to_string());
        async move { got }
    })
    .await;
    eventually(secs(3), || {
        let got = f
            .raw_v
            .offered_texts()
            .contains(&"still shared".to_string());
        async move { got }
    })
    .await;
    assert!(!drained(&mut events).contains(&NodeEvent::StorageFailed));
}

/// I2: a leave whose deletion fails keeps the group, the unsaved state and the
/// episode: nothing is shared, and a retry still saves and adopts that state.
#[tokio::test]
async fn a_failed_leave_keeps_the_unsaved_state() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut f = saved_fixture().await;
    let v_id = f.v_id;
    let mut events = f.x.events();
    f.x.fail_next_saves(usize::MAX).await;
    f.raw_h.send(&sync_env(f.r_log.clone())).await;
    expect_event(&mut events, secs(3), |e| *e == NodeEvent::StorageFailed).await;
    // group.pb held open without delete sharing: the leave cannot delete it.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ
        .open(f.dx.path().join("group.pb"))
        .unwrap();
    assert!(f.x.leave_group().await.is_err());
    assert!(f.x.group_status().await.storage_failed);
    assert!(f.x.members().await.iter().any(|m| m.info.id == v_id));
    f.raw_h.drain();
    f.raw_v.drain();
    f.cx.copy_text("after a failed leave");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(f.raw_h.offered_texts().is_empty());
    assert!(
        f.raw_v.offered_texts().is_empty(),
        "the revoked machine got the copy"
    );
    drop(lock);
    f.x.fail_next_saves(0).await;
    f.x.retry_save_now().await;
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(v_id)
    })
    .await;
    assert!(!f.x.group_status().await.storage_failed);
}

/// A one-machine group of `dir`'s identity whose log is at `MAX_ENTRIES`: turning
/// « Exiger un appairage direct » on (a pin) is `LogFull`.
fn full_solo_group(dir: &Path) -> DeviceId {
    use hyphen_core::membership::MAX_ENTRIES;
    let id = identity_of(dir, "b");
    let mut log = Membership::create_group(&id, "b", 1);
    let n = MAX_ENTRIES - log.entries().len();
    log.merge(checkpoint_padding(
        &id,
        &log.group_id().unwrap(),
        log.heads()[0],
        n,
    ));
    assert_eq!(log.entries().len(), MAX_ENTRIES);
    log.save(dir).unwrap();
    id.device_id()
}

/// I3 (b), M1: strict mode that cannot be turned on (a full log) stays off and is
/// reported: at start (event), by `apply_config` (error, `config.toml` written
/// back) and when resuming on a repaired `config.toml` (error).
#[tokio::test]
async fn strict_mode_that_cannot_be_turned_on_stays_off_and_is_reported() {
    let db = tempfile::tempdir().unwrap();
    let b_id = full_solo_group(db.path());
    let (b, _cb) = start_at("b", db.path(), localhost(), strict("b")).await;
    let mut first = b.events_since_start();
    expect_event(&mut first, secs(3), |e| {
        *e == NodeEvent::StrictNotApplied {
            cause: MembershipError::LogFull,
        }
    })
    .await;
    assert!(!b.config().await.require_direct_pairing);
    assert!(!load_log(db.path(), b_id).trust().strict);
    // Through the settings: refused, the file says off again.
    let err = b
        .apply_config(Config {
            require_direct_pairing: true,
            ..b.config().await
        })
        .await
        .unwrap_err();
    assert_eq!(err.strict_not_applied(), Some(MembershipError::LogFull));
    assert!(!b.config().await.require_direct_pairing);
    assert!(!Config::load(db.path()).require_direct_pairing);
    assert!(!load_log(db.path(), b_id).trust().strict);
    // Through a repaired config.toml at resume.
    let addr = b.local_addr();
    b.shutdown().await;
    let path = db.path().join("config.toml");
    std::fs::write(&path, "text_only = \"oui\"").unwrap();
    let (b, _cb) = start_at(
        "b",
        db.path(),
        addr,
        Config {
            device_name: "b".into(),
            ..Config::load(db.path())
        },
    )
    .await;
    std::fs::write(
        &path,
        "device_name = \"b\"\nrequire_direct_pairing = true\n",
    )
    .unwrap();
    let err = b.set_paused(false).await.unwrap_err();
    assert_eq!(err.strict_not_applied(), Some(MembershipError::LogFull));
    assert!(!b.config().await.require_direct_pairing);
    assert!(!load_log(db.path(), b_id).trust().strict);
}

/// I3 (a), M1: a strict change (on or off) that cannot be saved is kept unsaved:
/// nothing is shared until a retry saves it, `config.toml` keeps the user's
/// latest intent; the same at start and when resuming on a repaired file.
#[tokio::test]
async fn a_strict_change_that_cannot_be_saved_stops_sharing_until_saved() {
    let mut f = saved_fixture().await;
    let x_id = f.x.device_id();
    let stored = |dir: &Path| load_log(dir, x_id).trust().strict;
    // On.
    f.x.fail_next_saves(1).await;
    let err =
        f.x.apply_config(Config {
            require_direct_pairing: true,
            ..f.x.config().await
        })
        .await
        .unwrap_err();
    assert_eq!(
        err.group_stopped(),
        Some(GroupStopped::StorageFailed),
        "{err:?}"
    );
    assert!(Config::load(f.dx.path()).require_direct_pairing);
    assert!(!stored(f.dx.path()));
    assert!(f.x.group_status().await.storage_failed);
    f.raw_h.drain();
    f.cx.copy_text("unsaved strict");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(f.raw_h.offered_texts().is_empty());
    f.x.retry_save_now().await;
    assert!(stored(f.dx.path()));
    assert!(!f.x.group_status().await.storage_failed);
    // V (not approved) is switched off once it applies.
    assert!(f.x.config().await.sharing_disabled(&f.v_id));
    // Off: the stricter stored value stays until saved.
    f.x.fail_next_saves(1).await;
    let err =
        f.x.apply_config(Config {
            require_direct_pairing: false,
            ..f.x.config().await
        })
        .await
        .unwrap_err();
    assert_eq!(err.group_stopped(), Some(GroupStopped::StorageFailed));
    assert!(!Config::load(f.dx.path()).require_direct_pairing);
    assert!(stored(f.dx.path()));
    assert!(f.x.group_status().await.storage_failed);
    f.x.retry_save_now().await;
    assert!(!stored(f.dx.path()));
    // Resuming on a repaired config.toml.
    f.x.shutdown().await;
    let path = f.dx.path().join("config.toml");
    std::fs::write(&path, "text_only = \"oui\"").unwrap();
    let (x, _cx) = start_at(
        "x",
        f.dx.path(),
        localhost(),
        Config {
            device_name: "x".into(),
            ..Config::load(f.dx.path())
        },
    )
    .await;
    std::fs::write(
        &path,
        "device_name = \"x\"\nrequire_direct_pairing = true\n",
    )
    .unwrap();
    x.fail_next_saves(1).await;
    let err = x.set_paused(false).await.unwrap_err();
    assert_eq!(err.group_stopped(), Some(GroupStopped::StorageFailed));
    assert!(x.group_status().await.storage_failed);
    x.retry_save_now().await;
    assert!(stored(f.dx.path()));
    // At start: group.pb read-only, config.toml says off (the stored trust is strict).
    x.shutdown().await;
    std::fs::write(&path, "device_name = \"x\"\n").unwrap();
    let group = f.dx.path().join("group.pb");
    let set_readonly = |on: bool| {
        let mut p = std::fs::metadata(&group).unwrap().permissions();
        p.set_readonly(on);
        std::fs::set_permissions(&group, p).unwrap();
    };
    set_readonly(true);
    let (x, _cx) = start_at("x", f.dx.path(), localhost(), config("x")).await;
    let mut first = x.events_since_start();
    expect_event(&mut first, secs(5), |e| *e == NodeEvent::StorageFailed).await;
    assert!(x.group_status().await.storage_failed);
    assert!(stored(f.dx.path()));
    set_readonly(false);
    x.retry_save_now().await;
    assert!(!stored(f.dx.path()));
    assert!(!x.group_status().await.storage_failed);
}

/// The ids of a list of named devices.
fn ids_of(named: &[(DeviceId, String)]) -> Vec<DeviceId> {
    named.iter().map(|(d, _)| *d).collect()
}

/// Task 10b: « removed elsewhere » names who removed this machine (the signers of
/// the pending removals of it) and whom to approve (what those removals wait
/// for). Here A, approved, removes B on top of C's addition of D (C was
/// introduced by A and B has not approved it): no suspended Revoke of B by C is
/// stored, the author is A and the machine to approve is C. (Before the decision
/// of 2026-11-30 C's join pin alone held A's removal back; a Checkpoint is no
/// suspension root any more, so C's Add of D is the root here.)
#[tokio::test]
async fn removed_elsewhere_names_the_authors_and_whom_to_approve() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, _db) = spawn_with("b", strict("b")).await;
    let (c, _cc, _dc) = spawn("c").await;
    let (d, _cd, _dd) = spawn("d").await;
    let (a_id, b_id, c_id) = (a.device_id(), b.device_id(), c.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    assert_eq!(b.group_status().await.removed_elsewhere, None);
    pair(&a, &c).await;
    pair(&c, &d).await;
    // A holds C's Add of D: its next removal builds on it.
    eventually(secs(5), || {
        let held = !adds_by(&load_log(da.path(), a_id).entries(), c_id).is_empty();
        async move { held }
    })
    .await;
    a.revoke(b_id).await.unwrap();
    eventually(secs(5), || async {
        b.group_status().await.removed_elsewhere.is_some()
    })
    .await;
    let status = b.group_status().await;
    let removed = status.removed_elsewhere.unwrap();
    assert_eq!(ids_of(&removed.authors), [a_id]);
    assert_eq!(ids_of(&removed.waits_for), [c_id]);
    let mine: Vec<_> = status.pending.iter().filter(|p| p.about_me).collect();
    assert_eq!(mine.len(), 1, "{:?}", status.pending);
    assert_eq!(mine[0].change.waits_for, [c_id].into_iter().collect());
    // A refused removal names the same machines.
    let err = b.revoke(c_id).await.unwrap_err();
    assert_eq!(err.removed_elsewhere_by(), Some(&removed));
    // Approving what the change waits for applies the removal: the state ends.
    let mut events = b.events();
    assert_eq!(b.group_status().await.excluded, None);
    b.approve_signer(c_id).await.unwrap();
    expect_event(&mut events, secs(3), |e| *e == NodeEvent::SelfRevoked).await;
    assert_eq!(b.group_status().await.removed_elsewhere, None);
    assert_eq!(b.group_status().await.excluded, Some(Exclusion::Revoked));
}

/// Task 10b: while a removal of this machine is only in the unsaved state
/// (`StorageFailed`), a refused local removal still names the machines (read from
/// that state, not from the adopted one, which holds no pending removal yet).
#[tokio::test]
async fn a_refusal_from_the_unsaved_state_names_the_machines() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn_with("b", strict("b")).await;
    let (c, _cc, _dc) = spawn("c").await;
    let (d, _cd, _dd) = spawn("d").await;
    let (a_id, b_id, c_id) = (a.device_id(), b.device_id(), c.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    pair(&a, &c).await;
    // C's Add of D is the suspension root at B (a join pin no longer is: decision
    // of 2026-11-30).
    pair(&c, &d).await;
    eventually(secs(5), || {
        let held = !adds_by(&load_log(da.path(), a_id).entries(), c_id).is_empty();
        async move { held }
    })
    .await;
    // B knows C, and has saved C's Add of D and D's join pin, before saves start
    // failing (merges run off the central task: C's admission, its Add and D's pin
    // can be adopted apart; any of them adopted later would be the change whose
    // save fails first).
    let d_id = d.device_id();
    eventually(secs(5), || async {
        let log = load_log(db.path(), b_id).entries();
        b.members().await.iter().any(|m| m.info.id == c_id)
            && !adds_by(&log, c_id).is_empty()
            && !checkpoints_by(&log, d_id).is_empty()
            && !checkpoints_by(&load_log(da.path(), a_id).entries(), d_id).is_empty()
    })
    .await;
    b.fail_next_saves(usize::MAX).await;
    let mut events = b.events();
    a.revoke(b_id).await.unwrap();
    expect_event(&mut events, secs(5), |e| *e == NodeEvent::StorageFailed).await;
    assert_eq!(b.group_status().await.removed_elsewhere, None);
    let err = b.revoke(c_id).await.unwrap_err();
    let named = err
        .removed_elsewhere_by()
        .unwrap_or_else(|| panic!("removed elsewhere: {err:?}"));
    assert_eq!(ids_of(&named.authors), [a_id], "{err:?}");
    assert_eq!(ids_of(&named.waits_for), [c_id], "{err:?}");
}

/// Task 10b: when no pending removal names this machine (they un-admit it), the
/// authors and the machines to approve are those of every pending removal; once
/// one names it, only of those that do.
#[tokio::test]
async fn removed_elsewhere_names_every_pending_removal_unless_one_names_this_machine() {
    for named in [false, true] {
        let db = tempfile::tempdir().unwrap();
        let b = identity_of(db.path(), "b");
        let [a, h, c, d] = ["a", "h", "c", "d"].map(Identity::generate);
        let mut base = Membership::create_group(&a, "a", 1);
        assert!(base.set_me(a.device_id()));
        for (who, name) in [(&h, "h"), (&c, "c"), (&d, "d")] {
            base.add(&a, who.device_id(), name, 2).unwrap();
        }
        // The log as `who` extends `from`.
        let signed = |from: &Membership, who: &Identity| {
            let mut m = Membership::from_entries(from.entries());
            assert!(m.set_me(who.device_id()));
            m
        };
        let mut by_h = signed(&base, &h);
        by_h.add(&h, b.device_id(), "b", 3).unwrap();
        // C removes H without having seen B's addition: B is then not admitted.
        let mut by_c = signed(&base, &c);
        by_c.revoke(&c, h.device_id(), 4).unwrap();
        // Unrelated to B.
        let mut by_d = signed(&base, &d);
        by_d.revoke(&d, c.device_id(), 5).unwrap();
        let mut at_b = signed(&by_h, &b);
        at_b.join_pin(&b, h.device_id(), true, 6).unwrap();
        let mut others = by_c.entries();
        others.extend(by_d.entries());
        if named {
            let mut of_b = signed(&by_h, &c);
            of_b.revoke(&c, b.device_id(), 7).unwrap();
            others.extend(of_b.entries());
        }
        at_b.merge(others);
        at_b.save(db.path()).unwrap();
        let (node, _cb) = start_at("b", db.path(), localhost(), strict("b")).await;
        let status = node.group_status().await;
        assert_eq!(status.pending.iter().any(|p| p.about_me), named);
        let removed = status.removed_elsewhere.expect("removed elsewhere");
        let expected = if named {
            vec![c.device_id()]
        } else {
            let mut both = vec![c.device_id(), d.device_id()];
            both.sort();
            both
        };
        assert_eq!(ids_of(&removed.authors), expected, "named: {named}");
        assert_eq!(ids_of(&removed.waits_for), expected, "named: {named}");
        node.shutdown().await;
    }
}

/// A group.pb in `dir` for strict B, approving only the founder A, holding `n`
/// pending changes: `n` removals of D, each signed by the unapproved C from its
/// own copy of the log.
fn flooded_strict_log(dir: &Path, n: usize) -> DeviceId {
    let b = identity_of(dir, "b");
    let [a, c, d] = ["a", "c", "d"].map(Identity::generate);
    let mut base = Membership::create_group(&a, "a", 1);
    assert!(base.set_me(a.device_id()));
    for (who, name) in [(&b, "b"), (&c, "c"), (&d, "d")] {
        base.add(&a, who.device_id(), name, 2).unwrap();
    }
    let flood: Vec<SignedEntry> = (0..n as u64)
        .flat_map(|i| {
            let mut m = Membership::from_entries(base.entries());
            assert!(m.set_me(c.device_id()));
            m.revoke(&c, d.device_id(), 100 + i).unwrap();
            m.entries()
        })
        .collect();
    let mut at_b = Membership::from_entries(base.entries());
    assert!(at_b.set_me(b.device_id()));
    at_b.join_pin(&b, a.device_id(), true, 3).unwrap();
    at_b.merge(flood);
    assert_eq!(at_b.pending().len(), n);
    at_b.save(dir).unwrap();
    b.device_id()
}

/// Task 10b: the events of the start are all there for the first subscriber, also
/// those emitted before a flood of pending changes (one event each).
#[tokio::test]
async fn start_events_survive_a_flood_of_pending_changes() {
    const N: usize = 500;
    let db = tempfile::tempdir().unwrap();
    flooded_strict_log(db.path(), N);
    // Turning strict mode off cannot be saved: StorageFailed, emitted first.
    let group = db.path().join("group.pb");
    let set_readonly = |on: bool| {
        let mut p = std::fs::metadata(&group).unwrap().permissions();
        p.set_readonly(on);
        std::fs::set_permissions(&group, p).unwrap();
    };
    set_readonly(true);
    let (b, _cb) = start_at("b", db.path(), localhost(), config("b")).await;
    let mut first = b.events_since_start();
    // Every command is answered after the start: all its events were emitted.
    assert_eq!(b.group_status().await.pending.len(), N);
    let (mut pending, mut storage) = (0, 0);
    loop {
        match first.try_recv() {
            Ok(NodeEvent::PendingChange(_)) => pending += 1,
            Ok(NodeEvent::StorageFailed) => storage += 1,
            Ok(_) => {}
            Err(broadcast::error::TryRecvError::Lagged(n)) => panic!("{n} events lost"),
            Err(_) => break,
        }
    }
    assert_eq!((storage, pending), (1, N));
    set_readonly(false);
}

/// Task 10b: « Exiger un appairage direct » that could not be turned on is part
/// of the group status while it holds: until the option is saved off, applied, or
/// the group is left; at the next start it holds again if `config.toml` still
/// asks for it.
#[tokio::test]
async fn strict_not_applied_is_reported_while_it_holds() {
    let full = Some(MembershipError::LogFull);
    let db = tempfile::tempdir().unwrap();
    full_solo_group(db.path());
    let (b, _cb) = start_at("b", db.path(), localhost(), strict("b")).await;
    assert_eq!(b.group_status().await.strict_not_applied, full);
    let with = |on: bool, c: Config| Config {
        require_direct_pairing: on,
        ..c
    };
    // Asked again from the settings: refused again, still reported.
    let err = b.apply_config(with(true, b.config().await)).await;
    assert!(err.is_err());
    assert_eq!(b.group_status().await.strict_not_applied, full);
    // Saved off: it no longer holds.
    b.apply_config(with(false, b.config().await)).await.unwrap();
    assert_eq!(b.group_status().await.strict_not_applied, None);
    // Refused from the settings alone (no start): reported too; leaving ends it.
    assert!(b.apply_config(with(true, b.config().await)).await.is_err());
    assert_eq!(b.group_status().await.strict_not_applied, full);
    b.leave_group().await.unwrap();
    assert_eq!(b.group_status().await.strict_not_applied, None);
    // In a new group the option applies.
    b.apply_config(with(true, b.config().await)).await.unwrap();
    b.open_pairing().await.unwrap();
    assert_eq!(b.group_status().await.strict_not_applied, None);
}

// --- Inbound budgets, handshake quotas, merges off the central task (Task 11) ---

use hyphen_core::transport::{CLOSE_BUSY, CLOSE_SLOW};

/// `n` members of `a`'s group, each paired then stopped: their identities, for raw
/// clients (and the folders that keep them).
async fn offline_members(a: &NodeHandle, n: usize) -> Vec<(Identity, TempDir)> {
    let mut out = Vec::new();
    for i in 0..n {
        let name = format!("m{i}");
        let (m, _cm, dm) = spawn(&name).await;
        pair(a, &m).await;
        let id = m.device_id();
        eventually(secs(3), || connected_to(a, id)).await;
        m.shutdown().await;
        eventually(secs(3), || async { !connected_to(a, id).await }).await;
        out.push((identity_of(dm.path(), &name), dm));
    }
    out
}

/// Merge jobs `node` started so far.
async fn jobs_run(node: &NodeHandle) -> usize {
    node.merge_queue().await.jobs_run
}

/// Waits until `node` runs no merge and has none queued (before holding them,
/// so that the held job is the next one).
async fn merges_idle(node: &NodeHandle) {
    eventually(secs(5), || async {
        let q = node.merge_queue().await;
        !q.running && q.logs.is_empty() && q.presentations == 0
    })
    .await;
}

/// Holds `node`'s merges once it runs none and has none queued, checked under the
/// hold: a late log (a second connection's first frame) that started a job between
/// `merges_idle` and the hold would be held instead, and the next log would wait
/// behind it.
async fn hold_when_idle(node: &NodeHandle) {
    loop {
        merges_idle(node).await;
        node.hold_merges(true).await;
        let q = node.merge_queue().await;
        if !q.running && q.logs.is_empty() {
            return;
        }
        node.hold_merges(false).await;
    }
}

/// Waits until `node` has started more than `before` merge jobs.
async fn job_started(node: &NodeHandle, before: usize) {
    eventually(secs(5), || async { jobs_run(node).await > before }).await;
}

/// The log `node` saved in `dir`, evaluated for `node`.
fn saved_log(node: &NodeHandle, dir: &Path) -> Membership {
    load_log(dir, node.device_id())
}

#[tokio::test]
async fn flooding_member_is_closed_and_others_are_unaffected() {
    let [(a, ca, _da), (b, cb, _db), (_c, _cc, dc)] = three_connected().await;
    a.stall_frames(true).await;
    // A second, raw connection of member C floods A with small offers.
    let c_identity = identity_of(dc.path(), "c");
    let mut raw = RawPeer::connect(&c_identity, &a, &[hello_now()]).await;
    let started = Instant::now();
    for i in 0..100u8 {
        raw.send(&text_offer(i, "flood")).await;
    }
    let err = tokio::time::timeout(secs(2 + 5), raw.conn.closed())
        .await
        .expect("the flooding connection was not closed");
    assert_eq!(close_code(err), CLOSE_SLOW);
    assert!(started.elapsed() < secs(2 + 5));
    a.stall_frames(false).await;
    // B's next text reaches A.
    cb.copy_text("from b");
    eventually(secs(3), || async {
        ca.current_text().as_deref() == Some("from b")
    })
    .await;
    assert!(connected_to(&a, b.device_id()).await);
}

#[tokio::test]
async fn unfinished_frame_bodies_release_the_budget() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b.device_id())).await;
    let members = offline_members(&a, 2).await;
    // Body deadlines of 2 s × scale (16 MiB would get 21 s): this test is about
    // their release, not their length (see the production-ratio test below).
    a.set_frame_body_deadline(Some(Duration::from_secs(2)))
        .await;
    // C and D: two colluding members that announce a 16 MiB frame, send 1 KiB of
    // it, and stay connected (QUIC keep-alive): together they hold the whole
    // large-frame pool.
    let mut raws = Vec::new();
    for (identity, _) in &members {
        let mut raw = RawPeer::connect(identity, &a, &[hello_now()]).await;
        eventually(secs(3), || connected_to(&a, identity.device_id())).await;
        raw.send
            .write_all(&(hyphen_proto::MAX_FRAME_LEN as u32).to_be_bytes())
            .await
            .unwrap();
        raw.send.write_all(&[0u8; 1024]).await.unwrap();
        raws.push(raw);
    }
    let started = Instant::now();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // A small frame never waits for the large-frame pool...
    cb.copy_text("small");
    eventually(secs(2), || async {
        ca.current_text().as_deref() == Some("small")
    })
    .await;
    // ...nor a reserved one (up to 1 MiB: logs, presentations, ordinary offers).
    let medium = "m".repeat(900 * 1024);
    cb.copy_text(&medium);
    eventually(secs(2), || async {
        ca.current_text().map(|t| t.len()) == Some(medium.len())
    })
    .await;
    // A large one waits until the unfinished bodies time out. Just over 1 MiB, so it
    // is a large frame, yet well inside B's send credit (the QUIC stream window,
    // about 1.25 MB, minus what A has read but not yet announced): a frame that does
    // not fit blocks its sender until the pool is free, and with deadlines scaled by
    // `HYPHEN_TEST_TIME_SCALE` (6 s at 3) that is past the sender's own 5 s write
    // timeout, which closes the connection and loses the offer (budget.rs header).
    // At 1 MiB + 64 KiB it sat just under the size where this happens, and failed
    // once on CI.
    let big = "x".repeat(1024 * 1024 + 1024);
    cb.copy_text(&big);
    eventually(secs(2 + 5), || async {
        ca.current_text().map(|t| t.len()) == Some(big.len())
    })
    .await;
    for raw in &raws {
        let err = tokio::time::timeout(secs(2 + 5), raw.conn.closed())
            .await
            .expect("an unfinished body kept its connection");
        assert_eq!(close_code(err), CLOSE_SLOW);
    }
    assert!(started.elapsed() < secs(2 + 5) + Duration::from_secs(1));
}

#[tokio::test]
async fn revocation_applies_while_member_logs_are_queued() {
    let (a, _ca, da) = spawn("a").await;
    let members = offline_members(&a, 2).await;
    let b = &members[0].0;
    let b_id = b.device_id();
    let mut raw = RawPeer::connect(b, &a, &[hello_now()]).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    // 20 distinct full logs in a burst, each with one more checkpoint of B.
    let log = saved_log(&a, da.path());
    let gid = log.group_id().unwrap();
    let chain = chain_after(b, &gid, &log.heads(), 20);
    for k in 1..=20 {
        let mut entries = log.entries();
        entries.extend_from_slice(&chain[..k]);
        raw.send(&sync_env(entries)).await;
    }
    a.revoke(b_id).await.unwrap();
    let err = tokio::time::timeout(secs(5), raw.conn.closed())
        .await
        .expect("B still connected");
    assert_eq!(close_code(err), CLOSE_REVOKED);
    // Once every queued log was merged, B is still revoked.
    eventually(secs(10), || async {
        let q = a.merge_queue().await;
        q.logs.is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!a.members().await.iter().any(|m| m.info.id == b_id));
    assert!(saved_log(&a, da.path()).revoked().contains(&b_id));
}

/// A and B connected; B pairs a new machine; A holds the merge of B's new log.
/// Returns A, B, X's id and X.
async fn held_new_log() -> (Spawned, Spawned, DeviceId, Spawned) {
    let a = spawn("a").await;
    let b = spawn("b").await;
    pair(&a.0, &b.0).await;
    eventually(secs(3), || connected_to(&a.0, b.0.device_id())).await;
    hold_when_idle(&a.0).await;
    let before = jobs_run(&a.0).await;
    let x = spawn("x").await;
    let x_id = x.0.device_id();
    pair(&b.0, &x.0).await;
    // B's log with X's admission is merged (held) or, behind a late log of B
    // still held, queued: either way it is not adopted before the release.
    let b_id = b.0.device_id();
    eventually(secs(5), || async {
        let q = a.0.merge_queue().await;
        q.jobs_run > before || q.logs.iter().any(|(peer, _)| *peer == b_id)
    })
    .await;
    (a, b, x_id, x)
}

#[tokio::test]
async fn stale_merge_after_leaving_is_dropped() {
    for variant in ["leave", "new group", "reset identity"] {
        let ((a, _ca, da), _b, x_id, _x) = held_new_log().await;
        let mut events = a.events();
        match variant {
            "leave" => a.leave_group().await.unwrap(),
            "new group" => {
                a.leave_group().await.unwrap();
                a.open_pairing().await.unwrap();
            }
            _ => {
                a.reset_identity().await.unwrap();
            }
        }
        a.hold_merges(false).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let joined = drained(&mut events)
            .into_iter()
            .any(|e| matches!(e, NodeEvent::MemberJoined { .. }));
        assert!(!joined, "{variant}: the stale merge raised an event");
        assert!(
            !a.members().await.iter().any(|m| m.info.id == x_id),
            "{variant}: the stale merge was adopted"
        );
        if variant == "new group" {
            let log = saved_log(&a, da.path());
            assert_eq!(
                log.entries().len(),
                1,
                "{variant}: B's entries in the new group"
            );
            assert_eq!(a.members().await.len(), 1);
        } else {
            assert!(a.members().await.is_empty(), "{variant}");
            assert!(
                !Membership::is_stored(da.path()),
                "{variant}: group.pb saved"
            );
        }
    }
}

#[tokio::test]
async fn merge_against_a_changed_log_is_redone_off_task() {
    let ((a, _ca, da), _b, x_id, _x) = held_new_log().await;
    let before = a.merge_queue().await;
    assert_eq!(before.central_merges, 0);
    // A adds D locally while B's log L1 is being merged.
    let (d, _cd, _dd) = spawn("d").await;
    pair(&a, &d).await;
    let d_id = d.device_id();
    a.hold_merges(false).await;
    eventually(secs(5), || async {
        let log = saved_log(&a, da.path());
        log.is_active(&x_id) && log.is_active(&d_id)
    })
    .await;
    let after = a.merge_queue().await;
    assert!(after.jobs_run > before.jobs_run, "the merge was not redone");
    assert_eq!(
        after.central_merges, 0,
        "a log was merged on the central task"
    );
}

#[tokio::test]
async fn an_older_log_never_replaces_a_newer_one() {
    let (a, _ca, da) = spawn("a").await;
    let members = offline_members(&a, 2).await;
    let (b, c_id) = (&members[0].0, members[1].0.device_id());
    let b_id = b.device_id();
    let mut raw = RawPeer::connect(b, &a, &[hello_now()]).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    let log = saved_log(&a, da.path());
    let mut l1 = log.entries();
    l1.extend(chain_after(b, &log.group_id().unwrap(), &log.heads(), 1));
    let mut l2m = Membership::from_entries(l1.clone());
    l2m.revoke(b, c_id, 900).unwrap();
    let l2 = l2m.entries();
    merges_idle(&a).await;
    a.hold_merges(true).await;
    let before = jobs_run(&a).await;
    raw.send(&sync_env(l1.clone())).await;
    job_started(&a, before).await;
    // A local change: the running merge of L1 is now stale.
    a.checkpoint().await.unwrap();
    raw.send(&sync_env(l2.clone())).await;
    eventually(secs(3), || async {
        a.merge_queue().await.logs == vec![(b_id, l2.len())]
    })
    .await;
    a.hold_merges(false).await;
    eventually(secs(5), || async {
        !a.members().await.iter().any(|m| m.info.id == c_id)
    })
    .await;
    assert!(saved_log(&a, da.path()).revoked().contains(&c_id));
}

#[tokio::test]
async fn merges_progress_under_local_changes() {
    let (a, _ca, da) = spawn("a").await;
    let members = offline_members(&a, 1).await;
    let b = &members[0].0;
    let b_id = b.device_id();
    let mut raw = RawPeer::connect(b, &a, &[hello_now()]).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    let x_id = Identity::generate("x").device_id();
    let mut lb = Membership::from_entries(saved_log(&a, da.path()).entries());
    lb.add(b, x_id, "x", 900).unwrap();
    let started = Instant::now();
    let a2 = a.clone();
    let local = tokio::spawn(async move {
        for _ in 0..20 {
            a2.checkpoint().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100) * time_scale()).await;
        }
    });
    raw.send(&sync_env(lb.entries())).await;
    eventually(secs(2 + 5), || async {
        a.members().await.iter().any(|m| m.info.id == x_id)
    })
    .await;
    assert!(started.elapsed() < secs(2 + 5));
    local.await.unwrap();
    assert!(saved_log(&a, da.path()).is_active(&x_id));
}

/// `{g, o1 … on}` with `oj = O:CP[g]`: a presentation of checkpoints signed by a
/// stranger (well signed, invalid: O is not a member).
fn stranger_checkpoints(log: &Membership, o: &Identity, n: usize) -> Vec<SignedEntry> {
    let gid = log.group_id().unwrap();
    let genesis: Vec<SignedEntry> = log
        .entries()
        .into_iter()
        .filter(|e| decoded(e).parents.is_empty())
        .collect();
    let g = entry_id(&genesis[0]);
    let mut out = genesis;
    out.extend((0..n).map(|i| {
        v2_signed(
            o,
            &hyphen_proto::v1::Entry {
                group_id: gid.to_vec(),
                created_ms: 1_000 + i as u64,
                kind: Some(hyphen_proto::v1::entry::Kind::Checkpoint(
                    hyphen_proto::v1::Checkpoint {},
                )),
                parents: vec![g.to_vec()],
            },
        )
    }));
    out
}

#[tokio::test]
async fn presentation_queue_is_bounded_and_forgets_closed_presenters() {
    const PRESENTERS: usize = 30;
    const ENTRIES: usize = 200;
    let (a, _ca, da) = spawn("a").await;
    a.open_pairing().await.unwrap();
    let log = saved_log(&a, da.path());
    let before = log.entries();
    // Every presenter comes from 127.0.0.1: the per-address bound is raised.
    a.set_presenting_limits(64, 64).await;
    let presenters: Vec<(Identity, Vec<SignedEntry>)> = {
        let log = log.clone();
        tokio::task::spawn_blocking(move || {
            (0..PRESENTERS)
                .map(|i| {
                    let o = Identity::generate(&format!("o{i}"));
                    let entries = stranger_checkpoints(&log, &o, ENTRIES);
                    (o, entries)
                })
                .collect()
        })
        .await
        .unwrap()
    };
    merges_idle(&a).await;
    a.hold_merges(true).await;
    let mut open = Vec::new();
    let mut busy = 0;
    for (o, entries) in &presenters {
        let raw = Transport::bind(o, localhost()).unwrap();
        let conn = silent_conn(&raw, &a).await;
        let live = a.merge_queue().await.live_presentations;
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        hyphen_proto::write_frame(&mut send, &sync_env(entries.clone()))
            .await
            .unwrap();
        // Queued, or refused at once.
        eventually(secs(5), || async {
            conn.close_reason().is_some() || a.merge_queue().await.live_presentations > live
        })
        .await;
        let q = a.merge_queue().await;
        assert!(q.live_presentations <= 8, "{q:?}");
        assert!(q.live_presentation_bytes <= 8 * 1024 * 1024, "{q:?}");
        assert!(q.presentations < 8, "{q:?}");
        if let Some(reason) = conn.close_reason() {
            assert_eq!(close_code(reason), CLOSE_BUSY);
            busy += 1;
        } else {
            open.push((raw, conn, send));
        }
    }
    assert_eq!(open.len(), 8);
    assert_eq!(busy, PRESENTERS - 8);
    // The presenters close: their pending items go, the running one stays.
    for (_, conn, _) in &open {
        conn.close(0u32.into(), b"");
    }
    eventually(secs(5), || async {
        let q = a.merge_queue().await;
        q.presentations == 0 && q.presentation_bytes == 0 && q.live_presentations == 1
    })
    .await;
    a.hold_merges(false).await;
    eventually(secs(5), || async {
        a.merge_queue().await.live_presentations == 0
    })
    .await;
    assert_eq!(saved_log(&a, da.path()).entries(), before);
    // A real member then connects normally.
    let d = Identity::generate("d");
    let (_raw, _conn, _send) = present_then(&a, da.path(), &d, vec![hello_now()], 0).await;
    eventually(secs(5), || connected_to(&a, d.device_id())).await;
}

#[tokio::test]
async fn member_log_queue_is_bounded() {
    let (a, _ca, da) = spawn("a").await;
    let members = offline_members(&a, 3).await;
    let log = saved_log(&a, da.path());
    let gid = log.group_id().unwrap();
    // Large logs: padded with well-signed outsider entries (never stored).
    let padding = outsider_padding(&gid, log.heads()[0], 900);
    let mut raws = Vec::new();
    for (m, _) in &members {
        let raw = RawPeer::connect(m, &a, &[hello_now()]).await;
        eventually(secs(3), || connected_to(&a, m.device_id())).await;
        raws.push(raw);
    }
    merges_idle(&a).await;
    a.hold_merges(true).await;
    let mut newest = Vec::new();
    for ((m, _), raw) in members.iter().zip(raws.iter_mut()) {
        let chain = chain_after(m, &gid, &log.heads(), 10);
        let mut last = 0;
        for k in 1..=10 {
            let mut entries = log.entries();
            entries.extend_from_slice(&chain[..k]);
            entries.extend_from_slice(&padding);
            last = entries.len();
            raw.send(&sync_env(entries)).await;
        }
        newest.push((m.device_id(), last));
    }
    eventually(secs(5), || async {
        let q = a.merge_queue().await;
        let mut logs = q.logs.clone();
        logs.sort();
        let mut want = newest.clone();
        want.sort();
        logs == want
    })
    .await;
    let q = a.merge_queue().await;
    assert!(q.log_bytes <= 16 * 1024 * 1024, "{q:?}");
    assert_eq!(q.central_merges, 0);
}

#[tokio::test]
async fn a_busy_peer_reconnects_and_resends_its_log() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    let b_id = b.device_id();
    eventually(secs(3), || connected_to(&a, b_id)).await;
    let members = offline_members(&a, 1).await;
    let c_id = members[0].0.device_id();
    eventually(secs(3), || async {
        b.members().await.iter().any(|m| m.info.id == c_id)
    })
    .await;
    let mut events = a.events();
    // A's queue refuses every member log: B's next log closes it (CLOSE_BUSY).
    a.set_log_queue_bytes(1).await;
    b.revoke(c_id).await.unwrap();
    eventually(secs(5), || async { a.merge_queue().await.busy > 0 }).await;
    a.set_log_queue_bytes(16 * 1024 * 1024).await;
    // B reconnects and resends its whole log: the revocation applies at A.
    expect_event(&mut events, secs(10), |e| {
        *e == NodeEvent::MemberRevoked(c_id)
    })
    .await;
    eventually(secs(10), || connected_to(&a, b_id)).await;
}

#[tokio::test]
async fn saturated_log_senders_are_bounded() {
    let (a, _ca, da) = spawn("a").await;
    let members = offline_members(&a, 1).await;
    let c = &members[0].0;
    let mut events = a.events();
    let full = saturating(&saved_log(&a, da.path()), c);
    let _raw = RawPeer::connect(c, &a, &[sync_env(full)]).await;
    expect_event(&mut events, secs(5), |e| *e == NodeEvent::GroupSaturated).await;
    // Ten connections of a machine the log names that read (almost) nothing.
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(quinn::VarInt::from_u32(1024));
    transport.receive_window(quinn::VarInt::from_u32(1024));
    let mut client = quinn::ClientConfig::new(Arc::new(raw::client_config(c, &[ALPN_SYNC])));
    client.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client(localhost()).unwrap();
    endpoint.set_default_client_config(client);
    let started = Instant::now();
    let mut watchers = Vec::new();
    for _ in 0..10 {
        let conn = endpoint
            .connect(a.local_addr(), raw::SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        let connected = Instant::now();
        watchers.push(tokio::spawn(async move {
            // The node's stream, if it opens one, is kept unread (dropping it
            // would stop it, ending the node's send early).
            let streamed = conn.clone();
            let stream = tokio::spawn(async move {
                let held = streamed.accept_bi().await.ok();
                let _ = streamed.closed().await;
                held.is_some()
            });
            let err = conn.closed().await;
            (close_code(err), connected.elapsed(), stream.await.unwrap())
        }));
    }
    // The log's body deadline: 5 s plus its size at 1 MiB/s (under 1 MiB).
    let bound = secs(6) + Duration::from_secs(5);
    let mut sent = 0;
    let mut at_once = 0;
    for w in watchers {
        let (code, took, streamed) = tokio::time::timeout(bound + secs(1), w)
            .await
            .expect("a connection was kept open")
            .unwrap();
        assert_eq!(code, CLOSE_SATURATED);
        assert!(took <= bound, "closed after {took:?}");
        sent += usize::from(streamed);
        if !streamed && took < secs(1) {
            at_once += 1;
        }
    }
    assert!(sent <= 4, "{sent} connections were sent the log");
    assert!(at_once >= 6, "only {at_once} closed at once");
    assert!(started.elapsed() <= bound + secs(2));
}

#[tokio::test]
async fn one_address_holds_at_most_two_presentation_slots() {
    let (a, _ca, _da) = spawn("a").await;
    a.open_pairing().await.unwrap();
    let mut kept = Vec::new();
    for name in ["x", "y"] {
        let raw = Transport::bind(&Identity::generate(name), localhost()).unwrap();
        kept.push((silent_conn(&raw, &a).await, raw));
    }
    let third = Transport::bind(&Identity::generate("z"), localhost()).unwrap();
    let started = Instant::now();
    let conn = silent_conn(&third, &a).await;
    assert_eq!(closed_quickly(&conn).await, CLOSE_NOT_MEMBER);
    assert!(started.elapsed() < Duration::from_secs(3));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(kept.iter().all(|(c, _)| c.close_reason().is_none()));
}

#[tokio::test]
async fn parked_frames_do_not_stall_the_hello() {
    let (a, _ca, da) = spawn("a").await;
    a.open_pairing().await.unwrap();
    merges_idle(&a).await;
    a.hold_merges(true).await;
    let before = jobs_run(&a).await;
    // An honest presenter: its log, its Hello, and the most frames that may wait
    // with it while the log is verified.
    let d = Identity::generate("d");
    let frames = vec![hello_now(); 8];
    let (_raw, conn, _send) = present_then(&a, da.path(), &d, frames, 0).await;
    job_started(&a, before).await;
    // Well past the stall time, the parked frames keep their budget...
    tokio::time::sleep(secs(2) + Duration::from_secs(1)).await;
    assert!(
        conn.close_reason().is_none(),
        "closed while its log was verified"
    );
    // ...and the Hello among them establishes the connection.
    a.hold_merges(false).await;
    eventually(secs(5), || connected_to(&a, d.device_id())).await;
}

/// Codex Task 10 M8: a trust change made while a presentation is checked is kept.
#[tokio::test]
async fn a_trust_change_during_a_presentation_check_is_kept() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    let (c, _cc, _dc) = spawn("c").await;
    let (a_id, c_id) = (a.device_id(), c.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b.device_id())).await;
    // C joins through B: A stores C's pin but never approved C.
    pair(&b, &c).await;
    eventually(secs(5), || {
        let held = !checkpoints_by(&load_log(da.path(), a_id).entries(), c_id).is_empty();
        async move { held }
    })
    .await;
    assert!(!load_log(da.path(), a_id).trust().approved.contains(&c_id));
    merges_idle(&a).await;
    a.hold_merges(true).await;
    let before = jobs_run(&a).await;
    let d = Identity::generate("d");
    let (_raw, _conn, _send) = present_then(&a, da.path(), &d, vec![hello_now()], 0).await;
    job_started(&a, before).await;
    // The trust changes while D's presentation is checked.
    a.approve_signer(c_id).await.unwrap();
    a.hold_merges(false).await;
    eventually(secs(5), || connected_to(&a, d.device_id())).await;
    assert!(load_log(da.path(), a_id).trust().approved.contains(&c_id));
    assert!(load_log(da.path(), a_id).is_active(&d.device_id()));
}

// --- Codex intermediate review: who gets what (G1–G3) ---

/// G3: a download from a source that stops being shareable (here revoked by this
/// machine while the source holds its serve) is cancelled at once, and its late
/// result never reaches the clipboard (`immediat`).
#[tokio::test]
async fn a_revocation_cancels_downloads_from_the_revoked_source() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, _db) = spawn_with("b", immediat("b")).await;
    let (c, _cc, _dc) = spawn("c").await;
    let (a_id, b_id) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    pair(&a, &c).await;
    eventually(secs(3), || async {
        b.members().await.iter().any(|m| m.info.id == c.device_id())
    })
    .await;
    // B fetches at reception; the download ends, its result is held at B.
    b.hold_downloads(true).await;
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("small.txt");
    std::fs::write(&file, b"small").unwrap();
    ca.copy_files(vec![file]);
    eventually(secs(3), || async {
        a.serves_started().await == 1 && a.serving(b_id).await == 0
    })
    .await;
    let writes = cb.remote_writes();
    b.revoke(a_id).await.unwrap();
    // The finished download reports after the revocation.
    b.hold_downloads(false).await;
    tokio::time::sleep(secs(1)).await;
    assert_eq!(
        cb.remote_writes(),
        writes,
        "files of a revoked machine were written"
    );
    assert_eq!(cb.on_demand_kind(), None);
}

/// G1 fixture: `g=H:Genesis`, `aV=H:+V[g]`, `pV=V:CP[aV]`, `aX=H:+X[pV]`,
/// `pX=X:PIN[aX]`; X strict, approving H only (V active, not approved), saved in
/// `group.pb`; `config.toml` never switched V off (a crash between the two
/// writes, or a failed second write). Returns X's folder, H and V.
fn unapproved_v_fixture() -> (TempDir, Identity, Identity) {
    let dx = tempfile::tempdir().unwrap();
    let x_identity = identity_of(dx.path(), "x");
    let x_id = x_identity.device_id();
    let (h, v) = (Identity::generate("h"), Identity::generate("v"));
    let mut lh = Membership::create_group(&h, "h", 1);
    lh.add(&h, v.device_id(), "v", 2).unwrap();
    let mut lv = Membership::from_entries(lh.entries());
    assert!(lv.set_me(v.device_id()));
    lv.join_pin(&v, h.device_id(), false, 3).unwrap();
    lh.merge(lv.entries());
    lh.add(&h, x_id, "x", 4).unwrap();
    let mut lx = Membership::from_entries(lh.entries());
    assert!(lx.set_me(x_id));
    lx.join_pin(&x_identity, h.device_id(), true, 5).unwrap();
    assert!(lx.is_active(&v.device_id()));
    lx.save(dx.path()).unwrap();
    (dx, h, v)
}

/// G1: while the stored trust is strict, a member that is not approved is never
/// shared with, whatever `config.toml` says; approving it (`approve_signer`)
/// lifts that part only, switching sharing on lifts both.
#[tokio::test]
async fn the_strict_gate_comes_from_the_stored_trust() {
    let (dx, h, v) = unapproved_v_fixture();
    let v_id = v.device_id();
    let unapproved = |x: NodeHandle, id: DeviceId| async move {
        x.members()
            .await
            .into_iter()
            .find(|m| m.info.id == id)
            .expect("not a member")
            .unapproved
    };
    // With an unreadable config.toml too: the gate is in group.pb.
    let path = dx.path().join("config.toml");
    std::fs::write(&path, "text_only = \"oui\"").unwrap();
    let invalid = Config {
        device_name: "x".into(),
        ..Config::load(dx.path())
    };
    let (x, _cx) = start_at("x", dx.path(), localhost(), invalid).await;
    assert!(unapproved(x.clone(), v_id).await);
    assert!(!unapproved(x.clone(), h.device_id()).await);
    x.shutdown().await;
    std::fs::remove_file(&path).unwrap();
    let (x, cx) = start_at("x", dx.path(), localhost(), strict("x")).await;
    assert!(!x.config().await.sharing_disabled(&v_id));
    assert!(unapproved(x.clone(), v_id).await);
    let mut raw_h = RawPeer::connect(&h, &x, &[hello_now()]).await;
    let mut raw_v = RawPeer::connect(&v, &x, &[hello_now()]).await;
    eventually(secs(3), || async {
        connected_to(&x, h.device_id()).await && connected_to(&x, v_id).await
    })
    .await;
    // Nothing to V, nothing from V.
    cx.copy_text("to h only");
    eventually(secs(3), || {
        let got = raw_h.offered_texts().contains(&"to h only".to_string());
        async move { got }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        raw_v.offered_texts().is_empty(),
        "an unapproved member got the copy"
    );
    raw_v.send(&text_offer(4, "from v")).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(cx.current_text().as_deref(), Some("from v"));
    // The user's switch stays on top of an approval.
    x.set_peer_sharing(v_id, false).await.unwrap();
    x.approve_signer(v_id).await.unwrap();
    assert!(!unapproved(x.clone(), v_id).await);
    assert!(x.config().await.sharing_disabled(&v_id));
    cx.copy_text("still not to v");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(raw_v.offered_texts().is_empty());
    // Switching sharing on lifts it.
    x.set_peer_sharing(v_id, true).await.unwrap();
    cx.copy_text("now to v");
    eventually(secs(3), || {
        let got = raw_v.offered_texts().contains(&"now to v".to_string());
        async move { got }
    })
    .await;
}

/// G2: an offer whose writing has started when its peer becomes paused is cut
/// off: the bytes not yet written never reach the peer (the writer stops
/// mid-frame and closes the connection; a stalled writer stands for a slow
/// reader).
#[tokio::test]
async fn an_offer_being_written_stops_when_its_peer_is_paused() {
    // X strict approving H; Z (introduced, not approved) revokes H: H paused at X.
    let dx = tempfile::tempdir().unwrap();
    let x_identity = identity_of(dx.path(), "x");
    let x_id = x_identity.device_id();
    let (h, z) = (Identity::generate("h"), Identity::generate("z"));
    let h_id = h.device_id();
    let mut lh = Membership::create_group(&h, "h", 1);
    lh.add(&h, x_id, "x", 2).unwrap();
    let mut lx = Membership::from_entries(lh.entries());
    assert!(lx.set_me(x_id));
    lx.join_pin(&x_identity, h_id, true, 3).unwrap();
    lh.merge(lx.entries());
    lh.add(&h, z.device_id(), "z", 4).unwrap();
    let mut lr = Membership::from_entries(lh.entries());
    lr.revoke(&z, h_id, 5).unwrap();
    lx.merge(lh.entries());
    lx.save(dx.path()).unwrap();
    let (x, cx) = start_at("x", dx.path(), localhost(), strict("x")).await;
    let mut raw_z = RawPeer::connect(&z, &x, &[hello_now()]).await;
    // H reads every byte X sends, as it arrives.
    let raw = Transport::bind(&h, localhost()).unwrap();
    let (conn, _) = raw
        .connect(x.local_addr(), Alpn::Sync, Some(x_id))
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    hyphen_proto::write_frame(&mut send, &hello_now())
        .await
        .unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let sink = Arc::clone(&received);
    let reader = conn.clone();
    tokio::spawn(async move {
        let Ok((_s, mut recv)) = reader.accept_bi().await else {
            return;
        };
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(Some(n)) = recv.read(&mut buf).await {
            sink.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    eventually(secs(3), || async {
        connected_to(&x, h_id).await && connected_to(&x, z.device_id()).await
    })
    .await;
    // A large text whose writing stops after its first chunk.
    x.stall_mid_offer(h_id, true).await;
    let big = "q".repeat(1_500_000);
    cx.copy_text(&big);
    let count = |b: &[u8]| b.iter().filter(|c| **c == b'q').count();
    eventually(secs(3), || {
        let n = count(&received.lock().unwrap());
        async move { n > 0 }
    })
    .await;
    // H becomes paused at X while the offer is being written.
    raw_z.send(&sync_env(lr.entries())).await;
    eventually(secs(3), || async {
        x.members()
            .await
            .iter()
            .any(|m| m.info.id == h_id && m.paused)
    })
    .await;
    x.stall_mid_offer(h_id, false).await;
    // X closes at once, but a peer that is still receiving can learn it only at its
    // next keep-alive ping (5 s, `KEEP_ALIVE` in transport.rs): measured, about half of the runs
    // report the close after 5.0 s (a `Reset`), the others after a few µs. Wait
    // longer than that; what matters is below, that the rest of the offer never came.
    tokio::time::timeout(secs(8), conn.closed())
        .await
        .expect("the connection carrying a cut-off offer was kept");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let n = count(&received.lock().unwrap());
    assert!(
        n < big.len(),
        "the rest of the offer reached the paused peer ({n} bytes)"
    );
    drop((raw, send));
}

/// G1: turning « Exiger un appairage direct » off keeps switched off the members
/// it kept off (unchanged behaviour), also when `config.toml` had lagged behind.
#[tokio::test]
async fn turning_strict_off_keeps_unapproved_members_switched_off() {
    let (dx, h, v) = unapproved_v_fixture();
    let v_id = v.device_id();
    let (x, cx) = start_at("x", dx.path(), localhost(), strict("x")).await;
    assert!(!x.config().await.sharing_disabled(&v_id));
    x.apply_config(Config {
        require_direct_pairing: false,
        ..x.config().await
    })
    .await
    .unwrap();
    assert!(x.config().await.sharing_disabled(&v_id));
    assert!(Config::load(dx.path()).sharing_disabled(&v_id));
    let mut raw_v = RawPeer::connect(&v, &x, &[hello_now()]).await;
    let mut raw_h = RawPeer::connect(&h, &x, &[hello_now()]).await;
    eventually(secs(3), || async {
        connected_to(&x, v_id).await && connected_to(&x, h.device_id()).await
    })
    .await;
    cx.copy_text("after strict off");
    eventually(secs(3), || {
        let got = raw_h
            .offered_texts()
            .contains(&"after strict off".to_string());
        async move { got }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(raw_v.offered_texts().is_empty());
}

// --- Inbound budgets under the gates of the Codex review (merge of Task 11) ---

/// The inbound pools (`budget::LARGE_INBOUND_BYTES` + `RESERVE_INBOUND_BYTES`).
const GLOBAL_INBOUND: usize = (32 + 16) * 1024 * 1024;

/// An offer whose writing is cut off by the sender (its receiver became blocked
/// there) and a download cancelled because its source became blocked leave no
/// inbound budget held and no merge work queued at the receiver.
#[tokio::test]
async fn cancelled_offers_and_downloads_release_the_inbound_budget() {
    let (a, ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn_with("b", immediat("b")).await;
    let (a_id, b_id) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_id)).await;
    assert_eq!(b.inbound_budget_free().await, GLOBAL_INBOUND);
    // B's body deadline far beyond the bound below: only the end of the
    // connection can release the permit in time.
    b.set_frame_body_deadline(Some(Duration::from_secs(120)))
        .await;
    // A large offer whose writing stops after its first chunk: B's reader holds
    // its budget while waiting for the rest of the body.
    a.stall_mid_offer(b_id, true).await;
    ca.copy_text(&"q".repeat(1_500_000));
    eventually(secs(3), || async {
        b.inbound_budget_free().await < GLOBAL_INBOUND
    })
    .await;
    // A switches B off: the write is cut off and the connection closed; B's
    // permit goes with its reader (well before its body deadline, 120 s ×
    // scale here). Usually at once, but the close is a single datagram: if it
    // is lost (a loaded loopback drops some), B learns of the close at its
    // next keep-alive (5 s), hence the bound.
    a.set_peer_sharing(b_id, false).await.unwrap();
    eventually(secs(10), || async {
        b.inbound_budget_free().await == GLOBAL_INBOUND
    })
    .await;
    b.set_frame_body_deadline(None).await;
    a.stall_mid_offer(b_id, false).await;
    a.set_peer_sharing(b_id, true).await.unwrap();
    eventually(secs(10), || async {
        connected_to(&a, b_id).await && connected_to(&b, a_id).await
    })
    .await;
    // A download at reception, held once finished, cancelled by switching its
    // source off at B.
    b.hold_downloads(true).await;
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("small.txt");
    std::fs::write(&file, b"small").unwrap();
    ca.copy_files(vec![file]);
    eventually(secs(5), || async { a.serves_started().await >= 1 }).await;
    b.set_peer_sharing(a_id, false).await.unwrap();
    b.hold_downloads(false).await;
    eventually(secs(5), || async {
        let q = b.merge_queue().await;
        b.inbound_budget_free().await == GLOBAL_INBOUND
            && !q.running
            && q.logs.is_empty()
            && q.live_presentations == 0
            && q.log_bytes == 0
    })
    .await;
}

/// Review I1, at production ratios (no test hook shortens the body deadline): one
/// hostile member holds everything it can (three connections — the one in use and
/// two awaiting `Hello` — each with an unfinished 16 MiB frame); an honest offer
/// larger than the QUIC stream window (about 1.25 MB) still arrives before its
/// sender's write timeout (5 s), and a presentation of a medium-sized log (an
/// unknown member's first frame) is still accepted within its 5 s.
#[tokio::test]
async fn a_large_offer_arrives_while_one_member_holds_all_it_can() {
    let (a, ca, da) = spawn("a").await;
    let (b, cb, _db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b.device_id())).await;
    let members = offline_members(&a, 1).await;
    let m = &members[0].0;
    let mut hostile = Vec::new();
    for first in [vec![hello_now()], Vec::new(), Vec::new()] {
        let mut raw = RawPeer::connect(m, &a, &first).await;
        raw.send
            .write_all(&(hyphen_proto::MAX_FRAME_LEN as u32).to_be_bytes())
            .await
            .unwrap();
        raw.send.write_all(&[0u8; 1024]).await.unwrap();
        hostile.push(raw);
    }
    eventually(secs(3), || connected_to(&a, m.device_id())).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // An honest 2 MB copy.
    let big = "y".repeat(2_000_000);
    cb.copy_text(&big);
    eventually(secs(10), || async {
        ca.current_text().map(|t| t.len()) == Some(big.len())
    })
    .await;
    assert!(connected_to(&a, b.device_id()).await, "the sender gave up");
    // An unknown member presenting a medium-sized log is accepted.
    let d = Identity::generate("d");
    let (_raw, _conn, _send) = present_then(&a, da.path(), &d, vec![hello_now()], 900).await;
    eventually(secs(10), || connected_to(&a, d.device_id())).await;
    drop(hostile);
}

/// Review M1: a failed leave keeps this machine in its group, so a member's log
/// being merged meanwhile is merged again, not dropped as "group left".
#[tokio::test]
async fn a_log_merged_during_a_failed_leave_is_kept() {
    use std::os::windows::fs::OpenOptionsExt;
    let f = saved_fixture().await;
    let v_id = f.v_id;
    let mut raw_h = f.raw_h;
    let mut events = f.x.events();
    merges_idle(&f.x).await;
    f.x.hold_merges(true).await;
    let before = jobs_run(&f.x).await;
    raw_h.send(&sync_env(f.r_log.clone())).await;
    job_started(&f.x, before).await;
    // group.pb held open without delete sharing: the leave cannot delete it.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ
        .open(f.dx.path().join("group.pb"))
        .unwrap();
    assert!(f.x.leave_group().await.is_err());
    drop(lock);
    f.x.hold_merges(false).await;
    expect_event(&mut events, secs(5), |e| {
        *e == NodeEvent::MemberRevoked(v_id)
    })
    .await;
}

// --- Identity rotation (Task 13): the old key retires itself ---

use hyphen_core::node::{Rotation, RotationBlock, RotationExpect, RotationInfo, RETIRE_WAIT};

/// The self-revocations (`Revoke` whose subject is its signer) of `who` in `log`.
fn retirements_by(log: &[SignedEntry], who: DeviceId) -> Vec<SignedEntry> {
    log.iter()
        .filter(|e| {
            signer_of(e) == who
                && matches!(
                    decoded(e).kind,
                    Some(hyphen_proto::v1::entry::Kind::Revoke(ref r)) if r.subject == who.0
                )
        })
        .cloned()
        .collect()
}

/// The group log a rotation set aside in `dir` (`group.pb.retired-*`), evaluated
/// for `me`; `None` if there is none.
fn set_aside_log(dir: &Path, me: DeviceId) -> Option<Membership> {
    let file = std::fs::read_dir(dir).unwrap().flatten().find(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with("group.pb.retired-")
    })?;
    let copy = tempfile::tempdir().unwrap();
    std::fs::copy(file.path(), copy.path().join("group.pb")).unwrap();
    Some(load_log(copy.path(), me))
}

/// Rotates `node`'s identity within the retirement wait plus `extra` s (scaled).
async fn rotate_within(node: &NodeHandle, extra: u64) -> Rotation {
    tokio::time::timeout(
        RETIRE_WAIT * time_scale() + secs(extra),
        node.rotate_identity(),
    )
    .await
    .expect("rotation did not end")
    .expect("rotation failed")
}

#[tokio::test]
async fn rotation_retires_the_old_identity() {
    let [(a, _ca, da), (b, _cb, db), (c, _cc, dc)] = three_connected().await;
    let (a_id, b_old, c_id) = (a.device_id(), b.device_id(), c.device_id());
    assert_eq!(
        b.rotation_info().await,
        RotationInfo {
            in_group: true,
            reachable: 2,
            removed_elsewhere: false,
            blocked: None,
            group: load_log(db.path(), b_old).group_id(),
        }
    );
    let rotation = rotate_within(&b, 2).await;
    let Rotation::Retired { acked_by, new_id } = rotation else {
        panic!("not retired: {rotation:?}");
    };
    assert!(acked_by == a_id || acked_by == c_id, "{acked_by:?}");
    assert_ne!(new_id, b_old);
    // The stored identity is the new one; the old group log is set aside.
    assert_eq!(identity_of(db.path(), "b").device_id(), new_id);
    assert!(!Membership::is_stored(db.path()));
    let old = set_aside_log(db.path(), b_old).expect("old log set aside");
    assert_eq!(retirements_by(&old.entries(), b_old).len(), 1);
    for (node, dir, id) in [(&a, &da, a_id), (&c, &dc, c_id)] {
        eventually(secs(5), || async {
            load_log(dir.path(), id).revoked().contains(&b_old)
                && !node.members().await.iter().any(|m| m.info.id == b_old)
        })
        .await;
        assert!(!load_log(dir.path(), id).is_active(&b_old));
    }
    // The other two still share.
    eventually(secs(3), || connected_to(&a, c_id)).await;
}

#[tokio::test]
async fn rotation_in_a_group_of_two_is_honoured() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    assert_eq!(b.rotation_info().await.reachable, 1);
    let mut events = a.events();
    let rotation = rotate_within(&b, 2).await;
    assert!(
        matches!(rotation, Rotation::Retired { acked_by, .. } if acked_by == a_id),
        "{rotation:?}"
    );
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(b_old)
    })
    .await;
    // No last-peer rule: A is alone in its group.
    let members = a.members().await;
    assert_eq!(members.len(), 1);
    assert!(members[0].is_self);
    assert!(load_log(da.path(), a_id).revoked().contains(&b_old));
}

#[tokio::test]
async fn rotation_without_reachable_member_does_not_wait() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let b_old = b.device_id();
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a.device_id())).await;
    a.shutdown().await;
    eventually(secs(5), || async { b.rotation_info().await.reachable == 0 }).await;
    assert!(b.rotation_info().await.in_group);
    let started = Instant::now();
    let rotation = b.rotate_identity().await.unwrap();
    assert!(started.elapsed() < secs(2), "{:?}", started.elapsed());
    let Rotation::NotRetired { new_id } = rotation else {
        panic!("retired without a member: {rotation:?}");
    };
    assert_ne!(new_id, b_old);
    let old = set_aside_log(db.path(), b_old).expect("old log set aside");
    assert!(retirements_by(&old.entries(), b_old).is_empty());
    assert!(old.is_active(&b_old));
}

/// Membership `retire_when_removed_elsewhere_is_refused`, node level: Task 10b's
/// fixture, where A (approved) removes B on top of C's addition of D (C was
/// introduced by A, B (strict) has not approved it). Before the decision of
/// 2026-11-30 C's join pin was the root; a Checkpoint no longer is one.
#[tokio::test]
async fn rotation_when_removed_elsewhere_signs_nothing() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn_with("b", strict("b")).await;
    let (c, _cc, _dc) = spawn("c").await;
    let (d, _cd, _dd) = spawn("d").await;
    let (a_id, b_old, c_id) = (a.device_id(), b.device_id(), c.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_old)).await;
    pair(&a, &c).await;
    pair(&c, &d).await;
    eventually(secs(5), || {
        let held = !adds_by(&load_log(da.path(), a_id).entries(), c_id).is_empty();
        async move { held }
    })
    .await;
    a.revoke(b_old).await.unwrap();
    eventually(secs(5), || async {
        b.rotation_info().await.removed_elsewhere
    })
    .await;
    let rotation = rotate_within(&b, 2).await;
    assert!(
        matches!(rotation, Rotation::NotRetired { new_id } if new_id != b_old),
        "{rotation:?}"
    );
    let old = set_aside_log(db.path(), b_old).expect("old log set aside");
    assert!(retirements_by(&old.entries(), b_old).is_empty());
    assert!(retirements_by(&load_log(da.path(), a_id).entries(), b_old).is_empty());
}

/// The retiring node saves its retirement before sending it: a failed save sends
/// nothing (`NotRetired`, at once) and leaves no retirement pending.
#[tokio::test]
async fn rotation_whose_retirement_cannot_be_saved_sends_nothing() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    let mut events = b.events();
    b.fail_next_saves(1).await;
    let started = Instant::now();
    let rotation = b.rotate_identity().await.unwrap();
    assert!(started.elapsed() < secs(2), "{:?}", started.elapsed());
    assert!(
        matches!(rotation, Rotation::NotRetired { new_id } if new_id != b_old),
        "{rotation:?}"
    );
    assert!(
        !drained(&mut events).contains(&NodeEvent::StorageFailed),
        "the retirement was left pending"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let at_a = load_log(da.path(), a_id);
    assert!(retirements_by(&at_a.entries(), b_old).is_empty());
    assert!(at_a.is_active(&b_old));
    let old = set_aside_log(db.path(), b_old).expect("old log set aside");
    assert!(retirements_by(&old.entries(), b_old).is_empty());
}

/// A member that cannot save the retirement sends no log holding it: the rotation
/// is not acknowledged (`NotRetired` after `RETIRE_WAIT`); the member applies it
/// once its save succeeds.
#[tokio::test]
async fn an_unsaved_retirement_is_not_an_acknowledgement() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    let mut events = a.events();
    a.fail_next_saves(usize::MAX).await;
    let started = Instant::now();
    let rotation = rotate_within(&b, 3).await;
    assert!(started.elapsed() >= RETIRE_WAIT, "{:?}", started.elapsed());
    assert!(
        matches!(rotation, Rotation::NotRetired { new_id } if new_id != b_old),
        "{rotation:?}"
    );
    expect_event(&mut events, secs(3), |e| *e == NodeEvent::StorageFailed).await;
    a.fail_next_saves(0).await;
    a.retry_save_now().await;
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(b_old)
    })
    .await;
    assert!(load_log(da.path(), a_id).revoked().contains(&b_old));
}

/// A rotation stopped while it waits for its acknowledgement (here the node shuts
/// down) leaves the retirement saved and the old identity in place; the next
/// rotation finds no reachable member and resets at once.
#[tokio::test]
async fn a_rotation_interrupted_while_waiting_is_recoverable() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    // A cannot acknowledge (its saves fail).
    a.fail_next_saves(usize::MAX).await;
    let rotating = tokio::spawn({
        let b = b.clone();
        async move { b.rotate_identity().await }
    });
    eventually(secs(3), || {
        let signed = !retirements_by(&load_log(db.path(), b_old).entries(), b_old).is_empty();
        async move { signed }
    })
    .await;
    b.shutdown().await;
    let result = rotating.await.unwrap();
    assert!(
        result.as_ref().is_err_and(NodeError::is_stopped),
        "{result:?}"
    );
    // Restart: the old identity and the saved retirement.
    let (b, _cb) = start_at("b", db.path(), localhost(), config("b")).await;
    assert_eq!(b.device_id(), b_old);
    assert_eq!(
        b.rotation_info().await,
        RotationInfo {
            in_group: true,
            reachable: 0,
            removed_elsewhere: false,
            blocked: Some(RotationBlock::Retired),
            group: load_log(db.path(), b_old).group_id(),
        }
    );
    let started = Instant::now();
    let rotation = b.rotate_identity().await.unwrap();
    assert!(started.elapsed() < secs(2));
    assert!(
        matches!(rotation, Rotation::NotRetired { new_id } if new_id != b_old),
        "{rotation:?}"
    );
    let old = set_aside_log(db.path(), b_old).expect("old log set aside");
    assert_eq!(retirements_by(&old.entries(), b_old).len(), 1);
}

/// Codex #9: B's retirement, acknowledged by A, and C's revocation of A signed
/// without it (C cut off). C's revocation then waits unsaved while C receives A's
/// log, so that C ends up holding both: at A, at C and in the union, B's old key
/// is revoked for good and never active, and A is revoked by C.
#[tokio::test]
async fn retire_cannot_be_undone_by_a_concurrent_revocation() {
    let [(a, _ca, da), (b, _cb, _db), (c, _cc, dc)] = three_connected().await;
    let (a_id, b_old, c_id) = (a.device_id(), b.device_id(), c.device_id());
    c.block_peer(a_id, true).await;
    c.block_peer(b_old, true).await;
    eventually(secs(5), || async {
        !connected_to(&c, a_id).await
            && !connected_to(&c, b_old).await
            && !connected_to(&a, c_id).await
            && !connected_to(&b, c_id).await
    })
    .await;
    let rotation = rotate_within(&b, 2).await;
    assert!(
        matches!(rotation, Rotation::Retired { acked_by, .. } if acked_by == a_id),
        "{rotation:?}"
    );
    let retire = retirements_by(&load_log(da.path(), a_id).entries(), b_old);
    assert_eq!(retire.len(), 1);
    assert!(load_log(dc.path(), c_id).is_active(&b_old), "C knows it");
    // C revokes A without the retirement in its past; the save fails, so the
    // revocation waits unsaved (nothing of it is sent) while A's log comes in.
    c.fail_next_saves(usize::MAX).await;
    let err = c.revoke(a_id).await.unwrap_err();
    assert!(err.group_stopped().is_some(), "{err:?}");
    c.block_peer(a_id, false).await;
    c.block_peer(b_old, false).await;
    c.add_manual_peer(a.local_addr()).await;
    // Established: A's log (its first frame) was merged into C's unsaved state.
    eventually(secs(10), || connected_to(&c, a_id)).await;
    c.fail_next_saves(0).await;
    c.retry_save_now().await;
    for (dir, id) in [(&dc, c_id), (&da, a_id)] {
        eventually(secs(5), || {
            let log = load_log(dir.path(), id);
            let done = log.revoked().contains(&b_old) && log.revoked().contains(&a_id);
            async move { done }
        })
        .await;
        let log = load_log(dir.path(), id);
        assert!(!log.is_active(&b_old));
        assert!(log.entries().contains(&retire[0]));
    }
    let mut union = load_log(da.path(), a_id).entries();
    union.extend(load_log(dc.path(), c_id).entries());
    let union = Membership::from_entries(union);
    assert!(union.revoked().contains(&b_old));
    assert!(union.revoked().contains(&a_id));
    assert!(!union.is_active(&b_old));
    assert!(!union.is_active(&a_id));
    assert!(union.is_active(&c_id));
}

/// Codex N8: C, strict, has not approved B; B's retirement still applies in full at
/// C, which therefore acknowledges it (A is cut off from B).
#[tokio::test]
async fn retirement_is_applied_by_a_strict_member_that_did_not_approve_it() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    let (c, _cc, dc) = spawn_with("c", strict("c")).await;
    let (a_id, b_old, c_id) = (a.device_id(), b.device_id(), c.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&a, b_old)).await;
    pair(&a, &c).await;
    c.add_manual_peer(b.local_addr()).await;
    eventually(secs(5), || async {
        connected_to(&c, b_old).await && connected_to(&b, c_id).await
    })
    .await;
    assert!(!load_log(dc.path(), c_id).trust().approved.contains(&b_old));
    a.block_peer(b_old, true).await;
    eventually(secs(5), || async {
        !connected_to(&b, a_id).await && b.rotation_info().await.reachable == 1
    })
    .await;
    let mut events = c.events();
    let rotation = rotate_within(&b, 2).await;
    assert!(
        matches!(rotation, Rotation::Retired { acked_by, .. } if acked_by == c_id),
        "{rotation:?}"
    );
    expect_event(&mut events, secs(3), |e| {
        *e == NodeEvent::MemberRevoked(b_old)
    })
    .await;
    let at_c = load_log(dc.path(), c_id);
    assert!(at_c.revoked().contains(&b_old));
    assert!(!at_c.is_active(&b_old));
    assert!(!at_c.trust().approved.contains(&b_old));
    eventually(secs(3), || async { c.connection_count(b_old).await == 0 }).await;
}

/// While a rotation waits, nothing is shared; a member log without the retirement
/// acknowledges nothing; the first one holding it ends the wait (raw member R).
#[tokio::test]
async fn only_a_log_holding_the_retirement_acknowledges_it() {
    let db = tempfile::tempdir().unwrap();
    let b_identity = identity_of(db.path(), "b");
    let b_old = b_identity.device_id();
    let r = Identity::generate("r");
    let mut log = Membership::create_group(&b_identity, "b", 1);
    log.add(&b_identity, r.device_id(), "r", 2).unwrap();
    log.save(db.path()).unwrap();
    let before = log.entries();
    let (b, cb) = start_at("b", db.path(), localhost(), config("b")).await;
    let mut raw = RawPeer::connect(&r, &b, &[hello_now()]).await;
    eventually(secs(3), || connected_to(&b, r.device_id())).await;
    let rotating = tokio::spawn({
        let b = b.clone();
        async move { b.rotate_identity().await }
    });
    // B sends its log holding the retirement.
    let retired = tokio::time::timeout(secs(3), async {
        loop {
            let env = raw.frames.recv().await.expect("connection closed");
            if let Some(Body::Membership(m)) = env.body {
                if !retirements_by(&m.entries, b_old).is_empty() {
                    return m.entries;
                }
            }
        }
    })
    .await
    .expect("no log holding the retirement");
    // Nothing is shared meanwhile.
    cb.copy_text("pendant le retrait");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(raw.offered_texts().is_empty(), "shared while retiring");
    // A log without the retirement is no acknowledgement.
    raw.send(&sync_env(before)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !rotating.is_finished(),
        "acknowledged without the retirement"
    );
    // The log holding it is.
    raw.send(&sync_env(retired)).await;
    let rotation = tokio::time::timeout(secs(3), rotating)
        .await
        .expect("not acknowledged")
        .unwrap()
        .unwrap();
    assert!(
        matches!(rotation, Rotation::Retired { acked_by, new_id } if acked_by == r.device_id() && new_id != b_old),
        "{rotation:?}"
    );
}

// --- Task 13 review fixes ---

/// A and B paired; A's saves fail, so B's rotation waits its whole `RETIRE_WAIT`.
/// Returns the spawned rotation once B's retirement is saved.
async fn waiting_rotation(
    b: &NodeHandle,
    db: &Path,
) -> tokio::task::JoinHandle<Result<Rotation, NodeError>> {
    let b_old = b.device_id();
    let rotating = tokio::spawn({
        let b = b.clone();
        async move { b.rotate_identity().await }
    });
    eventually(secs(3), || {
        let signed = !retirements_by(&load_log(db, b_old).entries(), b_old).is_empty();
        async move { signed }
    })
    .await;
    rotating
}

/// I1: while a rotation waits, nothing that changes the group, the trust or opens
/// pairing is accepted (French refusal); the rotation then ends normally, in the
/// group it started with.
#[tokio::test]
async fn nothing_changes_the_group_while_a_rotation_waits() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    a.fail_next_saves(usize::MAX).await;
    let rotating = waiting_rotation(&b, db.path()).await;
    let refused = |r: Result<(), NodeError>, what: &str| match r {
        Err(e) if e.is_rotation_in_progress() => {}
        other => panic!("{what}: {other:?}"),
    };
    refused(b.leave_group().await, "leave");
    refused(b.open_pairing().await.map(|_| ()), "open_pairing");
    refused(b.join(a.local_addr(), "123456").await, "join");
    refused(b.revoke(a_id).await, "revoke");
    refused(b.approve_signer(a_id).await, "approve");
    refused(b.set_peer_sharing(a_id, true).await, "sharing on");
    let mut on = b.config().await;
    on.require_direct_pairing = true;
    refused(b.apply_config(on).await.map(|_| ()), "strict on");
    assert!(!b.config().await.require_direct_pairing);
    refused(b.reset_identity().await.map(|_| ()), "reset");
    refused(b.rotate_identity().await.map(|_| ()), "second rotation");
    let rotation = tokio::time::timeout(RETIRE_WAIT * time_scale() + secs(3), rotating)
        .await
        .expect("the rotation stays stuck")
        .unwrap()
        .unwrap();
    assert!(
        matches!(rotation, Rotation::NotRetired { new_id } if new_id != b_old),
        "{rotation:?}"
    );
    // The group it started with is the one set aside.
    let old = set_aside_log(db.path(), b_old).expect("old log set aside");
    assert_eq!(retirements_by(&old.entries(), b_old).len(), 1);
}

/// M1: the log of a rotation is set aside as `group.pb.retired-<ms>`; only the
/// latest such file is kept, and no `group.pb.corrupt-*` file is ever removed.
#[tokio::test]
async fn a_rotation_keeps_only_the_latest_retired_log() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a.device_id())).await;
    std::fs::write(db.path().join("group.pb.retired-1"), b"older").unwrap();
    std::fs::write(db.path().join("group.pb.corrupt-1"), b"damaged").unwrap();
    let rotation = rotate_within(&b, 2).await;
    assert!(matches!(rotation, Rotation::Retired { .. }), "{rotation:?}");
    let names: Vec<String> = std::fs::read_dir(db.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let retired: Vec<&String> = names
        .iter()
        .filter(|n| n.starts_with("group.pb.retired-"))
        .collect();
    assert_eq!(retired.len(), 1, "{names:?}");
    assert_ne!(retired[0], "group.pb.retired-1");
    assert!(
        names.contains(&"group.pb.corrupt-1".to_string()),
        "{names:?}"
    );
    assert!(!names.iter().any(|n| n == "group.pb"));
}

/// M2: a rotation confirmed as a retirement does nothing when none is possible
/// any more (the user is asked again); one confirmed without retirement retires
/// when it now can (the safer way).
#[tokio::test]
async fn a_rotation_takes_no_less_safe_path_than_the_one_confirmed() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (c, _cc, _dc) = spawn("c").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    // Confirmed while nobody was connected: it now retires.
    let rotation = tokio::time::timeout(
        RETIRE_WAIT * time_scale() + secs(2),
        b.rotate_identity_expecting(RotationExpect::NoRetirement, b.rotation_info().await.group),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(rotation, Rotation::Retired { acked_by, .. } if acked_by == a_id),
        "{rotation:?}"
    );
    // Confirmed as a retirement, but nobody is connected any more.
    pair(&a, &c).await;
    eventually(secs(3), || connected_to(&c, a_id)).await;
    a.shutdown().await;
    eventually(secs(5), || async { c.rotation_info().await.reachable == 0 }).await;
    let c_old = c.device_id();
    let err = c
        .rotate_identity_expecting(RotationExpect::Retirement, c.rotation_info().await.group)
        .await
        .unwrap_err();
    assert!(err.is_rotation_changed(), "{err:?}");
    assert!(c.rotation_info().await.in_group, "nothing was done");
    assert!(c.members().await.iter().any(|m| m.info.id == c_old));
    let _ = (b_old, db);
}

/// M3: a machine already inactive in its group has nothing to retire, and says why.
#[tokio::test]
async fn rotation_info_tells_why_nothing_can_be_retired() {
    // Revoked by another member.
    let [(a, _ca, _da), (b, _cb, _db), (_c, _cc, _dc)] = three_connected().await;
    let b_id = b.device_id();
    a.revoke(b_id).await.unwrap();
    eventually(secs(5), || async {
        b.rotation_info().await.blocked == Some(RotationBlock::Revoked)
    })
    .await;
    assert!(!b.rotation_info().await.will_retire());
    // A full log: no entry fits.
    let dfull = tempfile::tempdir().unwrap();
    full_solo_group(dfull.path());
    let (full, _cf) = start_at("b", dfull.path(), localhost(), config("b")).await;
    assert_eq!(
        full.rotation_info().await.blocked,
        Some(RotationBlock::LogFull)
    );
    // A saturated log.
    let dsat = tempfile::tempdir().unwrap();
    let id = identity_of(dsat.path(), "s");
    let log = Membership::create_group(&id, "s", 1);
    Membership::from_entries(saturating(&log, &id))
        .save(dsat.path())
        .unwrap();
    let (sat, _cs) = start_at("s", dsat.path(), localhost(), config("s")).await;
    assert_eq!(
        sat.rotation_info().await.blocked,
        Some(RotationBlock::Saturated)
    );
    let rotation = sat.rotate_identity().await.unwrap();
    assert!(
        matches!(rotation, Rotation::NotRetired { .. }),
        "{rotation:?}"
    );
}

/// M4: a failure after the acknowledgement says that the retirement was confirmed;
/// the retry then creates the identity without claiming the old key is accepted.
#[tokio::test]
async fn a_failure_after_the_acknowledgement_says_the_retirement_was_confirmed() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, _db) = spawn("b").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    b.fail_rotation_finish(true).await;
    let err = tokio::time::timeout(RETIRE_WAIT * time_scale() + secs(2), b.rotate_identity())
        .await
        .unwrap()
        .unwrap_err();
    let retired = err.retired_not_reset().expect("not reported as retired");
    assert_eq!(retired.acked_by.0, a_id);
    assert_eq!(retired.acked_by.1, "a");
    let info = b.rotation_info().await;
    assert_eq!(info.blocked, Some(RotationBlock::Retired));
    assert!(!info.will_retire());
    b.fail_rotation_finish(false).await;
    let rotation = b.rotate_identity().await.unwrap();
    assert!(
        matches!(rotation, Rotation::NotRetired { new_id } if new_id != b_old),
        "{rotation:?}"
    );
}

// --- Task 13 re-review ---

/// I-new: a retirement confirmed but not saved changes nothing (nothing signed
/// stays, group and identity intact, nothing sent); a retry then retires.
#[tokio::test]
async fn a_retirement_confirmed_but_not_saved_changes_nothing() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    let group = b.rotation_info().await.group;
    assert!(group.is_some());
    b.fail_next_saves(1).await;
    let err = b
        .rotate_identity_expecting(RotationExpect::Retirement, group)
        .await
        .unwrap_err();
    assert!(err.is_retirement_not_saved(), "{err:?}");
    assert_eq!(
        err.to_string().trim_start_matches("i/o error: "),
        "the old key's retirement could not be saved (disk full or access denied); nothing \
         changed, try again"
    );
    assert_eq!(b.device_id(), b_old);
    assert_eq!(identity_of(db.path(), "b").device_id(), b_old);
    assert!(Membership::is_stored(db.path()), "the group was left");
    let at_b = load_log(db.path(), b_old);
    assert!(retirements_by(&at_b.entries(), b_old).is_empty());
    assert!(at_b.is_active(&b_old));
    assert!(b.rotation_info().await.will_retire());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(retirements_by(&load_log(da.path(), a_id).entries(), b_old).is_empty());
    // Retried: retires.
    let rotation = tokio::time::timeout(
        RETIRE_WAIT * time_scale() + secs(2),
        b.rotate_identity_expecting(RotationExpect::Retirement, group),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(rotation, Rotation::Retired { acked_by, .. } if acked_by == a_id),
        "{rotation:?}"
    );
}

/// M2: what was confirmed holds for one group: if the group changed since (here
/// one appeared), nothing is done and the user is asked again.
#[tokio::test]
async fn a_rotation_confirmed_for_another_group_does_nothing() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let b_old = b.device_id();
    let confirmed = b.rotation_info().await;
    assert!(!confirmed.in_group && confirmed.group.is_none());
    pair(&a, &b).await;
    for expect in [RotationExpect::NoRetirement, RotationExpect::Retirement] {
        let err = b
            .rotate_identity_expecting(expect, confirmed.group)
            .await
            .unwrap_err();
        assert!(err.is_rotation_changed(), "{expect:?}: {err:?}");
    }
    assert_eq!(identity_of(db.path(), "b").device_id(), b_old);
    assert!(Membership::is_stored(db.path()));
}

// --- Task 13 merged with Task 11 (off-task merges) ---

/// A member log queued before a rotation and merged off the central task while it
/// waits must not undo the retirement (in memory or on disk); one whose result
/// arrives after the reset must not bring the group back.
#[tokio::test]
async fn a_merge_held_across_a_rotation_never_undoes_it() {
    for release_during_wait in [true, false] {
        let (a, _ca, _da) = spawn("a").await;
        let (b, _cb, db) = spawn("b").await;
        let (a_id, b_old) = (a.device_id(), b.device_id());
        pair(&a, &b).await;
        eventually(secs(3), || connected_to(&b, a_id)).await;
        hold_when_idle(&b).await;
        let before = jobs_run(&b).await;
        // A's log with a new checkpoint: merged at B from a base without the
        // retirement, and held there.
        a.checkpoint().await.unwrap();
        job_started(&b, before).await;
        // A cannot acknowledge: the rotation waits its whole RETIRE_WAIT.
        a.fail_next_saves(usize::MAX).await;
        let rotating = waiting_rotation(&b, db.path()).await;
        if release_during_wait {
            b.hold_merges(false).await;
            merges_idle(&b).await;
            let log = load_log(db.path(), b_old);
            assert_eq!(
                retirements_by(&log.entries(), b_old).len(),
                1,
                "undone on disk"
            );
            assert!(!log.is_active(&b_old));
            assert!(
                !checkpoints_by(&log.entries(), a_id).is_empty(),
                "the log was merged on the retired state"
            );
            assert_eq!(
                b.rotation_info().await.blocked,
                Some(RotationBlock::Retired),
                "undone in memory"
            );
        }
        let rotation = tokio::time::timeout(RETIRE_WAIT * time_scale() + secs(3), rotating)
            .await
            .expect("the rotation stays stuck")
            .unwrap()
            .unwrap();
        assert!(
            matches!(rotation, Rotation::NotRetired { new_id } if new_id != b_old),
            "{rotation:?}"
        );
        if !release_during_wait {
            // The result arrives after the reset: dropped (another group).
            b.hold_merges(false).await;
            merges_idle(&b).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!Membership::is_stored(db.path()), "the group came back");
        assert!(!b.rotation_info().await.in_group);
        let old = set_aside_log(db.path(), b_old).expect("old log set aside");
        assert_eq!(retirements_by(&old.entries(), b_old).len(), 1);
    }
}

// --- Task 13: an offer being written when a rotation starts ---

/// A and B paired; B starts writing a large text to A and stalls mid-offer.
async fn offer_stalled_mid_write() -> (Spawned, Spawned) {
    let (a, ca, da) = spawn("a").await;
    let (b, cb, db) = spawn("b").await;
    pair(&a, &b).await;
    eventually(secs(3), || async {
        connected_to(&b, a.device_id()).await && connected_to(&a, b.device_id()).await
    })
    .await;
    b.stall_mid_offer(a.device_id(), true).await;
    cb.copy_text(&"q".repeat(1_500_000));
    // The writer is inside the offer (its first chunk written).
    tokio::time::sleep(Duration::from_millis(500)).await;
    ((a, ca, da), (b, cb, db))
}

/// The rotation alone does not cut an offer already being written to a member it
/// shares with: the connection survives, so the retirement queued behind the offer
/// still reaches A, which acknowledges it.
#[tokio::test]
async fn an_offer_being_written_does_not_cut_the_retirement_off() {
    let ((a, ca, _da), (b, _cb, db)) = offer_stalled_mid_write().await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    let group = b.rotation_info().await.group;
    let rotating = tokio::spawn({
        let b = b.clone();
        async move {
            b.rotate_identity_expecting(RotationExpect::Retirement, group)
                .await
        }
    });
    eventually(secs(3), || {
        let signed = !retirements_by(&load_log(db.path(), b_old).entries(), b_old).is_empty();
        async move { signed }
    })
    .await;
    assert_eq!(b.connection_count(a_id).await, 1, "the connection was cut");
    b.stall_mid_offer(a_id, false).await;
    let rotation = tokio::time::timeout(RETIRE_WAIT * time_scale() + secs(2), rotating)
        .await
        .expect("the rotation stays stuck")
        .unwrap()
        .unwrap();
    assert!(
        matches!(rotation, Rotation::Retired { acked_by, .. } if acked_by == a_id),
        "{rotation:?}"
    );
    // The offer decided before the rotation was completed; nothing else was.
    let _ = ca;
}

/// Another reason to stop sharing with that peer during the wait (here sharing
/// switched off) still cuts the offer being written, and its connection.
#[tokio::test]
async fn another_block_during_the_wait_still_cuts_the_offer() {
    let ((a, _ca, _da), (b, _cb, db)) = offer_stalled_mid_write().await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    let rotating = waiting_rotation(&b, db.path()).await;
    assert_eq!(b.connection_count(a_id).await, 1);
    b.set_peer_sharing(a_id, false).await.unwrap();
    eventually(secs(5), || async { b.connection_count(a_id).await == 0 }).await;
    let rotation = tokio::time::timeout(RETIRE_WAIT * time_scale() + secs(3), rotating)
        .await
        .expect("the rotation stays stuck")
        .unwrap()
        .unwrap();
    assert!(
        matches!(rotation, Rotation::NotRetired { new_id } if new_id != b_old),
        "{rotation:?}"
    );
}

/// While a rotation waits, no new offer is sent or accepted, and no serve or
/// download starts (B's copy reaches nobody; A's copy is not taken by B).
#[tokio::test]
async fn nothing_is_shared_while_a_rotation_waits() {
    let (a, ca, _da) = spawn("a").await;
    let (b, cb, db) = spawn("b").await;
    let a_id = a.device_id();
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    a.fail_next_saves(usize::MAX).await; // A cannot acknowledge: B waits
    let rotating = waiting_rotation(&b, db.path()).await;
    let served = b.serves_started().await;
    cb.copy_text("pendant le retrait");
    ca.copy_text("vers B pendant le retrait");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_ne!(ca.current_text().as_deref(), Some("pendant le retrait"));
    assert_ne!(
        cb.current_text().as_deref(),
        Some("vers B pendant le retrait")
    );
    assert_eq!(b.serves_started().await, served);
    assert_eq!(
        b.connection_count(a_id).await,
        1,
        "kept for the acknowledgement"
    );
    let _ = tokio::time::timeout(RETIRE_WAIT * time_scale() + secs(3), rotating).await;
}

// --- C4: a save whose flush after the rename fails ---

/// The trust B stored in `dir`.
fn approved_at(dir: &Path, me: DeviceId) -> std::collections::BTreeSet<DeviceId> {
    load_log(dir, me).trust().approved.iter().copied().collect()
}

/// C4: an approval whose save replaced `group.pb` but failed its flush is not
/// "nothing changed": it is kept unsaved (`StorageFailed`, nothing shared), and a
/// retry adopts it.
#[tokio::test]
async fn an_approval_whose_flush_fails_is_kept_unsaved() {
    let [(_a, _ca, _da), (b, _cb, db), (c, _cc, _dc)] = three_connected().await;
    let (b_id, c_id) = (b.device_id(), c.device_id());
    assert!(!approved_at(db.path(), b_id).contains(&c_id));
    let mut events = b.events();
    b.fail_next_flushes(1).await;
    let err = b.approve_signer(c_id).await.unwrap_err();
    assert!(!err.is_group_not_saved(), "{err:?}");
    assert_eq!(
        err.group_stopped(),
        Some(hyphen_core::node::GroupStopped::StorageFailed)
    );
    assert!(approved_at(db.path(), b_id).contains(&c_id), "not on disk");
    expect_event(&mut events, secs(3), |e| *e == NodeEvent::StorageFailed).await;
    assert!(b.group_status().await.storage_failed);
    b.retry_save_now().await;
    eventually(secs(3), || async { !b.group_status().await.storage_failed }).await;
    assert!(approved_at(db.path(), b_id).contains(&c_id));
    // Adopted: approving again changes nothing (no save at all).
    b.fail_next_saves(1).await;
    b.approve_signer(c_id).await.unwrap();
    b.fail_next_saves(0).await;
}

/// C4, host side of a pairing: the joiner gets no answer, the host keeps the
/// addition unsaved (it may be on disk) and adopts it at the first save.
#[tokio::test]
async fn a_host_pairing_whose_flush_fails_is_kept_unsaved() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (a_id, b_id) = (a.device_id(), b.device_id());
    let code = a.open_pairing().await.unwrap();
    a.fail_next_flushes(1).await;
    let r = b.join(a.local_addr(), code.as_str()).await;
    assert!(r.is_err(), "{r:?}");
    assert!(!Membership::is_stored(db.path()));
    assert!(load_log(da.path(), a_id).is_active(&b_id), "not on disk");
    assert_eq!(a.members().await.len(), 1, "adopted before a save");
    assert!(a.group_status().await.storage_failed);
    a.retry_save_now().await;
    eventually(secs(3), || async {
        !a.group_status().await.storage_failed && a.members().await.len() == 2
    })
    .await;
}

/// C4, joiner side: the join is reported as not saved (`StorageFailed`), the
/// joiner holds the group unsaved (nothing sent), and a retry adopts it.
#[tokio::test]
async fn a_join_whose_flush_fails_is_kept_unsaved() {
    let (a, _ca, _da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let a_id = a.device_id();
    let code = a.open_pairing().await.unwrap();
    b.fail_next_flushes(1).await;
    let err = b.join(a.local_addr(), code.as_str()).await.unwrap_err();
    assert_eq!(
        err.group_stopped(),
        Some(hyphen_core::node::GroupStopped::StorageFailed),
        "{err:?}"
    );
    assert!(Membership::is_stored(db.path()), "not on disk");
    assert!(
        b.rotation_info().await.group.is_none(),
        "adopted before a save"
    );
    assert!(b.group_status().await.storage_failed);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!connected_to(&a, b.device_id()).await);
    let joined = load_log(db.path(), b.device_id()).group_id();
    // The join is over (not "in progress"), but no other group can be made or
    // joined over the unsaved one: retried first, refused while it fails.
    b.fail_next_saves(usize::MAX).await;
    let err = b.open_pairing().await.unwrap_err();
    assert_eq!(
        err.group_stopped(),
        Some(hyphen_core::node::GroupStopped::StorageFailed),
        "{err:?}"
    );
    let (c, _cc, _dc) = spawn("c").await;
    let code_c = c.open_pairing().await.unwrap();
    let err = b.join(c.local_addr(), code_c.as_str()).await.unwrap_err();
    assert_eq!(
        err.group_stopped(),
        Some(hyphen_core::node::GroupStopped::StorageFailed),
        "{err:?}"
    );
    assert_eq!(load_log(db.path(), b.device_id()).group_id(), joined);
    b.fail_next_saves(0).await;
    // Saved by the next attempt, which then finds a group.
    let err = b.join(c.local_addr(), code_c.as_str()).await.unwrap_err();
    assert!(
        matches!(err, NodeError::Membership(MembershipError::AlreadyInGroup)),
        "{err:?}"
    );
    assert_eq!(b.rotation_info().await.group, joined);
    assert!(!b.group_status().await.storage_failed);
    eventually(secs(5), || connected_to(&b, a_id)).await;
}

/// C4, the group's creation: kept unsaved; the next attempt saves that very group
/// (it never creates a second one over it).
#[tokio::test]
async fn a_creation_whose_flush_fails_is_kept_unsaved() {
    let (a, _ca, da) = spawn("a").await;
    a.fail_next_flushes(1).await;
    let err = a.open_pairing().await.unwrap_err();
    assert_eq!(
        err.group_stopped(),
        Some(hyphen_core::node::GroupStopped::StorageFailed),
        "{err:?}"
    );
    let created = load_log(da.path(), a.device_id()).group_id();
    assert!(created.is_some(), "not on disk");
    assert!(
        a.rotation_info().await.group.is_none(),
        "adopted before a save"
    );
    assert!(a.group_status().await.storage_failed);
    a.open_pairing().await.unwrap();
    assert!(!a.group_status().await.storage_failed);
    assert_eq!(a.rotation_info().await.group, created);
    assert_eq!(load_log(da.path(), a.device_id()).group_id(), created);
}

/// C4, identity rotation: a retirement whose flush failed may be on disk. Nothing
/// is sent and no identity is created; the rotation ends saying the retirement
/// may already be recorded, the retired state is kept unsaved (nothing shared),
/// and a retry adopts it (this machine is then retired, as after a crash during
/// the wait).
#[tokio::test]
async fn a_retirement_whose_flush_fails_may_be_recorded() {
    let (a, _ca, da) = spawn("a").await;
    let (b, _cb, db) = spawn("b").await;
    let (a_id, b_old) = (a.device_id(), b.device_id());
    pair(&a, &b).await;
    eventually(secs(3), || connected_to(&b, a_id)).await;
    let group = b.rotation_info().await.group;
    b.fail_next_flushes(1).await;
    let err = b
        .rotate_identity_expecting(RotationExpect::Retirement, group)
        .await
        .unwrap_err();
    assert!(err.is_retirement_maybe_saved(), "{err:?}");
    assert!(!err.is_retirement_not_saved());
    assert_eq!(identity_of(db.path(), "b").device_id(), b_old);
    assert!(!retirements_by(&load_log(db.path(), b_old).entries(), b_old).is_empty());
    assert!(b.group_status().await.storage_failed);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        retirements_by(&load_log(da.path(), a_id).entries(), b_old).is_empty(),
        "sent from an unsaved state"
    );
    b.retry_save_now().await;
    eventually(secs(3), || async { !b.group_status().await.storage_failed }).await;
    assert_eq!(
        b.rotation_info().await.blocked,
        Some(hyphen_core::node::RotationBlock::Retired)
    );
}

/// M3: an identity reset whose quarantine sets the key aside but fails on the
/// certificate still marks the identity as reset: pairing waits for a restart.
#[tokio::test]
async fn a_half_quarantined_identity_refuses_pairing() {
    use std::os::windows::fs::OpenOptionsExt;
    let (a, _ca, da) = spawn("a").await;
    // Held without delete sharing: renaming the certificate fails.
    const FILE_SHARE_READ: u32 = 1;
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(da.path().join("identity.crt"))
        .unwrap();
    assert!(a.reset_identity().await.is_err());
    assert!(
        !da.path().join("identity.key").exists(),
        "the key was not set aside"
    );
    let err = a.open_pairing().await.unwrap_err();
    assert!(err.is_identity_reset(), "{err:?}");
    drop(held);
}
