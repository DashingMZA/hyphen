//! QUIC transport: one UDP socket acting as both client and server, mutual TLS 1.3
//! with device identities.
//!
//! `accept` performs no membership check: deciding whether a peer is allowed is the
//! caller's job. Incoming handshakes are bounded, after address validation: an
//! Initial whose source address is not validated yet gets a stateless Retry and
//! counts for nothing, so spoofed sources (or a host that never answers) take no
//! quota. Validated handshakes: at most `MAX_HANDSHAKES` in progress,
//! `MAX_HANDSHAKES_PER_IP` from one address (an IPv4 address, or an IPv6 /64;
//! beyond, refused before any handshake work), each within `HANDSHAKE_TIMEOUT`
//! (5 s, `budget.rs`). Pairing shares this endpoint and these bounds.
//!
//! What remains (accepted): a LAN host with several real, answering addresses
//! (four IPv4 addresses or four /64s) can keep all 32 handshake slots busy by
//! starting handshakes it never finishes, renewing them every 5 s; meanwhile new
//! incoming connections, pairings included, are refused. Connections already
//! established and this machine's own dials are not affected, so members keep
//! sharing through whichever side dials.
//!
//! ALPNs (Hyphen 0.2.0): `hyphen/2` (sync) and `hyphen-pair/2` (pairing). Hyphen
//! 0.1.x spoke `hyphen/1` and `hyphen-pair/1`: a 0.1.x machine therefore fails at the
//! TLS handshake (no common ALPN) and never presents a log or pairs. The one
//! exception is `hyphen-pair/1`, which the server still lists, last, and a joiner
//! still offers, last, only to recognise an old machine and tell the user: such a
//! connection is closed at once on both sides, nothing is sent or read on it
//! ([`Alpn::PairV1`]). `hyphen/1` is never listed. The server picks the first of its
//! own protocols that the client offers, so two 0.2.0 machines always negotiate
//! the `/2` protocols.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;
use tokio::sync::{mpsc, Mutex};

use crate::budget::{HandshakeQuota, HANDSHAKE_TIMEOUT, MAX_HANDSHAKES, MAX_HANDSHAKES_PER_IP};
use crate::identity::{device_id_from_cert, DeviceId, Identity};
use crate::tls;

pub const ALPN_SYNC: &[u8] = b"hyphen/2";
pub const ALPN_PAIR: &[u8] = b"hyphen-pair/2";
/// Pairing ALPN of Hyphen 0.1.x: recognised only to tell the user, never spoken.
pub const ALPN_PAIR_V1: &[u8] = b"hyphen-pair/1";

/// Server ALPN list, in order of preference (never `hyphen/1`).
const SERVER_ALPNS: &[&[u8]] = &[ALPN_SYNC, ALPN_PAIR, ALPN_PAIR_V1];

/// Application protocol negotiated on a connection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Alpn {
    Sync,
    Pair,
    /// `hyphen-pair/1`: a Hyphen 0.1.x machine. Closed at once, nothing exchanged.
    PairV1,
}

impl Alpn {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Alpn::Sync => ALPN_SYNC,
            Alpn::Pair => ALPN_PAIR,
            Alpn::PairV1 => ALPN_PAIR_V1,
        }
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            ALPN_SYNC => Some(Alpn::Sync),
            ALPN_PAIR => Some(Alpn::Pair),
            ALPN_PAIR_V1 => Some(Alpn::PairV1),
            _ => None,
        }
    }

    /// What a client connecting for `self` offers: a joiner also offers
    /// `hyphen-pair/1`, last, to recognise a 0.1.x host; sync offers `hyphen/2` only.
    fn client_offer(self) -> &'static [&'static [u8]] {
        match self {
            Alpn::Sync => &[ALPN_SYNC],
            Alpn::Pair => &[ALPN_PAIR, ALPN_PAIR_V1],
            Alpn::PairV1 => &[ALPN_PAIR_V1],
        }
    }
}

/// The application protocol negotiated on `conn` (`None` if it is not ours).
pub fn negotiated_alpn(conn: &quinn::Connection) -> Option<Alpn> {
    conn.handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .and_then(|d| d.protocol.as_deref().and_then(Alpn::from_bytes))
}

/// Application close codes.
pub const CLOSE_NOT_MEMBER: u32 = 1;
pub const CLOSE_INCOMPATIBLE: u32 = 2;
pub const CLOSE_DUPLICATE: u32 = 3;
pub const CLOSE_PAIRING_CLOSED: u32 = 4;
pub const CLOSE_REVOKED: u32 = 5;
/// The peer does not read fast enough: its outgoing queue is full or a write stalled.
pub const CLOSE_SLOW: u32 = 6;
/// The receiver is busy: its queue of accepted connections is full (retry later).
pub const CLOSE_BUSY: u32 = 7;
/// The sender's membership log is saturated: it sent that log first (to a machine
/// its log names) and shares nothing any more; the group must be recreated.
pub const CLOSE_SATURATED: u32 = 8;

const KEEP_ALIVE: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// Fixed TLS server name: certificates carry no name, identity is the key.
const SERVER_NAME: &str = "hyphen";
/// Completed incoming handshakes waiting for `accept`.
const ACCEPT_QUEUE: usize = 16;
/// Bidirectional streams a peer may have open at once (control + fetch streams).
const MAX_BIDI_STREAMS: u32 = 16;

/// An incoming connection whose handshake has completed.
pub struct Incoming {
    pub conn: quinn::Connection,
    pub peer: DeviceId,
    pub alpn: Alpn,
}

#[derive(Debug)]
pub enum TransportError {
    Bind(io::Error),
    Connect(String),
    /// The peer presented a valid certificate, but not the expected device id.
    UnexpectedPeer,
    NoPeerCertificate,
    /// No answer within the connection timeout (unreachable address, firewall).
    TimedOut,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Bind(e) => write!(f, "cannot bind UDP socket: {e}"),
            TransportError::Connect(e) => write!(f, "connection failed: {e}"),
            TransportError::UnexpectedPeer => f.write_str("unexpected peer identity"),
            TransportError::NoPeerCertificate => f.write_str("peer presented no certificate"),
            TransportError::TimedOut => f.write_str("connection timed out"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TransportError::Bind(e) => Some(e),
            _ => None,
        }
    }
}

/// A bound QUIC endpoint.
///
/// Dropping it (or calling [`Transport::close`]) closes the endpoint and with it
/// every connection it produced, including those already handed out by
/// [`Transport::accept`] and [`Transport::connect`]: keep the `Transport` alive as
/// long as its connections are in use. [`Transport::bind`] spawns the accept task
/// and must run inside a Tokio runtime.
pub struct Transport {
    endpoint: quinn::Endpoint,
    key: Arc<CertifiedKey>,
    incoming: Mutex<mpsc::Receiver<Incoming>>,
    /// Incoming handshakes in progress (tests).
    #[cfg(test)]
    quota: Arc<HandshakeQuota>,
    /// ALPNs negotiated so far, both directions (tests).
    #[cfg(feature = "test-util")]
    negotiated: Negotiated,
}

#[cfg(feature = "test-util")]
type Negotiated = Arc<std::sync::Mutex<Vec<&'static [u8]>>>;

#[cfg(feature = "test-util")]
fn record(negotiated: &Negotiated, alpn: Alpn) {
    negotiated
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(alpn.as_bytes());
}

fn transport_config() -> Arc<quinn::TransportConfig> {
    Arc::new(base_transport_config())
}

fn base_transport_config() -> quinn::TransportConfig {
    let mut config = quinn::TransportConfig::default();
    config.keep_alive_interval(Some(KEEP_ALIVE));
    config.max_idle_timeout(Some(
        IDLE_TIMEOUT
            .try_into()
            .expect("15 s is a valid idle timeout"),
    ));
    // One control stream each way plus the fetch streams; nothing uses
    // unidirectional streams.
    config.max_concurrent_bidi_streams(MAX_BIDI_STREAMS.into());
    config.max_concurrent_uni_streams(0u32.into());
    config
}

fn tls_error(e: rustls::Error) -> TransportError {
    TransportError::Bind(io::Error::other(e))
}

impl Transport {
    /// Binds the UDP socket. Must be called within a Tokio runtime.
    pub fn bind(identity: &Identity, addr: SocketAddr) -> Result<Self, TransportError> {
        Self::bind_with(identity, addr, transport_config())
    }

    /// Test helper: binds like [`Transport::bind`], but the connections it accepts
    /// never let the peer open a stream (a hostile pairing host).
    #[cfg(feature = "test-util")]
    pub fn bind_granting_no_streams(
        identity: &Identity,
        addr: SocketAddr,
    ) -> Result<Self, TransportError> {
        let mut config = base_transport_config();
        config.max_concurrent_bidi_streams(0u32.into());
        Self::bind_with(identity, addr, Arc::new(config))
    }

    fn bind_with(
        identity: &Identity,
        addr: SocketAddr,
        config: Arc<quinn::TransportConfig>,
    ) -> Result<Self, TransportError> {
        let key = tls::certified_key(identity.cert_der(), &identity.private_key_pkcs8())
            .map_err(tls_error)?;
        let crypto = tls::server_config(key.clone(), SERVER_ALPNS).map_err(tls_error)?;
        let crypto = QuicServerConfig::try_from(crypto)
            .map_err(|e| TransportError::Bind(io::Error::other(e)))?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(config);
        let endpoint = quinn::Endpoint::server(server, addr).map_err(TransportError::Bind)?;

        let (tx, rx) = mpsc::channel(ACCEPT_QUEUE);
        #[cfg(feature = "test-util")]
        let negotiated = Negotiated::default();
        let quota = HandshakeQuota::new(MAX_HANDSHAKES, MAX_HANDSHAKES_PER_IP);
        tokio::spawn(accept_loop(
            endpoint.clone(),
            tx,
            Arc::clone(&quota),
            #[cfg(feature = "test-util")]
            negotiated.clone(),
        ));
        Ok(Self {
            endpoint,
            key,
            incoming: Mutex::new(rx),
            #[cfg(test)]
            quota,
            #[cfg(feature = "test-util")]
            negotiated,
        })
    }

    /// Test helper: the ALPN of every connection negotiated so far, accepted or
    /// dialed, in order.
    #[cfg(feature = "test-util")]
    pub fn negotiated_alpns(&self) -> Vec<&'static [u8]> {
        self.negotiated
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint
            .local_addr()
            .expect("a bound UDP socket has a local address")
    }

    /// Next incoming connection whose handshake completed. `None` once the endpoint
    /// is closed. Failed handshakes are logged and skipped.
    pub async fn accept(&self) -> Option<Incoming> {
        self.incoming.lock().await.recv().await
    }

    /// Connects to `addr`. If `expected` is given, the handshake fails with
    /// [`TransportError::UnexpectedPeer`] unless the server is that device.
    ///
    /// For [`Alpn::Pair`] the client also offers `hyphen-pair/1`, last: the caller
    /// checks [`negotiated_alpn`] and treats [`Alpn::PairV1`] as a 0.1.x host.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        alpn: Alpn,
        expected: Option<DeviceId>,
    ) -> Result<(quinn::Connection, DeviceId), TransportError> {
        let (crypto, mismatch) =
            tls::client_config(self.key.clone(), alpn.client_offer(), expected)
                .map_err(|e| TransportError::Connect(e.to_string()))?;
        let crypto = QuicClientConfig::try_from(crypto)
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport_config());

        let connecting = self
            .endpoint
            .connect_with(config, addr, SERVER_NAME)
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        let conn = match connecting.await {
            Ok(conn) => conn,
            Err(_) if mismatch.load(Ordering::SeqCst) => {
                return Err(TransportError::UnexpectedPeer)
            }
            Err(e) => return Err(TransportError::Connect(e.to_string())),
        };
        let peer = peer_device_id(&conn).ok_or(TransportError::NoPeerCertificate)?;
        if expected.is_some_and(|e| e != peer) {
            // Unreachable with a correct verifier; kept as a second line of defense.
            conn.close(0u32.into(), b"");
            return Err(TransportError::UnexpectedPeer);
        }
        #[cfg(feature = "test-util")]
        if let Some(alpn) = negotiated_alpn(&conn) {
            record(&self.negotiated, alpn);
        }
        Ok((conn, peer))
    }

    /// Closes the endpoint and every connection on it.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"");
    }

    /// Waits until every connection on the endpoint has been fully closed (after
    /// [`Transport::close`], this lets the close frames reach the peers).
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        // The accept loop holds a clone of the endpoint; closing stops it.
        self.close();
    }
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    tx: mpsc::Sender<Incoming>,
    quota: Arc<HandshakeQuota>,
    #[cfg(feature = "test-util")] negotiated: Negotiated,
) {
    // Handshakes in progress are bounded in total and per address; each is bounded
    // in time. The guard lives until the handshake ends, failed ones included (a
    // 0.1.x client fails it).
    while let Some(incoming) = endpoint.accept().await {
        let remote = incoming.remote_address();
        // The source address is validated first (a stateless Retry: the client
        // must echo its token from that address). Nothing is counted for an
        // Initial whose source never answers, spoofed or not.
        if !incoming.remote_address_validated() {
            if incoming.may_retry() {
                if let Err(e) = incoming.retry() {
                    e.into_incoming().ignore();
                }
            } else {
                incoming.ignore();
            }
            continue;
        }
        let Some(guard) = quota.try_acquire(remote.ip()) else {
            tracing::debug!(%remote, "too many handshakes in progress; connection refused");
            incoming.refuse();
            continue;
        };
        let tx = tx.clone();
        #[cfg(feature = "test-util")]
        let negotiated = negotiated.clone();
        // Each handshake runs on its own task so a slow peer does not block others.
        tokio::spawn(async move {
            let outcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(incoming)).await;
            drop(guard);
            let outcome = outcome.unwrap_or(Err(TransportError::TimedOut));
            match outcome {
                Ok(inc) => {
                    #[cfg(feature = "test-util")]
                    record(&negotiated, inc.alpn);
                    tracing::debug!(%remote, peer = %inc.peer.short(), alpn = ?inc.alpn, "incoming connection");
                    // Never wait for room: a slow consumer must not pin an unbounded
                    // number of handshaked connections in these tasks.
                    match tx.try_send(inc) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(inc)) => {
                            tracing::warn!(%remote, peer = %inc.peer.short(), "accept queue full; connection closed");
                            inc.conn.close(CLOSE_BUSY.into(), b"busy");
                        }
                        Err(mpsc::error::TrySendError::Closed(inc)) => {
                            inc.conn.close(0u32.into(), b"");
                        }
                    }
                }
                Err(e) => tracing::warn!(%remote, error = %e, "incoming handshake failed"),
            }
        });
    }
}

async fn handshake(incoming: quinn::Incoming) -> Result<Incoming, TransportError> {
    let conn = incoming
        .await
        .map_err(|e| TransportError::Connect(e.to_string()))?;
    let Some(alpn) = negotiated_alpn(&conn) else {
        conn.close(0u32.into(), b"");
        return Err(TransportError::Connect("no supported ALPN".into()));
    };
    let Some(peer) = peer_device_id(&conn) else {
        conn.close(0u32.into(), b"");
        return Err(TransportError::NoPeerCertificate);
    };
    Ok(Incoming { conn, peer, alpn })
}

/// Test helpers: raw TLS configurations built on this crate's verifiers, so that
/// tests can play another version's client or server (any ALPN list).
#[cfg(feature = "test-util")]
pub mod raw {
    use super::*;

    /// Client configuration presenting `identity` and offering `alpns`.
    pub fn client_config(identity: &Identity, alpns: &[&[u8]]) -> QuicClientConfig {
        let key = tls::certified_key(identity.cert_der(), &identity.private_key_pkcs8())
            .expect("identity key and certificate match");
        let (crypto, _) = tls::client_config(key, alpns, None).expect("TLS 1.3 client config");
        QuicClientConfig::try_from(crypto).expect("QUIC-capable client config")
    }

    /// Server configuration presenting `identity` and accepting `alpns`.
    pub fn server_config(identity: &Identity, alpns: &[&[u8]]) -> quinn::ServerConfig {
        let key = tls::certified_key(identity.cert_der(), &identity.private_key_pkcs8())
            .expect("identity key and certificate match");
        let crypto = tls::server_config(key, alpns).expect("TLS 1.3 server config");
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(crypto).expect("QUIC-capable server config"),
        ));
        server.transport_config(transport_config());
        server
    }

    /// The TLS server name every Hyphen client uses.
    pub const SERVER_NAME: &str = super::SERVER_NAME;
}

/// Device id from the certificate the peer presented (already checked by the verifier).
fn peer_device_id(conn: &quinn::Connection) -> Option<DeviceId> {
    let certs = conn
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    device_id_from_cert(certs.first()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use hyphen_proto::v1::{envelope::Body, Envelope, Hello};
    use hyphen_proto::{read_frame, write_frame};
    use quinn::ConnectionError;
    use std::net::SocketAddr;

    fn localhost() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    async fn pair() -> (Transport, Identity, Transport, Identity) {
        let ia = Identity::generate("pc-a");
        let ib = Identity::generate("pc-b");
        let ta = Transport::bind(&ia, localhost()).unwrap();
        let tb = Transport::bind(&ib, localhost()).unwrap();
        (ta, ia, tb, ib)
    }

    #[tokio::test]
    async fn both_sides_learn_peer_identity_and_alpn() {
        let (ta, ia, tb, ib) = pair().await;
        let addr = tb.local_addr();
        let accept = tokio::spawn(async move { tb.accept().await.unwrap() });
        let (_conn, peer) = ta
            .connect(addr, Alpn::Sync, Some(ib.device_id()))
            .await
            .unwrap();
        let inc = accept.await.unwrap();
        assert_eq!(peer, ib.device_id());
        assert_eq!(inc.peer, ia.device_id());
        assert_eq!(inc.alpn, Alpn::Sync);
    }

    #[tokio::test]
    async fn pair_alpn_is_reported() {
        let (ta, ia, tb, ib) = pair().await;
        let addr = tb.local_addr();
        let accept = tokio::spawn(async move { tb.accept().await.unwrap() });
        let (_conn, peer) = ta.connect(addr, Alpn::Pair, None).await.unwrap();
        let inc = accept.await.unwrap();
        assert_eq!(peer, ib.device_id());
        assert_eq!(inc.peer, ia.device_id());
        assert_eq!(inc.alpn, Alpn::Pair);
    }

    #[tokio::test]
    async fn v2_alpns_are_preferred_and_hyphen_1_is_never_spoken() {
        assert_eq!(
            SERVER_ALPNS,
            [&b"hyphen/2"[..], b"hyphen-pair/2", b"hyphen-pair/1"]
        );
        assert_eq!(Alpn::Sync.client_offer(), [&b"hyphen/2"[..]]);
        assert_eq!(
            Alpn::Pair.client_offer(),
            [&b"hyphen-pair/2"[..], b"hyphen-pair/1"]
        );
        // A 0.2.0 joiner offering both gets hyphen-pair/2 from a 0.2.0 server.
        let (ta, _ia, tb, _ib) = pair().await;
        let addr = tb.local_addr();
        let accept = tokio::spawn(async move { (tb.accept().await.unwrap(), tb) });
        let (conn, _) = ta.connect(addr, Alpn::Pair, None).await.unwrap();
        assert_eq!(negotiated_alpn(&conn), Some(Alpn::Pair));
        let (inc, tb) = accept.await.unwrap();
        assert_eq!(inc.alpn, Alpn::Pair);
        // A 0.1.x sync client (hyphen/1 only) fails the handshake.
        let mut old = crate::tls::tests::raw_client_config(Some(ta.key.clone()));
        old.alpn_protocols = vec![b"hyphen/1".to_vec()];
        assert!(raw_client_is_refused(addr, old).await);
        drop(tb);
    }

    #[tokio::test]
    async fn wrong_expected_identity_fails_the_handshake() {
        let (ta, _ia, tb, _ib) = pair().await;
        let stranger = Identity::generate("x").device_id();
        let r = ta
            .connect(tb.local_addr(), Alpn::Sync, Some(stranger))
            .await;
        assert!(matches!(r, Err(TransportError::UnexpectedPeer)));
    }

    #[tokio::test]
    async fn frames_cross_a_bidirectional_stream() {
        let (ta, _ia, tb, _ib) = pair().await;
        let addr = tb.local_addr();
        let hello = Envelope {
            body: Some(Body::Hello(Hello {
                proto_major: 1,
                proto_minor: 0,
                device_name: "pc-a".into(),
                clock: 0,
            })),
        };
        let expected = hello.clone();
        let server = tokio::spawn(async move {
            let inc = tb.accept().await.unwrap();
            let (_send, mut recv) = inc.conn.accept_bi().await.unwrap();
            read_frame(&mut recv).await.unwrap()
        });
        let (conn, _) = ta.connect(addr, Alpn::Sync, None).await.unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        write_frame(&mut send, &hello).await.unwrap();
        assert_eq!(server.await.unwrap(), expected);
    }

    #[tokio::test]
    async fn close_code_reaches_the_peer() {
        let (ta, _ia, tb, _ib) = pair().await;
        let addr = tb.local_addr();
        let server = tokio::spawn(async move {
            let inc = tb.accept().await.unwrap();
            inc.conn.close(CLOSE_NOT_MEMBER.into(), b"not a member");
            // Keep the endpoint alive until the close frame has gone out.
            tb
        });
        let (conn, _) = ta.connect(addr, Alpn::Sync, None).await.unwrap();
        let err = conn.closed().await;
        let _tb = server.await.unwrap();
        match err {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, quinn::VarInt::from_u32(CLOSE_NOT_MEMBER));
            }
            other => panic!("unexpected close: {other:?}"),
        }
    }

    #[tokio::test]
    async fn self_signed_cert_with_foreign_key_is_rejected() {
        let (der, key) = crate::tls::tests::foreign_signed_cert();
        let certified = crate::tls::certified_key(&der, &key).unwrap();
        let crypto = crate::tls::server_config(certified, &[ALPN_SYNC, ALPN_PAIR]).unwrap();
        let config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(crypto).unwrap(),
        ));
        let rogue = quinn::Endpoint::server(config, localhost()).unwrap();
        let addr = rogue.local_addr().unwrap();
        tokio::spawn(async move {
            if let Some(incoming) = rogue.accept().await {
                let _ = incoming.await;
            }
        });
        let ta = Transport::bind(&Identity::generate("pc-a"), localhost()).unwrap();
        let r = ta.connect(addr, Alpn::Sync, None).await;
        assert!(matches!(r, Err(TransportError::Connect(_))), "{r:?}");
    }

    /// Connects to `addr` as a raw client using `crypto`; returns true once the
    /// server has refused the connection (handshake error or immediate close).
    async fn raw_client_is_refused(addr: SocketAddr, crypto: rustls::ClientConfig) -> bool {
        let mut endpoint = quinn::Endpoint::client(localhost()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(crypto).unwrap(),
        )));
        let outcome = match endpoint.connect(addr, SERVER_NAME).unwrap().await {
            Err(_) => true,
            // TLS 1.3: the client may finish before the server checks its
            // certificate; the refusal then arrives as a close.
            Ok(conn) => matches!(
                tokio::time::timeout(Duration::from_secs(5), conn.closed()).await,
                Ok(ConnectionError::TransportError(_) | ConnectionError::ConnectionClosed(_))
            ),
        };
        endpoint.close(0u32.into(), b"");
        outcome
    }

    #[tokio::test]
    async fn server_refuses_clients_without_or_with_a_forged_certificate() {
        let (ta, ia, tb, _ib) = pair().await;
        let addr = tb.local_addr();
        // No client certificate at all.
        assert!(raw_client_is_refused(addr, crate::tls::tests::raw_client_config(None)).await);
        // A certificate carrying a key it was not signed with.
        let (der, key) = crate::tls::tests::foreign_signed_cert();
        let forged = crate::tls::certified_key(&der, &key).unwrap();
        assert!(
            raw_client_is_refused(addr, crate::tls::tests::raw_client_config(Some(forged))).await
        );
        // Neither reached `accept`: the next incoming connection is the real one.
        let accept = tokio::spawn(async move { tb.accept().await });
        let (_conn, _) = ta.connect(addr, Alpn::Sync, None).await.unwrap();
        let inc = tokio::time::timeout(Duration::from_secs(5), accept)
            .await
            .expect("accept answered")
            .unwrap()
            .expect("accept still running");
        assert_eq!(inc.peer, ia.device_id());
    }

    #[tokio::test]
    async fn excess_incoming_connections_are_closed_when_accept_lags() {
        let (ta, _ia, tb, _ib) = pair().await;
        let addr = tb.local_addr();
        // Nobody calls `accept`: the queue fills, the excess must not pile up.
        let mut conns = Vec::new();
        for _ in 0..ACCEPT_QUEUE + 2 {
            conns.push(ta.connect(addr, Alpn::Sync, None).await.unwrap().0);
        }
        let mut waits = tokio::task::JoinSet::new();
        for conn in conns.clone() {
            waits.spawn(async move {
                tokio::time::timeout(Duration::from_secs(1), conn.closed()).await
            });
        }
        let mut busy = 0;
        while let Some(res) = waits.join_next().await {
            if let Ok(ConnectionError::ApplicationClosed(close)) = res.unwrap() {
                assert_eq!(close.error_code, quinn::VarInt::from_u32(CLOSE_BUSY));
                busy += 1;
            }
        }
        assert_eq!(busy, 2);
        // The queued ones are still delivered.
        for _ in 0..ACCEPT_QUEUE {
            assert!(tb.accept().await.is_some());
        }
    }

    #[tokio::test]
    async fn failed_handshake_does_not_end_accept() {
        let (ta, ia, tb, _ib) = pair().await;
        let addr = tb.local_addr();
        let accept = tokio::spawn(async move { tb.accept().await });
        // A handshake rejected by the client still reaches the server first.
        let stranger = Identity::generate("x").device_id();
        assert!(ta.connect(addr, Alpn::Sync, Some(stranger)).await.is_err());
        let (_conn, _) = ta.connect(addr, Alpn::Sync, None).await.unwrap();
        let inc = accept.await.unwrap().expect("accept still running");
        assert_eq!(inc.peer, ia.device_id());
    }

    /// Spoofed Initials (real client Initials replayed from sockets that never
    /// answer) take no handshake quota: the server asks for address validation
    /// first, and a legitimate dial from the same address still goes through
    /// the retry.
    #[tokio::test]
    async fn unvalidated_initials_take_no_handshake_quota() {
        let (ta, ia, tb, _ib) = pair().await;
        let server = tb.local_addr();
        // Capture client Initials sent to an address that never answers.
        let capture = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
        let capture_addr = capture.local_addr().unwrap();
        let ta = Arc::new(ta);
        let mut dialers = Vec::new();
        let mut spoofers = Vec::new();
        let mut buf = vec![0u8; 2048];
        for _ in 0..(MAX_HANDSHAKES + 8) {
            let t = Arc::clone(&ta);
            dialers.push(tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    t.connect(capture_addr, Alpn::Sync, None),
                )
                .await;
            }));
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), capture.recv_from(&mut buf))
                .await
                .expect("no Initial captured")
                .unwrap();
            // Replayed to the server from a fresh port that never answers.
            let spoof = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
            spoof.send_to(&buf[..n], server).await.unwrap();
            spoofers.push(spoof);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            tb.quota.held(server.ip()),
            0,
            "unvalidated Initials took handshake quota"
        );
        // A real dial from the same address succeeds (through the retry).
        let accept = tokio::spawn(async move {
            let inc = tb.accept().await;
            (inc, tb)
        });
        let (_conn, _) =
            tokio::time::timeout(Duration::from_secs(3), ta.connect(server, Alpn::Sync, None))
                .await
                .expect("the dial did not complete")
                .expect("the dial was refused");
        let (inc, _tb) = tokio::time::timeout(Duration::from_secs(3), accept)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(inc.expect("accept ended").peer, ia.device_id());
        drop(spoofers);
    }

    #[tokio::test]
    async fn accept_returns_none_after_close() {
        let (_ta, _ia, tb, _ib) = pair().await;
        tb.close();
        assert!(tb.accept().await.is_none());
    }
}
