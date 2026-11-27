//! QUIC transport: one UDP socket acting as both client and server, mutual TLS 1.3
//! with device identities.
//!
//! `accept` performs no membership check: deciding whether a peer is allowed is the
//! caller's job.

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

use crate::identity::{device_id_from_cert, DeviceId, Identity};
use crate::tls;

pub const ALPN_SYNC: &[u8] = b"smg/1";
pub const ALPN_PAIR: &[u8] = b"smg-pair/1";

/// Application protocol negotiated on a connection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Alpn {
    Sync,
    Pair,
}

impl Alpn {
    fn as_bytes(self) -> &'static [u8] {
        match self {
            Alpn::Sync => ALPN_SYNC,
            Alpn::Pair => ALPN_PAIR,
        }
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            ALPN_SYNC => Some(Alpn::Sync),
            ALPN_PAIR => Some(Alpn::Pair),
            _ => None,
        }
    }
}

/// Application close codes.
pub const CLOSE_NOT_MEMBER: u32 = 1;
pub const CLOSE_INCOMPATIBLE: u32 = 2;
pub const CLOSE_DUPLICATE: u32 = 3;
pub const CLOSE_PAIRING_CLOSED: u32 = 4;
pub const CLOSE_REVOKED: u32 = 5;
/// The peer does not read fast enough: its outgoing queue is full or a write stalled.
pub const CLOSE_SLOW: u32 = 6;

const KEEP_ALIVE: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// Fixed TLS server name: certificates carry no name, identity is the key.
const SERVER_NAME: &str = "smg";
/// Completed incoming handshakes waiting for `accept`.
const ACCEPT_QUEUE: usize = 16;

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

pub struct Transport {
    endpoint: quinn::Endpoint,
    key: Arc<CertifiedKey>,
    incoming: Mutex<mpsc::Receiver<Incoming>>,
}

fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config.keep_alive_interval(Some(KEEP_ALIVE));
    config.max_idle_timeout(Some(
        IDLE_TIMEOUT
            .try_into()
            .expect("15 s is a valid idle timeout"),
    ));
    Arc::new(config)
}

fn tls_error(e: rustls::Error) -> TransportError {
    TransportError::Bind(io::Error::other(e))
}

impl Transport {
    /// Binds the UDP socket. Must be called within a Tokio runtime.
    pub fn bind(identity: &Identity, addr: SocketAddr) -> Result<Self, TransportError> {
        let key = tls::certified_key(identity.cert_der(), &identity.private_key_pkcs8())
            .map_err(tls_error)?;
        let crypto = tls::server_config(key.clone(), &[ALPN_SYNC, ALPN_PAIR]).map_err(tls_error)?;
        let crypto = QuicServerConfig::try_from(crypto)
            .map_err(|e| TransportError::Bind(io::Error::other(e)))?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(transport_config());
        let endpoint = quinn::Endpoint::server(server, addr).map_err(TransportError::Bind)?;

        let (tx, rx) = mpsc::channel(ACCEPT_QUEUE);
        tokio::spawn(accept_loop(endpoint.clone(), tx));
        Ok(Self {
            endpoint,
            key,
            incoming: Mutex::new(rx),
        })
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
    pub async fn connect(
        &self,
        addr: SocketAddr,
        alpn: Alpn,
        expected: Option<DeviceId>,
    ) -> Result<(quinn::Connection, DeviceId), TransportError> {
        let (crypto, mismatch) = tls::client_config(self.key.clone(), alpn.as_bytes(), expected)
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

async fn accept_loop(endpoint: quinn::Endpoint, tx: mpsc::Sender<Incoming>) {
    while let Some(incoming) = endpoint.accept().await {
        let tx = tx.clone();
        // Each handshake runs on its own task so a slow peer does not block others.
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            match handshake(incoming).await {
                Ok(inc) => {
                    tracing::debug!(%remote, peer = %inc.peer.short(), alpn = ?inc.alpn, "incoming connection");
                    let _ = tx.send(inc).await;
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
    let alpn = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .and_then(|d| d.protocol.as_deref().and_then(Alpn::from_bytes));
    let Some(alpn) = alpn else {
        conn.close(0u32.into(), b"");
        return Err(TransportError::Connect("no supported ALPN".into()));
    };
    let Some(peer) = peer_device_id(&conn) else {
        conn.close(0u32.into(), b"");
        return Err(TransportError::NoPeerCertificate);
    };
    Ok(Incoming { conn, peer, alpn })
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
    use quinn::ConnectionError;
    use smg_proto::v1::{envelope::Body, Envelope, Hello};
    use smg_proto::{read_frame, write_frame};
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

    #[tokio::test]
    async fn accept_returns_none_after_close() {
        let (_ta, _ia, tb, _ib) = pair().await;
        tb.close();
        assert!(tb.accept().await.is_none());
    }
}
