//! Spike jetable : joignabilité et débit QUIC (UDP) entre deux PC.
//!
//! Usage :
//!   quic-echo server --port 47600
//!   quic-echo client <ip:port>
//!
//! Le client envoie 50 Mio sur un flux bidirectionnel, le serveur les compte et répond
//! avec le total reçu, puis le client affiche le débit en Mo/s.
//!
//! IPv4 seulement côté serveur : il écoute sur 0.0.0.0 (comme le produit, qui ne
//! prend pas IPv6 en charge). Un client IPv6 ne le joindra pas.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};

const TOTAL_BYTES: usize = 50 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["server", "--port", port] => server(port.parse().context("port invalide")?).await,
        ["client", addr] => client(addr.parse().context("adresse ip:port invalide")?).await,
        _ => bail!("usage : quic-echo server --port 47600 | quic-echo client <ip:port>"),
    }
}

async fn server(port: u16) -> Result<()> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert = CertificateDer::from(certified.cert);
    let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());

    let mut crypto = rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    crypto.alpn_protocols = vec![b"quic-echo".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));

    let endpoint = quinn::Endpoint::server(config, SocketAddr::from(([0, 0, 0, 0], port)))?;
    println!("serveur QUIC en écoute sur UDP 0.0.0.0:{port} (IPv4 seulement)");

    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            if let Err(e) = handle(incoming).await {
                println!("connexion en erreur : {e:#}");
            }
        });
    }
    Ok(())
}

async fn handle(incoming: quinn::Incoming) -> Result<()> {
    let connection = incoming.await?;
    println!("connexion de {}", connection.remote_address());
    let (mut send, mut recv) = connection.accept_bi().await?;

    let start = Instant::now();
    let mut total = 0u64;
    let mut buf = vec![0u8; CHUNK_BYTES];
    while let Some(n) = recv.read(&mut buf).await? {
        total += n as u64;
    }
    println!("reçu {total} octets en {:.2?}", start.elapsed());

    send.write_all(&total.to_be_bytes()).await?;
    send.finish()?;
    // Laisse le client lire la réponse avant de fermer la connexion.
    connection.closed().await;
    Ok(())
}

async fn client(addr: SocketAddr) -> Result<()> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerification(ring::default_provider())))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"quic-echo".to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto)?));

    let bind: SocketAddr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse()?;
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(config);

    println!("connexion à {addr} (délai max {} s)...", CONNECT_TIMEOUT.as_secs());
    let connecting = endpoint.connect(addr, "localhost")?;
    let connection = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Ok(result) => result?,
        Err(_) => bail!("délai dépassé : UDP probablement bloqué entre les deux machines"),
    };
    println!("connecté, envoi de {} Mio...", TOTAL_BYTES / 1024 / 1024);

    let (mut send, mut recv) = connection.open_bi().await?;
    let chunk = vec![0xA5u8; CHUNK_BYTES];
    let start = Instant::now();
    let mut sent = 0;
    while sent < TOTAL_BYTES {
        let n = CHUNK_BYTES.min(TOTAL_BYTES - sent);
        send.write_all(&chunk[..n]).await?;
        sent += n;
    }
    send.finish()?;

    let mut reply = [0u8; 8];
    recv.read_exact(&mut reply).await?;
    let elapsed = start.elapsed();
    let acked = u64::from_be_bytes(reply);
    if acked != TOTAL_BYTES as u64 {
        bail!("le serveur a compté {acked} octets au lieu de {TOTAL_BYTES}");
    }

    let mb = TOTAL_BYTES as f64 / 1_000_000.0;
    println!(
        "{mb:.1} Mo en {:.2} s : {:.1} Mo/s ({:.0} Mbit/s)",
        elapsed.as_secs_f64(),
        mb / elapsed.as_secs_f64(),
        mb * 8.0 / elapsed.as_secs_f64()
    );
    connection.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    Ok(())
}

/// Vérificateur qui accepte n'importe quel certificat (spike : pas de sécurité).
#[derive(Debug)]
struct SkipVerification(CryptoProvider);

impl ServerCertVerifier for SkipVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
