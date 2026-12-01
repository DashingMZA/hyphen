//! TLS 1.3 configuration with mutual authentication by device identity.
//!
//! Every device presents its self-signed Ed25519 certificate. There is no CA: the
//! verifiers accept any well-formed self-signed Ed25519 certificate, check the
//! handshake signature, and (client side) optionally require a given device id.
//! Group membership is checked by the caller, not here.
//!
//! Certificate validity dates (`notBefore` / `notAfter`) are deliberately not
//! checked: the certificates are self-signed carriers of a pinned key (the device
//! id), valid 2020-2120, and trust comes from group membership, not from dates. A
//! revoked key is refused by membership whatever its dates.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ed25519_dalek::{Signature, VerifyingKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use crate::identity::{device_id_from_cert, DeviceId};

/// OID 1.3.101.112 (id-Ed25519), as the certificate signature algorithm.
const ED25519_OID: &[u64] = &[1, 3, 101, 112];

fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// Loads the local certificate and its Ed25519 PKCS#8 key, checking that they match.
pub(crate) fn certified_key(cert_der: &[u8], key_pkcs8: &[u8]) -> Result<Arc<CertifiedKey>, Error> {
    // Borrowed: the caller keeps (and zeroizes) the only copy of the key bytes.
    let key = ring::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(key_pkcs8))?;
    let certified = CertifiedKey::new(vec![CertificateDer::from(cert_der.to_vec())], key);
    certified.keys_match()?;
    Ok(Arc::new(certified))
}

/// Server configuration: TLS 1.3 only, mandatory client certificate, the given ALPNs.
pub(crate) fn server_config(
    key: Arc<CertifiedKey>,
    alpns: &[&[u8]],
) -> Result<rustls::ServerConfig, Error> {
    let provider = provider();
    let verifier = Arc::new(PeerClientVerifier {
        algs: provider.signature_verification_algorithms,
    });
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
    config.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    // No resumption: every connection runs a full mutual handshake through our verifier.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// Client configuration for one connection attempt, offering `alpns` in order.
///
/// The returned flag is set by the verifier when the server presented a valid
/// certificate whose device id differs from `expected`.
pub(crate) fn client_config(
    key: Arc<CertifiedKey>,
    alpns: &[&[u8]],
    expected: Option<DeviceId>,
) -> Result<(rustls::ClientConfig, Arc<AtomicBool>), Error> {
    let provider = provider();
    let mismatch = Arc::new(AtomicBool::new(false));
    let verifier = Arc::new(PeerServerVerifier {
        algs: provider.signature_verification_algorithms,
        expected,
        mismatch: mismatch.clone(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
    config.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    Ok((config, mismatch))
}

/// Validates a peer certificate chain and returns the peer's device id.
///
/// Accepts exactly one certificate, Ed25519, correctly self-signed with its own key.
pub(crate) fn verify_peer_cert(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Result<DeviceId, Error> {
    if !intermediates.is_empty() {
        return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
    }
    let id = device_id_from_cert(end_entity)
        .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
    verify_self_signature(end_entity, &id)?;
    Ok(id)
}

/// Checks that the certificate is signed (Ed25519) by the key it carries.
fn verify_self_signature(cert_der: &[u8], id: &DeviceId) -> Result<(), Error> {
    let bad = || Error::InvalidCertificate(CertificateError::BadSignature);
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    let alg = cert
        .signature_algorithm
        .algorithm
        .iter()
        .ok_or_else(bad)?
        .collect::<Vec<_>>();
    if alg != ED25519_OID || cert.signature_algorithm.parameters.is_some() {
        return Err(bad());
    }
    let key = VerifyingKey::from_bytes(&id.0).map_err(|_| bad())?;
    let sig = Signature::from_slice(&cert.signature_value.data).map_err(|_| bad())?;
    key.verify_strict(cert.tbs_certificate.as_ref(), &sig)
        .map_err(|_| bad())
}

fn verify_handshake_signature(
    algs: &WebPkiSupportedAlgorithms,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(Error::PeerMisbehaved(
            rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
        ));
    }
    verify_tls13_signature(message, cert, dss, algs)
}

fn tls12_refused() -> Result<HandshakeSignatureValid, Error> {
    Err(Error::PeerIncompatible(
        rustls::PeerIncompatible::Tls13RequiredForQuic,
    ))
}

/// Verifies the server certificate (client side).
#[derive(Debug)]
struct PeerServerVerifier {
    algs: WebPkiSupportedAlgorithms,
    expected: Option<DeviceId>,
    mismatch: Arc<AtomicBool>,
}

impl ServerCertVerifier for PeerServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        // Certificates carry no name: identity is the key, so the name is ignored.
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let id = verify_peer_cert(end_entity, intermediates)?;
        if let Some(expected) = self.expected {
            if id != expected {
                self.mismatch.store(true, Ordering::SeqCst);
                return Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls12_refused()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_signature(&self.algs, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Verifies the client certificate (server side). Client authentication is mandatory.
#[derive(Debug)]
struct PeerClientVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for PeerClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        verify_peer_cert(end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls12_refused()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_signature(&self.algs, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::identity::Identity;

    /// A certificate carrying the Ed25519 key of `subject` but signed by another key.
    /// Returns (certificate DER, subject PKCS#8 key).
    pub(crate) fn foreign_signed_cert() -> (Vec<u8>, Vec<u8>) {
        use rcgen::{CertificateParams, Issuer, KeyPair, PKCS_ED25519};
        let subject = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let signer = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let issuer = Issuer::new(
            CertificateParams::new(Vec::<String>::new()).unwrap(),
            signer,
        );
        let cert = params.signed_by(&subject, &issuer).unwrap();
        (cert.der().to_vec(), subject.serialize_der())
    }

    /// Client configuration (ALPN `hyphen/2`, any valid server) that presents `key`,
    /// or no certificate at all when `None`: lets tests play a misbehaving client.
    pub(crate) fn raw_client_config(key: Option<Arc<CertifiedKey>>) -> rustls::ClientConfig {
        let provider = provider();
        let verifier = Arc::new(PeerServerVerifier {
            algs: provider.signature_verification_algorithms,
            expected: None,
            mismatch: Arc::default(),
        });
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut config = match key {
            Some(key) => builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(key))),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![crate::transport::ALPN_SYNC.to_vec()];
        config
    }

    #[test]
    fn accepts_identity_certificate() {
        let id = Identity::generate("pc-a");
        let cert = CertificateDer::from(id.cert_der());
        assert_eq!(verify_peer_cert(&cert, &[]).unwrap(), id.device_id());
    }

    #[test]
    fn rejects_intermediates() {
        let id = Identity::generate("pc-a");
        let cert = CertificateDer::from(id.cert_der());
        assert!(verify_peer_cert(&cert, std::slice::from_ref(&cert)).is_err());
    }

    #[test]
    fn rejects_ecdsa_certificate() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert!(verify_peer_cert(cert.der(), &[]).is_err());
    }

    #[test]
    fn rejects_certificate_signed_by_another_key() {
        let (der, _) = foreign_signed_cert();
        // Parses as a valid Ed25519 certificate: only the self-signature check rejects it.
        assert!(device_id_from_cert(&der).is_some());
        let cert = CertificateDer::from(der);
        assert!(matches!(
            verify_peer_cert(&cert, &[]),
            Err(Error::InvalidCertificate(CertificateError::BadSignature))
        ));
    }

    #[test]
    fn only_ed25519_is_advertised() {
        let algs = provider().signature_verification_algorithms;
        let server = PeerServerVerifier {
            algs,
            expected: None,
            mismatch: Arc::default(),
        };
        let client = PeerClientVerifier { algs };
        assert_eq!(
            server.supported_verify_schemes(),
            [SignatureScheme::ED25519]
        );
        assert_eq!(
            client.supported_verify_schemes(),
            [SignatureScheme::ED25519]
        );
    }

    #[test]
    fn mismatched_certified_key_is_refused() {
        let a = Identity::generate("pc-a");
        let b = Identity::generate("pc-b");
        assert!(certified_key(a.cert_der(), &b.private_key_pkcs8()).is_err());
        assert!(certified_key(a.cert_der(), &a.private_key_pkcs8()).is_ok());
    }
}
