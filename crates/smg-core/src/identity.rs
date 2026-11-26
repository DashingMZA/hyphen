//! Device identity: an Ed25519 key whose public half is the device id, plus a
//! self-signed X.509 certificate carrying the same key (used for TLS).

use std::fmt;
use std::io;
use std::path::Path;

use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use zeroize::{Zeroize, Zeroizing};

use crate::store::{quarantine, write_atomic, Protector};

const KEY_FILE: &str = "identity.key";
const CERT_FILE: &str = "identity.crt";
/// OID 1.3.101.112 (id-Ed25519).
const ED25519_OID: &[u64] = &[1, 3, 101, 112];

/// Device identifier: the raw Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub [u8; 32]);

impl DeviceId {
    pub fn to_hex(&self) -> String {
        use fmt::Write;
        self.0.iter().fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        // `u8::from_str_radix` accepts a leading '+', so every byte is checked first.
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Self(out))
    }

    /// First 8 hexadecimal characters, for display and logs.
    pub fn short(&self) -> String {
        self.to_hex()[..8].to_string()
    }

    pub fn from_slice(b: &[u8]) -> Option<Self> {
        <[u8; 32]>::try_from(b).ok().map(Self)
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", self.to_hex())
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// The local device's identity. The signing key is zeroized on drop.
pub struct Identity {
    signing: SigningKey,
    cert_der: Vec<u8>,
}

// Deliberately prints the public device id only, never key material.
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("device_id", &self.device_id())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Generates a fresh identity (random seed, self-signed certificate valid ~100 years).
    pub fn generate(device_name: &str) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).expect("OS random number generator unavailable");
        Self::from_seed(&seed, device_name)
    }

    fn from_seed(seed: &[u8; 32], device_name: &str) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let cert_der = make_certificate(&signing, device_name);
        Self { signing, cert_der }
    }

    /// Loads the identity stored in `dir`, or creates and stores a new one.
    ///
    /// If the stored identity cannot be used (key unreadable by the protector, wrong
    /// length, malformed or mismatched certificate), both files are quarantined
    /// (renamed `*.corrupt`) and a new identity is created.
    pub fn load_or_create(
        dir: &Path,
        protector: &dyn Protector,
        device_name: &str,
    ) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let key_path = dir.join(KEY_FILE);
        let cert_path = dir.join(CERT_FILE);

        let key_blob = read_optional(&key_path)?;
        let cert_der = read_optional(&cert_path)?;
        match (&key_blob, &cert_der) {
            (None, None) => {}
            (Some(blob), Some(cert)) => {
                if let Some(identity) = Self::from_stored(blob, cert, protector) {
                    return Ok(identity);
                }
                quarantine_both(&key_path, &cert_path)?;
            }
            // Only one of the two files exists: inconsistent state.
            _ => quarantine_both(&key_path, &cert_path)?,
        }

        let identity = Self::generate(device_name);
        let mut seed = Zeroizing::new(identity.signing.to_bytes());
        let blob = protector.protect(seed.as_slice());
        seed.zeroize();
        write_atomic(&key_path, &blob?)?;
        write_atomic(&cert_path, &identity.cert_der)?;
        Ok(identity)
    }

    fn from_stored(blob: &[u8], cert: &[u8], protector: &dyn Protector) -> Option<Self> {
        let plain = Zeroizing::new(protector.unprotect(blob).ok()?);
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(plain.as_slice().try_into().ok()?);
        let signing = SigningKey::from_bytes(&seed);
        let cert_id = device_id_from_cert(cert)?;
        if cert_id.0 != signing.verifying_key().to_bytes() {
            return None;
        }
        Some(Self {
            signing,
            cert_der: cert.to_vec(),
        })
    }

    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.signing.verifying_key().to_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.signing.sign(msg).to_bytes()
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// The private key as a PKCS#8 DER document (for TLS stacks). Zeroized on drop.
    pub fn private_key_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        let doc = self
            .signing
            .to_pkcs8_der()
            .expect("PKCS#8 encoding of an Ed25519 key cannot fail");
        Zeroizing::new(doc.as_bytes().to_vec())
    }
}

fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn quarantine_both(key_path: &Path, cert_path: &Path) -> io::Result<()> {
    for path in [key_path, cert_path] {
        match quarantine(path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn make_certificate(signing: &SigningKey, device_name: &str) -> Vec<u8> {
    use rcgen::{CertificateParams, DnType, KeyPair};
    let pkcs8 = Zeroizing::new(
        signing
            .to_pkcs8_der()
            .expect("PKCS#8 encoding of an Ed25519 key cannot fail")
            .as_bytes()
            .to_vec(),
    );
    let key_pair =
        KeyPair::try_from(pkcs8.as_slice()).expect("rcgen accepts an Ed25519 PKCS#8 key");
    let mut params =
        CertificateParams::new(Vec::<String>::new()).expect("empty subject alt names are valid");
    params
        .distinguished_name
        .push(DnType::CommonName, device_name);
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2120, 1, 1);
    params
        .self_signed(&key_pair)
        .expect("self-signing with an Ed25519 key cannot fail")
        .der()
        .to_vec()
}

/// Verifies an Ed25519 signature made by the device `id`. Wrong lengths yield `false`.
pub fn verify(id: &DeviceId, msg: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&id.0) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(msg, &sig).is_ok()
}

/// Extracts the device id (Ed25519 public key) from a DER certificate.
/// Returns `None` if the certificate is malformed or its key is not Ed25519.
pub fn device_id_from_cert(cert_der: &[u8]) -> Option<DeviceId> {
    let (rest, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let spki = cert.public_key();
    let oid = spki.algorithm.algorithm.iter()?.collect::<Vec<_>>();
    if oid != ED25519_OID {
        return None;
    }
    DeviceId::from_slice(&spki.subject_public_key.data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{PlainProtector, Protector};
    use std::io;

    struct XorProtector;
    impl Protector for XorProtector {
        fn protect(&self, plain: &[u8]) -> io::Result<Vec<u8>> {
            Ok(plain.iter().map(|b| b ^ 0x5a).collect())
        }
        fn unprotect(&self, blob: &[u8]) -> io::Result<Vec<u8>> {
            Ok(blob.iter().map(|b| b ^ 0x5a).collect())
        }
    }

    struct FailingProtector;
    impl Protector for FailingProtector {
        fn protect(&self, plain: &[u8]) -> io::Result<Vec<u8>> {
            Ok(plain.to_vec())
        }
        fn unprotect(&self, _blob: &[u8]) -> io::Result<Vec<u8>> {
            Err(io::Error::other("unprotect failed"))
        }
    }

    #[test]
    fn device_id_matches_certificate() {
        let id = Identity::generate("pc-a");
        assert_eq!(device_id_from_cert(id.cert_der()), Some(id.device_id()));
    }

    #[test]
    fn signature_verifies_and_tampering_fails() {
        let id = Identity::generate("pc-a");
        let sig = id.sign(b"hello");
        assert!(verify(&id.device_id(), b"hello", &sig));
        assert!(!verify(&id.device_id(), b"hellO", &sig));
        assert!(!verify(&id.device_id(), b"hello", &sig[..63]));
    }

    #[test]
    fn hex_roundtrip() {
        let id = Identity::generate("pc-a").device_id();
        assert_eq!(DeviceId::from_hex(&id.to_hex()), Some(id));
        assert_eq!(id.short().len(), 8);
        assert_eq!(DeviceId::from_hex("zz"), None);
    }

    #[test]
    fn load_or_create_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let a = Identity::load_or_create(dir.path(), &PlainProtector, "pc-a")
            .unwrap()
            .device_id();
        let b = Identity::load_or_create(dir.path(), &PlainProtector, "pc-a")
            .unwrap()
            .device_id();
        assert_eq!(a, b);
    }

    #[test]
    fn key_file_goes_through_protector() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::load_or_create(dir.path(), &XorProtector, "pc-a").unwrap();
        let raw = std::fs::read(dir.path().join("identity.key")).unwrap();
        let seed: [u8; 32] = XorProtector.unprotect(&raw).unwrap().try_into().unwrap();
        assert_ne!(raw, seed);
        assert_eq!(
            ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes(),
            id.device_id().0
        );
    }

    #[test]
    fn unreadable_key_is_quarantined_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let old = Identity::load_or_create(dir.path(), &PlainProtector, "pc-a")
            .unwrap()
            .device_id();
        let new = Identity::load_or_create(dir.path(), &FailingProtector, "pc-a")
            .unwrap()
            .device_id();
        assert_ne!(old, new);
        assert!(dir.path().join("identity.key.corrupt").exists());
        assert!(dir.path().join("identity.crt.corrupt").exists());
    }

    #[test]
    fn mismatched_certificate_is_quarantined_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let old = Identity::load_or_create(dir.path(), &PlainProtector, "pc-a")
            .unwrap()
            .device_id();
        let other = Identity::generate("pc-b");
        std::fs::write(dir.path().join("identity.crt"), other.cert_der()).unwrap();
        let new = Identity::load_or_create(dir.path(), &PlainProtector, "pc-a")
            .unwrap()
            .device_id();
        assert_ne!(old, new);
        assert_ne!(other.device_id(), new);
        assert!(dir.path().join("identity.key.corrupt").exists());
        assert!(dir.path().join("identity.crt.corrupt").exists());
    }

    #[test]
    fn wrong_length_seed_is_quarantined_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        Identity::load_or_create(dir.path(), &PlainProtector, "pc-a").unwrap();
        std::fs::write(dir.path().join("identity.key"), b"short").unwrap();
        Identity::load_or_create(dir.path(), &PlainProtector, "pc-a").unwrap();
        assert!(dir.path().join("identity.key.corrupt").exists());
    }

    #[cfg(windows)]
    #[test]
    fn load_or_create_is_stable_with_dpapi() {
        use crate::store::DpapiProtector;
        let dir = tempfile::tempdir().unwrap();
        let a = Identity::load_or_create(dir.path(), &DpapiProtector, "pc-a")
            .unwrap()
            .device_id();
        let b = Identity::load_or_create(dir.path(), &DpapiProtector, "pc-a")
            .unwrap()
            .device_id();
        assert_eq!(a, b);
        assert!(!dir.path().join("identity.key.corrupt").exists());
    }

    #[test]
    fn from_hex_rejects_plus_sign() {
        let hex = Identity::generate("pc-a").device_id().to_hex();
        let plus = format!("+{}", &hex[1..]);
        assert_eq!(plus.len(), 64);
        assert_eq!(DeviceId::from_hex(&plus), None);
        let inner = format!("{}+f{}", &hex[..10], &hex[12..]);
        assert_eq!(DeviceId::from_hex(&inner), None);
        assert_eq!(DeviceId::from_hex(&hex[..62]), None);
        assert!(DeviceId::from_hex(&hex.to_uppercase()).is_some());
    }

    #[test]
    fn device_id_from_ecdsa_cert_is_none() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert_eq!(device_id_from_cert(cert.der()), None);
    }

    #[test]
    fn device_id_from_garbage_cert_is_none() {
        assert_eq!(device_id_from_cert(b"not a cert"), None);
    }

    #[test]
    fn private_key_pkcs8_roundtrips_to_same_public_key() {
        let id = Identity::generate("pc-a");
        let pkcs8 = id.private_key_pkcs8();
        let key = rcgen::KeyPair::try_from(pkcs8.as_slice()).unwrap();
        assert_eq!(key.public_key_raw(), &id.device_id().0);
    }
}
