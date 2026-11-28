//! The updater plugin on Tauri's mock runtime, against a local HTTP server on
//! 127.0.0.1: a payload signed by the trusted key downloads; a tampered payload or
//! one signed by another key is refused (« signature »). The keys are generated here,
//! in memory, and never written anywhere. Plain http is allowed in this test only
//! (`dangerousInsecureTransportProtocol` in the mock configuration).

use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine;
use hyphen_app::shell::updater::{
    download_verified, error_detail, error_kind, require_https_download, updater_for,
};
use hyphen_app::update::UpdateSource;
use minisign::KeyPair;
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
use tauri_plugin_updater::Error;

const VERSION: &str = "9.9.9";
const PAYLOAD: &[u8] = b"pretend NSIS installer \x00\x01\x02 for the test";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn keypair() -> KeyPair {
    KeyPair::generate_unencrypted_keypair().unwrap()
}

/// The `pubkey` the application trusts: base64 of the minisign public key file.
fn pubkey_of(kp: &KeyPair) -> String {
    b64(kp.pk.to_box().unwrap().into_string())
}

/// The `.sig` content the Tauri CLI writes: base64 of the minisign signature file,
/// the version in the trusted comment.
fn sign(kp: &KeyPair, data: &[u8]) -> String {
    sign_with_comment(
        kp,
        data,
        &format!("timestamp:1700000000\tfile:hyphen-setup.exe\tversion:{VERSION}"),
    )
}

/// Same, with any trusted comment (another version, or none, as older CLIs wrote).
fn sign_with_comment(kp: &KeyPair, data: &[u8], trusted: &str) -> String {
    let sig = minisign::sign(Some(&kp.pk), &kp.sk, Cursor::new(data), Some(trusted), None).unwrap();
    b64(sig.into_string())
}

/// Serves `/hyphen/latest.json` and `/hyphen/hyphen-setup.exe` (one request per
/// connection) until the process ends.
fn serve(payload: Vec<u8>, signature: String) -> SocketAddr {
    serve_shared(Arc::new(Mutex::new(payload)), signature)
}

/// Same, with a package the test may replace while the server runs.
fn serve_shared(payload: Arc<Mutex<Vec<u8>>>, signature: String) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let manifest = json!({
        "version": VERSION,
        "notes": "test",
        "pub_date": "2026-11-27T00:00:00Z",
        "platforms": {
            "windows-x86_64": {
                "signature": signature,
                "url": format!("http://{addr}/hyphen/hyphen-setup.exe"),
            }
        }
    })
    .to_string()
    .into_bytes();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            // Skip the headers.
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
            let path = request_line.split_whitespace().nth(1).unwrap_or("");
            let (status, body, kind): (&str, Vec<u8>, &str) = match path {
                "/hyphen/latest.json" => ("200 OK", manifest.clone(), "application/json"),
                "/hyphen/hyphen-setup.exe" => (
                    "200 OK",
                    payload.lock().unwrap().clone(),
                    "application/octet-stream",
                ),
                _ => ("404 Not Found", Vec::new(), "text/plain"),
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });
    addr
}

/// A mock application with the updater plugin, configured from the real
/// `tauri.conf.json` plus plain http (this test only).
fn app() -> tauri::App<MockRuntime> {
    let conf_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json");
    let conf: Value = serde_json::from_str(&std::fs::read_to_string(conf_path).unwrap()).unwrap();
    let mut updater = conf["plugins"]["updater"].clone();
    assert_eq!(updater["pubkey"], json!(""), "no key in the repository");
    assert_eq!(
        updater["endpoints"],
        json!([]),
        "no endpoint in the repository"
    );
    updater["dangerousInsecureTransportProtocol"] = json!(true);
    let mut context = mock_context(noop_assets());
    context
        .config_mut()
        .plugins
        .0
        .insert("updater".into(), updater);
    mock_builder()
        .plugin(hyphen_app::shell::updater::plugin())
        .build(context)
        .unwrap()
}

fn source(addr: SocketAddr, trusted: &KeyPair) -> UpdateSource {
    UpdateSource {
        endpoint: format!("http://{addr}/hyphen/latest.json"),
        pubkey: pubkey_of(trusted),
    }
}

/// `check()` finds 9.9.9, then `download()`'s result.
async fn check_and_download(src: &UpdateSource) -> Result<Vec<u8>, tauri_plugin_updater::Error> {
    let app = app();
    let updater = updater_for(app.handle(), src).unwrap();
    let update = updater.check().await.unwrap().expect("an update");
    assert_eq!(update.version, VERSION);
    download_verified(&update).await
}

/// Only the descriptor is kept until the click, which downloads and verifies
/// again: a package replaced on the server in between is refused then.
#[tokio::test]
async fn click_time_download_is_verified_again() {
    let key = keypair();
    let payload = Arc::new(Mutex::new(PAYLOAD.to_vec()));
    let addr = serve_shared(payload.clone(), sign(&key, PAYLOAD));
    let app = app();
    let updater = updater_for(app.handle(), &source(addr, &key)).unwrap();
    let kept = updater.check().await.unwrap().expect("an update");
    // At the check: verified, the bytes dropped.
    assert_eq!(download_verified(&kept).await.unwrap(), PAYLOAD);
    // At the click, the same descriptor: downloaded and verified once more.
    assert_eq!(download_verified(&kept).await.unwrap(), PAYLOAD);
    payload.lock().unwrap()[0] ^= 0x01;
    let e = download_verified(&kept).await.unwrap_err();
    assert_eq!(error_kind(&e), "signature", "{e}");
}

#[tokio::test]
async fn good_signature_downloads() {
    let key = keypair();
    let addr = serve(PAYLOAD.to_vec(), sign(&key, PAYLOAD));
    let bytes = check_and_download(&source(addr, &key)).await.unwrap();
    assert_eq!(bytes, PAYLOAD);
}

#[tokio::test]
async fn tampered_payload_is_refused() {
    let key = keypair();
    let signature = sign(&key, PAYLOAD);
    let mut tampered = PAYLOAD.to_vec();
    tampered[3] ^= 0x01;
    let addr = serve(tampered, signature);
    let e = check_and_download(&source(addr, &key)).await.unwrap_err();
    assert_eq!(error_kind(&e), "signature", "{e}");
}

#[tokio::test]
async fn other_key_is_refused() {
    let (trusted, other) = (keypair(), keypair());
    let addr = serve(PAYLOAD.to_vec(), sign(&other, PAYLOAD));
    let e = check_and_download(&source(addr, &trusted))
        .await
        .unwrap_err();
    assert_eq!(error_kind(&e), "signature", "{e}");
}

/// A genuine older release offered under a newer version number (manifest edited).
#[tokio::test]
async fn signed_version_mismatch_is_refused() {
    let key = keypair();
    let signature = sign_with_comment(
        &key,
        PAYLOAD,
        "timestamp:1700000000\tfile:hyphen-setup.exe\tversion:1.0.0",
    );
    let addr = serve(PAYLOAD.to_vec(), signature);
    let e = check_and_download(&source(addr, &key)).await.unwrap_err();
    assert!(matches!(e, Error::SignedVersionMismatch { .. }), "{e}");
    assert_eq!(error_kind(&e), "signature");
}

/// A signature without a version (older CLI, or `signer sign` without
/// `--app-version`): refused because the configuration requires it.
#[tokio::test]
async fn missing_signed_version_is_refused() {
    let conf_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json");
    let conf: Value = serde_json::from_str(&std::fs::read_to_string(conf_path).unwrap()).unwrap();
    assert_eq!(
        conf["plugins"]["updater"]["requireSignedVersion"],
        json!(true)
    );
    let key = keypair();
    let signature = sign_with_comment(&key, PAYLOAD, "timestamp:1700000000\tfile:hyphen-setup.exe");
    let addr = serve(PAYLOAD.to_vec(), signature);
    let e = check_and_download(&source(addr, &key)).await.unwrap_err();
    assert!(matches!(e, Error::MissingSignedVersion), "{e}");
    assert_eq!(error_kind(&e), "signature");
}

/// The application never downloads an installer announced over plain http.
#[tokio::test]
async fn http_download_url_is_refused() {
    let key = keypair();
    let addr = serve(PAYLOAD.to_vec(), sign(&key, PAYLOAD));
    let app = app();
    let updater = updater_for(app.handle(), &source(addr, &key)).unwrap();
    let update = updater.check().await.unwrap().expect("an update");
    assert!(update.download_url.as_str().starts_with("http://"));
    assert_eq!(require_https_download(&update), Err("manifest"));
}

/// Log details never quote a URL (it may carry a token).
#[tokio::test]
async fn network_error_detail_has_no_url() {
    // A port nobody listens on any more.
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let src = UpdateSource {
        endpoint: format!("http://{addr}/hyphen/latest.json?token=secret"),
        pubkey: pubkey_of(&keypair()),
    };
    let app = app();
    let e = updater_for(app.handle(), &src)
        .unwrap()
        .check()
        .await
        .err()
        .expect("no server");
    assert_eq!(error_kind(&e), "network", "{e}");
    let detail = error_detail(&e);
    assert!(!detail.contains("127.0.0.1"), "{detail}");
    assert!(!detail.contains("secret"), "{detail}");
}
