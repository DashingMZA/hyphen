//! The updater plugin on Tauri's mock runtime, against a local HTTP server on
//! 127.0.0.1: a payload signed by the trusted key downloads; a tampered payload or
//! one signed by another key is refused (« signature »). The keys are generated here,
//! in memory, and never written anywhere. Plain http is allowed in this test only
//! (`dangerousInsecureTransportProtocol` in the mock configuration). The manifest and
//! the installer go through the application's own bounded requests
//! ([`hyphen_app::download`]), tested here too against raw HTTP answers.

use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use hyphen_app::download::{
    client, fetch_bounded, fetch_manifest, read_capped, redirect_refusal, remove_stale_downloads,
    FetchError, Timeouts, INSTALLER_TIMEOUT, MAX_INSTALLER_BYTES, MAX_MANIFEST_BYTES,
    MAX_REDIRECTS, STALE_DOWNLOAD_AGE,
};
use hyphen_app::shell::updater::{
    check_update, download_verified, download_verified_in, error_detail, error_kind,
    failure_detail, failure_kind, require_https_download, updater_for, UpdateFailure,
};
use hyphen_app::update::UpdateSource;
use minisign::KeyPair;
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
use tauri_plugin_updater::{Error, Update};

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
    app_with(|_| {})
}

/// Same, with the updater configuration changed by `change`.
fn app_with(change: impl FnOnce(&mut Value)) -> tauri::App<MockRuntime> {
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
    change(&mut updater);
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

/// The update the application's check offers.
async fn offered(app: &tauri::App<MockRuntime>, src: &UpdateSource) -> Update {
    check_update(app.handle(), src)
        .await
        .unwrap()
        .expect("an update")
}

/// The check finds 9.9.9, then `download_verified`'s result.
async fn check_and_download(src: &UpdateSource) -> Result<Vec<u8>, UpdateFailure> {
    let app = app();
    let update = offered(&app, src).await;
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
    let kept = offered(&app, &source(addr, &key)).await;
    // At the check: verified, the bytes dropped.
    assert_eq!(download_verified(&kept).await.unwrap(), PAYLOAD);
    // At the click, the same descriptor: downloaded and verified once more.
    assert_eq!(download_verified(&kept).await.unwrap(), PAYLOAD);
    payload.lock().unwrap()[0] ^= 0x01;
    let e = download_verified(&kept).await.unwrap_err();
    assert_eq!(failure_kind(&e), "signature", "{e:?}");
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
    assert_eq!(failure_kind(&e), "signature", "{e:?}");
}

#[tokio::test]
async fn other_key_is_refused() {
    let (trusted, other) = (keypair(), keypair());
    let addr = serve(PAYLOAD.to_vec(), sign(&other, PAYLOAD));
    let e = check_and_download(&source(addr, &trusted))
        .await
        .unwrap_err();
    assert_eq!(failure_kind(&e), "signature", "{e:?}");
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
    assert!(
        matches!(
            e,
            UpdateFailure::Plugin(Error::SignedVersionMismatch { .. })
        ),
        "{e:?}"
    );
    assert_eq!(failure_kind(&e), "signature");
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
    assert!(
        matches!(e, UpdateFailure::Plugin(Error::MissingSignedVersion)),
        "{e:?}"
    );
    assert_eq!(failure_kind(&e), "signature");
}

/// The application never downloads an installer announced over plain http.
#[tokio::test]
async fn http_download_url_is_refused() {
    let key = keypair();
    let addr = serve(PAYLOAD.to_vec(), sign(&key, PAYLOAD));
    let app = app();
    let update = offered(&app, &source(addr, &key)).await;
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
    let e = check_update(app.handle(), &src)
        .await
        .err()
        .expect("no server");
    assert_eq!(failure_kind(&e), "network", "{e:?}");
    for text in [failure_detail(&e), format!("{e:?}")] {
        assert!(!text.contains("secret"), "{text}");
        assert!(!text.contains("latest.json"), "{text}");
    }
    assert!(!failure_detail(&e).contains("127.0.0.1"));
    // The plugin's own errors keep their URL-free detail too.
    let e = Error::UrlParse(tauri::Url::parse("no-scheme").unwrap_err());
    assert_eq!(error_kind(&e), "configuration");
    assert_eq!(error_detail(&e), "invalid url");
}

/// A manifest that does not parse is logged by its error class and position
/// only: serde's own text quotes the manifest (an unexpected value, a field).
#[test]
fn manifest_parse_error_detail_quotes_no_manifest_text() {
    let parse = serde_json::from_slice::<u8>(br#"  "manifest-secret""#).unwrap_err();
    assert!(parse.to_string().contains("manifest-secret"));
    let e = Error::from(parse);
    assert_eq!(error_kind(&e), "manifest");
    let detail = error_detail(&e);
    assert!(!detail.contains("manifest-secret"), "{detail}");
    assert_eq!(detail, "invalid json (data) at line 1, column 19");
    let e = Error::from(serde_json::from_slice::<serde_json::Value>(b"{").unwrap_err());
    assert_eq!(error_detail(&e), "invalid json (eof) at line 1, column 1");
}

// The bounded download of the installer.

/// A wall-clock bound, scaled by `HYPHEN_TEST_TIME_SCALE` (slow CI machines).
fn scaled(bound: Duration) -> Duration {
    let scale = std::env::var("HYPHEN_TEST_TIME_SCALE")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(1);
    bound * scale.max(1)
}

/// Longer than any bound of these tests: a download that waits for it fails them.
const PATIENT: Timeouts = Timeouts {
    connect: Duration::from_secs(600),
    idle: Duration::from_secs(600),
    total: Duration::from_secs(600),
};

/// What happens to the connection once the answer is written.
#[derive(Clone, Copy)]
enum Then {
    Close,
    /// Kept open until the client goes away: the body never ends, so a download
    /// that does not abort by itself never returns.
    Hold,
}

/// Reads the request line and the headers (lower-cased).
fn read_request(stream: &TcpStream) -> Option<Vec<String>> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return None,
            Ok(_) if line == "\r\n" || line == "\n" => return Some(lines),
            Ok(_) => lines.push(line.trim_end().to_ascii_lowercase()),
        }
    }
}

/// Answers each request with `answer(request lines)` (head, body), one request per
/// connection, and keeps the requests received.
fn serve_with(
    then: Then,
    answer: impl Fn(&[String]) -> (String, Vec<u8>) + Send + 'static,
) -> (SocketAddr, Arc<Mutex<Vec<Vec<String>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let Some(request) = read_request(&stream) else {
                continue;
            };
            let (head, body) = answer(&request);
            seen.lock().unwrap().push(request);
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
            if let Then::Hold = then {
                std::thread::spawn(move || {
                    let _ = stream.read(&mut [0; 1]);
                });
            }
        }
    });
    (addr, requests)
}

/// The same raw answer (`head` ends with the blank line) to every request.
fn serve_raw(head: String, body: Vec<u8>, then: Then) -> SocketAddr {
    serve_with(then, move |_| (head.clone(), body.clone())).0
}

/// A head without `Content-Length`: the body ends when the connection closes.
const UNSIZED_HEAD: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";

fn sized_head(length: u64) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n")
}

fn entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// `fetch_bounded` from `addr`, bounded in time.
async fn fetch(
    addr: SocketAddr,
    cap: u64,
    dir: &Path,
) -> Result<(tempfile::NamedTempFile, u64), FetchError> {
    let client = client(PATIENT).unwrap();
    let url = format!("http://{addr}/setup.exe");
    tokio::time::timeout(
        scaled(Duration::from_secs(2)),
        fetch_bounded(&client, &url, cap, dir),
    )
    .await
    .expect("the download did not end in time")
}

#[test]
fn installer_cap_is_200_mib() {
    assert_eq!(MAX_INSTALLER_BYTES, 200 * 1024 * 1024);
}

#[tokio::test]
async fn oversized_content_length_is_refused_before_the_body() {
    let dir = tempfile::tempdir().unwrap();
    // No body byte is ever sent and the connection stays open.
    let addr = serve_raw(sized_head(1025), Vec::new(), Then::Hold);
    let e = fetch(addr, 1024, dir.path()).await.unwrap_err();
    assert!(
        matches!(
            e,
            FetchError::TooLarge {
                announced: Some(1025)
            }
        ),
        "{e:?}"
    );
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[tokio::test]
async fn stream_past_the_cap_is_aborted_and_leaves_no_file() {
    let dir = tempfile::tempdir().unwrap();
    for then in [Then::Close, Then::Hold] {
        let addr = serve_raw(UNSIZED_HEAD.to_string(), vec![7; 4096], then);
        let e = fetch(addr, 1024, dir.path()).await.unwrap_err();
        assert!(
            matches!(e, FetchError::TooLarge { announced: None }),
            "{e:?}"
        );
        assert_eq!(entries(dir.path()), Vec::<String>::new());
    }
}

/// One byte over the cap is too much, also when it comes chunked.
#[tokio::test]
async fn chunked_stream_one_byte_past_the_cap_is_aborted() {
    let dir = tempfile::tempdir().unwrap();
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_string();
    // A chunk of 1024 bytes, then one of 1 byte; the last chunk never comes.
    let mut body = b"400\r\n".to_vec();
    body.extend([7; 1024]);
    body.extend(b"\r\n1\r\n\x07\r\n");
    let addr = serve_raw(head, body, Then::Hold);
    let e = fetch(addr, 1024, dir.path()).await.unwrap_err();
    assert!(
        matches!(e, FetchError::TooLarge { announced: None }),
        "{e:?}"
    );
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[tokio::test]
async fn package_at_the_cap_without_content_length_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let package: Vec<u8> = (0..1024u32).map(|i| i as u8).collect();
    for head in [UNSIZED_HEAD.to_string(), sized_head(1024)] {
        let addr = serve_raw(head, package.clone(), Then::Close);
        let (mut file, length) = fetch(addr, 1024, dir.path()).await.unwrap();
        assert_eq!(length, 1024);
        let names = entries(dir.path());
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].starts_with("hyphen-maj-"), "{names:?}");
        assert_eq!(read_capped(file.as_file_mut(), 1024).unwrap(), package);
        drop(file);
        assert_eq!(entries(dir.path()), Vec::<String>::new());
    }
}

/// A connection cut before the announced length is a failure, not a short package.
#[tokio::test]
async fn truncated_download_is_a_network_failure() {
    let dir = tempfile::tempdir().unwrap();
    let addr = serve_raw(sized_head(1000), vec![7; 10], Then::Close);
    let e = fetch(addr, 1024, dir.path()).await.unwrap_err();
    assert!(matches!(e, FetchError::Http(_)), "{e:?}");
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn read_capped_refuses_a_longer_file() {
    let mut file = tempfile::tempfile().unwrap();
    // The position is left at the end: the whole file is read from its start.
    file.write_all(&[3; 1025]).unwrap();
    let e = read_capped(&mut file, 1024).unwrap_err();
    assert!(
        matches!(e, FetchError::TooLarge { announced: None }),
        "{e:?}"
    );
    assert_eq!(read_capped(&mut file, 1025).unwrap(), vec![3; 1025]);
}

#[tokio::test]
async fn error_status_is_a_network_failure() {
    let dir = tempfile::tempdir().unwrap();
    let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let addr = serve_raw(head.to_string(), Vec::new(), Then::Close);
    let e = fetch(addr, 1024, dir.path()).await.unwrap_err();
    assert!(matches!(e, FetchError::Status(404)), "{e:?}");
    let failure = UpdateFailure::Fetch(e);
    assert_eq!(failure_kind(&failure), "network");
    assert_eq!(failure_detail(&failure), "http status 404");
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn oversized_package_is_its_own_failure_kind() {
    for announced in [None, Some(1025)] {
        let failure = UpdateFailure::Fetch(FetchError::TooLarge { announced });
        assert_eq!(failure_kind(&failure), "size");
    }
    // A plugin error keeps the kind it had.
    let failure = UpdateFailure::Plugin(Error::MissingSignedVersion);
    assert_eq!(failure_kind(&failure), "signature");
}

/// A disk error never quotes the temporary path (it holds the user's name).
#[tokio::test]
async fn disk_failure_detail_has_no_path() {
    let dir = tempfile::tempdir().unwrap();
    let addr = serve_raw(sized_head(1), vec![1], Then::Close);
    let e = fetch(addr, 1024, &dir.path().join("secret-folder"))
        .await
        .unwrap_err();
    assert!(matches!(e, FetchError::Io(_)), "{e:?}");
    let failure = UpdateFailure::Fetch(e);
    assert_eq!(failure_kind(&failure), "network");
    let detail = failure_detail(&failure);
    assert!(!detail.contains("secret-folder"), "{detail}");
}

/// Neither the log detail nor the `Debug` form of a failure quotes the URL.
#[tokio::test]
async fn fetch_failure_has_no_url() {
    let dir = tempfile::tempdir().unwrap();
    // A port nobody listens on any more.
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let client = client(PATIENT).unwrap();
    let url = format!("http://{addr}/hyphen/hyphen-setup.exe?token=secret");
    let e = fetch_bounded(&client, &url, 1024, dir.path())
        .await
        .unwrap_err();
    let failure = UpdateFailure::Fetch(e);
    assert_eq!(failure_kind(&failure), "network");
    for text in [failure_detail(&failure), format!("{failure:?}")] {
        assert!(!text.contains("secret"), "{text}");
        assert!(!text.contains("hyphen-setup"), "{text}");
    }
}

/// What the plugin's own download sent: GitHub serves a release asset's bytes only
/// to a request that accepts them.
#[tokio::test]
async fn download_asks_for_the_bytes_and_names_itself() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, requests) = serve_with(Then::Close, |_| (sized_head(1), vec![1]));
    fetch(addr, 1024, dir.path()).await.unwrap();
    let requests = requests.lock().unwrap();
    for header in [
        "accept: application/octet-stream",
        "user-agent: hyphen-updater",
    ] {
        assert!(requests[0].iter().any(|l| l == header), "{requests:?}");
    }
}

#[test]
fn https_to_http_redirect_is_refused() {
    let url = |text: &str| tauri::Url::parse(text).unwrap();
    let github = url("https://github.com/o/r/releases/download/v1/setup.exe");
    let storage = url("https://release-assets.githubusercontent.com/x?sig=1");
    let plain = url("http://release-assets.githubusercontent.com/x");
    // GitHub's own redirect, https to https, is followed.
    assert_eq!(
        redirect_refusal(std::slice::from_ref(&github), &storage),
        None
    );
    assert!(redirect_refusal(std::slice::from_ref(&github), &plain).is_some());
    // Also after a first https hop.
    assert!(redirect_refusal(&[github.clone(), storage.clone()], &plain).is_some());
    // And when only an earlier URL of the chain was https.
    assert!(redirect_refusal(&[github.clone(), plain.clone()], &plain).is_some());
    // A chain that never was https (tests only: the application refuses such a
    // download URL before any request).
    assert_eq!(redirect_refusal(std::slice::from_ref(&plain), &plain), None);
    // At most ten hops: `previous` starts with the original URL.
    assert_eq!(MAX_REDIRECTS, 10);
    let chain = vec![github.clone(); MAX_REDIRECTS];
    assert_eq!(redirect_refusal(&chain, &storage), None);
    let chain = vec![github; MAX_REDIRECTS + 1];
    assert!(redirect_refusal(&chain, &storage).is_some());
}

fn redirect_to(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\
         Connection: close\r\n\r\n"
    )
}

/// The client follows redirects through the policy above: an endless chain ends after
/// ten hops with the policy's own message (not the HTTP library's default one).
#[tokio::test]
async fn client_follows_at_most_ten_redirects() {
    let dir = tempfile::tempdir().unwrap();
    // `/setup.exe` -> `/1` -> ... -> `/{last}`, which answers the package.
    let chain = |last: u32| {
        serve_with(Then::Close, move |request| {
            let path = request[0].split_whitespace().nth(1).unwrap();
            let step: u32 = path[1..].parse().unwrap_or(0);
            if step == last {
                (sized_head(1), vec![9])
            } else {
                (redirect_to(&format!("/{}", step + 1)), Vec::new())
            }
        })
    };
    let (addr, requests) = chain(10);
    let (_file, length) = fetch(addr, 1024, dir.path()).await.unwrap();
    assert_eq!(length, 1);
    assert_eq!(requests.lock().unwrap().len(), 11);

    let (addr, requests) = chain(11);
    let e = fetch(addr, 1024, dir.path()).await.unwrap_err();
    let FetchError::Http(e) = e else {
        panic!("{e:?}")
    };
    assert!(e.is_redirect(), "{e:?}");
    let source = std::error::Error::source(&e).expect("a reason").to_string();
    assert_eq!(source, "more than 10 redirects");
    assert_eq!(requests.lock().unwrap().len(), 11);
}

#[tokio::test]
async fn bounded_download_still_refuses_a_tampered_package() {
    let key = keypair();
    let signature = sign(&key, PAYLOAD);
    let mut tampered = PAYLOAD.to_vec();
    tampered[0] ^= 0x80;
    let addr = serve(tampered, signature);
    let app = app();
    let update = offered(&app, &source(addr, &key)).await;
    let e = download_verified(&update).await.unwrap_err();
    assert!(
        matches!(e, UpdateFailure::Plugin(Error::Minisign(_))),
        "{e:?}"
    );
    assert_eq!(failure_kind(&e), "signature", "{e:?}");
}

#[tokio::test]
async fn download_verified_keeps_no_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let key = keypair();
    let payload = Arc::new(Mutex::new(PAYLOAD.to_vec()));
    let addr = serve_shared(payload.clone(), sign(&key, PAYLOAD));
    let app = app();
    let update = offered(&app, &source(addr, &key)).await;
    // The package goes through a file of this folder (an absent one fails)...
    let e = download_verified_in(&update, &dir.path().join("absent"))
        .await
        .unwrap_err();
    assert!(
        matches!(e, UpdateFailure::Fetch(FetchError::Io(_))),
        "{e:?}"
    );
    // ...which is gone after a success and after a failure.
    assert_eq!(
        download_verified_in(&update, dir.path()).await.unwrap(),
        PAYLOAD
    );
    assert_eq!(entries(dir.path()), Vec::<String>::new());
    payload.lock().unwrap()[0] ^= 0x01;
    download_verified_in(&update, dir.path()).await.unwrap_err();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

/// What the descriptor says about the request is applied, as the plugin's own
/// download did: its headers (an `Accept` of its own wins).
#[tokio::test]
async fn download_sends_the_headers_of_the_update() {
    let key = keypair();
    let addr = serve(PAYLOAD.to_vec(), sign(&key, PAYLOAD));
    let app = app();
    let mut update = offered(&app, &source(addr, &key)).await;
    let (addr, requests) = serve_with(Then::Close, |_| {
        (sized_head(PAYLOAD.len() as u64), PAYLOAD.to_vec())
    });
    update.download_url = format!("http://{addr}/setup.exe").parse().unwrap();
    update
        .headers
        .insert("x-hyphen-test", "yes".parse().unwrap());
    update
        .headers
        .insert("accept", "text/x-custom".parse().unwrap());
    assert_eq!(download_verified(&update).await.unwrap(), PAYLOAD);
    let requests = requests.lock().unwrap();
    for header in ["x-hyphen-test: yes", "accept: text/x-custom"] {
        assert!(requests[0].iter().any(|l| l == header), "{requests:?}");
    }
    assert!(
        !requests[0]
            .iter()
            .any(|l| l.contains("application/octet-stream")),
        "{requests:?}"
    );
}

// The manifest, read by the application and judged by the plugin.

/// A manifest announcing `version`, in the static format of `latest.json`.
fn manifest_of(version: &str) -> Value {
    json!({
        "version": version,
        "notes": "test",
        "pub_date": "2026-11-27T00:00:00Z",
        "platforms": {
            "windows-x86_64": {
                "signature": "c2lnbmF0dXJl",
                "url": "https://example.invalid/hyphen/hyphen-setup.exe",
            }
        }
    })
}

/// The check against a server that gives this raw answer to the manifest request.
async fn check_raw(
    app: &tauri::App<MockRuntime>,
    head: String,
    body: Vec<u8>,
    then: Then,
) -> Result<Option<Update>, UpdateFailure> {
    let addr = serve_raw(head, body, then);
    let src = source(addr, &keypair());
    tokio::time::timeout(
        scaled(Duration::from_secs(5)),
        check_update(app.handle(), &src),
    )
    .await
    .expect("the check did not end in time")
}

/// The check against a server whose manifest is `body`.
async fn check_manifest(
    app: &tauri::App<MockRuntime>,
    body: Vec<u8>,
) -> Result<Option<Update>, UpdateFailure> {
    check_raw(app, sized_head(body.len() as u64), body, Then::Close).await
}

#[test]
fn manifest_cap_is_64_kib() {
    assert_eq!(MAX_MANIFEST_BYTES, 64 * 1024);
}

#[tokio::test]
async fn manifest_over_the_cap_is_refused() {
    let app = app();
    let over = MAX_MANIFEST_BYTES + 1;
    // Announced: refused with no body byte sent, the connection kept open.
    let e = check_raw(&app, sized_head(over), Vec::new(), Then::Hold)
        .await
        .err()
        .expect("refused");
    assert!(
        matches!(
            e,
            UpdateFailure::Fetch(FetchError::TooLarge { announced: Some(n) }) if n == over
        ),
        "{e:?}"
    );
    assert_eq!(failure_kind(&e), "size");
    // Not announced: aborted on the running count, though the body never ends.
    let body = vec![b' '; over as usize];
    let e = check_raw(&app, UNSIZED_HEAD.to_string(), body, Then::Hold)
        .await
        .err()
        .expect("refused");
    assert!(
        matches!(
            e,
            UpdateFailure::Fetch(FetchError::TooLarge { announced: None })
        ),
        "{e:?}"
    );
}

#[tokio::test]
async fn manifest_at_the_cap_is_read() {
    let app = app();
    let mut body = manifest_of(VERSION).to_string().into_bytes();
    body.resize(MAX_MANIFEST_BYTES as usize, b' ');
    for head in [UNSIZED_HEAD.to_string(), sized_head(MAX_MANIFEST_BYTES)] {
        let found = check_raw(&app, head, body.clone(), Then::Close)
            .await
            .unwrap();
        assert_eq!(found.expect("an update").version, VERSION);
    }
}

#[tokio::test]
async fn same_or_older_version_offers_nothing() {
    let app = app();
    let current = app.package_info().version.to_string();
    for version in [current.clone(), format!("{current}-beta"), "0.0.1".into()] {
        let body = manifest_of(&version).to_string().into_bytes();
        let found = check_manifest(&app, body).await.unwrap();
        assert!(found.is_none(), "{version} offered over {current}");
    }
}

#[tokio::test]
async fn newer_version_is_offered() {
    let app = app();
    let mut newer = app.package_info().version.clone();
    newer.patch += 1;
    let body = manifest_of(&newer.to_string()).to_string().into_bytes();
    let update = check_manifest(&app, body).await.unwrap().expect("offered");
    assert_eq!(update.version, newer.to_string());
    assert_eq!(
        update.current_version,
        app.package_info().version.to_string()
    );
    assert_eq!(
        update.download_url.as_str(),
        "https://example.invalid/hyphen/hyphen-setup.exe"
    );
    assert_eq!(update.signature, "c2lnbmF0dXJl");
}

#[tokio::test]
async fn no_content_offers_nothing() {
    let app = app();
    let head = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string();
    let found = check_raw(&app, head, Vec::new(), Then::Close)
        .await
        .unwrap();
    assert!(found.is_none());
}

#[tokio::test]
async fn manifest_error_status_or_content_fails_the_check() {
    let app = app();
    let head = "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let e = check_raw(&app, head.to_string(), Vec::new(), Then::Close)
        .await
        .err()
        .expect("503");
    assert!(
        matches!(e, UpdateFailure::Fetch(FetchError::Status(503))),
        "{e:?}"
    );
    // Not JSON, then JSON that is not a release.
    for body in [&b"<html>"[..], b"{\"version\": \"9.9.9\"}"] {
        let e = check_manifest(&app, body.to_vec())
            .await
            .err()
            .expect("bad manifest");
        assert!(
            matches!(e, UpdateFailure::Plugin(Error::Serialization(_))),
            "{e:?}"
        );
        assert_eq!(failure_kind(&e), "manifest");
    }
}

/// The manifest request is the application's: bounded client, JSON asked for.
#[tokio::test]
async fn manifest_request_asks_for_json_and_names_itself() {
    let app = app();
    let body = manifest_of(VERSION).to_string().into_bytes();
    let (addr, requests) = serve_with(Then::Close, move |_| {
        (sized_head(body.len() as u64), body.clone())
    });
    offered(&app, &source(addr, &keypair())).await;
    let requests = requests.lock().unwrap();
    assert!(
        requests[0][0].starts_with("get /hyphen/latest.json "),
        "{requests:?}"
    );
    for header in ["accept: application/json", "user-agent: hyphen-updater"] {
        assert!(requests[0].iter().any(|l| l == header), "{requests:?}");
    }
    assert!(
        !requests[0]
            .iter()
            .any(|l| l.contains("application/octet-stream")),
        "{requests:?}"
    );
}

/// The manifest is redirected under the same policy as the installer
/// (`https_to_http_redirect_is_refused` covers the downgrade): the policy's own
/// message ends an endless chain.
#[tokio::test]
async fn manifest_redirects_follow_the_download_policy() {
    let app = app();
    let (addr, requests) = serve_with(Then::Close, |_| {
        (redirect_to("/hyphen/latest.json"), Vec::new())
    });
    let e = check_update(app.handle(), &source(addr, &keypair()))
        .await
        .err()
        .expect("endless redirects");
    let UpdateFailure::Fetch(FetchError::Http(e)) = e else {
        panic!("{e:?}")
    };
    assert!(e.is_redirect(), "{e:?}");
    let source = std::error::Error::source(&e).expect("a reason").to_string();
    assert_eq!(source, "more than 10 redirects");
    assert_eq!(requests.lock().unwrap().len(), 11);
}

/// The oracle: for the same answer, the application's check gives the same update as
/// the plugin's `check()` (both manifest formats, newer and not).
#[tokio::test]
async fn check_gives_what_the_plugin_check_gives() {
    let app = app();
    let dynamic = json!({
        "version": VERSION,
        "url": "https://example.invalid/setup.exe",
        "signature": "c2ln",
    });
    let mut nsis = manifest_of(VERSION);
    nsis["platforms"]["windows-x86_64-nsis"] = json!({
        "signature": "bnNpcw==",
        "url": "https://example.invalid/nsis.exe",
    });
    let mut elsewhere = manifest_of(VERSION);
    elsewhere["platforms"] = json!({ "linux-x86_64": dynamic.clone() });
    for manifest in [
        manifest_of(VERSION),
        dynamic,
        nsis,
        manifest_of("0.0.1"),
        elsewhere,
    ] {
        let body = manifest.to_string().into_bytes();
        let (addr, _) = serve_with(Then::Close, move |_| {
            (sized_head(body.len() as u64), body.clone())
        });
        let src = source(addr, &keypair());
        let theirs = updater_for(app.handle(), &src).unwrap().check().await;
        let ours = check_update(app.handle(), &src).await;
        match (theirs, ours) {
            (Ok(None), Ok(None)) => {}
            (Ok(Some(theirs)), Ok(Some(ours))) => {
                assert_eq!(ours.version, theirs.version);
                assert_eq!(ours.current_version, theirs.current_version);
                assert_eq!(ours.target, theirs.target);
                assert_eq!(ours.download_url, theirs.download_url);
                assert_eq!(ours.signature, theirs.signature);
                assert_eq!(ours.body, theirs.body);
                assert_eq!(ours.date, theirs.date);
                assert_eq!(ours.raw_json, theirs.raw_json);
                assert_eq!(ours.headers, theirs.headers);
                assert_eq!(ours.timeout, theirs.timeout);
                assert_eq!(ours.proxy, theirs.proxy);
                assert_eq!(ours.no_proxy, theirs.no_proxy);
            }
            (Err(theirs), Err(UpdateFailure::Plugin(ours))) => {
                assert_eq!(ours.to_string(), theirs.to_string());
            }
            (theirs, ours) => panic!(
                "plugin {:?}, application {:?} for {manifest}",
                theirs.map(|u| u.map(|u| u.version)),
                ours.map(|u| u.map(|u| u.version))
            ),
        }
    }
}

/// The signed version is required by this path whatever the configuration says.
#[tokio::test]
async fn offered_update_always_requires_the_signed_version() {
    let app = app_with(|updater| updater["requireSignedVersion"] = json!(false));
    let key = keypair();
    let signature = sign_with_comment(&key, PAYLOAD, "timestamp:1700000000\tfile:hyphen-setup.exe");
    let addr = serve(PAYLOAD.to_vec(), signature);
    let update = offered(&app, &source(addr, &key)).await;
    let e = download_verified(&update).await.unwrap_err();
    assert!(
        matches!(e, UpdateFailure::Plugin(Error::MissingSignedVersion)),
        "{e:?}"
    );
}

// Time limits.

#[test]
fn time_limits() {
    let secs = Duration::from_secs;
    assert_eq!(
        Timeouts::MANIFEST,
        Timeouts {
            connect: secs(15),
            idle: secs(20),
            total: secs(30),
        }
    );
    // Every partial limit can act before the whole one.
    for t in [Timeouts::MANIFEST, Timeouts::INSTALLER] {
        assert!(t.idle < t.total && t.connect < t.total, "{t:?}");
    }
    assert_eq!(
        Timeouts::INSTALLER,
        Timeouts {
            connect: secs(30),
            idle: secs(60),
            total: secs(30 * 60),
        }
    );
    assert_eq!(INSTALLER_TIMEOUT, secs(30 * 60));
}

/// Writes `head`, then one byte every `pause`, `bytes` times, on one connection.
fn serve_trickle(head: String, bytes: u32, pause: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_request(&stream).unwrap();
        let _ = stream.write_all(head.as_bytes());
        for _ in 0..bytes {
            std::thread::sleep(pause);
            if stream.write_all(&[1]).is_err() {
                break;
            }
        }
    });
    addr
}

/// `fetch_bounded` from `addr` under `timeouts`: the error of a request that timed out.
async fn timed_out(addr: SocketAddr, timeouts: Timeouts) {
    let dir = tempfile::tempdir().unwrap();
    let client = client(timeouts).unwrap();
    let url = format!("http://{addr}/setup.exe");
    let e = tokio::time::timeout(
        scaled(Duration::from_secs(10)),
        fetch_bounded(&client, &url, 1024, dir.path()),
    )
    .await
    .expect("the time limit did not apply")
    .unwrap_err();
    let FetchError::Http(e) = e else {
        panic!("{e:?}")
    };
    assert!(e.is_timeout(), "{e:?}");
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

/// A server that stops sending is given up after the idle time, long before the
/// total one: in the middle of the body, or before any answer.
#[tokio::test]
async fn stalled_download_is_given_up_after_the_idle_time() {
    let idle = Timeouts {
        idle: scaled(Duration::from_secs(1)),
        ..PATIENT
    };
    let mid_body = serve_raw(sized_head(1000), vec![7; 10], Then::Hold);
    timed_out(mid_body, idle).await;
    let no_answer = serve_raw(String::new(), Vec::new(), Then::Hold);
    timed_out(no_answer, idle).await;
}

/// The idle time starts again at each piece: a slow download that keeps moving lasts
/// longer than it.
#[tokio::test]
async fn slow_but_moving_download_outlasts_the_idle_time() {
    let dir = tempfile::tempdir().unwrap();
    let client = client(Timeouts {
        idle: scaled(Duration::from_secs(1)),
        ..PATIENT
    })
    .unwrap();
    let pause = scaled(Duration::from_millis(200));
    let addr = serve_trickle(sized_head(8), 8, pause);
    let url = format!("http://{addr}/setup.exe");
    let started = std::time::Instant::now();
    let (_file, length) = fetch_bounded(&client, &url, 1024, dir.path())
        .await
        .unwrap();
    assert_eq!(length, 8);
    assert!(started.elapsed() > scaled(Duration::from_secs(1)));
}

/// The total time bounds even a download that keeps moving.
#[tokio::test]
async fn total_time_bounds_a_moving_download() {
    let total = Timeouts {
        total: scaled(Duration::from_secs(1)),
        ..PATIENT
    };
    let pause = scaled(Duration::from_millis(200));
    timed_out(serve_trickle(sized_head(1000), 1000, pause), total).await;
}

/// The manifest read is bounded on its own too (the cap holds below the application's).
#[tokio::test]
async fn fetch_manifest_keeps_to_its_cap() {
    let client = client(PATIENT).unwrap();
    let get = |addr: SocketAddr| {
        let client = client.clone();
        async move { fetch_manifest(&client, &format!("http://{addr}/m.json"), 8).await }
    };
    let addr = serve_raw(UNSIZED_HEAD.to_string(), vec![b'1'; 8], Then::Close);
    assert_eq!(get(addr).await.unwrap(), Some(vec![b'1'; 8]));
    let addr = serve_raw(UNSIZED_HEAD.to_string(), vec![b'1'; 9], Then::Close);
    let e = get(addr).await.unwrap_err();
    assert!(
        matches!(e, FetchError::TooLarge { announced: None }),
        "{e:?}"
    );
}

// Files left by a download that never ended.

#[test]
fn only_old_downloads_of_the_application_are_removed() {
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::SystemTime;

    let dir = tempfile::tempdir().unwrap();
    let create = |name: &str, age: Duration| {
        let file = std::fs::File::create(dir.path().join(name)).unwrap();
        file.set_modified(SystemTime::now() - age).unwrap();
    };
    let old = 2 * STALE_DOWNLOAD_AGE;
    create("hyphen-maj-old", old);
    create("hyphen-maj-held", old);
    create("hyphen-maj-recent", Duration::from_secs(60));
    for other in [
        "autre-hyphen-maj-x",
        "Hyphen-maj-x",
        "hyphen-majx",
        "notes.txt",
    ] {
        create(other, old);
    }
    std::fs::create_dir(dir.path().join("hyphen-maj-folder")).unwrap();
    // A file that cannot be removed (no sharing) does not stop the others.
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(dir.path().join("hyphen-maj-held"))
        .unwrap();
    assert_eq!(remove_stale_downloads(dir.path(), STALE_DOWNLOAD_AGE), 1);
    drop(held);
    let mut left = entries(dir.path());
    left.sort();
    assert_eq!(
        left,
        [
            "Hyphen-maj-x",
            "autre-hyphen-maj-x",
            "hyphen-maj-folder",
            "hyphen-maj-held",
            "hyphen-maj-recent",
            "hyphen-majx",
            "notes.txt",
        ]
    );
    // A folder is left alone at any age.
    remove_stale_downloads(dir.path(), Duration::ZERO);
    assert!(dir.path().join("hyphen-maj-folder").is_dir());
    // A missing folder is not an error.
    assert_eq!(
        remove_stale_downloads(&dir.path().join("absent"), Duration::ZERO),
        0
    );
}

/// No download still running can be old enough to be removed.
#[test]
fn stale_age_is_longer_than_any_download() {
    assert_eq!(STALE_DOWNLOAD_AGE, Duration::from_secs(3600));
    assert!(STALE_DOWNLOAD_AGE > Timeouts::INSTALLER.total);
}
