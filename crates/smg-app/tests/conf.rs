//! The Tauri configuration and capability files: no WebView at start, a strict CSP,
//! permissions limited to the one window.

use std::path::Path;

use serde_json::{json, Value};

fn read_json(relative: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} not found: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn conf() -> Value {
    read_json("tauri.conf.json")
}

#[test]
fn webview_is_never_created_at_start() {
    let c = conf();
    assert_eq!(c["app"]["windows"], json!([]));
    assert_eq!(c["app"]["withGlobalTauri"], json!(true));
    assert!(c["build"].get("devUrl").is_none());
    assert_eq!(c["build"]["frontendDist"], json!("ui"));
    let csp = c["app"]["security"]["csp"].as_str().unwrap();
    // The IPC endpoint is the one allowed http origin (Tauri's IPC on Windows).
    let without_ipc = csp.replace("http://ipc.localhost", "");
    assert!(csp.contains("default-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-eval"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(!without_ipc.contains("http:"), "{csp}");
    assert!(!without_ipc.contains("https:"), "{csp}");
    assert!(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("ui/index.html")
        .exists());
}

#[test]
fn product_identity() {
    let c = conf();
    assert_eq!(c["productName"], json!("Share My Glue"));
    assert_eq!(c["mainBinaryName"], json!("smg-app"));
    assert_eq!(c["identifier"], json!("fr.sharemyglue.desktop"));
    // Cargo's version is used.
    assert!(c.get("version").is_none());
    for icon in c["bundle"]["icon"].as_array().unwrap() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(icon.as_str().unwrap());
        assert!(p.exists(), "{}", p.display());
    }
}

#[test]
fn installer_is_per_user_nsis() {
    let c = conf();
    let b = &c["bundle"];
    assert_eq!(b["active"], json!(true));
    assert_eq!(b["targets"], json!(["nsis"]));
    assert_eq!(b["publisher"], json!("Share My Glue"));
    assert!(b["shortDescription"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    let nsis = &b["windows"]["nsis"];
    assert_eq!(nsis["installMode"], json!("currentUser"));
    assert_eq!(nsis["languages"], json!(["French"]));
    assert_eq!(nsis["displayLanguageSelector"], json!(false));
    assert_eq!(nsis["startMenuFolder"], json!("Share My Glue"));
    assert_eq!(
        b["windows"]["webviewInstallMode"],
        json!({ "type": "downloadBootstrapper", "silent": true })
    );
    // Release builds override it (docs/publication.md, release.conf.json).
    assert_eq!(b["createUpdaterArtifacts"], json!(false));
    // The install folder (%LOCALAPPDATA%\<productName>) must not be the data folder.
    assert!(c["productName"].as_str().unwrap() != "ShareMyGlue");
    // The installed exe keeps the name the firewall rule and the Run value use.
    assert_eq!(c["mainBinaryName"], json!("smg-app"));
}

#[test]
fn updater_installs_passively() {
    let u = &conf()["plugins"]["updater"];
    assert_eq!(u["windows"]["installMode"], json!("passive"));
    // Placeholders only (F6): the real key and endpoint come from the release build.
    assert_eq!(u["pubkey"], json!(""));
    assert_eq!(u["endpoints"], json!([]));
}

#[test]
fn capability_is_limited_to_the_main_window() {
    let cap = read_json("capabilities/principale.json");
    assert_eq!(cap["windows"], json!(["principale"]));
    assert!(cap.get("webviews").is_none());
    assert!(cap.get("remote").is_none());
    let perms: Vec<&str> = cap["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert_eq!(perms, ["core:default", "core:event:default"]);
    assert!(!cap.to_string().contains('*'));
}

#[test]
fn pages_have_distinct_anchors() {
    use smg_app::shell::window::{Page, WINDOW_LABEL};

    assert_eq!(WINDOW_LABEL, "principale");
    let pages = [
        Page::Reglages,
        Page::Machines,
        Page::Ajouter,
        Page::Rejoindre,
        Page::APropos,
    ];
    let anchors: Vec<&str> = pages.iter().map(|p| p.anchor()).collect();
    assert_eq!(
        anchors,
        ["reglages", "machines", "ajouter", "rejoindre", "a-propos"]
    );
    let mut unique = anchors.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), anchors.len());
    for a in anchors {
        assert!(!a.is_empty() && a.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
    }
    assert_eq!(Page::ALL, pages);
    for p in pages {
        assert_eq!(Page::from_anchor(p.anchor()), Some(p));
    }
    assert_eq!(Page::from_anchor("inconnue"), None);
}

#[test]
fn webview_profile_lives_in_the_data_folder() {
    use smg_app::shell::window::webview_data_dir;

    let data = Path::new(r"E:\essai\smg");
    assert_eq!(webview_data_dir(data), Path::new(r"E:\essai\smg\webview"));
}
