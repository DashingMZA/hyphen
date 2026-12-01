//! The language of a repaired `config.toml` when the resume that reads it is
//! refused. A test binary of its own: the current language belongs to the
//! process, and this test changes it (one test, so nothing runs beside it).

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use hyphen_app::app_core::{AppCore, AppOptions};
use hyphen_app::i18n;
use hyphen_core::clipboard::fake::FakeClipboard;
use hyphen_core::config::Config;
use hyphen_core::store::PlainProtector;

async fn start(data_dir: &Path) -> AppCore {
    AppCore::start(AppOptions {
        data_dir: data_dir.to_path_buf(),
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: FakeClipboard::new(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_override: Some(0),
        large_files_blocked: false,
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repaired_language_is_used_even_when_the_resume_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        device_name: "pc-a".to_string(),
        ..Config::default()
    };
    config.save(dir.path()).unwrap();
    let core = start(dir.path()).await;
    core.open_pairing().await.unwrap();
    core.shutdown().await;

    std::fs::write(dir.path().join("config.toml"), "port = \"abc\"").unwrap();
    let core = start(dir.path()).await;
    // A language other than the one in use, whatever the language of Windows.
    let other = if i18n::current_tag() == "en" {
        "fr"
    } else {
        "en"
    };
    Config {
        language: other.to_string(),
        require_direct_pairing: true,
        ..config
    }
    .save(dir.path())
    .unwrap();
    // The settings are read and put in use; saving the strict mode with the group
    // then fails, so the resume is refused.
    core.node().fail_next_saves(1).await;
    let refused = core.toggle_pause().await.unwrap_err();
    assert!(refused.settings_reloaded, "{refused:?}");
    assert!(core.status().await.paused);
    assert_eq!(core.node().config().await.language, other);
    assert_eq!(i18n::current_tag(), other);

    core.shutdown().await;
}
