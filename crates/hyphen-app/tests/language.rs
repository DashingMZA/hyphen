//! The language setting through `AppCore`. A test binary of its own: the current
//! language belongs to the process, and these tests change it (one test, so
//! nothing runs beside it).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hyphen_app::app_core::{AppCore, AppOptions};
use hyphen_app::i18n;
use hyphen_app::settings::SettingsForm;
use hyphen_core::clipboard::fake::FakeClipboard;
use hyphen_core::config::Config;
use hyphen_core::store::PlainProtector;

async fn form_in(core: &AppCore, language: &str) -> SettingsForm {
    let mut form = SettingsForm::from(&core.settings(false).await);
    form.language = language.to_string();
    form
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_language_is_used_even_when_the_save_reports_a_failure() {
    let dir = tempfile::tempdir().unwrap();
    Config {
        device_name: "pc-a".to_string(),
        language: "fr".to_string(),
        ..Config::default()
    }
    .save(dir.path())
    .unwrap();
    i18n::set_language("fr");
    let core = AppCore::start(AppOptions {
        data_dir: dir.path().to_path_buf(),
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: FakeClipboard::new(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_override: Some(0),
        large_files_blocked: false,
    })
    .await
    .unwrap();

    // A save that succeeds answers in the new language.
    let result = core.save_settings(form_in(&core, "en").await).await;
    assert_eq!((result.errors.len(), result.message), (0, None));
    assert_eq!(i18n::current_tag(), "en");
    assert_eq!(core.settings(false).await.language, "en");

    // In a group, « require direct pairing » is also saved with the group: when
    // that fails, config.toml (language included) is already written.
    core.open_pairing().await.unwrap();
    core.node().fail_next_saves(1).await;
    let mut form = form_in(&core, "fr").await;
    form.require_direct_pairing = true;
    let result = core.save_settings(form).await;
    let message = result.message.expect("the failure is reported");
    assert_eq!(core.node().config().await.language, "fr");
    assert_eq!(i18n::current_tag(), "fr", "{message}");
    assert!(
        message.starts_with("Réglages non enregistrés. "),
        "{message}"
    );

    core.shutdown().await;
}
