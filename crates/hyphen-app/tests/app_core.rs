//! `AppCore` over real QUIC on localhost with fake clipboards.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyphen_app::app_core::{AppCore, AppOptions, Toggled};
use hyphen_app::messages::{CONFIG_PAUSED, NEARBY_GONE};
use hyphen_app::settings::{JoinTarget, SettingsForm};
use hyphen_core::clipboard::fake::FakeClipboard;
use hyphen_core::config::Config;
use hyphen_core::node::NodeError;
use hyphen_core::store::PlainProtector;
use hyphen_core::transport::TransportError;

async fn start_in(dir: &Path) -> (AppCore, Arc<FakeClipboard>) {
    let clipboard = FakeClipboard::new();
    let core = AppCore::start(AppOptions {
        data_dir: dir.to_path_buf(),
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: clipboard.clone(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_override: Some(0),
    })
    .await
    .unwrap_or_else(|e| panic!("{} failed to start: {e:?}", dir.display()));
    (core, clipboard)
}

async fn start_with_clipboard(name: &str, dir: &Path) -> (AppCore, Arc<FakeClipboard>) {
    let config = Config {
        device_name: name.to_string(),
        ..Config::default()
    };
    config.save(dir).unwrap();
    start_in(dir).await
}

async fn start(name: &str, dir: &Path) -> AppCore {
    start_with_clipboard(name, dir).await.0
}

async fn eventually<F, Fut>(d: Duration, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + d;
    loop {
        if cond().await {
            return;
        }
        assert!(Instant::now() < deadline, "condition not met within {d:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn address_of(core: &AppCore) -> JoinTarget {
    JoinTarget::Address {
        text: format!("127.0.0.1:{}", core.node().local_addr().port()),
    }
}

/// `joiner` joins `host`'s group through the window's commands.
async fn pair(host: &AppCore, joiner: &AppCore) {
    let code = host.open_pairing().await.unwrap().code.replace(' ', "");
    joiner.join(address_of(host), &code).await.unwrap();
}

async fn sees_connected(core: &AppCore, other: &AppCore) -> bool {
    let id = other.node().device_id().to_hex();
    core.member_views()
        .await
        .iter()
        .any(|m| m.id == id && m.connected)
}

/// A10: an unreadable `config.toml` starts the application paused, with a notice
/// saying why; a first run (no file) starts sharing, with no notice.
#[tokio::test(flavor = "multi_thread")]
async fn unreadable_config_starts_paused_with_a_notice() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "port = \"abc\"").unwrap();
    let (a, _ca) = start_in(dir.path()).await;
    assert!(a.status().await.paused);
    assert_eq!(a.startup_notice().await, Some(CONFIG_PAUSED));
    let fresh = tempfile::tempdir().unwrap();
    let (b, _cb) = start_in(fresh.path()).await;
    assert!(!b.status().await.paused);
    assert_eq!(b.startup_notice().await, None);
}

/// A 0.1.x group file is set aside at start (never read) and reported until a new
/// group exists; a fresh data folder reports nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_group_is_reported_until_a_new_group_exists() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("membership.pb"), b"a 0.1.x log").unwrap();
    let a = start("a", dir.path()).await;
    assert!(a.old_group_closed().await);
    assert!(!a.status().await.in_group);
    a.open_pairing().await.unwrap();
    assert!(!a.old_group_closed().await);
    let fresh = tempfile::tempdir().unwrap();
    let b = start("b", fresh.path()).await;
    assert!(!b.old_group_closed().await);
    // The rename fails (a folder holds the set-aside name): still reported, so the
    // start-up notification is shown.
    let stuck = tempfile::tempdir().unwrap();
    std::fs::write(stuck.path().join("membership.pb"), b"a 0.1.x log").unwrap();
    std::fs::create_dir(stuck.path().join("membership-0.1.pb.old")).unwrap();
    let c = start("c", stuck.path()).await;
    assert!(c.old_group_closed().await);
    assert!(stuck.path().join("membership.pb").exists());
}

/// A10 follow-up: resuming reads the repaired `config.toml` (the window must reload
/// its settings); another port in it asks for the restart, as a settings save does.
#[tokio::test(flavor = "multi_thread")]
async fn resuming_reads_the_repaired_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "port = \"abc\"").unwrap();
    let (a, _ca) = start_in(dir.path()).await;
    assert_eq!(
        a.toggle_pause().await,
        Err(hyphen_app::messages::CONFIG_STILL_PAUSED.to_string())
    );
    assert!(a.status().await.paused);
    std::fs::write(&path, "text_only = true\n").unwrap();
    assert_eq!(
        a.toggle_pause().await,
        Ok(Toggled {
            paused: false,
            settings_reloaded: true,
            restart: None
        })
    );
    assert!(a.settings(false).await.text_only);
    // A later pause and resume read nothing.
    let toggled = a.toggle_pause().await.unwrap();
    assert!(toggled.paused && !toggled.settings_reloaded);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "port = \"abc\"").unwrap();
    let (b, _cb) = start_in(dir.path()).await;
    std::fs::write(&path, "port = 47601\n").unwrap();
    assert_eq!(
        b.toggle_pause().await,
        Ok(Toggled {
            paused: false,
            settings_reloaded: true,
            restart: Some(hyphen_app::messages::RESTART_FOR_PORT)
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn status_follows_pairing_and_pause() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (a, ca) = start_with_clipboard("pc-a", dir_a.path()).await;
    let (b, cb) = start_with_clipboard("pc-b", dir_b.path()).await;

    let s = a.status().await;
    assert!(!s.in_group);
    assert_eq!(s.connected, 0);
    assert!(!s.paused);

    let code = a.node().open_pairing().await.unwrap();
    b.node()
        .join(a.node().local_addr(), code.as_str())
        .await
        .unwrap();
    eventually(Duration::from_secs(10), || {
        let a = a.clone();
        async move { a.status().await.connected == 1 }
    })
    .await;
    let s = a.status().await;
    assert!(s.in_group);
    assert_eq!(s.members.len(), 2);
    assert!(b.status().await.in_group);

    // The node's own state: paused for real.
    assert!(a.toggle_pause().await.unwrap().paused);
    assert!(a.status().await.paused);
    assert!(a.node().is_paused().await);
    cb.copy_text("pendant la pause");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ca.remote_writes(), 0, "a copy reached a paused machine");

    assert!(!a.toggle_pause().await.unwrap().paused);
    assert!(!a.status().await.paused);
    cb.copy_text("après la pause");
    eventually(Duration::from_secs(3), || async {
        ca.current_text().as_deref() == Some("après la pause")
    })
    .await;

    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_and_join_through_app_core() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let a = start("pc-a", dir_a.path()).await;
    let b = start("pc-b", dir_b.path()).await;
    let c = start("pc-c", dir_c.path()).await;

    let p = a.open_pairing().await.unwrap();
    let digits: Vec<char> = p.code.chars().collect();
    assert_eq!(digits.len(), 7, "{}", p.code);
    assert_eq!(digits[3], ' ');
    assert!(digits
        .iter()
        .enumerate()
        .all(|(i, d)| i == 3 || d.is_ascii_digit()));
    assert!((115..=120).contains(&p.expires_in_secs));
    b.join(address_of(&a), &p.code.replace(' ', ""))
        .await
        .unwrap();
    eventually(Duration::from_secs(2), || async {
        sees_connected(&a, &b).await && sees_connected(&b, &a).await
    })
    .await;

    // A wrong code.
    let p = a.open_pairing().await.unwrap();
    let wrong: String = p
        .code
        .replace(' ', "")
        .chars()
        .map(|d| if d == '0' { '1' } else { '0' })
        .collect();
    assert_eq!(
        c.join(address_of(&a), &wrong).await,
        Err("Appairage refusé : code incorrect.".to_string())
    );
    // Unreadable address; a nearby machine that is not there (no mDNS here).
    assert!(c
        .join(
            JoinTarget::Address {
                text: "pc:0".into()
            },
            "123456"
        )
        .await
        .unwrap_err()
        .starts_with("Adresse invalide"));
    assert!(c.nearby().await.is_empty());
    assert_eq!(
        c.join(
            JoinTarget::Nearby {
                index: 0,
                id: a.node().device_id().to_hex()
            },
            "123456"
        )
        .await,
        Err(NEARBY_GONE.to_string())
    );

    for core in [a, b, c] {
        core.shutdown().await;
    }
}

fn form_of(core_view: &hyphen_app::settings::SettingsView) -> SettingsForm {
    SettingsForm::from(core_view)
}

#[tokio::test(flavor = "multi_thread")]
async fn save_settings_roundtrip_and_restart_flag() {
    let dir = tempfile::tempdir().unwrap();
    let a = start("pc-a", dir.path()).await;
    let view = a.settings(false).await;
    assert!(view.name_editable);
    assert_eq!(view.device_name, "pc-a");

    let mut form = form_of(&view);
    form.text_only = true;
    let r = a.save_settings(form).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(!r.restart);
    assert_eq!(r.message, None);
    assert!(a.settings(false).await.text_only);
    assert!(Config::load(dir.path()).text_only);

    // Field errors: nothing saved.
    let mut form = form_of(&a.settings(false).await);
    form.port = 0;
    form.text_only = false;
    let r = a.save_settings(form).await;
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].field, "port");
    assert!(a.settings(false).await.text_only);

    let mut form = form_of(&a.settings(false).await);
    form.port = 47601;
    let r = a.save_settings(form).await;
    assert!(r.errors.is_empty());
    assert!(r.restart);
    assert_eq!(
        r.message.as_deref(),
        Some("Le port sera utilisé après le redémarrage de Hyphen (automatique).")
    );
    assert_eq!(Config::load(dir.path()).port, 47601);

    a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_is_refused_in_a_group_and_blocks_pairing_until_restart() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = start("pc-a", dir_a.path()).await;
    let b = start("pc-b", dir_b.path()).await;

    // Outside a group: saved, a restart is needed, pairing waits for it.
    let mut form = form_of(&b.settings(false).await);
    form.device_name = "pc-b2".into();
    let r = b.save_settings(form).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.restart);
    assert_eq!(
        b.open_pairing().await.unwrap_err(),
        "Redémarrez Hyphen pour appliquer le nouveau nom avant d'appairer."
    );

    // In a group: the name is read-only and a change is a field error.
    a.open_pairing().await.unwrap();
    let view = a.settings(false).await;
    assert!(!view.name_editable);
    let mut form = form_of(&view);
    form.device_name = "pc-z".into();
    let r = a.save_settings(form).await;
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].field, "deviceName");
    assert_eq!(
        r.errors[0].message,
        "Quittez le groupe pour renommer cette machine."
    );
    assert_eq!(Config::load(dir_a.path()).device_name, "pc-a");

    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn save_with_invalid_file_on_disk_reports_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "port = \"abc\"").unwrap();
    let (a, _clipboard) = start_in(dir.path()).await;

    let r = a.save_settings(form_of(&a.settings(false).await)).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(!r.restart);
    assert_eq!(
        r.message.as_deref(),
        Some(
            "Réglages non enregistrés : config.toml est illisible. Corrigez-le ou supprimez-le, \
             puis réessayez."
        )
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "port = \"abc\"");

    a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sharing_toggle_and_revoke() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let a = start("pc-a", dir_a.path()).await;
    let b = start("pc-b", dir_b.path()).await;
    let c = start("pc-c", dir_c.path()).await;
    pair(&a, &b).await;
    pair(&a, &c).await;
    eventually(Duration::from_secs(5), || async {
        sees_connected(&a, &b).await && sees_connected(&a, &c).await
    })
    .await;
    let c_id = c.node().device_id().to_hex();
    let sharing_of_c = |views: Vec<hyphen_app::settings::MemberView>| {
        views.into_iter().find(|m| m.id == c_id).map(|m| m.sharing)
    };

    assert_eq!(sharing_of_c(a.member_views().await), Some(true));
    a.set_sharing(&c_id, false).await.unwrap();
    assert_eq!(sharing_of_c(a.member_views().await), Some(false));
    a.set_sharing(&c_id, true).await.unwrap();
    assert_eq!(sharing_of_c(a.member_views().await), Some(true));

    a.revoke(&c_id).await.unwrap();
    assert_eq!(sharing_of_c(a.member_views().await), None);
    assert_eq!(a.revoke("zz").await, Err("Machine inconnue.".to_string()));
    assert_eq!(
        a.set_sharing(&c_id, false).await,
        Err("Machine inconnue.".to_string())
    );

    for core in [a, b, c] {
        core.shutdown().await;
    }
}

/// A12: the lock is per user, so another account's Hyphen is met at the bind. The
/// failure must reach the shell as "address in use" (it then names the port).
#[tokio::test(flavor = "multi_thread")]
async fn port_taken_by_another_socket_is_reported_as_in_use() {
    let taken = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let started = AppCore::start(AppOptions {
        data_dir: dir.path().to_path_buf(),
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: FakeClipboard::new(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_override: Some(taken.local_addr().unwrap().port()),
    })
    .await;
    match started {
        Err(NodeError::Transport(TransportError::Bind(e))) => {
            assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
        }
        Err(e) => panic!("unexpected error: {e:?}"),
        Ok(_) => panic!("started on a taken port"),
    }
}
