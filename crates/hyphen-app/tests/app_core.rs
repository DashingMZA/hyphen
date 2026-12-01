//! `AppCore` over real QUIC on localhost with fake clipboards.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyphen_app::app_core::{
    AppCore, AppOptions, Refused, Rotated, RotationOutcome, RotationQuestion, Toggled,
};
use hyphen_app::messages::{
    approve_confirm_text, config_paused, group_file_corrupt, group_not_saved, group_overfull,
    identity_created, log_full, nearby_gone, rotation_done_pair_again, rotation_not_a_member,
    rotation_not_in_group, rotation_not_retired_text, rotation_reachable_text,
    rotation_retired_text, rotation_unreachable_text, self_revoked, storage_failed,
    strict_not_applied_text, unknown_machine,
};
use hyphen_app::settings::{ApproveView, JoinTarget, MemberView, SettingsForm};
use hyphen_app::shell::notify::{self, Followed, Notifier};
use hyphen_core::clipboard::fake::FakeClipboard;
use hyphen_core::config::Config;
use hyphen_core::identity::{DeviceId, Identity};
use hyphen_core::membership::{LoadOutcome, Membership, MAX_ENTRIES};
use hyphen_core::node::{NodeError, NodeEvent, RotationBlock, RETIRE_WAIT};
use hyphen_core::store::PlainProtector;
use hyphen_core::sync::SkipReason;
use hyphen_core::transport::TransportError;
use tokio::sync::broadcast::error::TryRecvError;

/// These tests prove the French texts: set before anything is worded, never to
/// another language (the language is the process's).
fn in_french() {
    hyphen_app::i18n::set_language("fr");
}

async fn start_in(dir: &Path) -> (AppCore, Arc<FakeClipboard>) {
    start_under_policy(dir, false).await
}

/// [`start_in`], with the large-files policy as read at start (never this
/// machine's registry).
async fn start_under_policy(
    dir: &Path,
    large_files_blocked: bool,
) -> (AppCore, Arc<FakeClipboard>) {
    in_french();
    let clipboard = FakeClipboard::new();
    let core = AppCore::start(AppOptions {
        data_dir: dir.to_path_buf(),
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: clipboard.clone(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_override: Some(0),
        large_files_blocked,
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
    assert_eq!(a.startup_notice().await, Some(config_paused()));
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
        Err(Refused {
            message: hyphen_app::messages::config_still_paused(),
            settings_reloaded: false
        })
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
            restart: Some(hyphen_app::messages::restart_for_port())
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
        Err(nearby_gone())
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

/// The window knows whether this machine has a group, also one it is alone in:
/// « Quitter le groupe » is offered then, and joining another group is not.
#[tokio::test(flavor = "multi_thread")]
async fn the_group_view_says_whether_this_machine_has_a_group() {
    let dir = tempfile::tempdir().unwrap();
    let a = start("pc-a", dir.path()).await;
    assert!(!a.group_view().await.in_group);
    // Alone in the group a pairing code creates.
    a.open_pairing().await.unwrap();
    assert!(a.group_view().await.in_group);
    a.leave_group().await.unwrap();
    assert!(!a.group_view().await.in_group);
    a.shutdown().await;
}

/// What the window offers agrees with what the core accepts: no revocation in a
/// group of two, one from three machines on.
#[tokio::test(flavor = "multi_thread")]
async fn revocation_is_offered_exactly_when_the_core_accepts_it() {
    let dirs = three_dirs();
    let a = start("pc-a", dirs[0].path()).await;
    let b = start("pc-b", dirs[1].path()).await;
    let c = start("pc-c", dirs[2].path()).await;
    pair(&a, &b).await;
    let b_id = hex_of(&b);
    assert!(!view_of(&a, &b_id).await.unwrap().revocable);
    assert_eq!(
        a.revoke(&b_id).await,
        Err("Impossible de révoquer la dernière machine du groupe.".to_string())
    );

    pair(&a, &c).await;
    assert!(view_of(&a, &b_id).await.unwrap().revocable);
    a.revoke(&b_id).await.unwrap();
    // Two again.
    assert!(!view_of(&a, &hex_of(&c)).await.unwrap().revocable);

    for core in [a, b, c] {
        core.shutdown().await;
    }
}

/// The organization's policy, read at start, reaches the window and the node
/// alike: the box shows unticked and locked, a copy over the cap is refused as
/// with large files off, and a save keeps the stored choice.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_large_files_policy_reaches_the_window() {
    let dir = tempfile::tempdir().unwrap();
    Config {
        device_name: "pc-a".to_string(),
        file_cap_mib: 1,
        ..Config::default()
    }
    .save(dir.path())
    .unwrap();
    let (a, clipboard) = start_under_policy(dir.path(), true).await;

    assert!(a.large_files_blocked());
    let view = a.settings(false).await;
    assert!(view.large_files_locked && !view.large_files);
    // As `commands::save_settings` does while the policy applies.
    let mut form = SettingsForm::from(&view);
    form.keep_stored_large_files(&a.node().config().await);
    let result = a.save_settings(form).await;
    assert_eq!((result.errors, result.message), (Vec::new(), None));
    assert!(a.node().config().await.large_files);
    assert!(Config::load(dir.path()).large_files);

    let source = tempfile::tempdir().unwrap();
    let big = source.path().join("big.bin");
    std::fs::write(&big, vec![0_u8; 1024 * 1024 + 1]).unwrap();
    let mut events = a.node().events();
    clipboard.copy_files(vec![big]);
    tokio::time::timeout(secs(5), async {
        while events.recv().await.unwrap() != NodeEvent::Skipped(SkipReason::FilesTooLarge) {}
    })
    .await
    .expect("the node shared a copy over the cap despite the policy");
    a.shutdown().await;
}

/// A12: the lock is per user, so another account's Hyphen is met at the bind. The
/// failure must reach the shell as "address in use" (it then names the port).
#[tokio::test(flavor = "multi_thread")]
async fn port_taken_by_another_socket_is_reported_as_in_use() {
    in_french();
    let taken = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let started = AppCore::start(AppOptions {
        data_dir: dir.path().to_path_buf(),
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: FakeClipboard::new(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_override: Some(taken.local_addr().unwrap().port()),
        large_files_blocked: false,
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

// ---------------------------------------------------------------------------
// The states of the group the window shows (Task 10b).

/// `s` seconds, scaled by `HYPHEN_TEST_TIME_SCALE`.
fn secs(s: u64) -> Duration {
    let scale = std::env::var("HYPHEN_TEST_TIME_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1u32);
    Duration::from_secs(s) * scale.max(1)
}

/// `name` with « Exiger un appairage direct » on.
async fn start_strict(name: &str, dir: &Path) -> AppCore {
    let config = Config {
        device_name: name.to_string(),
        require_direct_pairing: true,
        ..Config::default()
    };
    config.save(dir).unwrap();
    start_in(dir).await.0
}

fn hex_of(core: &AppCore) -> String {
    core.node().device_id().to_hex()
}

fn short_of(core: &AppCore) -> String {
    core.node().device_id().short()
}

async fn view_of(core: &AppCore, other: &str) -> Option<MemberView> {
    core.member_views()
        .await
        .into_iter()
        .find(|m| m.id == other)
}

async fn banner_texts(core: &AppCore) -> Vec<String> {
    let view = core.group_view().await;
    view.banners.into_iter().map(|b| b.text).collect()
}

fn three_dirs() -> [tempfile::TempDir; 3] {
    std::array::from_fn(|_| tempfile::tempdir().unwrap())
}

/// pc-a hosts pc-b (strict), then pc-c: at pc-b, pc-c is introduced.
async fn strict_b_and_introduced_c(dirs: &[tempfile::TempDir; 3]) -> [AppCore; 3] {
    let a = start("pc-a", dirs[0].path()).await;
    let b = start_strict("pc-b", dirs[1].path()).await;
    let c = start("pc-c", dirs[2].path()).await;
    pair(&a, &b).await;
    eventually(secs(5), || sees_connected(&a, &b)).await;
    pair(&a, &c).await;
    [a, b, c]
}

/// A removal signed by an unapproved machine: listed with its text and one
/// approval, its target shown paused; a failed or unknown approval is a French
/// error; the approval applies the removal and the pause ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_removal_pauses_its_target_until_approved() {
    let dirs = three_dirs();
    let [a, b, c] = strict_b_and_introduced_c(&dirs).await;
    c.node().add_manual_peer(b.node().local_addr()).await;
    eventually(secs(5), || async {
        sees_connected(&b, &c).await && sees_connected(&c, &b).await
    })
    .await;
    let (a_id, c_id) = (hex_of(&a), hex_of(&c));
    assert_eq!(b.group_view().await.pending, []);
    let before = view_of(&b, &a_id).await.unwrap();
    assert!(!before.paused);
    assert_eq!(before.paused_text, None);

    c.revoke(&a_id).await.unwrap();
    eventually(secs(5), || async {
        !b.group_view().await.pending.is_empty()
    })
    .await;
    let view = b.group_view().await;
    assert_eq!(view.banners, []);
    assert_eq!(view.pending.len(), 1, "{view:?}");
    assert_eq!(
        view.pending[0].text,
        "« pc-c » (non approuvée) a demandé le retrait de « pc-a ». Sans effet ici tant que vous \
         n'avez pas activé le partage avec « pc-c » ; par précaution, le partage avec « pc-a » est \
         suspendu tant que ce retrait est en attente."
    );
    assert_eq!(
        view.pending[0].approve,
        [ApproveView {
            id: c_id.clone(),
            name: "pc-c".to_string(),
            short: short_of(&c),
            confirm: approve_confirm_text("pc-c", &short_of(&c)),
        }]
    );
    let paused_text = "Partage suspendu : « pc-c » a demandé le retrait de cette machine, et ce \
                       retrait attend votre approbation. Le partage restera suspendu tant qu'il \
                       est en attente.";
    let paused = view_of(&b, &a_id).await.unwrap();
    assert!(paused.paused && paused.sharing, "{paused:?}");
    assert_eq!(paused.paused_text.as_deref(), Some(paused_text));
    assert_eq!(view_of(&b, &c_id).await.unwrap().paused_text, None);
    // Switching sharing on with pc-c would apply that removal: it asks first.
    assert_eq!(
        view_of(&b, &c_id).await.unwrap().approve_confirm,
        Some(approve_confirm_text("pc-c", &short_of(&c)))
    );
    assert_eq!(paused.approve_confirm, None);
    // The switch: kept on by the node, which says why nothing is shared.
    assert_eq!(
        b.set_sharing(&a_id, true).await,
        Err(paused_text.to_string())
    );
    assert!(view_of(&b, &a_id).await.unwrap().sharing);

    // Errors of an approval, in French; nothing changes.
    for unknown in ["zz".to_string(), "ab".repeat(32)] {
        assert_eq!(b.approve_signer(&unknown).await, Err(unknown_machine()));
    }
    b.node().fail_next_saves(1).await;
    assert_eq!(b.approve_signer(&c_id).await, Err(group_not_saved()));
    assert_eq!(b.group_view().await.pending.len(), 1);

    b.approve_signer(&c_id).await.unwrap();
    assert_eq!(b.group_view().await.pending, []);
    assert!(view_of(&b, &a_id).await.is_none(), "pc-a still listed");

    for core in [a, b, c] {
        core.shutdown().await;
    }
}

/// An approved machine removes this one on top of an entry of an unapproved one
/// (an addition made by a machine it introduced; since the decision of 2026-11-30
/// that machine's join pin alone holds nothing back): the banner names the
/// machine to approve, so does the refused removal, and approving it ends the
/// state.
#[tokio::test(flavor = "multi_thread")]
async fn removed_elsewhere_names_the_machine_to_approve_until_approved() {
    let dirs = three_dirs();
    let [a, b, c] = strict_b_and_introduced_c(&dirs).await;
    let d_dir = tempfile::tempdir().unwrap();
    let d = start("pc-d", d_dir.path()).await;
    pair(&c, &d).await;
    let (a_id, d_node) = (a.node().device_id(), d.node().device_id());
    // pc-a holds pc-c's addition of pc-d: its next removal builds on it.
    eventually(secs(5), || {
        let held = matches!(
            Membership::load(dirs[0].path(), a_id),
            Ok(LoadOutcome::Loaded(m)) if m.is_active(&d_node)
        );
        async move { held }
    })
    .await;
    a.revoke(&hex_of(&b)).await.unwrap();
    eventually(secs(5), || async { !banner_texts(&b).await.is_empty() }).await;
    let view = b.group_view().await;
    // pc-a removed this machine; pc-c is the one to approve.
    let expected = "Pour les autres machines du groupe, cette machine a été retirée par « pc-a » \
                    ; ce retrait attend ici votre approbation de « pc-c ». En attendant, cette \
                    machine partage encore avec celles qui la reconnaissent, mais ne peut ni \
                    ajouter ni retirer de machine. Pour régler la situation : approuvez « pc-c » \
                    (page Machines, « Approuver ») ; si ce retrait est une erreur, faites \
                    ensuite rajouter cette machine depuis une autre, ou créez un nouveau groupe."
        .to_string();
    assert_eq!(banner_texts(&b).await, std::slice::from_ref(&expected));
    assert_eq!(view.banners[0].kind, "retiree");
    assert!(view
        .pending
        .iter()
        .any(|p| p.approve.iter().any(|d| d.id == hex_of(&c))));
    assert_eq!(b.revoke(&hex_of(&c)).await, Err(expected));

    b.approve_signer(&hex_of(&c)).await.unwrap();
    // The removal applies: said until this machine leaves the group.
    assert_eq!(banner_texts(&b).await, [self_revoked()]);
    assert_eq!(b.group_view().await.pending, []);
    b.leave_group().await.unwrap();
    assert_eq!(banner_texts(&b).await, Vec::<String>::new());

    for core in [a, b, c, d] {
        core.shutdown().await;
    }
}

/// A member paused by a removal an approved machine signed on top of that
/// member's own entry (its addition of another machine; its join pin alone holds
/// nothing back since the decision of 2026-11-30): the text says who asked and
/// whom to approve.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_member_says_who_asked_and_whom_to_approve() {
    let dirs = three_dirs();
    let [a, b, c] = strict_b_and_introduced_c(&dirs).await;
    let d_dir = tempfile::tempdir().unwrap();
    let d = start("pc-d", d_dir.path()).await;
    pair(&c, &d).await;
    let (a_id, d_node) = (a.node().device_id(), d.node().device_id());
    let c_id = hex_of(&c);
    // pc-a holds pc-c's addition of pc-d, and pc-b lists pc-c.
    eventually(secs(5), || {
        let held = matches!(
            Membership::load(dirs[0].path(), a_id),
            Ok(LoadOutcome::Loaded(m)) if m.is_active(&d_node)
        );
        let b = b.clone();
        let c_id = c_id.clone();
        async move { held && view_of(&b, &c_id).await.is_some() }
    })
    .await;
    a.revoke(&c_id).await.unwrap();
    eventually(secs(5), || async {
        view_of(&b, &c_id).await.is_some_and(|m| m.paused)
    })
    .await;
    assert_eq!(
        view_of(&b, &c_id).await.unwrap().paused_text.as_deref(),
        Some(
            "Partage suspendu : « pc-a » a demandé le retrait de cette machine, et ce retrait \
             attend ici votre approbation de « pc-c ». Le partage restera suspendu tant qu'il \
             est en attente."
        )
    );
    for core in [a, b, c, d] {
        core.shutdown().await;
    }
}

/// The storage failure banner holds exactly while the group cannot be saved.
#[tokio::test(flavor = "multi_thread")]
async fn the_storage_failure_banner_ends_with_the_next_save() {
    let dir = tempfile::tempdir().unwrap();
    let a = start("pc-a", dir.path()).await;
    a.open_pairing().await.unwrap();
    assert_eq!(banner_texts(&a).await, Vec::<String>::new());
    a.node().fail_next_saves(1).await;
    let mut form = form_of(&a.settings(false).await);
    form.require_direct_pairing = true;
    let result = a.save_settings(form).await;
    assert!(result.message.unwrap().contains(&storage_failed()));
    assert_eq!(banner_texts(&a).await, [storage_failed()]);
    a.node().retry_save_now().await;
    assert_eq!(banner_texts(&a).await, Vec::<String>::new());
    a.shutdown().await;
}

/// A one-machine group of `dir`'s identity whose log is full: « Exiger un
/// appairage direct » (a pin) cannot be turned on.
fn full_solo_group(dir: &Path) {
    let me = Identity::load_or_create(dir, &PlainProtector, "pc-a").unwrap();
    let mut log = Membership::create_group(&me, "pc-a", 1);
    assert!(log.set_me(me.device_id()));
    for i in 1..MAX_ENTRIES as u64 {
        log.checkpoint(&me, i).unwrap();
    }
    assert_eq!(log.entries().len(), MAX_ENTRIES);
    log.save(dir).unwrap();
}

/// « Exiger un appairage direct » that could not be turned on at start: the
/// notification's sentence is a banner until the option is saved off.
#[tokio::test(flavor = "multi_thread")]
async fn the_unapplied_direct_pairing_banner_holds_until_saved_off() {
    let dir = tempfile::tempdir().unwrap();
    full_solo_group(dir.path());
    let a = start_strict("pc-a", dir.path()).await;
    let sentence = strict_not_applied_text(&log_full());
    assert_eq!(banner_texts(&a).await, std::slice::from_ref(&sentence));
    // Asked again from the settings: refused, still shown.
    let mut form = form_of(&a.settings(false).await);
    form.require_direct_pairing = true;
    let refused = a.save_settings(form.clone()).await;
    assert!(refused.message.unwrap().contains(&sentence));
    assert_eq!(banner_texts(&a).await, std::slice::from_ref(&sentence));
    // Saved off: gone.
    form.require_direct_pairing = false;
    assert_eq!(a.save_settings(form).await.message, None);
    assert_eq!(banner_texts(&a).await, Vec::<String>::new());
    a.shutdown().await;
}

/// A hostile member's 300 pending changes: three notifications and one summary,
/// twenty rows, and an approval for everything waited for.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_pending_changes_stays_bounded() {
    const N: usize = 300;
    let dir = tempfile::tempdir().unwrap();
    let b = Identity::load_or_create(dir.path(), &PlainProtector, "pc-b").unwrap();
    let [a, c, d] = ["pc-a", "pc-c", "pc-d"].map(Identity::generate);
    let mut base = Membership::create_group(&a, "pc-a", 1);
    assert!(base.set_me(a.device_id()));
    for (who, name) in [(&b, "pc-b"), (&c, "pc-c"), (&d, "pc-d")] {
        base.add(&a, who.device_id(), name, 2).unwrap();
    }
    // Removals of pc-d by pc-c, each from its own copy of the log.
    let flood = (0..N as u64).flat_map(|i| {
        let mut m = Membership::from_entries(base.entries());
        assert!(m.set_me(c.device_id()));
        m.revoke(&c, d.device_id(), 100 + i).unwrap();
        m.entries()
    });
    let mut at_b = Membership::from_entries(base.entries());
    assert!(at_b.set_me(b.device_id()));
    at_b.join_pin(&b, a.device_id(), true, 3).unwrap();
    at_b.merge(flood.collect());
    at_b.save(dir.path()).unwrap();
    let core = start_strict("pc-b", dir.path()).await;

    // Read as the shell reads them.
    let mut events = notify::subscribe(&core);
    let mut notifier = Notifier::new();
    let me = core.node().device_id();
    let mut bodies = Vec::new();
    loop {
        match notify::next_followed(&mut events, notifier.summary_due()).await {
            Followed::Event(Ok(event)) => bodies.extend(
                notifier
                    .decide(&event, false, &me, |_| String::new(), Instant::now())
                    .map(|t| t.body),
            ),
            Followed::SummaryDue => {
                let ids = core.pending_ids().await;
                let summary = notifier.summary(Instant::now(), &ids);
                bodies.extend(summary.into_iter().map(|t| t.body));
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(bodies.len(), 4, "{bodies:#?}");
    assert_eq!(
        bodies[3],
        "297 autres changements attendent votre approbation (page Machines)."
    );

    let view = core.group_view().await;
    assert_eq!(view.pending.len(), 20);
    assert_eq!(
        view.hidden.unwrap().text,
        "Et 280 autres changements en attente."
    );
    core.shutdown().await;
}

/// The notifications raised by the events read until `done`, as the shell raises
/// them, and how many events of each membership kind there were.
async fn notified_until<F, Fut>(
    events: &mut tokio::sync::broadcast::Receiver<NodeEvent>,
    notifier: &mut Notifier,
    me: &DeviceId,
    mut done: F,
) -> (Vec<String>, usize, usize)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let (mut bodies, mut joined, mut revoked) = (Vec::new(), 0, 0);
    let deadline = Instant::now() + secs(30);
    loop {
        match events.try_recv() {
            Ok(event) => {
                match event {
                    NodeEvent::MemberJoined { .. } => joined += 1,
                    NodeEvent::MemberRevoked(_) => revoked += 1,
                    _ => {}
                }
                bodies.extend(
                    notifier
                        .decide(&event, false, me, |_| "x".into(), Instant::now())
                        .map(|t| t.body),
                );
            }
            Err(TryRecvError::Empty) if done().await && events.is_empty() => break,
            Err(TryRecvError::Empty) => {
                assert!(Instant::now() < deadline, "not done");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    (bodies, joined, revoked)
}

/// A hostile member signs 990 additions on the same parents (each valid on its
/// own past): one merge activates them all, and its removal then drops them all.
/// Each is one event; the notifications stay bounded.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_members_stays_bounded() {
    const N: usize = 990;
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = Identity::load_or_create(dir_a.path(), &PlainProtector, "pc-a").unwrap();
    let b = Identity::load_or_create(dir_b.path(), &PlainProtector, "pc-b").unwrap();
    let c = Identity::generate("pc-c");
    let mut base = Membership::create_group(&a, "pc-a", 1);
    assert!(base.set_me(a.device_id()));
    for (who, name) in [(&b, "pc-b"), (&c, "pc-c")] {
        base.add(&a, who.device_id(), name, 2).unwrap();
    }
    let signed_by = |who: &Identity| {
        let mut m = Membership::from_entries(base.entries());
        assert!(m.set_me(who.device_id()));
        m
    };
    let mut at_b = signed_by(&b);
    at_b.join_pin(&b, a.device_id(), false, 3).unwrap();
    at_b.save(dir_b.path()).unwrap();
    let flood = (0..N as u64).flat_map(|i| {
        let mut m = signed_by(&c);
        let ghost = Identity::generate("ghost").device_id();
        m.add(&c, ghost, "ghost", 100 + i).unwrap();
        m.entries()
    });
    let mut at_a = signed_by(&a);
    at_a.merge(flood.collect());
    at_a.save(dir_a.path()).unwrap();

    let at_b = start("pc-b", dir_b.path()).await;
    let me = at_b.node().device_id();
    let mut events = notify::subscribe(&at_b);
    let mut notifier = Notifier::new();
    let members = || async { at_b.node().members().await.len() };

    // The additions arrive in one log.
    let host = start("pc-a", dir_a.path()).await;
    host.node().add_manual_peer(at_b.node().local_addr()).await;
    let (bodies, joined, _) = notified_until(&mut events, &mut notifier, &me, || async {
        members().await == N + 3
    })
    .await;
    assert_eq!(joined, N);
    // Three joins one by one, and the once-per-episode state they cause.
    assert_eq!(bodies.len(), 4, "{} notifications", bodies.len());
    assert_eq!(bodies.iter().filter(|b| b.contains("a rejoint")).count(), 3);
    assert!(bodies.iter().any(|b| *b == group_overfull()), "{bodies:?}");
    host.shutdown().await;

    // pc-a removes pc-c without having seen its additions: they all go too.
    let mut removal = signed_by(&a);
    removal.revoke(&a, c.device_id(), 5000).unwrap();
    let mut at_a = match Membership::load(dir_a.path(), a.device_id()).unwrap() {
        LoadOutcome::Loaded(m) => m,
        other => panic!("{other:?}"),
    };
    at_a.merge(removal.entries());
    at_a.save(dir_a.path()).unwrap();
    let (host, _ch) = start_in(dir_a.path()).await;
    host.node().add_manual_peer(at_b.node().local_addr()).await;
    let (bodies, _, revoked) = notified_until(&mut events, &mut notifier, &me, || async {
        members().await == 2
    })
    .await;
    assert_eq!(revoked, N + 1);
    // A flood of joins did not use up the removals' own three.
    assert_eq!(bodies.len(), 3, "{} notifications", bodies.len());
    assert!(bodies.iter().all(|b| b.contains("a été révoquée")));

    // Once settled: one summary of each kind.
    assert!(notifier.summary_due().is_some(), "no summary due");
    let waiting = at_b.pending_ids().await;
    let summaries: Vec<String> = notifier
        .summary(Instant::now() + notify::GROUPED_SETTLE, &waiting)
        .into_iter()
        .map(|t| t.body)
        .collect();
    assert_eq!(
        summaries,
        [
            "987 autres machines ont rejoint le groupe (page Machines).",
            "988 autres machines ont été retirées du groupe (page Machines).",
        ]
    );

    for core in [at_b, host] {
        core.shutdown().await;
    }
}

/// The damaged group file banner holds until a group is created or joined.
#[tokio::test(flavor = "multi_thread")]
async fn the_damaged_group_file_banner_ends_with_a_new_group() {
    let dir = tempfile::tempdir().unwrap();
    // A first start creates the identity (a group file without one is refused).
    start("pc-a", dir.path()).await.shutdown().await;
    std::fs::write(dir.path().join("group.pb"), b"damaged").unwrap();
    let (a, _ca) = start_in(dir.path()).await;
    assert_eq!(banner_texts(&a).await, [group_file_corrupt()]);
    a.open_pairing().await.unwrap();
    assert_eq!(banner_texts(&a).await, Vec::<String>::new());
    a.shutdown().await;
}

// --- Task 13: « Nouvelle identité » retires the old identity first ---

/// The unwrapped outcome of a rotation done.
fn done(outcome: RotationOutcome) -> Rotated {
    match outcome {
        RotationOutcome::Done(rotated) => rotated,
        other => panic!("not done: {other:?}"),
    }
}

/// The confirmation counts the connected members; the rotation's banner names the
/// machine that confirmed the retirement.
#[tokio::test(flavor = "multi_thread")]
async fn rotation_info_counts_reachable_members() {
    let (da, db, dc) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let a = start("pc-a", da.path()).await;
    let b = start("pc-b", db.path()).await;
    let c = start("pc-c", dc.path()).await;
    // Outside any group.
    let alone = b.rotation_info().await;
    assert!(!alone.in_group && alone.reachable == 0 && !alone.removed_elsewhere);
    assert_eq!(
        b.rotation_question().await,
        RotationQuestion {
            confirm: rotation_not_in_group(),
            retire: false,
            group: None,
        }
    );
    pair(&a, &b).await;
    pair(&a, &c).await;
    b.node().add_manual_peer(c.node().local_addr()).await;
    eventually(secs(5), || async {
        sees_connected(&b, &a).await && sees_connected(&b, &c).await
    })
    .await;
    let info = b.rotation_info().await;
    assert!(info.in_group && !info.removed_elsewhere);
    assert_eq!(info.reachable, 2);
    let question = b.rotation_question().await;
    assert_eq!(question.confirm, rotation_reachable_text(2, "pc-b"));
    assert!(question.retire && question.group.is_some());
    let rotated = done(
        tokio::time::timeout(
            secs(RETIRE_WAIT.as_secs() + 2),
            b.rotate_identity(true, question.group.as_deref()),
        )
        .await
        .unwrap()
        .unwrap(),
    );
    assert!(!rotated.unconfirmed);
    assert!(
        [rotation_retired_text("pc-a"), rotation_retired_text("pc-c")].contains(&rotated.banner),
        "{}",
        rotated.banner
    );
    // A machine of the group with nobody connected: the old identity stays
    // accepted, and the user is told how to remove it.
    c.shutdown().await;
    eventually(secs(5), || async { a.rotation_info().await.reachable == 0 }).await;
    let question = a.rotation_question().await;
    assert_eq!(question.confirm, rotation_unreachable_text("pc-a"));
    assert!(!question.retire);
    let rotated = done(
        a.rotate_identity(false, question.group.as_deref())
            .await
            .unwrap(),
    );
    assert!(rotated.unconfirmed);
    assert_eq!(rotated.banner, rotation_not_retired_text("pc-a"));
    // A fresh machine: no group, nothing to retire.
    let dd = tempfile::tempdir().unwrap();
    let d = start("pc-d", dd.path()).await;
    let question = d.rotation_question().await;
    assert_eq!(question.group, None);
    let rotated = done(d.rotate_identity(false, None).await.unwrap());
    assert!(!rotated.unconfirmed);
    assert_eq!(rotated.banner, identity_created());
    for core in [a, b, d] {
        core.shutdown().await;
    }
}

/// M2, M3: a retirement confirmed that is no longer possible does nothing and asks
/// again, with a truthful text; a machine removed from its group is told there is
/// nothing to retire.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_asks_again_when_its_retirement_is_no_longer_possible() {
    let (da, db, dc) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let a = start("pc-a", da.path()).await;
    let b = start("pc-b", db.path()).await;
    let c = start("pc-c", dc.path()).await;
    pair(&a, &b).await;
    pair(&a, &c).await;
    eventually(secs(5), || async {
        sees_connected(&b, &a).await && sees_connected(&c, &a).await
    })
    .await;
    let confirmed = b.rotation_question().await;
    assert!(confirmed.retire);
    a.revoke(&c.node().device_id().to_hex()).await.unwrap();
    eventually(secs(5), || async {
        c.rotation_info().await.blocked == Some(RotationBlock::Revoked)
    })
    .await;
    // A goes before the user confirms.
    a.shutdown().await;
    eventually(secs(5), || async { b.rotation_info().await.reachable == 0 }).await;
    let RotationOutcome::AskAgain(question) = b
        .rotate_identity(true, confirmed.group.as_deref())
        .await
        .unwrap()
    else {
        panic!("rotated without the retirement confirmed");
    };
    assert_eq!(
        question,
        RotationQuestion {
            confirm: rotation_unreachable_text("pc-b"),
            retire: false,
            group: confirmed.group.clone(),
        }
    );
    assert!(b.rotation_info().await.in_group, "nothing was done");
    // C, revoked by A, has nothing to retire.
    let question = c.rotation_question().await;
    assert_eq!(question.confirm, rotation_not_a_member());
    assert!(!question.retire);
    let rotated = done(
        c.rotate_identity(false, question.group.as_deref())
            .await
            .unwrap(),
    );
    // Answered for another group (here: none, as confirmed before a pairing): asked
    // again, nothing done.
    let de = tempfile::tempdir().unwrap();
    let e = start("pc-e", de.path()).await;
    let before = e.rotation_question().await;
    pair(&b, &e).await;
    let again = e
        .rotate_identity(false, before.group.as_deref())
        .await
        .unwrap();
    assert!(matches!(again, RotationOutcome::AskAgain(_)), "{again:?}");
    assert!(e.rotation_info().await.in_group);
    // A malformed group from the window: refused.
    assert_eq!(
        e.rotate_identity(false, Some("zz")).await.unwrap_err(),
        hyphen_app::messages::bad_request()
    );
    assert_eq!(rotated.banner, rotation_done_pair_again());
    assert!(!rotated.unconfirmed);
    for core in [b, c, e] {
        core.shutdown().await;
    }
}
