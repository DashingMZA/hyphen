//! `AppCore` over real QUIC on localhost with fake clipboards.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use smg_app::app_core::{AppCore, AppOptions};
use smg_core::clipboard::fake::FakeClipboard;
use smg_core::config::Config;
use smg_core::store::PlainProtector;

async fn start(name: &str, dir: &Path) -> AppCore {
    let config = Config {
        device_name: name.to_string(),
        ..Config::default()
    };
    config.save(dir).unwrap();
    AppCore::start(AppOptions {
        data_dir: dir.to_path_buf(),
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: FakeClipboard::new(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_override: Some(0),
    })
    .await
    .unwrap_or_else(|e| panic!("{name} failed to start: {e:?}"))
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

#[tokio::test(flavor = "multi_thread")]
async fn status_follows_pairing_and_pause() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = start("pc-a", dir_a.path()).await;
    let b = start("pc-b", dir_b.path()).await;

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

    assert!(a.toggle_pause().await);
    assert!(a.status().await.paused);
    assert!(!a.toggle_pause().await);
    assert!(!a.status().await.paused);

    a.shutdown().await;
    b.shutdown().await;
}
