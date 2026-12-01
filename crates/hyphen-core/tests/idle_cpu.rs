//! CPU budget of two idle, connected nodes. One test only, so the process is quiet.
//! Run with `cargo test -p hyphen-core --features test-util --test idle_cpu`.
#![cfg(all(windows, feature = "test-util"))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyphen_core::clipboard::fake::FakeClipboard;
use hyphen_core::config::Config;
use hyphen_core::node::{Node, NodeHandle, NodeOptions};
use hyphen_core::store::PlainProtector;
use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

async fn start(name: &str, dir: &std::path::Path) -> NodeHandle {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    Node::start(NodeOptions {
        data_dir: dir.to_path_buf(),
        config: Config {
            device_name: name.to_string(),
            ..Config::default()
        },
        bind,
        port_overridden: false,
        large_files_blocked: false,
        mdns: false,
        protector: Arc::new(PlainProtector),
        clipboard: FakeClipboard::new(),
    })
    .await
    .unwrap()
}

fn ticks(t: FILETIME) -> u64 {
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}

/// User + kernel time of this process so far.
fn cpu_time() -> Duration {
    let (mut created, mut exited, mut kernel, mut user) = Default::default();
    // SAFETY: the pseudo-handle of the current process needs no closing; the four
    // out-pointers are valid for the call.
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    }
    .unwrap();
    // FILETIME counts 100 ns units.
    Duration::from_nanos((ticks(kernel) + ticks(user)) * 100)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_cpu_time_is_negligible() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = start("a", da.path()).await;
    let b = start("b", db.path()).await;
    let code = a.open_pairing().await.unwrap();
    b.join(a.local_addr(), code.as_str()).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !a
        .members()
        .await
        .iter()
        .any(|m| m.info.id == b.device_id() && m.connected)
    {
        assert!(Instant::now() < deadline, "a and b never connected");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let before = cpu_time();
    tokio::time::sleep(Duration::from_secs(10)).await;
    let used = cpu_time() - before;
    eprintln!("idle CPU over 10 s: {used:?}");
    // 1 % of one core. Not tighter: process times tick in 15.625 ms steps and three
    // runs measured 0, 15.6 and 62.5 ms (QUIC keep-alives, test harness), so 50 ms
    // would be flaky.
    assert!(
        used <= Duration::from_millis(100),
        "{used:?} of CPU in 10 s"
    );
    a.shutdown().await;
    b.shutdown().await;
}
