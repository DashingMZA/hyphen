//! A received control message: framing, then the decode and the sync engine.
#![no_main]

use std::sync::OnceLock;
use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use prost::Message;
use hyphen_core::config::Config;
use hyphen_core::identity::DeviceId;
use hyphen_core::sync::{SyncConfig, SyncEngine, SyncInput};
use hyphen_proto::v1::{envelope::Body, Envelope};

/// One runtime for the whole run (building one per input would dominate).
fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    // Framing: the announced length is checked before anything is allocated.
    let mut framed = data;
    let _ = runtime().block_on(hyphen_proto::read_frame(&mut framed));

    let Ok(env) = Envelope::decode(data) else {
        return;
    };
    // A decoded envelope re-encodes and decodes to itself.
    assert_eq!(
        Envelope::decode(env.encode_to_vec().as_slice()).ok(),
        Some(env.clone())
    );
    if let Some(Body::Offer(offer)) = env.body {
        let me = DeviceId([0xAA; 32]);
        // Large files not blocked by policy: large offers are reached too.
        let mut engine = SyncEngine::new(SyncConfig::from_config(me, &Config::default(), false));
        let from = DeviceId([1; 32]);
        let _ = engine.handle(
            SyncInput::Remote { from, offer },
            Instant::now(),
            1_800_000_000_000,
        );
    }
});
