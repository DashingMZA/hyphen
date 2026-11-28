//! A received membership log merged into a fresh one: without a valid
//! signature nothing can define a group or add a member.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use hyphen_core::membership::Membership;
use hyphen_proto::v1::MembershipSync;

fuzz_target!(|data: &[u8]| {
    if let Ok(sync) = MembershipSync::decode(data) {
        let mut log = Membership::empty();
        let _ = log.merge(sync.entries);
        // Random data cannot carry a valid Ed25519 signature: no group.
        assert!(log.group_id().is_none());
        assert!(log.active_members().is_empty());
    }
});
