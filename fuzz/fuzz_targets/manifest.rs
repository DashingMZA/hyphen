//! A received file list and image reference.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use smg_core::transfer::manifest::FileManifest;
use smg_core::transfer::{ImageRef, MAX_TRANSFER_BYTES};
use smg_proto::v1::{FileList, ImageRef as WireImage};

fuzz_target!(|data: &[u8]| {
    if let Ok(list) = FileList::decode(data) {
        if let Ok(m) = FileManifest::from_proto(&list) {
            assert!(m.total_bytes() <= MAX_TRANSFER_BYTES);
            assert_eq!(m.to_proto(), list);
        }
    }
    if let Ok(wire) = WireImage::decode(data) {
        if let Some(r) = ImageRef::from_proto(&wire) {
            assert!((1..=MAX_TRANSFER_BYTES).contains(&r.size));
        }
    }
});
