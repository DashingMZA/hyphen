//! A local CF_DIB / CF_DIBV5 block.
#![no_main]

use libfuzzer_sys::fuzz_target;
use hyphen_core::clipboard::image::{dib_to_rgba, dimensions_allowed};

fuzz_target!(|data: &[u8]| {
    if let Ok(img) = dib_to_rgba(data) {
        assert!(dimensions_allowed(img.width, img.height));
        assert_eq!(
            img.pixels.len(),
            img.width as usize * img.height as usize * 4
        );
    }
});
