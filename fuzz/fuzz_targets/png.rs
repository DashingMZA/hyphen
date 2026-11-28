//! A received or local PNG.
#![no_main]

use libfuzzer_sys::fuzz_target;
use hyphen_core::clipboard::image::{decode_png, dimensions_allowed, png_dimensions};

fuzz_target!(|data: &[u8]| {
    let _ = png_dimensions(data);
    if let Ok(img) = decode_png(data) {
        assert!(dimensions_allowed(img.width, img.height));
        assert_eq!(
            img.pixels.len(),
            img.width as usize * img.height as usize * 4
        );
    }
});
