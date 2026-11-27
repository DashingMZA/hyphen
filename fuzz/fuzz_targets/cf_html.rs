//! "HTML Format" and "Rich Text Format" clipboard blocks.
#![no_main]

use libfuzzer_sys::fuzz_target;
use smg_core::clipboard::html::{parse_cf_html, parse_rtf_block};
use smg_core::clipboard::is_rtf;

fuzz_target!(|data: &[u8]| {
    if let Some(html) = parse_cf_html(data) {
        assert!(html.is_valid());
        assert!(html.fragment.end <= html.markup.len());
    }
    if let Some(rtf) = parse_rtf_block(data) {
        assert!(is_rtf(&rtf));
    }
});
