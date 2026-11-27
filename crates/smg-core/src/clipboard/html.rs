//! Pure codecs for the Windows "HTML Format" (CF_HTML) and "Rich Text Format" clipboard blocks.

use super::{Html, MAX_SOURCE_URL_BYTES, is_rtf};
use crate::config::MAX_INLINE_BYTES;

/// Largest "HTML Format" block that is parsed (2 MiB of markup + header room).
pub const MAX_CF_HTML_BYTES: usize = MAX_INLINE_BYTES + 4096;
/// Largest "Rich Text Format" block that is read (2 MiB + NUL).
pub const MAX_RTF_BLOCK_BYTES: usize = MAX_INLINE_BYTES + 1;

const START_COMMENT: &str = "<!--StartFragment-->";
const END_COMMENT: &str = "<!--EndFragment-->";

/// Decimal header value; `-1` or anything unparsable is absent.
fn parse_offset(value: &str) -> Option<usize> {
    value.trim().parse::<usize>().ok()
}

/// Parses a Windows "HTML Format" block. `None` when it cannot yield valid HTML.
///
/// Header offsets written by applications are often wrong, so every inconsistency falls back
/// (to the fragment comments, then to the whole markup) instead of failing.
pub fn parse_cf_html(block: &[u8]) -> Option<Html> {
    // GlobalSize may round the block up: stop at the first NUL.
    let block = &block[..block.iter().position(|&b| b == 0).unwrap_or(block.len())];
    if block.len() > MAX_CF_HTML_BYTES {
        return None;
    }
    let header_len = block.iter().position(|&b| b == b'<')?;
    let header = String::from_utf8_lossy(&block[..header_len]);

    let (mut start_html, mut end_html) = (None, None);
    let (mut start_frag, mut end_frag) = (None, None);
    let mut source_url = None;
    for line in header.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key {
            "StartHTML" => start_html = parse_offset(value),
            "EndHTML" => end_html = parse_offset(value),
            "StartFragment" => start_frag = parse_offset(value),
            "EndFragment" => end_frag = parse_offset(value),
            "SourceURL" => source_url = Some(value),
            _ => {}
        }
    }

    let mut start_html = start_html.unwrap_or(header_len);
    let mut end_html = end_html.unwrap_or(block.len());
    if !(header_len <= start_html && start_html < end_html && end_html <= block.len()) {
        start_html = header_len;
        end_html = block.len();
    }
    let markup = std::str::from_utf8(&block[start_html..end_html]).ok()?;

    let fragment = offsets_fragment(markup, start_html, start_frag, end_frag)
        .or_else(|| comments_fragment(markup))
        .unwrap_or(0..markup.len());

    let source_url = source_url
        .filter(|u| {
            !u.is_empty() && u.len() <= MAX_SOURCE_URL_BYTES && !u.chars().any(char::is_control)
        })
        .map(str::to_owned);

    let html = Html {
        markup: markup.to_owned(),
        fragment,
        source_url,
    };
    html.is_valid().then_some(html)
}

/// Fragment from the header offsets (absolute in the block), if consistent with the markup.
fn offsets_fragment(
    markup: &str,
    start_html: usize,
    start_frag: Option<usize>,
    end_frag: Option<usize>,
) -> Option<std::ops::Range<usize>> {
    let start = start_frag?.checked_sub(start_html)?;
    let end = end_frag?.checked_sub(start_html)?;
    (start <= end
        && end <= markup.len()
        && markup.is_char_boundary(start)
        && markup.is_char_boundary(end))
    .then_some(start..end)
}

/// Fragment between the `<!--StartFragment-->` and the next `<!--EndFragment-->` comments.
fn comments_fragment(markup: &str) -> Option<std::ops::Range<usize>> {
    let start = markup.find(START_COMMENT)? + START_COMMENT.len();
    let end = start + markup[start..].find(END_COMMENT)?;
    Some(start..end)
}

/// Encodes the pivot as a NUL-terminated "HTML Format" block. `html` must be valid.
pub fn encode_cf_html(html: &Html) -> Vec<u8> {
    debug_assert!(html.is_valid());
    let url_line = html
        .source_url
        .as_ref()
        .map(|u| format!("SourceURL:{u}\r\n"))
        .unwrap_or_default();
    let header = |start_html: usize, end_html: usize, start_frag: usize, end_frag: usize| {
        format!(
            "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\n\
             StartFragment:{start_frag:010}\r\nEndFragment:{end_frag:010}\r\n{url_line}"
        )
    };
    // The numbers have a fixed width, so the header length does not depend on them.
    let start_html = header(0, 0, 0, 0).len();

    let markup = &html.markup;
    let frag = html.fragment.clone();
    let (body, start_frag, end_frag) = if markup.contains(START_COMMENT) {
        (
            markup.clone(),
            start_html + frag.start,
            start_html + frag.end,
        )
    } else {
        let start_frag = start_html + frag.start + START_COMMENT.len();
        let end_frag = start_frag + (frag.end - frag.start);
        let body = format!(
            "{}{START_COMMENT}{}{END_COMMENT}{}",
            &markup[..frag.start],
            &markup[frag.clone()],
            &markup[frag.end..]
        );
        (body, start_frag, end_frag)
    };
    let end_html = start_html + body.len();

    let mut out = header(start_html, end_html, start_frag, end_frag).into_bytes();
    out.extend_from_slice(body.as_bytes());
    out.push(0);
    out
}

/// "Rich Text Format" block -> pivot: cut at the first NUL, `None` unless `is_rtf`.
pub fn parse_rtf_block(block: &[u8]) -> Option<Vec<u8>> {
    let rtf = &block[..block.iter().position(|&b| b == 0).unwrap_or(block.len())];
    is_rtf(rtf).then(|| rtf.to_vec())
}

/// Pivot -> block: the bytes plus a terminating NUL.
pub fn encode_rtf_block(rtf: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rtf.len() + 1);
    out.extend_from_slice(rtf);
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const CHROME_MARKUP: &str = "<html><body>\r\n<!--StartFragment--><b>h\u{e9}llo</b><!--EndFragment-->\r\n</body>\r\n</html>";

    /// Chrome-style block with exact offsets; `start_frag` / `end_frag` override the
    /// absolute fragment offsets written in the header.
    fn chrome_block_with(start_frag: Option<usize>, end_frag: Option<usize>) -> Vec<u8> {
        let url = "SourceURL:https://ex.org/a\r\n";
        let fixed = "Version:0.9\r\nStartHTML:0000000000\r\nEndHTML:0000000000\r\nStartFragment:0000000000\r\nEndFragment:0000000000\r\n";
        let start_html = fixed.len() + url.len();
        let end_html = start_html + CHROME_MARKUP.len();
        let sf = start_html + CHROME_MARKUP.find(START_COMMENT).unwrap() + START_COMMENT.len();
        let ef = start_html + CHROME_MARKUP.find(END_COMMENT).unwrap();
        let (sf, ef) = (start_frag.unwrap_or(sf), end_frag.unwrap_or(ef));
        let mut block = format!(
            "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\nStartFragment:{sf:010}\r\nEndFragment:{ef:010}\r\n{url}{CHROME_MARKUP}"
        )
        .into_bytes();
        block.extend_from_slice(b"\0\0\0");
        block
    }

    fn chrome_block() -> Vec<u8> {
        chrome_block_with(None, None)
    }

    #[test]
    fn chrome_block_parses() {
        let h = parse_cf_html(&chrome_block()).unwrap();
        assert_eq!(h.markup, CHROME_MARKUP);
        assert_eq!(&h.markup[h.fragment.clone()], "<b>héllo</b>");
        assert_eq!(h.source_url.as_deref(), Some("https://ex.org/a"));
        assert!(h.is_valid());
    }

    #[test]
    fn bogus_offsets_fall_back_to_comments_then_whole_markup() {
        let h = parse_cf_html(&chrome_block_with(Some(99_999), None)).unwrap();
        assert_eq!(&h.markup[h.fragment.clone()], "<b>héllo</b>");
        let h = parse_cf_html(&chrome_block_with(None, Some(5))).unwrap();
        assert_eq!(&h.markup[h.fragment.clone()], "<b>héllo</b>");

        let h = parse_cf_html(b"Version:0.9\r\nStartHTML:-1\r\n<p>x</p>").unwrap();
        assert_eq!(h.markup, "<p>x</p>");
        assert_eq!(h.fragment, 0..8);
        assert_eq!(h.source_url, None);
    }

    #[test]
    fn bogus_html_range_falls_back_to_header_and_block_length() {
        // EndHTML beyond the block, StartHTML inside the header.
        let block = b"Version:0.9\r\nStartHTML:0000000003\r\nEndHTML:0000999999\r\n<p>x</p>";
        let h = parse_cf_html(block).unwrap();
        assert_eq!(h.markup, "<p>x</p>");
        assert_eq!(h.fragment, 0..8);
    }

    #[test]
    fn offset_inside_a_multibyte_char_falls_back() {
        let block = chrome_block();
        let e_acute = block.windows(2).position(|w| w == "é".as_bytes()).unwrap();
        // EndFragment one byte into 'é'.
        let h = parse_cf_html(&chrome_block_with(None, Some(e_acute + 1))).unwrap();
        assert_eq!(&h.markup[h.fragment.clone()], "<b>héllo</b>");
    }

    #[test]
    fn unusable_blocks_are_none() {
        assert_eq!(parse_cf_html(b"Version:0.9\r\nno markup"), None);
        assert_eq!(parse_cf_html(b"Version:0.9\r\n<p>\xff\xfe</p>"), None);
        assert_eq!(parse_cf_html(b""), None);
        let mut huge = b"<p>".to_vec();
        huge.resize(MAX_CF_HTML_BYTES + 1, b'a');
        assert_eq!(parse_cf_html(&huge), None);
    }

    #[test]
    fn control_chars_in_source_url_are_dropped() {
        let h = parse_cf_html(b"Version:0.9\r\nSourceURL:a\x07b\r\n<p>x</p>").unwrap();
        assert_eq!(h.source_url, None);
        assert_eq!(h.markup, "<p>x</p>");
        let h = parse_cf_html(b"Version:0.9\r\nSourceURL:\r\n<p>x</p>").unwrap();
        assert_eq!(h.source_url, None);
    }

    fn random_html(rng: &mut Rng) -> Html {
        const PIECES: [&str; 7] = ["<p>", "</p>", "é", "€", "a", "\r\n", "<!-- x -->"];
        let mut markup = String::new();
        for _ in 0..1 + rng.below(12) {
            markup.push_str(PIECES[rng.below(PIECES.len())]);
        }
        let boundaries: Vec<usize> = (0..=markup.len())
            .filter(|&i| markup.is_char_boundary(i))
            .collect();
        let a = boundaries[rng.below(boundaries.len())];
        let b = boundaries[rng.below(boundaries.len())];
        Html {
            fragment: a.min(b)..a.max(b),
            markup,
            source_url: (rng.below(2) == 0).then(|| "https://h/p".to_owned()),
        }
    }

    #[test]
    fn encode_then_parse_keeps_fragment_and_url() {
        let mut rng = Rng(0x5eed);
        for _ in 0..1000 {
            let h = random_html(&mut rng);
            let back = parse_cf_html(&encode_cf_html(&h)).unwrap();
            assert_eq!(
                &back.markup[back.fragment.clone()],
                &h.markup[h.fragment.clone()],
                "{h:?}"
            );
            assert_eq!(back.source_url, h.source_url);
            assert!(back.is_valid());
        }
    }

    fn header_number(block: &[u8], key: &str) -> usize {
        let text = String::from_utf8_lossy(block);
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap_or_else(|| panic!("no {key}"));
        line.parse().unwrap()
    }

    #[test]
    fn encoded_offsets_are_exact() {
        let mut rng = Rng(0xfeed);
        for i in 0..200 {
            let mut h = random_html(&mut rng);
            if i % 3 == 0 {
                // Markup that already carries its own comments: used as written.
                h.markup = CHROME_MARKUP.to_owned();
                let s = h.markup.find(START_COMMENT).unwrap() + START_COMMENT.len();
                h.fragment = s..h.markup.find(END_COMMENT).unwrap();
            }
            let block = encode_cf_html(&h);
            let eh = header_number(&block, "EndHTML:");
            let sf = header_number(&block, "StartFragment:");
            let ef = header_number(&block, "EndFragment:");
            assert_eq!(&block[sf..ef], h.markup[h.fragment.clone()].as_bytes());
            assert_eq!(block[eh], 0);
            assert_eq!(block.len(), eh + 1);
            if !h.markup.contains(START_COMMENT) {
                assert_eq!(&block[sf - 20..sf], START_COMMENT.as_bytes());
                assert_eq!(&block[ef..ef + 18], END_COMMENT.as_bytes());
            }
        }
    }

    #[test]
    fn mutated_blocks_never_panic() {
        let mut rng = Rng(0xbad5eed);
        let base = chrome_block();
        for _ in 0..2000 {
            let mut b = base.clone();
            for _ in 0..1 + rng.below(4) {
                match rng.below(3) {
                    0 if !b.is_empty() => {
                        let i = rng.below(b.len());
                        b[i] ^= 1 << rng.below(8);
                    }
                    1 => b.truncate(rng.below(b.len() + 1)),
                    _ => {
                        let i = rng.below(b.len() + 1);
                        b.insert(i, rng.next() as u8);
                    }
                }
            }
            if let Some(h) = parse_cf_html(&b) {
                assert!(h.is_valid());
            }
        }
    }

    #[test]
    fn rtf_blocks() {
        assert_eq!(
            parse_rtf_block(b"{\\rtf1 x}\0\0"),
            Some(b"{\\rtf1 x}".to_vec())
        );
        assert_eq!(parse_rtf_block(b"plain\0"), None);
        assert_eq!(encode_rtf_block(b"{\\rtf1}"), b"{\\rtf1}\0");
    }
}
