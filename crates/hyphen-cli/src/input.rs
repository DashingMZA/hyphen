//! Line reader for the console whose buffers are wiped: a typed line may hold a
//! pairing code.
//!
//! Every buffer owned here is zeroized: the read chunk after each read, the
//! pending bytes (grown by copying into a new zeroizing buffer, so no stale
//! copy is left by a reallocation) and the returned line (`Zeroizing`). What
//! this module cannot reach stays: Tokio's own stdin buffer (on its blocking
//! thread) and the Windows console input buffer.

use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::{Zeroize, Zeroizing};

const CHUNK: usize = 512;

pub struct ZeroizingLines<R> {
    reader: R,
    pending: Zeroizing<Vec<u8>>,
    eof: bool,
}

impl<R: AsyncRead + Unpin> ZeroizingLines<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            pending: Zeroizing::new(Vec::with_capacity(CHUNK)),
            eof: false,
        }
    }

    /// The next line without its `\n` (or `\r\n`), `None` at end of input. A
    /// final line without a newline is returned too. Invalid UTF-8 is an
    /// `InvalidData` error, as with `AsyncBufReadExt::lines`.
    pub async fn next_line(&mut self) -> std::io::Result<Option<Zeroizing<String>>> {
        loop {
            if let Some(pos) = self.pending.iter().position(|b| *b == b'\n') {
                return self.take_line(pos, pos + 1).map(Some);
            }
            if self.eof {
                if self.pending.is_empty() {
                    return Ok(None);
                }
                let len = self.pending.len();
                return self.take_line(len, len).map(Some);
            }
            let mut chunk = [0u8; CHUNK];
            let n = self.reader.read(&mut chunk).await;
            let n = match n {
                Ok(n) => n,
                Err(e) => {
                    chunk.zeroize();
                    return Err(e);
                }
            };
            if n == 0 {
                self.eof = true;
            } else {
                self.append(&chunk[..n]);
            }
            chunk.zeroize();
        }
    }

    /// Appends without letting `Vec` reallocate in place of us: a larger
    /// zeroizing buffer takes the bytes and the old one is wiped on drop.
    fn append(&mut self, bytes: &[u8]) {
        let needed = self.pending.len() + bytes.len();
        if needed > self.pending.capacity() {
            let mut bigger =
                Zeroizing::new(Vec::with_capacity(needed.max(2 * self.pending.capacity())));
            bigger.extend_from_slice(&self.pending);
            self.pending = bigger;
        }
        self.pending.extend_from_slice(bytes);
    }

    /// Removes `consumed` bytes from the front; the line is the first `end`.
    fn take_line(&mut self, end: usize, consumed: usize) -> std::io::Result<Zeroizing<String>> {
        let mut line_end = end;
        if line_end > 0 && self.pending[line_end - 1] == b'\r' {
            line_end -= 1;
        }
        let line = std::str::from_utf8(&self.pending[..line_end])
            .map(|s| Zeroizing::new(s.to_string()))
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "stdin is not valid UTF-8")
            });
        // Shift the rest to the front, then wipe the tail left behind.
        let len = self.pending.len();
        self.pending.copy_within(consumed..len, 0);
        self.pending[len - consumed..].zeroize();
        self.pending.truncate(len - consumed);
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn all_lines(input: &[u8]) -> Vec<String> {
        let mut lines = ZeroizingLines::new(input);
        let mut out = Vec::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            out.push(line.to_string());
        }
        out
    }

    #[tokio::test]
    async fn splits_lines_like_lines() {
        assert_eq!(
            all_lines(b"join 1 123 456\r\npeers\n\nlast").await,
            ["join 1 123 456", "peers", "", "last"]
        );
        assert!(all_lines(b"").await.is_empty());
        let long = "x".repeat(3 * CHUNK + 7);
        assert_eq!(
            all_lines(format!("{long}\nok\n").as_bytes()).await,
            [long.as_str(), "ok"]
        );
    }

    #[tokio::test]
    async fn consumed_bytes_are_wiped_from_the_buffer() {
        let mut lines = ZeroizingLines::new(&b"123456\nab"[..]);
        assert_eq!(lines.next_line().await.unwrap().unwrap().as_str(), "123456");
        // Only "ab" is left; the spare capacity holds no digit of the code.
        assert_eq!(lines.pending.as_slice(), b"ab");
        let spare = unsafe {
            std::slice::from_raw_parts(lines.pending.as_ptr(), lines.pending.capacity().min(9))
        };
        assert!(!spare.iter().any(u8::is_ascii_digit), "{spare:?}");
    }

    #[tokio::test]
    async fn invalid_utf8_is_an_error() {
        let mut lines = ZeroizingLines::new(&b"\xff\n"[..]);
        let err = lines.next_line().await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
