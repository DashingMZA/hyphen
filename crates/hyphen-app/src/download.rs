//! The bounded download of an installer, without any UI library: the body goes to a
//! temporary file and is given up as soon as it is over the size cap, so a server
//! cannot make the application hold an endless package in memory or fill the disk.
//! Nothing here trusts the bytes: the caller verifies their signature.
//!
//! No error carries the URL (it may hold a token), also in its `Debug` form.

use std::io::{Read, Seek, Write};
use std::path::Path;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, ACCEPT};
use reqwest::{redirect, Url};

/// The largest installer the application downloads.
pub const MAX_INSTALLER_BYTES: u64 = 200 * 1024 * 1024;
/// Redirects followed for one download.
pub const MAX_REDIRECTS: usize = 10;

const USER_AGENT: &str = "hyphen-updater";
const TEMP_PREFIX: &str = "hyphen-maj-";

/// Why a download gave no package.
#[derive(Debug)]
pub enum FetchError {
    /// Over the cap. `announced`: the `Content-Length` that said so before any body
    /// byte was read; `None` when the bytes themselves went past the cap.
    TooLarge {
        announced: Option<u64>,
    },
    /// The server answered with a status that is not a success.
    Status(u16),
    Http(reqwest::Error),
    Io(std::io::Error),
}

impl From<reqwest::Error> for FetchError {
    fn from(e: reqwest::Error) -> Self {
        Self::Http(e.without_url())
    }
}

impl From<std::io::Error> for FetchError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Why the redirect to `next` is not followed; `previous`: the URLs already
/// requested, the original one first. At most [`MAX_REDIRECTS`] hops, and a chain
/// that went through `https` never goes back to plain text.
pub fn redirect_refusal(previous: &[Url], next: &Url) -> Option<&'static str> {
    if previous.len() > MAX_REDIRECTS {
        Some("more than 10 redirects")
    } else if next.scheme() != "https" && previous.iter().any(|url| url.scheme() == "https") {
        Some("redirect from https to http refused")
    } else {
        None
    }
}

/// The client of the downloads, to complete (proxy, extra headers) before building:
/// user agent « hyphen-updater », `Accept: application/octet-stream` (GitHub gives
/// the bytes of a release asset only then), `timeout` for the whole request, body
/// included, and the redirects of [`redirect_refusal`]. The proxy is the HTTP
/// library's default (the `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` variables).
pub fn client_builder(timeout: Duration) -> reqwest::ClientBuilder {
    let accept =
        HeaderMap::from_iter([(ACCEPT, HeaderValue::from_static("application/octet-stream"))]);
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .default_headers(accept)
        .timeout(timeout)
        .redirect(redirect::Policy::custom(|attempt| {
            match redirect_refusal(attempt.previous(), attempt.url()) {
                Some(reason) => attempt.error(reason),
                None => attempt.follow(),
            }
        }))
}

/// [`client_builder`], built.
pub fn client(timeout: Duration) -> reqwest::Result<reqwest::Client> {
    client_builder(timeout).build()
}

/// GETs `url` and streams the body into a fresh temporary file in `dir` (prefix
/// « hyphen-maj- », deleted on drop). A `Content-Length` over `cap` fails before any
/// body byte is read; a running count past `cap` aborts at once (the file is
/// removed). Returns the file and its length.
pub async fn fetch_bounded(
    client: &reqwest::Client,
    url: &str,
    cap: u64,
    dir: &Path,
) -> Result<(tempfile::NamedTempFile, u64), FetchError> {
    let mut response = client.get(url).send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(FetchError::Status(status.as_u16()));
    }
    if let Some(announced) = response.content_length().filter(|&length| length > cap) {
        return Err(FetchError::TooLarge {
            announced: Some(announced),
        });
    }
    let mut file = tempfile::Builder::new()
        .prefix(TEMP_PREFIX)
        .tempfile_in(dir)?;
    let mut length = 0u64;
    while let Some(chunk) = response.chunk().await? {
        // Counted before it is written: the file never goes past the cap.
        length = length.saturating_add(chunk.len() as u64);
        if length > cap {
            return Err(FetchError::TooLarge { announced: None });
        }
        file.write_all(&chunk)?;
    }
    file.flush()?;
    Ok((file, length))
}

/// Reads the whole of `file`, from its start, if it holds at most `cap` bytes (a
/// longer file is [`FetchError::TooLarge`]; no more than `cap` + 1 bytes are read).
pub fn read_capped(file: &mut std::fs::File, cap: u64) -> Result<Vec<u8>, FetchError> {
    file.rewind()?;
    // The size is only a hint for the allocation: the read itself is bounded.
    let hint = file.metadata()?.len().min(cap);
    let mut bytes = Vec::with_capacity(usize::try_from(hint).unwrap_or(0));
    file.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(FetchError::TooLarge { announced: None });
    }
    Ok(bytes)
}
