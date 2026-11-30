//! The bounded requests of an update, without any UI library: the manifest is read
//! into memory and the installer into a temporary file, and each is given up as soon
//! as it is over its size cap or too slow, so a server cannot make the application
//! hold an endless answer in memory, fill the disk or wait for ever. Nothing here
//! trusts the bytes: the caller verifies the installer's signature.
//!
//! No error carries the URL (it may hold a token), also in its `Debug` form.

use std::io::{Read, Seek, Write};
use std::path::Path;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, ACCEPT};
use reqwest::{redirect, StatusCode, Url};

/// The largest installer the application downloads.
pub const MAX_INSTALLER_BYTES: u64 = 200 * 1024 * 1024;
/// The largest update manifest (`latest.json`) the application reads.
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// Redirects followed for one request.
pub const MAX_REDIRECTS: usize = 10;
/// The whole installer download, at most (200 MiB then needs about 1 Mbit/s).
pub const INSTALLER_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Age from which a temporary download is a leftover (longer than any download).
pub const STALE_DOWNLOAD_AGE: Duration = Duration::from_secs(3600);

const USER_AGENT: &str = "hyphen-updater";
const TEMP_PREFIX: &str = "hyphen-maj-";

/// The time limits of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// To open a connection.
    pub connect: Duration,
    /// Without receiving anything: from the request to the answer's headers, then
    /// between two pieces of the body.
    pub idle: Duration,
    /// For the whole request, redirects and body included.
    pub total: Duration,
}

impl Timeouts {
    /// The manifest, a small document. Each partial limit is shorter than the
    /// whole, so that it can act first.
    pub const MANIFEST: Self = Self {
        connect: Duration::from_secs(15),
        idle: Duration::from_secs(20),
        total: Duration::from_secs(30),
    };
    /// The installer: a slow line may take long, a silent server is given up.
    pub const INSTALLER: Self = Self {
        connect: Duration::from_secs(30),
        idle: Duration::from_secs(60),
        total: INSTALLER_TIMEOUT,
    };
}

/// Why a request gave nothing.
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

/// The client of the update's requests, to complete (proxy, extra headers) before
/// building: user agent « hyphen-updater », `Accept: application/octet-stream`
/// unless a request says otherwise (GitHub gives the bytes of a release asset only
/// then), the limits of `timeouts` and the redirects of [`redirect_refusal`]. The
/// proxy is the HTTP library's default (the `HTTP_PROXY` / `HTTPS_PROXY` /
/// `NO_PROXY` variables).
pub fn client_builder(timeouts: Timeouts) -> reqwest::ClientBuilder {
    let accept =
        HeaderMap::from_iter([(ACCEPT, HeaderValue::from_static("application/octet-stream"))]);
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .default_headers(accept)
        .connect_timeout(timeouts.connect)
        .read_timeout(timeouts.idle)
        .timeout(timeouts.total)
        .redirect(redirect::Policy::custom(|attempt| {
            match redirect_refusal(attempt.previous(), attempt.url()) {
                Some(reason) => attempt.error(reason),
                None => attempt.follow(),
            }
        }))
}

/// [`client_builder`], built.
pub fn client(timeouts: Timeouts) -> reqwest::Result<reqwest::Client> {
    client_builder(timeouts).build()
}

/// Sends `request`: the answer, if its status is a success and the length it
/// announces is within `cap`. No body byte is read yet.
async fn send_capped(
    request: reqwest::RequestBuilder,
    cap: u64,
) -> Result<reqwest::Response, FetchError> {
    let response = request.send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(FetchError::Status(status.as_u16()));
    }
    if let Some(announced) = response.content_length().filter(|&length| length > cap) {
        return Err(FetchError::TooLarge {
            announced: Some(announced),
        });
    }
    Ok(response)
}

/// GETs the JSON document at `url` into memory, at most `cap` bytes (refused from
/// its `Content-Length`, or as soon as the bytes received go past `cap`). `None`:
/// the server answered `204 No Content`.
pub async fn fetch_manifest(
    client: &reqwest::Client,
    url: &str,
    cap: u64,
) -> Result<Option<Vec<u8>>, FetchError> {
    let request = client.get(url).header(ACCEPT, "application/json");
    let mut response = send_capped(request, cap).await?;
    if response.status() == StatusCode::NO_CONTENT {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if (body.len() as u64).saturating_add(chunk.len() as u64) > cap {
            return Err(FetchError::TooLarge { announced: None });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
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
    let mut response = send_capped(client.get(url), cap).await?;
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

/// Removes the files of `dir` that [`fetch_bounded`] created (prefix
/// « hyphen-maj- ») and last wrote at least `min_age` ago: a process killed during a
/// download leaves one behind. Folders, links and other names are left alone; what
/// cannot be read or removed is skipped. Returns the number of files removed.
pub fn remove_stale_downloads(dir: &Path, min_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|name| name.starts_with(TEMP_PREFIX))
        {
            continue;
        }
        // The entry's own metadata: a link is not followed.
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let stale = metadata.is_file()
            && metadata
                .modified()
                .ok()
                .and_then(|written| written.elapsed().ok())
                .is_some_and(|age| age >= min_age);
        if stale && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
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
