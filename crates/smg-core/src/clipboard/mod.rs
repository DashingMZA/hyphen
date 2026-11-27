//! Clipboard model types and the platform-independent `Clipboard` trait.

use std::fmt;
use std::io;

use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroize;

#[cfg(any(test, feature = "test-util"))]
pub mod fake;
pub mod windows;

/// Identifier of an offer (16 random bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct OfferId(pub [u8; 16]);

/// Clipboard content. Never printed by `Debug`; text is wiped on drop.
#[derive(Clone, PartialEq, Default)]
pub struct ClipboardContent {
    pub text: Option<String>,
}

impl fmt::Debug for ClipboardContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardContent")
            .field("text_len", &self.text.as_ref().map_or(0, |t| t.len()))
            .finish()
    }
}

impl Drop for ClipboardContent {
    fn drop(&mut self) {
        if let Some(text) = &mut self.text {
            text.zeroize();
        }
    }
}

/// Privacy markers set by the application that owns the clipboard content.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Markers {
    pub exclude_monitor: bool,
    pub viewer_ignore: bool,
    pub history_disabled: bool,
    pub cloud_disabled: bool,
}

impl Markers {
    pub fn any(&self) -> bool {
        self.exclude_monitor || self.viewer_ignore || self.history_disabled || self.cloud_disabled
    }
}

/// One observed clipboard change.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClipboardSnapshot {
    pub seq: u32,
    pub content: ClipboardContent,
    pub markers: Markers,
    /// Set when the content was written by us from a remote offer.
    pub origin: Option<OfferId>,
    pub owner_exe: Option<String>,
    /// The text is too large to be shared (it was not even decoded; `content.text`
    /// is then `None`). Independent of `markers`.
    pub oversized: bool,
}

pub trait Clipboard: Send + Sync + 'static {
    /// Call once. Yields one snapshot per clipboard change.
    fn watch(&self) -> UnboundedReceiver<ClipboardSnapshot>;
    /// Writes received content, tagged with its origin. Returns the sequence number obtained.
    /// Takes the content by value so the adapter can move it, not copy it.
    fn write_remote(&self, offer: OfferId, content: ClipboardContent) -> io::Result<u32>;
    /// Clears the clipboard only if it still holds this offer.
    fn clear_if_origin(&self, offer: OfferId) -> io::Result<bool>;
    /// Clears the clipboard if it holds content we wrote from any offer (origin tag
    /// present, whatever its value): received text left over by a previous run.
    fn clear_if_any_origin(&self) -> io::Result<bool>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_debug_never_prints_text() {
        let d = format!(
            "{:?}",
            ClipboardContent {
                text: Some("s3cret".into())
            }
        );
        assert!(!d.contains("s3cret") && d.contains('6'));
    }

    #[test]
    fn markers_any_reports_every_flag() {
        assert!(!Markers::default().any());
        assert!(Markers {
            exclude_monitor: true,
            ..Default::default()
        }
        .any());
        assert!(Markers {
            viewer_ignore: true,
            ..Default::default()
        }
        .any());
        assert!(Markers {
            history_disabled: true,
            ..Default::default()
        }
        .any());
        assert!(Markers {
            cloud_disabled: true,
            ..Default::default()
        }
        .any());
    }
}
