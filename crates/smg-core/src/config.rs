//! User configuration, stored as `config.toml`.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::store::write_atomic;

/// Maximum size of content carried inline in an offer (checked on both sides).
pub const MAX_INLINE_BYTES: usize = 2 * 1024 * 1024;

const CONFIG_FILE: &str = "config.toml";
const MIN_EXPIRY_SECS: u64 = 10;
const MAX_EXPIRY_SECS: u64 = 600;
/// Default UDP port.
pub const DEFAULT_PORT: u16 = 47600;

/// The host name (`COMPUTERNAME`), or `"machine"` if it is unset or blank.
pub fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "machine".to_string())
}

/// When received files and large images are downloaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileTransfer {
    /// On paste (delayed clipboard formats).
    #[default]
    Differe,
    /// As soon as the offer arrives.
    Immediat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub device_name: String,
    pub port: u16,
    pub text_expiry_enabled: bool,
    pub text_expiry_secs: u64,
    pub excluded_apps: Vec<String>,
    pub manual_peers: Vec<SocketAddr>,
    pub file_transfer: FileTransfer,
    /// Set by [`Config::load`] when `config.toml` exists but could not be read or
    /// parsed (defaults are then in use). While that file is still there, `save`
    /// refuses to replace it. Never serialized.
    #[serde(skip)]
    pub invalid_on_disk: bool,
    /// Test-only expiry that bypasses the 10..=600 s bound (see `Config::with_text_expiry`).
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    #[serde(skip)]
    pub text_expiry_override: Option<Duration>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            device_name: default_device_name(),
            port: DEFAULT_PORT,
            text_expiry_enabled: true,
            text_expiry_secs: 60,
            excluded_apps: [
                "KeePass.exe",
                "KeePassXC.exe",
                "1Password.exe",
                "Bitwarden.exe",
            ]
            .map(String::from)
            .to_vec(),
            manual_peers: Vec::new(),
            file_transfer: FileTransfer::Differe,
            invalid_on_disk: false,
            #[cfg(feature = "test-util")]
            text_expiry_override: None,
        }
    }
}

impl Config {
    /// Loads `config.toml` from `dir`. A missing, unreadable or invalid file yields the
    /// defaults; the file is never modified. An existing but unusable file sets
    /// [`Config::invalid_on_disk`]. Out-of-range expiry is clamped to 10..=600 s; a
    /// blank `device_name` becomes [`default_device_name`] and port 0 the default port.
    pub fn load(dir: &Path) -> Self {
        let mut config = match std::fs::read_to_string(dir.join(CONFIG_FILE)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(_) => Config {
                invalid_on_disk: true,
                ..Config::default()
            },
            Ok(text) => toml::from_str::<Config>(&text).unwrap_or_else(|_| Config {
                invalid_on_disk: true,
                ..Config::default()
            }),
        };
        config.text_expiry_secs = config
            .text_expiry_secs
            .clamp(MIN_EXPIRY_SECS, MAX_EXPIRY_SECS);
        if config.device_name.trim().is_empty() {
            config.device_name = default_device_name();
        }
        if config.port == 0 {
            config.port = DEFAULT_PORT;
        }
        config
    }

    /// Writes `config.toml` into `dir` (created if needed), atomically. Refused
    /// (`InvalidData`) while the file that was invalid at load is still there, so
    /// the user's file is never replaced by defaults.
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let path = dir.join(CONFIG_FILE);
        if self.invalid_on_disk && path.symlink_metadata().is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "config.toml was invalid when loaded; not overwritten",
            ));
        }
        let text = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        write_atomic(&path, text.as_bytes())
    }

    /// Test helper: forces the lifetime of received text, ignoring the 10..=600 s
    /// bound and `text_expiry_enabled`. Never serialized.
    #[cfg(feature = "test-util")]
    pub fn with_text_expiry(mut self, d: Duration) -> Self {
        self.text_expiry_override = Some(d);
        self
    }

    /// Lifetime of received text, or `None` if expiry is disabled.
    pub fn text_expiry(&self) -> Option<Duration> {
        #[cfg(feature = "test-util")]
        if let Some(d) = self.text_expiry_override {
            return Some(d);
        }
        self.text_expiry_enabled
            .then(|| Duration::from_secs(self.text_expiry_secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = Config::default();
        assert_eq!(
            (c.port, c.text_expiry_enabled, c.text_expiry_secs),
            (47600, true, 60)
        );
        assert_eq!(c.text_expiry(), Some(Duration::from_secs(60)));
    }

    #[test]
    fn missing_or_invalid_file_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Config::load(dir.path()).port, 47600);
        std::fs::write(dir.path().join("config.toml"), "port = \"abc\"").unwrap();
        assert_eq!(Config::load(dir.path()).port, 47600);
        // The user's file is left untouched.
        assert_eq!(
            std::fs::read_to_string(dir.path().join("config.toml")).unwrap(),
            "port = \"abc\""
        );
    }

    #[test]
    fn invalid_file_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "port = \"abc\"").unwrap();
        let mut c = Config::load(dir.path());
        assert!(c.invalid_on_disk);
        c.manual_peers.push("10.0.0.1:47600".parse().unwrap());
        assert!(c.save(dir.path()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "port = \"abc\"");
        // Once the user removed the broken file, saving works again.
        std::fs::remove_file(&path).unwrap();
        c.save(dir.path()).unwrap();
        let reloaded = Config::load(dir.path());
        assert!(!reloaded.invalid_on_disk);
        assert_eq!(reloaded.manual_peers, c.manual_peers);
    }

    #[test]
    fn valid_or_missing_file_is_not_flagged() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!Config::load(dir.path()).invalid_on_disk);
        std::fs::write(dir.path().join("config.toml"), "port = 5000").unwrap();
        assert!(!Config::load(dir.path()).invalid_on_disk);
    }

    #[test]
    fn expiry_is_clamped_to_10_600() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "text_expiry_secs = 5").unwrap();
        assert_eq!(Config::load(dir.path()).text_expiry_secs, 10);
        std::fs::write(dir.path().join("config.toml"), "text_expiry_secs = 9999").unwrap();
        assert_eq!(Config::load(dir.path()).text_expiry_secs, 600);
    }

    #[test]
    fn empty_device_name_and_port_zero_are_replaced_at_load() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "device_name = \"  \"\nport = 0",
        )
        .unwrap();
        let c = Config::load(dir.path());
        assert_eq!(c.port, DEFAULT_PORT);
        assert!(!c.device_name.trim().is_empty());
        assert_eq!(c.device_name, default_device_name());
        assert!(!c.invalid_on_disk);
    }

    #[test]
    fn default_device_name_is_never_empty() {
        assert!(!default_device_name().is_empty());
    }

    #[test]
    fn disabled_expiry_is_none() {
        let c = Config {
            text_expiry_enabled: false,
            ..Config::default()
        };
        assert_eq!(c.text_expiry(), None);
    }

    #[test]
    fn missing_fields_take_defaults() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "port = 5000").unwrap();
        let c = Config::load(dir.path());
        assert_eq!(c.port, 5000);
        assert_eq!(c.text_expiry_secs, 60);
        assert!(c.excluded_apps.contains(&"KeePass.exe".to_string()));
    }

    #[test]
    fn save_then_load_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config {
            device_name: "mine".into(),
            port: 4242,
            manual_peers: vec!["192.168.1.5:47600".parse().unwrap()],
            ..Config::default()
        };
        c.save(&dir.path().join("nested")).unwrap();
        assert_eq!(Config::load(&dir.path().join("nested")), c);
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn test_expiry_override_wins_and_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::default().with_text_expiry(Duration::from_millis(200));
        assert_eq!(c.text_expiry(), Some(Duration::from_millis(200)));
        c.save(dir.path()).unwrap();
        assert_eq!(
            Config::load(dir.path()).text_expiry(),
            Some(Duration::from_secs(60))
        );
    }

    #[test]
    fn file_transfer_defaults_to_differe_and_loads_immediat() {
        assert_eq!(Config::default().file_transfer, FileTransfer::Differe);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "port = 5000").unwrap();
        assert_eq!(
            Config::load(dir.path()).file_transfer,
            FileTransfer::Differe
        );
        std::fs::write(
            dir.path().join("config.toml"),
            "file_transfer = \"immediat\"",
        )
        .unwrap();
        let c = Config::load(dir.path());
        assert_eq!(c.file_transfer, FileTransfer::Immediat);
        assert!(!c.invalid_on_disk);
        // Saved as written.
        c.save(dir.path()).unwrap();
        assert_eq!(
            Config::load(dir.path()).file_transfer,
            FileTransfer::Immediat
        );
    }

    #[test]
    fn unknown_file_transfer_makes_the_file_invalid() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "file_transfer = \"autre\"").unwrap();
        let c = Config::load(dir.path());
        assert!(c.invalid_on_disk);
        assert_eq!(c.file_transfer, FileTransfer::Differe);
        assert_eq!(c.port, DEFAULT_PORT);
    }

    #[test]
    fn max_inline_is_2_mib() {
        assert_eq!(MAX_INLINE_BYTES, 2 * 1024 * 1024);
    }
}
