//! User configuration, stored as `config.toml`. Fields missing from the file
//! take their defaults, so a file written by an older version still loads.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::identity::DeviceId;
use crate::store::write_atomic;
use crate::transfer::MAX_TRANSFER_BYTES;

/// Maximum size of content carried inline in an offer (checked on both sides).
pub const MAX_INLINE_BYTES: usize = 2 * 1024 * 1024;

const CONFIG_FILE: &str = "config.toml";
const MIN_EXPIRY_SECS: u64 = 10;
const MAX_EXPIRY_SECS: u64 = 600;
/// Default UDP port.
pub const DEFAULT_PORT: u16 = 47600;
/// Smallest user-selectable file size cap, in MiB.
pub const MIN_FILE_CAP_MIB: u32 = 1;
/// Largest user-selectable file size cap, in MiB.
pub const MAX_FILE_CAP_MIB: u32 = 50;
/// Smallest zoom of the settings window, in percent.
pub const MIN_ZOOM_PERCENT: u16 = 50;
/// Largest zoom of the settings window, in percent.
pub const MAX_ZOOM_PERCENT: u16 = 200;
/// Zoom of the settings window by default, in percent.
pub const DEFAULT_ZOOM_PERCENT: u16 = 100;
/// Most excluded-application entries kept.
pub const MAX_EXCLUDED_APPS: usize = 100;
/// Longest excluded-application entry kept, in characters.
pub const MAX_EXCLUDED_APP_LEN: usize = 260;
/// Longest `language` tag kept, in characters.
const MAX_LANGUAGE_LEN: usize = 35;
/// Most `disabled_peers` entries kept.
pub const MAX_DISABLED_PEERS: usize = 1000;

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
    /// Start with Windows.
    pub autostart: bool,
    /// Largest file or image offer accepted or sent, in MiB (1..=50).
    pub file_cap_mib: u32,
    /// Share text only (no images or files).
    pub text_only: bool,
    /// Large files: file copies over `file_cap_mib` are offered, and received
    /// ones accepted, for pasting in Explorer. Off: they are refused on both
    /// sides. The organization's policy can switch it off whatever this says
    /// ([`Config::large_files_on`]).
    pub large_files: bool,
    /// «Exiger un appairage direct»: the user's setting. The node applies it to the
    /// trust stored with the group (`group.pb`, where the approvals live, never
    /// here): changes of machines not approved wait, and sharing is off with them.
    /// An unreadable `config.toml` leaves the stored trust as it is.
    pub require_direct_pairing: bool,
    /// Lowercase hex ids of the peers sharing is switched off for.
    pub disabled_peers: Vec<String>,
    /// Show a notification when content is received.
    pub notify_received: bool,
    /// Check for updates.
    pub updates_enabled: bool,
    /// The one-time Deskflow reminder was shown.
    pub deskflow_reminder_shown: bool,
    /// Language of the application's texts (a tag such as `en` or `fr`); empty:
    /// follow the Windows display language. The command-line tool ignores it.
    pub language: String,
    /// Zoom of the application's settings window, in percent (50..=200). 100 is
    /// the size the window was drawn for; the command-line tool ignores it.
    pub zoom_percent: u16,
    /// Set by [`Config::load`] when `config.toml` exists but could not be read or
    /// parsed (defaults are then in use). While that file is still there, `save`
    /// refuses to replace it, and the node starts paused (its `disabled_peers`,
    /// `text_only` and `require_direct_pairing` were lost). Never serialized.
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
            autostart: true,
            file_cap_mib: MAX_FILE_CAP_MIB,
            text_only: false,
            large_files: true,
            require_direct_pairing: false,
            disabled_peers: Vec::new(),
            notify_received: false,
            updates_enabled: true,
            deskflow_reminder_shown: false,
            language: String::new(),
            zoom_percent: DEFAULT_ZOOM_PERCENT,
            invalid_on_disk: false,
            #[cfg(feature = "test-util")]
            text_expiry_override: None,
        }
    }
}

impl Config {
    /// Loads `config.toml` from `dir`. A missing, unreadable or invalid file yields the
    /// defaults; the file is never modified. An existing but unusable file sets
    /// [`Config::invalid_on_disk`]. The result always goes through
    /// [`Config::normalized`], which lists the rules applied (clamps, blank name, port 0,
    /// excluded apps, disabled peers).
    pub fn load(dir: &Path) -> Self {
        let config = match std::fs::read_to_string(dir.join(CONFIG_FILE)) {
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
        config.normalized()
    }

    /// The rules [`Config::load`] applies, also used when settings are changed at
    /// runtime: expiry clamped to 10..=600 s, blank name becomes [`default_device_name`],
    /// port 0 the default port, `file_cap_mib` clamped to 1..=50, excluded apps trimmed
    /// (blanks, case-insensitive duplicates and entries over 260 characters removed, at
    /// most 100 kept), `disabled_peers` limited to valid ids, lowercased and deduplicated,
    /// `language` trimmed and emptied if over 35 characters, `zoom_percent` clamped to
    /// 50..=200.
    pub fn normalized(mut self) -> Config {
        self.text_expiry_secs = self
            .text_expiry_secs
            .clamp(MIN_EXPIRY_SECS, MAX_EXPIRY_SECS);
        if self.device_name.trim().is_empty() {
            self.device_name = default_device_name();
        }
        if self.port == 0 {
            self.port = DEFAULT_PORT;
        }
        self.file_cap_mib = self.file_cap_mib.clamp(MIN_FILE_CAP_MIB, MAX_FILE_CAP_MIB);
        self.zoom_percent = self.zoom_percent.clamp(MIN_ZOOM_PERCENT, MAX_ZOOM_PERCENT);
        self.language = match self.language.trim() {
            tag if tag.chars().count() <= MAX_LANGUAGE_LEN => tag.to_string(),
            _ => String::new(),
        };

        let mut seen = HashSet::new();
        self.excluded_apps = std::mem::take(&mut self.excluded_apps)
            .into_iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty() && a.chars().count() <= MAX_EXCLUDED_APP_LEN)
            .filter(|a| seen.insert(a.to_lowercase()))
            .take(MAX_EXCLUDED_APPS)
            .collect();

        let mut seen = HashSet::new();
        self.disabled_peers = std::mem::take(&mut self.disabled_peers)
            .into_iter()
            .filter_map(|p| DeviceId::from_hex(p.trim()))
            .map(|id| id.to_hex())
            .filter(|h| seen.insert(h.clone()))
            .take(MAX_DISABLED_PEERS)
            .collect();
        self
    }

    /// `file_cap_mib` MiB in bytes, never above [`MAX_TRANSFER_BYTES`].
    pub fn file_cap_bytes(&self) -> u64 {
        (u64::from(self.file_cap_mib) * 1024 * 1024).min(MAX_TRANSFER_BYTES)
    }

    /// Whether large files are on: the setting, unless the organization's policy
    /// switches them off (`blocked`).
    pub fn large_files_on(&self, blocked: bool) -> bool {
        self.large_files && !blocked
    }

    /// Whether sharing with `id` is switched off.
    pub fn sharing_disabled(&self, id: &DeviceId) -> bool {
        let hex = id.to_hex();
        self.disabled_peers
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(&hex))
    }

    /// The valid ids in `disabled_peers`.
    pub fn disabled_peer_ids(&self) -> HashSet<DeviceId> {
        self.disabled_peers
            .iter()
            .filter_map(|p| DeviceId::from_hex(p.trim()))
            .collect()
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
    fn large_files_defaults_to_true_and_loads_false() {
        assert!(Config::default().large_files);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "port = 5000").unwrap();
        assert!(Config::load(dir.path()).large_files, "absent: on");
        std::fs::write(dir.path().join("config.toml"), "large_files = false").unwrap();
        let c = Config::load(dir.path());
        assert!(!c.large_files && !c.invalid_on_disk);
        // Saved as written.
        c.save(dir.path()).unwrap();
        assert!(!Config::load(dir.path()).large_files);
        // The organization's policy wins over the setting.
        assert!(!c.large_files_on(false) && !c.large_files_on(true));
        let on = Config::default();
        assert!(on.large_files_on(false) && !on.large_files_on(true));
    }

    fn id(b: u8) -> DeviceId {
        DeviceId([b; 32])
    }

    #[test]
    fn new_fields_default() {
        let c = Config::default();
        assert_eq!(
            (
                c.autostart,
                c.file_cap_mib,
                c.text_only,
                c.require_direct_pairing,
                c.notify_received,
                c.updates_enabled,
                c.deskflow_reminder_shown
            ),
            (true, 50, false, false, false, true, false)
        );
        assert!(c.disabled_peers.is_empty());
        assert_eq!(c.file_cap_bytes(), 50 * 1024 * 1024);
    }

    #[test]
    fn plan_3_file_without_new_fields_loads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "port = 5000\nfile_transfer = \"immediat\"",
        )
        .unwrap();
        let c = Config::load(dir.path());
        assert!(!c.invalid_on_disk);
        assert_eq!((c.port, c.file_transfer), (5000, FileTransfer::Immediat));
        let d = Config::default();
        assert_eq!(
            (c.autostart, c.file_cap_mib, c.text_only, c.updates_enabled),
            (d.autostart, d.file_cap_mib, d.text_only, d.updates_enabled)
        );
        assert!(c.disabled_peers.is_empty());
    }

    #[test]
    fn cap_is_clamped() {
        let dir = tempfile::tempdir().unwrap();
        for (written, expected) in [(0u32, 1u32), (999, 50), (10, 10)] {
            std::fs::write(
                dir.path().join("config.toml"),
                format!("file_cap_mib = {written}"),
            )
            .unwrap();
            let c = Config::load(dir.path());
            assert_eq!(c.file_cap_mib, expected);
            assert_eq!(c.file_cap_bytes(), u64::from(expected) * 1024 * 1024);
        }
        // Never above the transfer maximum, even if not normalized.
        let c = Config {
            file_cap_mib: 4000,
            ..Config::default()
        };
        assert_eq!(c.file_cap_bytes(), MAX_TRANSFER_BYTES);
    }

    #[test]
    fn excluded_apps_are_normalized() {
        let mut apps = vec![
            " KeePass.exe ".to_string(),
            "keepass.EXE".to_string(),
            String::new(),
            "   ".to_string(),
            "x".repeat(MAX_EXCLUDED_APP_LEN + 1),
        ];
        apps.extend((0..150).map(|i| format!("app{i}.exe")));
        let c = Config {
            excluded_apps: apps,
            ..Config::default()
        }
        .normalized();
        assert_eq!(c.excluded_apps[0], "KeePass.exe");
        assert_eq!(c.excluded_apps.len(), MAX_EXCLUDED_APPS);
        assert!(c.excluded_apps.iter().all(|a| !a.is_empty()));
        assert!(c
            .excluded_apps
            .iter()
            .all(|a| a.chars().count() <= MAX_EXCLUDED_APP_LEN));
        let lower: HashSet<_> = c.excluded_apps.iter().map(|a| a.to_lowercase()).collect();
        assert_eq!(lower.len(), c.excluded_apps.len());
        // An entry of exactly the maximum length is kept.
        let c = Config {
            excluded_apps: vec!["y".repeat(MAX_EXCLUDED_APP_LEN)],
            ..Config::default()
        }
        .normalized();
        assert_eq!(c.excluded_apps.len(), 1);
    }

    #[test]
    fn disabled_peers_are_normalized() {
        let (a, b) = (id(0xAB), id(0xCD));
        let c = Config {
            disabled_peers: vec![
                a.to_hex().to_uppercase(),
                a.to_hex(),
                "zz".into(),
                String::new(),
            ],
            ..Config::default()
        }
        .normalized();
        assert_eq!(c.disabled_peers, vec![a.to_hex()]);
        assert!(c.sharing_disabled(&a));
        assert!(!c.sharing_disabled(&b));
        assert_eq!(c.disabled_peer_ids(), HashSet::from([a]));
    }

    #[test]
    fn disabled_peers_are_capped_after_dedup() {
        let ids = |n: usize| -> Vec<String> {
            (0..n)
                .map(|i| {
                    let mut b = [0u8; 32];
                    b[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    DeviceId(b).to_hex()
                })
                .collect()
        };
        let mut peers = ids(1500);
        // Duplicates of the first entries do not eat into the cap.
        peers.splice(0..0, ids(10));
        let c = Config {
            disabled_peers: peers,
            ..Config::default()
        }
        .normalized();
        assert_eq!(c.disabled_peers.len(), MAX_DISABLED_PEERS);
        assert_eq!(c.disabled_peers, ids(MAX_DISABLED_PEERS));
    }

    #[test]
    fn disabled_peer_ids_trims_like_normalized() {
        let a = id(7);
        let c = Config {
            disabled_peers: vec![format!(" {} ", a.to_hex().to_uppercase())],
            ..Config::default()
        };
        assert_eq!(c.disabled_peer_ids(), HashSet::from([a]));
        assert!(c.sharing_disabled(&a));
    }

    #[test]
    fn language_defaults_to_empty_and_is_trimmed_and_bounded() {
        let old = toml::from_str::<Config>("device_name = \"pc\"").unwrap();
        assert_eq!(old.language, "");
        let normalized = |tag: &str| {
            Config {
                language: tag.to_string(),
                ..Config::default()
            }
            .normalized()
            .language
        };
        assert_eq!(normalized(" fr "), "fr");
        assert_eq!(normalized(&"x".repeat(35)), "x".repeat(35));
        assert_eq!(normalized(&"x".repeat(36)), "");
    }

    #[test]
    fn zoom_defaults_to_100_and_is_clamped() {
        // An old file without the key: the window is drawn at its own size.
        let old = toml::from_str::<Config>("device_name = \"pc\"").unwrap();
        assert_eq!(old.zoom_percent, 100);
        let normalized = |percent: u16| {
            Config {
                zoom_percent: percent,
                ..Config::default()
            }
            .normalized()
            .zoom_percent
        };
        assert_eq!(normalized(0), 50);
        assert_eq!(normalized(49), 50);
        assert_eq!(normalized(50), 50);
        assert_eq!(normalized(125), 125);
        assert_eq!(normalized(200), 200);
        assert_eq!(normalized(201), 200);
        assert_eq!(normalized(u16::MAX), 200);
        // And it round-trips through config.toml.
        let text = toml::to_string(&Config {
            zoom_percent: 150,
            ..Config::default()
        })
        .unwrap();
        assert!(text.contains("zoom_percent = 150"));
        assert_eq!(toml::from_str::<Config>(&text).unwrap().zoom_percent, 150);
    }

    #[test]
    fn normalized_is_idempotent() {
        let mut apps = vec![" A.exe ".to_string(), "a.EXE".to_string(), String::new()];
        apps.extend((0..150).map(|i| format!("app{i}.exe")));
        let messy = Config {
            device_name: "  ".into(),
            port: 0,
            text_expiry_secs: 5,
            file_cap_mib: 0,
            excluded_apps: apps,
            disabled_peers: vec![
                id(1).to_hex().to_uppercase(),
                format!(" {} ", id(1).to_hex()),
                "zz".into(),
                id(2).to_hex(),
            ],
            ..Config::default()
        };
        let once = messy.normalized();
        assert_eq!(once.clone().normalized(), once);
    }

    #[test]
    fn invalid_file_loads_normalized_defaults() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "port = \"abc\"").unwrap();
        let c = Config::load(dir.path());
        assert!(c.invalid_on_disk);
        assert_eq!(
            c,
            Config {
                invalid_on_disk: true,
                ..Config::default().normalized()
            }
        );
    }

    #[test]
    fn save_load_roundtrip_keeps_new_fields() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config {
            autostart: false,
            file_cap_mib: 7,
            text_only: true,
            require_direct_pairing: true,
            disabled_peers: vec![id(1).to_hex(), id(2).to_hex()],
            notify_received: true,
            updates_enabled: false,
            deskflow_reminder_shown: true,
            ..Config::default()
        };
        c.save(dir.path()).unwrap();
        assert_eq!(Config::load(dir.path()), c);
    }

    #[test]
    fn max_inline_is_2_mib() {
        assert_eq!(MAX_INLINE_BYTES, 2 * 1024 * 1024);
    }
}
