//! Signed automatic updates, decided without any UI library: where the updates come
//! from (set at build time, never in the repository), whether they may run (the
//! organization's policy key, then the setting) and the status line of the window.
//! The policy key is read here for large files too ([`large_files_blocked`]).

use std::time::Duration;

use base64::Engine;
use windows_registry::{Type, CURRENT_USER, LOCAL_MACHINE};

use crate::tr;

/// The `latest.json` URL, set by the release build (`docs/releasing.md`).
pub const BUILD_ENDPOINT: Option<&str> = option_env!("HYPHEN_UPDATE_ENDPOINT");
/// The updater public key (content of `hyphen-updater.key.pub`), set by the release build.
pub const BUILD_PUBKEY: Option<&str> = option_env!("HYPHEN_UPDATER_PUBKEY");
/// The policy key, under `HKEY_LOCAL_MACHINE` (Intune / GPO) or `HKEY_CURRENT_USER`.
pub const POLICY_SUBKEY: &str = r"Software\Policies\Hyphen";
/// `REG_DWORD` 1 = no automatic update.
pub const POLICY_VALUE: &str = "DisableUpdates";
/// `REG_DWORD` 1 = no large files, under the same key.
pub const LARGE_FILES_POLICY_VALUE: &str = "DisableLargeFiles";
/// First check, after the start-up.
pub const CHECK_DELAY: Duration = Duration::from_secs(60);
/// Between two checks.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);

const MINISIGN_PREFIX: &str = "untrusted comment:";

/// Where updates come from, as the release build set it.
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateSource {
    pub endpoint: String,
    pub pubkey: String,
}

/// Both set and non-blank, endpoint starts with "https://", pubkey is base64 that decodes to text
/// starting with "untrusted comment:" (minisign public key file). Else None.
pub fn update_source(endpoint: Option<&str>, pubkey: Option<&str>) -> Option<UpdateSource> {
    let endpoint = endpoint?.trim();
    let pubkey = pubkey?.trim();
    if !is_https(endpoint) {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(pubkey)
        .ok()?;
    if !std::str::from_utf8(&decoded)
        .ok()?
        .starts_with(MINISIGN_PREFIX)
    {
        return None;
    }
    Some(UpdateSource {
        endpoint: endpoint.to_string(),
        pubkey: pubkey.to_string(),
    })
}

/// An `https://` URL with something after the scheme (case-insensitive scheme).
pub fn is_https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
        && url.len() > 8
}

/// The source compiled into this build (`None` in development and test builds).
pub fn build_source() -> Option<UpdateSource> {
    update_source(BUILD_ENDPOINT, BUILD_PUBKEY)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatePolicy {
    Enabled,
    DisabledBySetting,
    DisabledByPolicy,
    NotConfigured,
}

/// Policy (either hive == 1) wins over everything, then NotConfigured, then the setting.
pub fn update_policy(
    setting: bool,
    hklm: Option<u32>,
    hkcu: Option<u32>,
    configured: bool,
) -> UpdatePolicy {
    if hklm == Some(1) || hkcu == Some(1) {
        UpdatePolicy::DisabledByPolicy
    } else if !configured {
        UpdatePolicy::NotConfigured
    } else if !setting {
        UpdatePolicy::DisabledBySetting
    } else {
        UpdatePolicy::Enabled
    }
}

/// A registry hive the policy is read from (read only: never written).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    LocalMachine,
    CurrentUser,
}

/// DWORD under HKLM / HKCU\<subkey>; None if absent or not a DWORD.
pub fn read_policy_dword(hive: Hive, subkey: &str, value: &str) -> Option<u32> {
    let root = match hive {
        Hive::LocalMachine => LOCAL_MACHINE,
        Hive::CurrentUser => CURRENT_USER,
    };
    let key = root.open(subkey).ok()?;
    // `get_u32` alone would also accept a QWORD.
    if key.get_type(value).ok()? != Type::U32 {
        return None;
    }
    key.get_u32(value).ok()
}

/// The policy now: the policy key in both hives, `setting`
/// (`Config::updates_enabled`) and whether this build has an update source.
pub fn current_policy(setting: bool, configured: bool) -> UpdatePolicy {
    update_policy(
        setting,
        read_policy_dword(Hive::LocalMachine, POLICY_SUBKEY, POLICY_VALUE),
        read_policy_dword(Hive::CurrentUser, POLICY_SUBKEY, POLICY_VALUE),
        configured,
    )
}

/// Whether the organization's policy (either hive) disables the updates: the
/// setting is then locked in the window.
pub fn policy_disables() -> bool {
    current_policy(true, true) == UpdatePolicy::DisabledByPolicy
}

/// Either hive == 1: the organization's policy switches large files off.
pub fn large_files_policy(hklm: Option<u32>, hkcu: Option<u32>) -> bool {
    hklm == Some(1) || hkcu == Some(1)
}

/// [`large_files_policy`] as the registry says now. The application reads it once,
/// at start (`AppOptions::large_files_blocked`), so that the node and the
/// settings window cannot disagree: a change applies at the next start.
pub fn large_files_blocked() -> bool {
    large_files_policy(
        read_policy_dword(Hive::LocalMachine, POLICY_SUBKEY, LARGE_FILES_POLICY_VALUE),
        read_policy_dword(Hive::CurrentUser, POLICY_SUBKEY, LARGE_FILES_POLICY_VALUE),
    )
}

/// Toast when the click on « Installer la mise à jour » meets the policy.
pub fn blocked_by_policy() -> String {
    tr!("update-blocked-by-policy")
}

/// The installer could not be started: the application restarts as it was.
pub fn install_failed() -> String {
    tr!("update-install-failed")
}

/// Toast once an update is downloaded and its signature verified.
pub fn ready_toast(version: &str) -> String {
    tr!("update-ready", version = version)
}

/// The download at the click failed (network, or the package no longer matches its
/// signature): nothing was installed and the application keeps running.
pub fn download_failed() -> String {
    tr!("update-download-failed")
}

/// What a click on « Installer la mise à jour » may do under `p` (policy and setting
/// read at the click). `Err(Some(text))`: refused with a toast; `Err(None)`: refused
/// silently (the setting was turned off). Either way the offer is dropped.
pub fn install_gate(p: UpdatePolicy) -> Result<(), Option<String>> {
    match p {
        UpdatePolicy::Enabled => Ok(()),
        UpdatePolicy::DisabledByPolicy => Err(Some(blocked_by_policy())),
        UpdatePolicy::DisabledBySetting | UpdatePolicy::NotConfigured => Err(None),
    }
}

/// Why [`gated_download`] gave nothing to install.
#[derive(Debug, PartialEq, Eq)]
pub enum GateOutcome<E> {
    /// The policy or the setting forbids the install (`Some`: toast text, see
    /// [`install_gate`]).
    Refused(Option<String>),
    /// The download or its verification failed.
    Failed(E),
}

/// The download of the click, between two reads of the policy and the setting: the
/// first before the download, the second after it (it may last minutes) and
/// immediately before the caller stops the node and installs. `policy` reads both
/// afresh at each call.
pub async fn gated_download<B, E, P, PF, D>(policy: P, download: D) -> Result<B, GateOutcome<E>>
where
    P: Fn() -> PF,
    PF: std::future::Future<Output = UpdatePolicy>,
    D: std::future::Future<Output = Result<B, E>>,
{
    install_gate(policy().await).map_err(GateOutcome::Refused)?;
    let bytes = download.await.map_err(GateOutcome::Failed)?;
    install_gate(policy().await).map_err(GateOutcome::Refused)?;
    Ok(bytes)
}

/// The « À propos » status line; `ready`: the version found and verified. The
/// policy, then the setting, win over a ready update.
pub fn status_text(p: UpdatePolicy, ready: Option<&str>) -> String {
    match (p, ready) {
        (UpdatePolicy::DisabledByPolicy, _) => tr!("update-status-policy"),
        (UpdatePolicy::DisabledBySetting, _) => tr!("update-status-setting"),
        (UpdatePolicy::NotConfigured, _) => tr!("update-status-not-configured"),
        (UpdatePolicy::Enabled, Some(v)) => tr!("update-status-ready", version = v),
        (UpdatePolicy::Enabled, None) => tr!("update-status-enabled"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use windows_registry::CURRENT_USER;

    fn base64(text: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    #[test]
    fn source_requires_https_and_a_minisign_key() {
        let key = base64("untrusted comment: minisign public key\nRWQ...\n");
        assert_eq!(
            update_source(Some("https://h/hyphen/latest.json"), Some(&key)),
            Some(UpdateSource {
                endpoint: "https://h/hyphen/latest.json".into(),
                pubkey: key.clone(),
            })
        );
        assert!(update_source(Some("http://h/latest.json"), Some(&key)).is_none());
        assert!(update_source(None, Some(&key)).is_none());
        assert!(update_source(Some("https://h/x"), None).is_none());
        assert!(update_source(Some("https://h/x"), Some("PLACEHOLDER")).is_none());
        assert!(update_source(Some("https://h/x"), Some(&base64("autre chose"))).is_none());
        assert!(update_source(Some("https://h/x"), Some("")).is_none());
        assert!(update_source(Some(" "), Some(&key)).is_none());
        // Surrounding blanks (an environment variable pasted with a newline) are trimmed.
        assert_eq!(
            update_source(Some(" https://h/x\n"), Some(&format!("{key}\r\n"))),
            Some(UpdateSource {
                endpoint: "https://h/x".into(),
                pubkey: key,
            })
        );
    }

    #[test]
    fn https_only() {
        assert!(is_https("https://h/hyphen/setup.exe"));
        assert!(is_https("HTTPS://h/x"));
        assert!(!is_https("http://h/hyphen/setup.exe"));
        assert!(!is_https("https://"));
        assert!(!is_https("file:///C:/x.exe"));
        assert!(!is_https(""));
        assert!(!is_https("é"));
    }

    #[test]
    fn policy_wins() {
        use UpdatePolicy::*;
        assert_eq!(update_policy(true, Some(1), None, true), DisabledByPolicy);
        assert_eq!(update_policy(true, None, Some(1), true), DisabledByPolicy);
        assert_eq!(update_policy(false, Some(1), None, false), DisabledByPolicy);
        assert_eq!(update_policy(true, Some(0), None, false), NotConfigured);
        assert_eq!(update_policy(false, None, None, true), DisabledBySetting);
        assert_eq!(update_policy(true, Some(0), Some(2), true), Enabled);
        assert_eq!(update_policy(true, None, None, true), Enabled);
    }

    #[test]
    fn status_texts() {
        use UpdatePolicy::*;
        assert_eq!(
            status_text(Enabled, None),
            "Mises à jour automatiques activées."
        );
        assert_eq!(
            status_text(DisabledBySetting, None),
            "Mises à jour automatiques désactivées dans les réglages."
        );
        assert_eq!(
            status_text(DisabledByPolicy, None),
            "Mises à jour automatiques désactivées par la stratégie de l'organisation (Intune / GPO)."
        );
        assert_eq!(
            status_text(NotConfigured, None),
            "Mises à jour automatiques non configurées pour cette version."
        );
        assert_eq!(
            status_text(Enabled, Some("1.2.0")),
            "Mise à jour 1.2.0 prête : menu de l'icône > Installer la mise à jour."
        );
        // The policy, then the setting, win over a ready update.
        assert_eq!(
            status_text(DisabledByPolicy, Some("1.2.0")),
            status_text(DisabledByPolicy, None)
        );
        assert_eq!(
            status_text(DisabledBySetting, Some("1.2.0")),
            status_text(DisabledBySetting, None)
        );
        assert_eq!(
            status_text(NotConfigured, Some("1.2.0")),
            status_text(NotConfigured, None)
        );
    }

    /// A fresh `HKCU\Software\Hyphen-tests\<random>`, deleted on drop (HKLM is
    /// never written).
    struct Scratch(String);

    impl Scratch {
        fn new() -> Scratch {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            Scratch(format!(
                r"Software\Hyphen-tests\policy-{}-{nanos}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = CURRENT_USER.remove_tree(&self.0);
        }
    }

    #[test]
    fn policy_dword_is_read_from_hkcu() {
        let s = Scratch::new();
        // Absent key, then absent value.
        assert_eq!(
            read_policy_dword(Hive::CurrentUser, &s.0, POLICY_VALUE),
            None
        );
        let key = CURRENT_USER.create(&s.0).unwrap();
        assert_eq!(
            read_policy_dword(Hive::CurrentUser, &s.0, POLICY_VALUE),
            None
        );
        key.set_u32(POLICY_VALUE, 1).unwrap();
        assert_eq!(
            read_policy_dword(Hive::CurrentUser, &s.0, POLICY_VALUE),
            Some(1)
        );
        key.set_u32(POLICY_VALUE, 0).unwrap();
        assert_eq!(
            read_policy_dword(Hive::CurrentUser, &s.0, POLICY_VALUE),
            Some(0)
        );
        // Not a DWORD: ignored.
        key.set_string(POLICY_VALUE, "1").unwrap();
        assert_eq!(
            read_policy_dword(Hive::CurrentUser, &s.0, POLICY_VALUE),
            None
        );
        key.set_u64(POLICY_VALUE, 1).unwrap();
        assert_eq!(
            read_policy_dword(Hive::CurrentUser, &s.0, POLICY_VALUE),
            None
        );
        // The large-files policy, its own value under the same key.
        assert_eq!(
            read_policy_dword(Hive::CurrentUser, &s.0, LARGE_FILES_POLICY_VALUE),
            None
        );
        key.set_u32(LARGE_FILES_POLICY_VALUE, 1).unwrap();
        assert_eq!(
            read_policy_dword(Hive::CurrentUser, &s.0, LARGE_FILES_POLICY_VALUE),
            Some(1)
        );
        // Reading HKLM (never written here) works without admin rights.
        let _ = read_policy_dword(Hive::LocalMachine, POLICY_SUBKEY, POLICY_VALUE);
    }

    #[test]
    fn large_files_policy_of_either_hive() {
        assert!(large_files_policy(Some(1), None));
        assert!(large_files_policy(None, Some(1)));
        assert!(large_files_policy(Some(0), Some(1)));
        assert!(large_files_policy(Some(1), Some(0)));
        for (hklm, hkcu) in [(None, None), (Some(0), None), (None, Some(2))] {
            assert!(!large_files_policy(hklm, hkcu), "{hklm:?} {hkcu:?}");
        }
    }

    #[test]
    fn build_without_env_is_not_configured() {
        assert_eq!(POLICY_SUBKEY, r"Software\Policies\Hyphen");
        assert_eq!(POLICY_VALUE, "DisableUpdates");
        assert_eq!(LARGE_FILES_POLICY_VALUE, "DisableLargeFiles");
        assert_eq!(CHECK_DELAY, Duration::from_secs(60));
        assert_eq!(CHECK_INTERVAL, Duration::from_secs(86_400));
        // Tests compiled in a release shell (HYPHEN_UPDATE_ENDPOINT / HYPHEN_UPDATER_PUBKEY
        // set) cannot check the unconfigured build: skipped, not failed.
        if BUILD_ENDPOINT.is_some() || BUILD_PUBKEY.is_some() {
            eprintln!("skipped: update variables set at compile time");
            return;
        }
        assert_eq!(build_source(), None);
        assert_eq!(
            update_policy(true, None, None, build_source().is_some()),
            UpdatePolicy::NotConfigured
        );
    }

    #[test]
    fn install_is_gated_by_policy_then_setting() {
        use UpdatePolicy::*;
        assert_eq!(install_gate(Enabled), Ok(()));
        assert_eq!(
            install_gate(DisabledByPolicy),
            Err(Some(blocked_by_policy()))
        );
        assert_eq!(install_gate(DisabledBySetting), Err(None));
        assert_eq!(install_gate(NotConfigured), Err(None));
        // The setting turned off after the check: the click is refused.
        assert_eq!(
            install_gate(update_policy(false, None, None, true)),
            Err(None)
        );
    }

    /// A policy that answers `answers` in turn (the last one repeats) and counts its reads.
    fn scripted(
        answers: &'static [UpdatePolicy],
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        impl Fn() -> std::future::Ready<UpdatePolicy>,
    ) {
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = reads.clone();
        let read = move || {
            let i = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(answers[i.min(answers.len() - 1)])
        };
        (reads, read)
    }

    #[tokio::test]
    async fn install_proceeds_when_still_enabled_after_the_download() {
        let (reads, policy) = scripted(&[UpdatePolicy::Enabled]);
        let out = gated_download(policy, async { Ok::<_, ()>(vec![1u8, 2]) }).await;
        assert_eq!(out, Ok(vec![1, 2]));
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn install_is_refused_when_policy_turns_on_during_the_download() {
        let (_, policy) = scripted(&[UpdatePolicy::Enabled, UpdatePolicy::DisabledByPolicy]);
        let out = gated_download(policy, async { Ok::<_, ()>(vec![1u8]) }).await;
        assert_eq!(out, Err(GateOutcome::Refused(Some(blocked_by_policy()))));
    }

    #[tokio::test]
    async fn install_is_refused_when_setting_is_unticked_during_the_download() {
        let (_, policy) = scripted(&[UpdatePolicy::Enabled, UpdatePolicy::DisabledBySetting]);
        let out = gated_download(policy, async { Ok::<_, ()>(vec![1u8]) }).await;
        assert_eq!(out, Err(GateOutcome::Refused(None)));
    }

    #[tokio::test]
    async fn nothing_is_downloaded_when_already_disabled_at_the_click() {
        let (reads, policy) = scripted(&[UpdatePolicy::DisabledByPolicy]);
        let ran = std::sync::atomic::AtomicBool::new(false);
        let out = gated_download(policy, async {
            ran.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, ()>(vec![1u8])
        })
        .await;
        assert_eq!(out, Err(GateOutcome::Refused(Some(blocked_by_policy()))));
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_failed_download_is_reported_as_such() {
        let (_, policy) = scripted(&[UpdatePolicy::Enabled]);
        let out = gated_download(policy, async { Err::<Vec<u8>, _>("boom") }).await;
        assert_eq!(out, Err(GateOutcome::Failed("boom")));
    }
}
