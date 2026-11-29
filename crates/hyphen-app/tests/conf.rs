//! The Tauri configuration and capability files: no WebView at start, a strict CSP,
//! permissions limited to the one window.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

fn read_json(relative: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} not found: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn conf() -> Value {
    read_json("tauri.conf.json")
}

#[test]
fn webview_is_never_created_at_start() {
    let c = conf();
    assert_eq!(c["app"]["windows"], json!([]));
    assert_eq!(c["app"]["withGlobalTauri"], json!(true));
    assert!(c["build"].get("devUrl").is_none());
    assert_eq!(c["build"]["frontendDist"], json!("ui"));
    let csp = c["app"]["security"]["csp"].as_str().unwrap();
    // The IPC endpoint is the one allowed http origin (Tauri's IPC on Windows).
    let without_ipc = csp.replace("http://ipc.localhost", "");
    assert!(csp.contains("default-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-eval"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(!without_ipc.contains("http:"), "{csp}");
    assert!(!without_ipc.contains("https:"), "{csp}");
    assert!(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("ui/index.html")
        .exists());
}

#[test]
fn product_identity() {
    let c = conf();
    assert_eq!(c["productName"], json!("Hyphen"));
    assert_eq!(c["mainBinaryName"], json!("hyphen-app"));
    assert_eq!(c["identifier"], json!("fr.hyphen.desktop"));
    // Cargo's version is used.
    assert!(c.get("version").is_none());
    for icon in c["bundle"]["icon"].as_array().unwrap() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(icon.as_str().unwrap());
        assert!(p.exists(), "{}", p.display());
    }
}

#[test]
fn installer_is_per_user_nsis() {
    let c = conf();
    let b = &c["bundle"];
    assert_eq!(b["active"], json!(true));
    assert_eq!(b["targets"], json!(["nsis"]));
    assert_eq!(b["publisher"], json!("Hyphen"));
    assert!(b["shortDescription"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    let nsis = &b["windows"]["nsis"];
    assert_eq!(nsis["installMode"], json!("currentUser"));
    assert_eq!(nsis["languages"], json!(["French"]));
    assert_eq!(nsis["displayLanguageSelector"], json!(false));
    assert_eq!(nsis["startMenuFolder"], json!("Hyphen"));
    assert_eq!(
        b["windows"]["webviewInstallMode"],
        json!({ "type": "downloadBootstrapper", "silent": true })
    );
    // Release builds override it (docs/releasing.md, release.conf.json).
    assert_eq!(b["createUpdaterArtifacts"], json!(false));
    // The install folder (%LOCALAPPDATA%\<productName>) must not be the data folder.
    // Windows paths ignore case, so the comparison does too.
    let data = hyphen_core::store::default_data_dir().expect("data folder");
    let data = data.file_name().unwrap().to_str().unwrap();
    let product = c["productName"].as_str().unwrap();
    assert!(!product.eq_ignore_ascii_case(data), "{product} == {data}");
    // The installed exe keeps the name the firewall rule and the Run value use.
    assert_eq!(c["mainBinaryName"], json!("hyphen-app"));
}

#[test]
fn uninstaller_removes_the_run_value() {
    use hyphen_app::autostart::{RUN_SUBKEY, RUN_VALUE};

    let hooks = conf()["bundle"]["windows"]["nsis"]["installerHooks"]
        .as_str()
        .expect("installerHooks is wired")
        .to_string();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(&hooks);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} not found: {e}", path.display()));
    let start = text
        .find("!macro NSIS_HOOK_PREUNINSTALL")
        .expect("pre-uninstall hook");
    let body = &text[start..];
    let body = &body[..body.find("!macroend").expect("macro end")];
    let expected = format!(r#"DeleteRegValue HKCU "{RUN_SUBKEY}" "{RUN_VALUE}""#);
    assert!(body.contains(&expected), "{body}");
    // Never the machine-wide key.
    assert!(!text.contains("HKLM"), "{text}");
}

#[test]
fn installer_adds_the_narrow_rule_and_warns_about_broader_ones() {
    let hooks = conf()["bundle"]["windows"]["nsis"]["installerHooks"]
        .as_str()
        .expect("installerHooks is wired")
        .to_string();
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(&hooks))
        .expect("hooks file");
    let define = |name: &str| -> String {
        let line = text
            .lines()
            .find(|l| l.starts_with(&format!("!define {name} ")))
            .unwrap_or_else(|| panic!("!define {name}"));
        line.to_string()
    };
    let check = define("HYPHEN_FW_CHECK");
    let add = define("HYPHEN_FW_ADD_ARGS");
    // Backtick delimiters: NSIS has no doubled-quote escape, so '' would cut the string.
    for line in [&check, &add] {
        let value = line.splitn(3, ' ').nth(2).unwrap();
        assert!(value.starts_with('`') && value.ends_with('`'), "{line}");
        assert_eq!(value.matches('`').count(), 2, "{line}");
    }
    assert!(
        check.contains("Get-NetFirewallApplicationFilter -Program '$INSTDIR\\hyphen-app.exe'"),
        "{check}"
    );
    // Same rule as docs/installation.md §3: this program, UDP, Private+Domain, local subnet.
    for part in [
        r#"name="Hyphen""#,
        "dir=in",
        "action=allow",
        "protocol=UDP",
        r#"program="$INSTDIR\hyphen-app.exe""#,
        "profile=private,domain",
        "remoteip=localsubnet",
    ] {
        assert!(add.contains(part), "missing {part}: {add}");
    }
    assert!(
        !add.contains("profile=any") && !add.contains("public"),
        "{add}"
    );

    let start = text
        .find("!macro NSIS_HOOK_POSTINSTALL")
        .expect("post-install hook");
    let body = &text[start..];
    let body = &body[..body.find("!macroend").expect("macro end")];
    // Never prompts in silent (managed) installs. The check's exit code is two bits:
    // 1 = the narrow rule exists, 2 = a broader one exists.
    assert!(body.contains("${IfNot} ${Silent}"), "{body}");
    assert!(
        body.contains("nsExec::ExecToStack `${HYPHEN_FW_CHECK}`"),
        "{body}"
    );
    let at = |part: &str| -> usize {
        body.find(part)
            .unwrap_or_else(|| panic!("missing {part}: {body}"))
    };
    at("IntOp $2 $0 & 1");
    at("IntOp $3 $0 & 2");
    // The narrow rule is added whenever it is missing, broader rules or not.
    let missing = at("${If} $2 == 0");
    let elevated = at(r#"ExecShellWait "runas" "$SYSDIR\netsh.exe" `${HYPHEN_FW_ADD_ARGS}`"#);
    // Broader rules are reported, never changed or deleted.
    let broad = at("${If} $3 != 0");
    let dialog = at(r#"MessageBox MB_OK|MB_ICONEXCLAMATION "${HYPHEN_FW_BROAD_WARNING}""#);
    assert!(
        missing < elevated && elevated < broad && broad < dialog,
        "{body}"
    );
    assert!(
        !text.contains("Remove-NetFirewallRule") && !text.contains("delete rule"),
        "{text}"
    );

    let warning = define("HYPHEN_FW_BROAD_WARNING");
    assert!(warning.contains("profil Public"), "{warning}");
    assert!(warning.contains("Broad firewall rules"), "{warning}");
    // The section the dialog names exists.
    let guide = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/installation.md"),
    )
    .expect("installation guide");
    assert!(
        guide
            .lines()
            .any(|l| l.starts_with('#') && l.ends_with(" Broad firewall rules")),
        "no 'Broad firewall rules' heading"
    );
}

/// Compiles windows/hook-test.nsi with NSIS (the system copy in CI, else the one
/// `cargo tauri build` downloads), runs it for `instdir` and returns its report.
/// `HYPHEN_MAKENSIS` (set in CI) names the makensis to use and makes it mandatory;
/// without it the tauri-downloaded NSIS is used, and the result is `None` (the
/// caller skips) if it is absent.
fn compiled_hook_report(instdir: &str) -> Option<String> {
    let makensis = if let Some(forced) = std::env::var_os("HYPHEN_MAKENSIS") {
        let path = std::path::PathBuf::from(forced);
        assert!(
            path.exists(),
            "HYPHEN_MAKENSIS={} not found",
            path.display()
        );
        path
    } else {
        let local = std::env::var_os("LOCALAPPDATA")?;
        let path = Path::new(&local)
            .join("tauri")
            .join("NSIS")
            .join("makensis.exe");
        if !path.exists() {
            eprintln!("skipped: {} not found", path.display());
            return None;
        }
        path
    };
    // One folder per call: the tests of this file run in parallel.
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let out = std::env::temp_dir().join(format!(
        "hyphen-hook-test-{}-{}",
        std::process::id(),
        CALLS.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&out).unwrap();
    let windows = Path::new(env!("CARGO_MANIFEST_DIR")).join("windows");
    let status = std::process::Command::new(&makensis)
        .current_dir(&windows)
        .arg("/V1")
        .arg(format!("/DOUT={}", out.display()))
        .arg("hook-test.nsi")
        .status()
        .unwrap();
    assert!(status.success(), "makensis failed");
    // NSIS reads /D= last and unquoted, even with spaces: pass it raw.
    use std::os::windows::process::CommandExt;
    let status = std::process::Command::new(out.join("hook-test.exe"))
        .arg("/S")
        .raw_arg(format!("/D={instdir}"))
        .status()
        .unwrap();
    assert!(status.success());
    let report = std::fs::read_to_string(out.join("hook-test.txt")).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    Some(report)
}

/// The expanded check command: the `CHECK=` line of the report.
fn expanded_check(report: &str) -> &str {
    report
        .lines()
        .find_map(|l| l.strip_prefix("CHECK="))
        .expect("CHECK= line")
}

const NO_SUCH_INSTDIR: &str = r"C:\hyphen-no-such-dir\Hyphen";

/// The expanded strings must be exactly the intended commands, and the real
/// (read-only) check must report "no rule" (0) for a program path no rule names.
#[test]
fn firewall_hook_strings_compile_and_run() {
    let instdir = NO_SUCH_INSTDIR;
    let Some(report) = compiled_hook_report(instdir) else {
        return;
    };
    let program = format!(r"{instdir}\hyphen-app.exe");
    assert!(
        report.contains(&format!("-Program '{program}' -ErrorAction")),
        "{report}"
    );
    assert!(report.contains("$r.Direction -eq 'Inbound'"), "{report}");
    assert!(report.contains("EXIT=0\r\n"), "{report}");
    assert!(
        report.contains(&format!(
            r#"ADD=advfirewall firewall add rule name="Hyphen" dir=in action=allow protocol=UDP program="{program}" profile=private,domain remoteip=localsubnet"#
        )),
        "{report}"
    );
}

/// Runs the script of the compiled check against fake rules: PowerShell functions
/// take precedence over cmdlets, so the real firewall is never read here.
#[test]
fn firewall_check_classifies_rules() {
    const MOCKS: &str = concat!(
        "function Get-NetFirewallApplicationFilter { param($Program, $ErrorAction) $global:rules }; ",
        "function Get-NetFirewallRule { process { $_ } }; ",
        "function Get-NetFirewallAddressFilter { process { [pscustomobject]@{ RemoteAddress = $_.Remote } } }; ",
        "function Get-NetFirewallPortFilter { process { [pscustomobject]@{ Protocol = $_.Proto } } }; ",
    );
    fn rule(
        direction: &str,
        action: &str,
        enabled: &str,
        profile: &str,
        remote: &str,
        protocol: &str,
    ) -> String {
        format!(
            "[pscustomobject]@{{Direction='{direction}';Action='{action}';Enabled='{enabled}';\
             Profile='{profile}';Remote=@('{remote}');Proto='{protocol}'}}"
        )
    }
    let inbound = |profile: &str, remote: &str, protocol: &str| {
        rule("Inbound", "Allow", "True", profile, remote, protocol)
    };
    let narrow = || inbound("Domain, Private", "LocalSubnet", "UDP");
    let ignored = |direction: &str, action: &str, enabled: &str| {
        vec![rule(direction, action, enabled, "Public", "Any", "Any")]
    };

    let Some(report) = compiled_hook_report(NO_SUCH_INSTDIR) else {
        return;
    };
    let script = expanded_check(&report)
        .split_once("-Command \"")
        .and_then(|(_, rest)| rest.strip_suffix('"'))
        .expect("-Command \"<script>\"");

    let cases: [(&str, Vec<String>, i32); 10] = [
        ("no rule", vec![], 0),
        ("the narrow rule", vec![narrow()], 1),
        (
            "Windows' own prompt rule",
            vec![inbound("Public", "Any", "UDP")],
            2,
        ),
        (
            "narrow and any profile",
            vec![narrow(), inbound("Any", "LocalSubnet", "TCP")],
            3,
        ),
        ("any address", vec![inbound("Private", "Any", "UDP")], 2),
        (
            "any protocol",
            vec![inbound("Private", "LocalSubnet", "Any")],
            2,
        ),
        (
            "TCP only is not the narrow rule",
            vec![inbound("Private", "LocalSubnet", "TCP")],
            0,
        ),
        ("disabled", ignored("Inbound", "Allow", "False"), 0),
        ("block", ignored("Inbound", "Block", "True"), 0),
        ("outbound", ignored("Outbound", "Allow", "True"), 0),
    ];
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot");
    let powershell =
        Path::new(&system_root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    for (name, rules, expected) in cases {
        let command = format!("{MOCKS}$global:rules = @({}); {script}", rules.join(", "));
        let out = std::process::Command::new(&powershell)
            .args(["-NoProfile", "-NonInteractive", "-Command", &command])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{name}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// NSIS cuts strings at 1024 characters: the check must fit with a long install path.
#[test]
fn firewall_check_fits_the_nsis_string_limit() {
    let instdir = format!(r"C:\{}", "a".repeat(197));
    assert_eq!(instdir.len(), 200);
    let Some(report) = compiled_hook_report(&instdir) else {
        return;
    };
    let check = expanded_check(&report);
    let length = check.chars().count();
    assert!(length < 1024, "{length}: {check}");
    // Whole, not cut by NSIS.
    assert!(
        check.contains(&format!(r"-Program '{instdir}\hyphen-app.exe'")),
        "{check}"
    );
    assert!(check.ends_with("exit ($n + $b)\""), "{check}");
}

#[test]
fn updater_installs_passively() {
    let u = &conf()["plugins"]["updater"];
    assert_eq!(u["windows"]["installMode"], json!("passive"));
    // Placeholders only (F6): the real key and endpoint come from the release build.
    assert_eq!(u["pubkey"], json!(""));
    assert_eq!(u["endpoints"], json!([]));
}

#[test]
fn capability_is_limited_to_the_main_window() {
    let cap = read_json("capabilities/principale.json");
    assert_eq!(cap["windows"], json!(["principale"]));
    assert!(cap.get("webviews").is_none());
    assert!(cap.get("remote").is_none());
    let perms: Vec<&str> = cap["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    // Least privilege: app commands need no permission (no app manifest); the page only
    // listens to events. core:default would add window/webview/app APIs it never uses.
    assert_eq!(perms, ["core:event:default"]);
    assert!(!cap.to_string().contains('*'));
}

#[test]
fn pages_have_distinct_anchors() {
    use hyphen_app::shell::window::{Page, WINDOW_LABEL};

    assert_eq!(WINDOW_LABEL, "principale");
    let pages = [
        Page::Reglages,
        Page::Machines,
        Page::Ajouter,
        Page::Rejoindre,
        Page::APropos,
    ];
    let anchors: Vec<&str> = pages.iter().map(|p| p.anchor()).collect();
    assert_eq!(
        anchors,
        ["reglages", "machines", "ajouter", "rejoindre", "a-propos"]
    );
    let mut unique = anchors.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), anchors.len());
    for a in anchors {
        assert!(!a.is_empty() && a.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
    }
    assert_eq!(Page::ALL, pages);
    for p in pages {
        assert_eq!(Page::from_anchor(p.anchor()), Some(p));
    }
    assert_eq!(Page::from_anchor("inconnue"), None);
}

#[test]
fn webview_profile_lives_in_the_data_folder() {
    use hyphen_app::shell::window::webview_data_dir;

    let data = Path::new(r"E:\essai\hyphen");
    assert_eq!(
        webview_data_dir(data),
        Path::new(r"E:\essai\hyphen\webview")
    );
}
