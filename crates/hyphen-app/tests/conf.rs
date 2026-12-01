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
    // No selector: NSIS follows the Windows language, else the first one.
    assert_eq!(nsis["languages"], json!(["English", "French"]));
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
    // The install path reaches the script through the environment only: spliced into
    // the script, a character of the path (an apostrophe) could break it.
    assert!(!check.contains("INSTDIR"), "{check}");
    assert!(check.contains("$$env:HYPHEN_FW_PROGRAM"), "{check}");
    // The active policy: the default store does not hold the rules deployed by GPO.
    assert!(
        check.contains("Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -Program $$f "),
        "{check}"
    );
    // The program comes last: a string cut by NSIS could never lose a restriction.
    assert!(
        add.ends_with(r#" remoteip=localsubnet program="$INSTDIR\hyphen-app.exe"`"#),
        "{add}"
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

    let macro_body = |name: &str| -> &str {
        let header = format!("!macro {name}");
        let start = text
            .match_indices(&header)
            .map(|(i, _)| i)
            .find(|i| text[i + header.len()..].starts_with(['\r', '\n']))
            .unwrap_or_else(|| panic!("{header}"));
        let body = &text[start..];
        &body[..body.find("!macroend").expect("macro end")]
    };
    let at = |body: &str, part: &str| -> usize {
        body.find(part)
            .unwrap_or_else(|| panic!("missing {part}: {body}"))
    };

    let export = macro_body("HYPHEN_FW_EXPORT_PROGRAM");
    let copied = at(export, r#"StrCpy $1 "$INSTDIR\hyphen-app.exe""#);
    let set = at(
        export,
        r#"System::Call 'kernel32::SetEnvironmentVariable(t "HYPHEN_FW_PROGRAM", t r1)'"#,
    );
    assert!(copied < set, "{export}");
    let run = macro_body("HYPHEN_FW_RUN_CHECK");
    let exported = at(run, "!insertmacro HYPHEN_FW_EXPORT_PROGRAM");
    // Bounded: a hung firewall service must not hang the installer ("timeout" is
    // not a result code).
    let started = at(
        run,
        "nsExec::ExecToStack /TIMEOUT=60000 `${HYPHEN_FW_CHECK}`",
    );
    // Cleared: the installer starts the app, which would inherit it.
    let cleared = at(
        run,
        r#"System::Call 'kernel32::SetEnvironmentVariable(t "HYPHEN_FW_PROGRAM", p 0)'"#,
    );
    assert!(exported < started && started < cleared, "{run}");

    // Only 8..11 is a result; anything else leaves both bits at 0.
    let decode = macro_body("HYPHEN_FW_DECODE");
    let lower = at(decode, "${If} $0 >= 8");
    assert!(
        at(decode, "StrCpy $2 0") < lower && at(decode, "StrCpy $3 0") < lower,
        "{decode}"
    );
    let upper = at(decode, "${AndIf} $0 <= 11");
    let end = upper + at(&decode[upper..], "${EndIf}");
    for part in ["IntOp $2 $0 & 1", "IntOp $3 $0 & 2"] {
        let bit = at(decode, part);
        assert!(lower < upper && upper < bit && bit < end, "{decode}");
    }

    // Never prompts in silent (managed) installs.
    let body = macro_body("NSIS_HOOK_POSTINSTALL");
    let silent = at(body, "${IfNot} ${Silent}");
    // Written for silent installs too: without it, their uninstaller asks for a
    // language.
    let language = at(
        body,
        r#"WriteRegStr HKCU "${MANUPRODUCTKEY}" "Installer Language" "$LANGUAGE""#,
    );
    assert!(language < silent, "{body}");
    let checked = at(body, "!insertmacro HYPHEN_FW_RUN_CHECK");
    let decoded = at(body, "!insertmacro HYPHEN_FW_DECODE");
    assert!(silent < checked && checked < decoded, "{body}");
    // The narrow rule is added whenever it is not known to exist, broader rules or not.
    let missing = at(body, "${If} $2 == 0");
    let elevated = at(
        body,
        r#"ExecShellWait "runas" "$SYSDIR\netsh.exe" `${HYPHEN_FW_ADD_ARGS}`"#,
    );
    // Broader rules are reported, never changed or deleted. An automatic update
    // (passive mode) only logs the report: it must not wait for a click.
    let broad = at(body, "${If} $3 != 0");
    let log = broad + at(&body[broad..], "DetailPrint");
    let interactive = at(body, "${If} $PassiveMode <> 1");
    let dialog = at(body, r#"MessageBox MB_OK|MB_ICONEXCLAMATION "$1""#);
    let picked = at(body, "!insertmacro HYPHEN_PICK $1 HYPHEN_FW_BROAD_WARNING");
    assert!(interactive < picked && picked < dialog, "{body}");
    // English unless the installer runs in French.
    let pick = macro_body("HYPHEN_PICK OUT NAME");
    let english = at(pick, "StrCpy ${OUT} `${${NAME}_EN}`");
    let french = at(pick, "${If} $LANGUAGE == ${HYPHEN_LANGID_FRENCH}");
    assert!(
        english < french && french < at(pick, "StrCpy ${OUT} `${${NAME}_FR}`"),
        "{pick}"
    );
    assert_eq!(
        define("HYPHEN_LANGID_FRENCH"),
        "!define HYPHEN_LANGID_FRENCH 1036"
    );
    assert!(
        decoded < missing
            && missing < elevated
            && elevated < broad
            && log < interactive
            && interactive < dialog
            && dialog < interactive + at(&body[interactive..], "${EndIf}"),
        "{body}"
    );
    assert_eq!(text.matches("MessageBox MB_").count(), 1, "{text}");
    assert!(
        !text.contains("Remove-NetFirewallRule") && !text.contains("delete rule"),
        "{text}"
    );

    for (name, profile, claim) in [
        ("HYPHEN_FW_BROAD_WARNING_EN", "Public profile", "added"),
        ("HYPHEN_FW_BROAD_WARNING_FR", "profil Public", "ajoute"),
    ] {
        let warning = define(name);
        assert!(warning.contains(profile), "{warning}");
        assert!(warning.contains("Broad firewall rules"), "{warning}");
        // The user may decline the elevation prompt: no claim that a rule was added.
        assert!(!warning.contains(claim), "{warning}");
    }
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
    // The guide lists the rules the check sees, and its manual command is ordered
    // like the installer's.
    assert!(
        guide.contains("Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -Program "),
        "listing command"
    );
    let manual = guide
        .lines()
        .find(|l| l.starts_with("New-NetFirewallRule "))
        .expect("manual command");
    assert!(
        manual.ends_with(r#" -Program "$env:LOCALAPPDATA\Hyphen\hyphen-app.exe""#),
        "{manual}"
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
        .arg("/V2")
        // Warnings are errors: an unknown variable or constant only warns.
        .arg("/WX")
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
    let report = std::fs::read(out.join("hook-test.txt")).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    let (pairs, _) = report.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
    let report = String::from_utf16(&units).expect("UTF-16 report");
    Some(report.trim_start_matches('\u{feff}').to_string())
}

/// The rest of the report line that starts with `prefix`.
fn report_line<'a>(report: &'a str, prefix: &str) -> &'a str {
    report
        .lines()
        .find_map(|l| l.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no {prefix} line: {report}"))
}

/// The PowerShell script of the compiled check.
fn check_script(report: &str) -> &str {
    report_line(report, "CHECK=")
        .split_once("-Command \"")
        .and_then(|(_, rest)| rest.strip_suffix('"'))
        .expect("-Command \"<script>\"")
}

const NO_SUCH_INSTDIR: &str = r"C:\hyphen-no-such-dir\Hyphen";

/// Legal folder names that break careless quoting, expansion, wildcard matching or a
/// code page conversion (`[open` alone is an invalid wildcard pattern).
const ODD_INSTDIR: &str =
    "C:\\hyphen-no-such-dir\\O'Brien \u{e9} \u{3a9} $x $env $$ `y %TEMP% (1) & ; [z] [open\\Hyphen";

/// Compiles and runs the hook for `instdir`: the path must reach PowerShell intact, and
/// the real (read-only) check must run to its end and find no rule (8).
fn assert_no_rule_for(instdir: &str) {
    let Some(report) = compiled_hook_report(instdir) else {
        return;
    };
    let program = format!(r"{instdir}\hyphen-app.exe");
    // Nothing is left in the installer's environment after the check.
    assert_eq!(report_line(&report, "AFTER="), "", "{report}");
    let received: Vec<u16> = report_line(&report, "PROGRAM=")
        .split(',')
        .map(|n| n.trim().parse().unwrap_or_else(|_| panic!("{report}")))
        .collect();
    assert_eq!(String::from_utf16_lossy(&received), program, "{report}");
    assert_eq!(report_line(&report, "EXIT="), "8", "{report}");
    assert_eq!(
        report_line(&report, "ADD="),
        format!(
            r#"advfirewall firewall add rule name="Hyphen" dir=in action=allow protocol=UDP profile=private,domain remoteip=localsubnet program="{program}""#
        ),
        "{report}"
    );
}

#[test]
fn firewall_hook_strings_compile_and_run() {
    assert_no_rule_for(NO_SUCH_INSTDIR);
}

#[test]
fn firewall_check_handles_any_install_path() {
    assert_no_rule_for(ODD_INSTDIR);
}

/// The compiled decoding of the check's result: anything but 8..11 ("error", "timeout",
/// a PowerShell failure) means "narrow rule not known to exist, nothing to report".
#[test]
fn firewall_check_result_is_read_only_from_its_own_codes() {
    let Some(report) = compiled_hook_report(NO_SUCH_INSTDIR) else {
        return;
    };
    for (result, bits) in [
        ("0", "0,0"),
        ("1", "0,0"),
        ("2", "0,0"),
        ("3", "0,0"),
        ("7", "0,0"),
        ("8", "0,0"),
        ("9", "1,0"),
        ("10", "0,2"),
        ("11", "1,2"),
        ("12", "0,0"),
        ("-1", "0,0"),
        ("error", "0,0"),
        ("timeout", "0,0"),
    ] {
        assert_eq!(
            report_line(&report, &format!("DECODE {result}=")),
            bits,
            "{result}: {report}"
        );
    }
}

/// Runs the script of the compiled check against fake rules: PowerShell functions
/// take precedence over cmdlets, so the real firewall is never read here.
#[test]
fn firewall_check_classifies_rules() {
    const MOCKS: &str = concat!(
        // `-Program` is a wildcard pattern: the fake filter matches it as one, so the
        // rules are only found if the script escaped the odd path, and asked for
        // the active policy.
        "function Get-NetFirewallApplicationFilter { param($PolicyStore, $Program, $ErrorAction) ",
        "if ($PolicyStore -eq 'ActiveStore' -and $env:HYPHEN_FW_PROGRAM -like $Program) ",
        "{ $global:rules } }; ",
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
    let script = check_script(&report);

    // 8 + 1 (narrow rule) + 2 (broader rule).
    let cases: [(&str, Vec<String>, i32); 10] = [
        ("no rule", vec![], 8),
        ("the narrow rule", vec![narrow()], 9),
        (
            "Windows' own prompt rule",
            vec![inbound("Public", "Any", "UDP")],
            10,
        ),
        (
            "narrow and any profile",
            vec![narrow(), inbound("Any", "LocalSubnet", "TCP")],
            11,
        ),
        ("any address", vec![inbound("Private", "Any", "UDP")], 10),
        (
            "any protocol",
            vec![inbound("Private", "LocalSubnet", "Any")],
            10,
        ),
        (
            "TCP only is not the narrow rule",
            vec![inbound("Private", "LocalSubnet", "TCP")],
            8,
        ),
        ("disabled", ignored("Inbound", "Allow", "False"), 8),
        ("block", ignored("Inbound", "Block", "True"), 8),
        ("outbound", ignored("Outbound", "Allow", "True"), 8),
    ];
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot");
    let powershell =
        Path::new(&system_root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let program = format!(r"{ODD_INSTDIR}\hyphen-app.exe");
    let run = |name: &str, mocks: &str, rules: &[String], program: Option<&str>, expected: i32| {
        let command = format!("{mocks}$global:rules = @({}); {script}", rules.join(", "));
        let mut child = std::process::Command::new(&powershell);
        child.args(["-NoProfile", "-NonInteractive", "-Command", &command]);
        match program {
            Some(program) => child.env("HYPHEN_FW_PROGRAM", program),
            None => child.env_remove("HYPHEN_FW_PROGRAM"),
        };
        let out = child.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{name}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // A check that cannot finish exits 1, which is no result: never "narrow rule
    // present". A later definition of a function replaces the mock.
    for (name, broken) in [
        (
            "the application filter throws",
            "function Get-NetFirewallApplicationFilter { throw 'broken' }; ",
        ),
        (
            "the address filter reports an error",
            "function Get-NetFirewallAddressFilter { process { Write-Error 'broken' } }; ",
        ),
        (
            "the port filter throws",
            "function Get-NetFirewallPortFilter { process { throw 'broken' } }; ",
        ),
    ] {
        let mocks = format!("{MOCKS}{broken}");
        run(name, &mocks, &[narrow()], Some(&program), 1);
    }
    run("no program path", MOCKS, &[narrow()], None, 1);

    for (name, rules, expected) in &cases {
        run(name, MOCKS, rules, Some(&program), *expected);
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
    // Whole, not cut by NSIS.
    for (prefix, end) in [
        ("CHECK=", "exit (8 + $n + $b)\""),
        ("ADD=", "\\hyphen-app.exe\""),
    ] {
        let line = report_line(&report, prefix);
        let length = line.encode_utf16().count();
        assert!(length < 1024, "{length}: {line}");
        assert!(line.ends_with(end), "{line}");
    }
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
