//! The Tauri configuration and capability files: no WebView at start, a strict CSP,
//! permissions limited to the one window.

use std::path::Path;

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
    // Release builds override it (docs/publication.md, release.conf.json).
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
fn installer_adds_a_narrow_firewall_rule_once() {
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
    // Never prompts in silent (managed) installs, and only when no rule names this program.
    assert!(body.contains("${IfNot} ${Silent}"), "{body}");
    assert!(
        body.contains("nsExec::ExecToStack `${HYPHEN_FW_CHECK}`"),
        "{body}"
    );
    assert!(body.contains("${If} $0 != 0"), "{body}");
    assert!(
        body.contains(r#"ExecShellWait "runas" "$SYSDIR\netsh.exe" `${HYPHEN_FW_ADD_ARGS}`"#),
        "{body}"
    );
}

/// Compiles windows/hook-test.nsi with NSIS (the system copy in CI, else the one
/// `cargo tauri build` downloads) and runs it: the expanded strings must be exactly the intended commands, and the
/// check must report "absent" (1) for a program path no rule names.
/// `HYPHEN_MAKENSIS` (set in CI) names the makensis to use and makes it mandatory;
/// without it the test uses the tauri-downloaded NSIS, and is skipped if absent.
#[test]
fn firewall_hook_strings_compile_and_run() {
    let makensis = if let Some(forced) = std::env::var_os("HYPHEN_MAKENSIS") {
        let path = std::path::PathBuf::from(forced);
        assert!(
            path.exists(),
            "HYPHEN_MAKENSIS={} not found",
            path.display()
        );
        path
    } else {
        let Some(local) = std::env::var_os("LOCALAPPDATA") else {
            return;
        };
        let path = Path::new(&local)
            .join("tauri")
            .join("NSIS")
            .join("makensis.exe");
        if !path.exists() {
            eprintln!("skipped: {} not found", path.display());
            return;
        }
        path
    };
    let out = std::env::temp_dir().join(format!("hyphen-hook-test-{}", std::process::id()));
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
    let instdir = r"C:\hyphen-no-such-dir\Hyphen";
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
    let program = format!(r"{instdir}\hyphen-app.exe");
    assert!(
        report.contains(&format!("-Program '{program}' -ErrorAction")),
        "{report}"
    );
    assert!(report.contains("$_.Direction -eq 'Inbound'"), "{report}");
    assert!(report.contains("EXIT=1\r\n"), "{report}");
    assert!(
        report.contains(&format!(
            r#"ADD=advfirewall firewall add rule name="Hyphen" dir=in action=allow protocol=UDP program="{program}" profile=private,domain remoteip=localsubnet"#
        )),
        "{report}"
    );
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
