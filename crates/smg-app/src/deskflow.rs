//! One-time reminder for Deskflow (and its relatives Synergy, Barrier, Input
//! Leap): when one of them is installed and shares its clipboard, both tools write
//! the clipboard and may send each other's copies back and forth. Detection only
//! READS local files and the `Uninstall` registry keys of the current machine; it
//! never changes the other tool's settings, never fails the start-up and treats every
//! file as hostile (bounded size, tolerant parsing, links not followed).
//!
//! Sources (Deskflow master, `src/lib/common/Settings.{h,cpp}`, `docs/Configuration.md`;
//! checked against release v1.27.0): settings are a QSettings INI,
//! `%APPDATA%\Deskflow\Deskflow.conf` (user), `C:\ProgramData\Deskflow\Deskflow.conf`
//! (system) or `<exe>\settings\Deskflow.conf` (portable). Keys: `[server]
//! enableClipboard` (current), `[internalConfig] clipboardSharing` (legacy, upgraded
//! into the former when it is absent), `[server] externalConfig` / `externalConfigFile`
//! (path of the server text config; default `ProgramData\Deskflow\deskflow-server.conf`).
//! Synergy and Barrier use `clipboardSharing` in their server text config; the GUI
//! settings of those forks are not INI files read here beyond the same grammar.

use std::io::Read;
use std::path::{Path, PathBuf};

use windows_registry::{Key, CURRENT_USER, LOCAL_MACHINE};

/// A configuration file larger than this is skipped (hostile or not a config).
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Files examined per tool folder, and registry entries examined per Uninstall key.
const MAX_FILES_PER_DIR: usize = 64;
/// Directory entries looked at per tool folder before the names are sorted.
const MAX_ENTRIES_SCANNED: usize = 4096;
const MAX_UNINSTALL_ENTRIES: usize = 4096;

/// Keyboard/mouse sharing tools that can share the clipboard too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvmTool {
    Deskflow,
    Synergy,
    Barrier,
    InputLeap,
}

impl KvmTool {
    pub const ALL: [KvmTool; 4] = [
        KvmTool::Deskflow,
        KvmTool::Synergy,
        KvmTool::Barrier,
        KvmTool::InputLeap,
    ];

    /// Folder name (under `%LOCALAPPDATA%`, `%APPDATA%`, `ProgramData`, Program Files).
    pub fn folder(self) -> &'static str {
        match self {
            KvmTool::Deskflow => "Deskflow",
            KvmTool::Synergy => "Synergy",
            KvmTool::Barrier => "Barrier",
            KvmTool::InputLeap => "InputLeap",
        }
    }

    /// Name as shown to the user.
    pub fn display_name(self) -> &'static str {
        match self {
            KvmTool::InputLeap => "Input Leap",
            other => other.folder(),
        }
    }
}

/// An installed tool and what its configuration says about clipboard sharing.
#[derive(Debug, Clone, PartialEq)]
pub struct Detection {
    pub tool: KvmTool,
    /// `None`: not found in any configuration file read (the default of these tools
    /// is to share).
    pub clipboard_sharing: Option<bool>,
}

fn parse_bool(s: &str) -> Option<bool> {
    let s = s.trim().trim_matches('"').trim();
    if s.eq_ignore_ascii_case("true") || s == "1" {
        Some(true)
    } else if s.eq_ignore_ascii_case("false") || s == "0" {
        Some(false)
    } else {
        None
    }
}

/// Option names of the clipboard setting in a server text config: `clipboardSharing`
/// (Synergy, Barrier, Input Leap) and `enableClipboard` (Deskflow's setting name).
fn is_sharing_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("clipboardSharing") || key.eq_ignore_ascii_case("enableClipboard")
}

/// Server config grammar (`section: options` … `end`): the last
/// `clipboardSharing = true|false` inside an options section (keys and values
/// ASCII-case-insensitive, `#` comments); `None` if absent.
pub fn clipboard_sharing_in_server_config(text: &str) -> Option<bool> {
    let mut in_options = false;
    let mut found = None;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = strip_prefix_ci(line, "section:") {
            in_options = rest.trim().eq_ignore_ascii_case("options");
            continue;
        }
        if line.eq_ignore_ascii_case("end") {
            in_options = false;
            continue;
        }
        if !in_options {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if is_sharing_key(key.trim()) {
                if let Some(b) = parse_bool(value) {
                    found = Some(b);
                }
            }
        }
    }
    found
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// A QSettings INI value: surrounding quotes dropped, `\\` read as one backslash.
fn ini_value(raw: &str) -> String {
    let v = raw.trim();
    let v = v
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(v);
    v.replace("\\\\", "\\")
}

/// Settings INI (QSettings style): value of a `clipboardSharing` / `enableClipboard`
/// key in any section (the current `enableClipboard` wins over the legacy
/// `clipboardSharing`), or the path of the server config from keys `configFile` /
/// `externalConfigFile` / `serverConfigFile` (ignored when `externalConfig` /
/// `useExternalConfig` is explicitly false).
pub fn ini_hints(text: &str) -> (Option<bool>, Option<PathBuf>) {
    let (mut current, mut legacy) = (None, None);
    let mut path: Option<PathBuf> = None;
    let mut external = None;
    for raw in text.lines() {
        let line = raw.trim().trim_start_matches('\u{feff}');
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('#')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        // `internalConfig\clipboardSharing` style keys: the last segment names it.
        let key = key.trim();
        let key = key.rsplit(['/', '\\']).next().unwrap_or(key);
        if key.eq_ignore_ascii_case("enableClipboard") {
            current = parse_bool(&ini_value(value)).or(current);
        } else if key.eq_ignore_ascii_case("clipboardSharing") {
            legacy = parse_bool(&ini_value(value)).or(legacy);
        } else if key.eq_ignore_ascii_case("externalConfig")
            || key.eq_ignore_ascii_case("useExternalConfig")
        {
            external = parse_bool(&ini_value(value)).or(external);
        } else if key.eq_ignore_ascii_case("configFile")
            || key.eq_ignore_ascii_case("externalConfigFile")
            || key.eq_ignore_ascii_case("serverConfigFile")
        {
            let v = ini_value(value);
            if !v.is_empty() && !v.contains('\0') {
                path = Some(PathBuf::from(v));
            }
        }
    }
    if external == Some(false) {
        path = None;
    }
    (current.or(legacy), path)
}

/// Where to look: folders of the current profile and machine, and the names of the
/// installed programs.
#[derive(Debug, Clone, Default)]
pub struct DetectEnv {
    pub local_app_data: PathBuf,
    pub app_data: PathBuf,
    pub program_data: PathBuf,
    pub program_files: Vec<PathBuf>,
    pub uninstall_names: Vec<String>,
}

/// Contents of a regular file of at most [`MAX_CONFIG_BYTES`] (never a link), read
/// lossily as UTF-8; `None` for anything else, including read errors.
fn read_bounded(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_CONFIG_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn is_config_name(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        ["conf", "ini", "sgc"]
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    })
}

fn installed(tool: KvmTool, env: &DetectEnv) -> bool {
    let names: &[&str] = match tool {
        KvmTool::InputLeap => &["InputLeap", "Input Leap"],
        other => &[other.folder()],
    };
    let by_name = env.uninstall_names.iter().any(|n| {
        let n = n.trim();
        names.iter().any(|p| strip_prefix_ci(n, p).is_some())
    });
    by_name
        || env
            .program_files
            .iter()
            .any(|p| is_real_dir(&p.join(tool.folder())))
}

/// `\\server\share`, `//server/share`, `\\?\…`, `\\.\…`: the path is read from an
/// untrusted file and must not point at the network or a device.
fn is_network_or_device_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.starts_with("\\\\") || s.starts_with("//") || s.starts_with("\\/") || s.starts_with("/\\")
}

fn same_path_ci(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// What the configuration files of `tool` say about clipboard sharing: INI values
/// first, then the server config they reference, then server configs found beside.
fn sharing_of(tool: KvmTool, env: &DetectEnv) -> Option<bool> {
    let mut ini = None;
    let mut referenced = Vec::new();
    let mut direct = None;
    for base in [&env.local_app_data, &env.app_data, &env.program_data] {
        let dir = base.join(tool.folder());
        if !is_real_dir(&dir) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        // Deterministic: the tool's own settings file first, then the other regular
        // files with a config extension in name order, at most MAX_FILES_PER_DIR.
        let main_file = dir.join(format!("{}.conf", tool.folder()));
        let mut others: Vec<PathBuf> = entries
            .take(MAX_ENTRIES_SCANNED)
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .map(|e| e.path())
            .filter(|p| is_config_name(p) && !same_path_ci(p, &main_file))
            .collect();
        others.sort_by_key(|p| p.file_name().map(|n| n.to_ascii_lowercase()));
        others.truncate(MAX_FILES_PER_DIR);
        let files = std::iter::once(main_file).chain(others);
        for file in files {
            let Some(text) = read_bounded(&file) else {
                continue;
            };
            let (value, path) = ini_hints(&text);
            ini = ini.or(value);
            // A UNC or device path would reach the network or a device: never read.
            if let Some(p) = path.filter(|p| !is_network_or_device_path(p)) {
                referenced.push(if p.is_absolute() { p } else { dir.join(p) });
            }
            direct = direct.or(clipboard_sharing_in_server_config(&text));
        }
    }
    ini.or_else(|| {
        referenced
            .iter()
            .find_map(|p| read_bounded(p).and_then(|t| clipboard_sharing_in_server_config(&t)))
    })
    .or(direct)
}

/// Installed when an uninstall `DisplayName` starts with the tool name
/// (case-insensitive) or its folder exists in `program_files`; sharing read from
/// `<local_app_data|app_data|program_data>\<Tool>\*.conf|*.ini|*.sgc` (files ≤ 1 MiB,
/// not following links), INI first, then the referenced server config.
pub fn detect(env: &DetectEnv) -> Vec<Detection> {
    KvmTool::ALL
        .into_iter()
        .filter(|t| installed(*t, env))
        .map(|tool| Detection {
            tool,
            clipboard_sharing: sharing_of(tool, env),
        })
        .collect()
}

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

/// `DisplayName` of the entries under `root\subkey` (read-only; absent key: empty).
pub fn uninstall_display_names(root: &Key, subkey: &str) -> Vec<String> {
    let Ok(parent) = root.open(subkey) else {
        return Vec::new();
    };
    let Ok(keys) = parent.keys() else {
        return Vec::new();
    };
    keys.take(MAX_UNINSTALL_ENTRIES)
        .filter_map(|name| parent.open(&name).ok())
        .filter_map(|k| k.get_string("DisplayName").ok())
        .collect()
}

fn env_dir(name: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// The real folders of this profile and machine and the installed programs' names
/// (`HKCU` and `HKLM` Uninstall keys).
pub fn detect_env() -> DetectEnv {
    let mut uninstall_names = uninstall_display_names(CURRENT_USER, UNINSTALL);
    uninstall_names.extend(uninstall_display_names(LOCAL_MACHINE, UNINSTALL));
    uninstall_names.extend(uninstall_display_names(LOCAL_MACHINE, UNINSTALL_32));
    let program_files = ["ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .map(env_dir)
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    DetectEnv {
        local_app_data: env_dir("LOCALAPPDATA"),
        app_data: env_dir("APPDATA"),
        program_data: env_dir("ProgramData"),
        program_files,
        uninstall_names,
    }
}

/// The first tool whose sharing is not `Some(false)`, unless the reminder was
/// already shown.
pub fn reminder_tool(found: &[Detection], already_shown: bool) -> Option<KvmTool> {
    if already_shown {
        return None;
    }
    found
        .iter()
        .find(|d| d.clipboard_sharing != Some(false))
        .map(|d| d.tool)
}

/// Any detection whose sharing is not `Some(false)`, and not already shown.
pub fn should_remind(found: &[Detection], already_shown: bool) -> bool {
    reminder_tool(found, already_shown).is_some()
}

/// The toast body for `tool`.
pub fn reminder_text(tool: KvmTool) -> String {
    format!(
        "{0} est installé sur cette machine. Désactivez son partage du presse-papiers \
         ({0} : Réglages du serveur > décocher « Partage du presse-papiers ») pour \
         éviter les conflits avec Share My Glue. Voir la documentation Deskflow de Share My Glue.",
        tool.display_name()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn server_config_option_is_read() {
        let t = "section: screens\n a:\nend\nsection: options\n  # comment\n  clipboardSharing = true\n  ClipboardSharing = FALSE\nend\n";
        assert_eq!(clipboard_sharing_in_server_config(t), Some(false));
        assert_eq!(
            clipboard_sharing_in_server_config("section: screens\nclipboardSharing = false\nend"),
            None
        );
        assert_eq!(clipboard_sharing_in_server_config(""), None);
        // Comment after the value, other sections after, deskflow's own name.
        let t = "section: options\n enableClipboard = false # off\nend\nsection: links\nend\n";
        assert_eq!(clipboard_sharing_in_server_config(t), Some(false));
        // Not a boolean: ignored.
        assert_eq!(
            clipboard_sharing_in_server_config("section: options\nclipboardSharing = maybe\nend"),
            None
        );
    }

    #[test]
    fn ini_hints_find_value_and_path() {
        assert_eq!(
            ini_hints("[core]\nclipboardSharing=false"),
            (Some(false), None)
        );
        assert_eq!(
            ini_hints("[server]\nenableClipboard=true\n[internalConfig]\nclipboardSharing=false\n"),
            (Some(true), None),
            "the current key wins over the legacy one"
        );
        let (v, p) = ini_hints("; c\n[server]\nconfigFile=C:/x/s.conf\n");
        assert_eq!((v, p), (None, Some(PathBuf::from("C:/x/s.conf"))));
        let (_, p) = ini_hints("externalConfigFile=\"C:\\\\x\\\\s.conf\"\nexternalConfig=true");
        assert_eq!(p, Some(PathBuf::from(r"C:\x\s.conf")));
        let (_, p) = ini_hints("serverConfigFile=a.conf");
        assert_eq!(p, Some(PathBuf::from("a.conf")));
        // An unused external file is ignored.
        let (_, p) = ini_hints("externalConfig=false\nexternalConfigFile=C:/x/s.conf");
        assert_eq!(p, None);
        assert_eq!(ini_hints(""), (None, None));
        assert_eq!(ini_hints("clipboardSharing=peut-etre"), (None, None));
    }

    struct Env {
        dir: tempfile::TempDir,
        env: DetectEnv,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| {
            let d = dir.path().join(n);
            fs::create_dir_all(&d).unwrap();
            d
        };
        let env = DetectEnv {
            local_app_data: p("local"),
            app_data: p("roaming"),
            program_data: p("pd"),
            program_files: vec![p("pf")],
            uninstall_names: vec![],
        };
        Env { dir, env }
    }

    #[test]
    fn detection_by_uninstall_name_or_folder() {
        let mut e = env();
        assert_eq!(detect(&e.env), vec![]);
        e.env.uninstall_names = vec!["Deskflow 1.20".into(), "Autre".into()];
        assert_eq!(
            detect(&e.env),
            vec![Detection {
                tool: KvmTool::Deskflow,
                clipboard_sharing: None
            }]
        );
        fs::create_dir_all(e.env.program_files[0].join("Barrier")).unwrap();
        e.env.uninstall_names = vec!["input leap v3".into(), "Synergy".into()];
        let tools: Vec<KvmTool> = detect(&e.env).into_iter().map(|d| d.tool).collect();
        assert_eq!(
            tools,
            [KvmTool::Synergy, KvmTool::Barrier, KvmTool::InputLeap]
        );
    }

    #[test]
    fn sharing_off_in_config_means_no_reminder() {
        let mut e = env();
        e.env.uninstall_names = vec!["Deskflow".into()];
        let dir = e.env.local_app_data.join("Deskflow");
        fs::create_dir_all(&dir).unwrap();
        let server = dir.join("server.conf");
        let ini = dir.join("Deskflow.conf");
        fs::write(
            &ini,
            format!(
                "[server]\nconfigFile={}\n",
                server.display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        fs::write(
            &server,
            "section: options\n clipboardSharing = false\nend\n",
        )
        .unwrap();
        let found = detect(&e.env);
        assert_eq!(found[0].clipboard_sharing, Some(false));
        assert!(!should_remind(&found, false));

        fs::write(&server, "section: options\n clipboardSharing = true\nend\n").unwrap();
        let found = detect(&e.env);
        assert_eq!(found[0].clipboard_sharing, Some(true));
        assert!(should_remind(&found, false));
        assert!(!should_remind(&found, true), "already shown");

        fs::remove_file(&server).unwrap();
        let found = detect(&e.env);
        assert_eq!(found[0].clipboard_sharing, None);
        assert!(should_remind(&found, false));

        // The INI's own value is read first, from any of the three folders.
        fs::write(&ini, "[server]\nenableClipboard=false\n").unwrap();
        assert!(!should_remind(&detect(&e.env), false));
        fs::remove_file(&ini).unwrap();
        let pd = e.env.program_data.join("Deskflow");
        fs::create_dir_all(&pd).unwrap();
        fs::write(
            pd.join("deskflow-server.conf"),
            "section: options\nclipboardSharing=false\nend",
        )
        .unwrap();
        assert!(!should_remind(&detect(&e.env), false));
        // One tool off, another not: still reminded.
        let two = [
            Detection {
                tool: KvmTool::Deskflow,
                clipboard_sharing: Some(false),
            },
            Detection {
                tool: KvmTool::Barrier,
                clipboard_sharing: None,
            },
        ];
        assert_eq!(reminder_tool(&two, false), Some(KvmTool::Barrier));
        assert!(!should_remind(&[], false));
    }

    #[test]
    fn hostile_files_are_bounded() {
        let mut e = env();
        e.env.uninstall_names = vec!["Barrier".into()];
        let dir = e.env.app_data.join("Barrier");
        fs::create_dir_all(&dir).unwrap();
        // 2 MiB: skipped, even though it would say "false".
        let mut big = String::from("section: options\nclipboardSharing = false\nend\n");
        big.push_str(&"#".repeat(2 * 1024 * 1024));
        fs::write(dir.join("big.conf"), big).unwrap();
        // Invalid UTF-8 and NULs: no panic, still readable around the garbage.
        let mut raw = vec![0xff, 0xfe, 0x00, 0xc3, 0x28];
        raw.extend_from_slice(b"\nclipboardSharing=true\n");
        fs::write(dir.join("bad.ini"), raw).unwrap();
        // Other extensions and directories named like configs are ignored.
        fs::write(
            dir.join("notes.txt"),
            "section: options\nclipboardSharing=false\nend",
        )
        .unwrap();
        fs::create_dir_all(dir.join("dir.conf")).unwrap();
        assert_eq!(detect(&e.env)[0].clipboard_sharing, Some(true));
        assert_eq!(read_bounded(&dir.join("big.conf")), None);
        assert_eq!(read_bounded(&dir.join("dir.conf")), None);
        assert_eq!(read_bounded(&dir.join("absent.conf")), None);
        // A referenced server config that is too large is skipped as well.
        fs::remove_file(dir.join("bad.ini")).unwrap();
        fs::write(
            dir.join("a.conf"),
            format!(
                "configFile={}\n",
                dir.join("big.conf")
                    .display()
                    .to_string()
                    .replace('\\', "/")
            ),
        )
        .unwrap();
        assert_eq!(detect(&e.env)[0].clipboard_sharing, None);
        drop(e.dir);
    }

    #[test]
    fn reminder_text_is_the_specified_french() {
        let t = reminder_text(KvmTool::Deskflow);
        assert!(t.starts_with("Deskflow est installé sur cette machine. Désactivez son partage"));
        assert!(t.contains("« Partage du presse-papiers »"));
        assert!(t.ends_with("Voir la documentation Deskflow de Share My Glue."));
        assert!(reminder_text(KvmTool::InputLeap).starts_with("Input Leap est installé"));
        // The parenthesis names the detected tool.
        assert!(t.contains("(Deskflow : Réglages du serveur"));
        assert!(reminder_text(KvmTool::Barrier).contains("(Barrier : Réglages du serveur"));
    }

    fn write_ini_pointing_to(dir: &Path, target: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("Barrier.conf"), format!("configFile={target}\n")).unwrap();
    }

    #[test]
    fn unc_and_device_paths_are_never_read() {
        for p in [
            r"\\server\share\s.conf",
            "//server/share/s.conf",
            r"\\?\C:\x\s.conf",
            r"\\.\pipe\x",
            r"\/server/s.conf",
        ] {
            assert!(is_network_or_device_path(Path::new(p)), "{p}");
        }
        assert!(!is_network_or_device_path(Path::new(r"C:\x\s.conf")));
        assert!(!is_network_or_device_path(Path::new("C:/x/s.conf")));
        assert!(!is_network_or_device_path(Path::new("s.conf")));

        let mut e = env();
        e.env.uninstall_names = vec!["Barrier".into()];
        let dir = e.env.app_data.join("Barrier");
        // A local server config that says "false": reached by a local path only.
        // Outside the scanned folder, so only the INI reference can reach it.
        let local = e.dir.path().join("elsewhere.conf");
        write_ini_pointing_to(&dir, &local.display().to_string().replace('\\', "/"));
        fs::write(&local, "section: options\nclipboardSharing=false\nend").unwrap();
        assert_eq!(detect(&e.env)[0].clipboard_sharing, Some(false));
        // The same existing file through the `\\?\` device spelling (as an INI would
        // write it, backslashes doubled): readable by itself, but never followed.
        let device = format!(r"\\?\{}", local.display());
        assert!(read_bounded(Path::new(&device)).is_some());
        let escaped = device.replace('\\', r"\\");
        write_ini_pointing_to(&dir, &escaped);
        assert_eq!(
            ini_hints(&format!("configFile={escaped}")).1,
            Some(PathBuf::from(&device))
        );
        assert_eq!(detect(&e.env)[0].clipboard_sharing, None);
    }

    #[test]
    fn file_selection_is_deterministic_and_capped() {
        let mut e = env();
        e.env.uninstall_names = vec!["Deskflow".into()];
        let dir = e.env.local_app_data.join("Deskflow");
        fs::create_dir_all(&dir).unwrap();
        // A directory named like a config does not count against the cap.
        fs::create_dir_all(dir.join("a.conf")).unwrap();
        for i in 0..70 {
            fs::write(dir.join(format!("f{i:02}.conf")), "").unwrap();
        }
        // The 70th name in order is beyond the cap: ignored.
        fs::write(
            dir.join("f69.conf"),
            "section: options\nclipboardSharing=false\nend",
        )
        .unwrap();
        assert_eq!(detect(&e.env)[0].clipboard_sharing, None);
        // The 64th is read.
        fs::write(
            dir.join("f63.conf"),
            "section: options\nclipboardSharing=true\nend",
        )
        .unwrap();
        assert_eq!(detect(&e.env)[0].clipboard_sharing, Some(true));
        // The tool's own settings file is read first, whatever the names sort like.
        fs::write(
            dir.join("Deskflow.conf"),
            "[server]\nenableClipboard=false\n",
        )
        .unwrap();
        assert_eq!(detect(&e.env)[0].clipboard_sharing, Some(false));
    }

    /// `HKCU\Software\ShareMyGlue-tests\<random>` removed on drop: the real
    /// Uninstall keys are never written.
    #[test]
    fn uninstall_names_are_read_from_a_scratch_key() {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = format!(
            r"Software\ShareMyGlue-tests\deskflow-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = CURRENT_USER.remove_tree(&self.0);
            }
        }
        let _cleanup = Cleanup(base.clone());
        let a = CURRENT_USER.create(format!(r"{base}\Uninstall\A")).unwrap();
        a.set_string("DisplayName", "Deskflow 1.20").unwrap();
        // An entry without DisplayName is skipped.
        CURRENT_USER.create(format!(r"{base}\Uninstall\B")).unwrap();
        let names = uninstall_display_names(CURRENT_USER, &format!(r"{base}\Uninstall"));
        assert_eq!(names, ["Deskflow 1.20"]);
        assert!(uninstall_display_names(CURRENT_USER, &format!(r"{base}\Absent")).is_empty());
    }
}
