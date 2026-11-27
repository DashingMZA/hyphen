//! The static settings window (`ui/`): every invoked command exists, no HTML is ever
//! built from strings (peer-chosen names are text, never markup), nothing is loaded
//! from outside the application, and the five pages exist.
//!
//! The scans are plain string searches (no `regex` dependency needed).

use std::path::{Path, PathBuf};

/// The commands registered by the shell. Task 7 defines them as
/// `smg_app::shell::commands::COMMANDS`; until that module exists this is the list
/// from the plan's Task 7 interface. Once it lands, replace this constant with
/// `use smg_app::shell::commands::COMMANDS;`.
const COMMANDS: &[&str] = &[
    "get_settings",
    "save_settings",
    "list_members",
    "set_sharing",
    "revoke",
    "open_pairing",
    "nearby",
    "join",
    "leave_group",
    "reset_identity",
    "app_info",
];

fn ui_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("ui")
}

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

/// Every `invoke(` call that is not a method call (`x.invoke(`) nor part of a longer
/// identifier, with the command name it is given. `Err` = a call whose first
/// argument is not a string literal of `[a-z_]+` (it could not be checked).
fn invoked_commands(js: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = js[from..].find("invoke(") {
        let at = from + pos;
        from = at + "invoke(".len();
        if js[..at]
            .chars()
            .next_back()
            .is_some_and(|c| is_ident(c) || c == '.')
        {
            continue;
        }
        let rest = js[from..].trim_start();
        let quote = rest.chars().next().unwrap_or(' ');
        if quote != '"' && quote != '\'' {
            return Err(format!(
                "invoke without a literal command: {}",
                rest.chars().take(40).collect::<String>()
            ));
        }
        let body = &rest[1..];
        let name: String = body
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_')
            .collect();
        if name.is_empty() || !body[name.len()..].starts_with(quote) {
            return Err(format!(
                "unexpected command literal: {}",
                rest.chars().take(40).collect::<String>()
            ));
        }
        out.push(name);
    }
    Ok(out)
}

/// `\son[a-z]+\s*=`: an inline event handler attribute.
fn has_inline_handler(html: &str) -> bool {
    let chars: Vec<char> = html.chars().collect();
    (0..chars.len()).any(|i| {
        if !chars[i].is_whitespace()
            || chars.get(i + 1) != Some(&'o')
            || chars.get(i + 2) != Some(&'n')
        {
            return false;
        }
        let mut j = i + 3;
        let letters = j;
        while chars.get(j).is_some_and(|c| c.is_ascii_lowercase()) {
            j += 1;
        }
        if j == letters {
            return false;
        }
        while chars.get(j).is_some_and(|c| c.is_whitespace()) {
            j += 1;
        }
        chars.get(j) == Some(&'=')
    })
}

/// The values of every `attr="…"` in `html` (double quotes, as the page is written).
fn attribute_values(html: &str, attr: &str) -> Vec<String> {
    let needle = format!(" {attr}=\"");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = html[from..].find(&needle) {
        let start = from + pos + needle.len();
        let end = start + html[start..].find('"').expect("unterminated attribute");
        out.push(html[start..end].to_string());
        from = end;
    }
    out
}

#[test]
fn every_invoked_command_exists() {
    let js = read("ui/app.js");
    let invoked = invoked_commands(&js).unwrap();
    assert!(!invoked.is_empty());
    for name in &invoked {
        assert!(COMMANDS.contains(&name.as_str()), "unknown command {name}");
    }
    for command in COMMANDS {
        assert!(
            invoked.iter().any(|n| n == command),
            "command {command} is never invoked"
        );
    }
}

#[test]
fn scanners_catch_what_they_should() {
    assert_eq!(
        invoked_commands(r#"x.invoke(a); invoke("get_settings"); invoke( 'join', {})"#).unwrap(),
        ["get_settings", "join"]
    );
    assert!(invoked_commands("invoke(name)").is_err());
    assert!(invoked_commands(r#"invoke("Bad")"#).is_err());
    assert!(has_inline_handler(r#"<img src=x onerror=alert(1)>"#));
    assert!(has_inline_handler("<body\nonload = \"f()\">"));
    assert!(!has_inline_handler(r##"<p>on peut = </p><a href="#on">"##));
    assert_eq!(
        attribute_values(r##"<a href="#x"><link href="app.css">"##, "href"),
        ["#x", "app.css"]
    );
}

#[test]
fn ui_never_builds_html_from_strings() {
    let js = read("ui/app.js");
    for bad in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "setAttribute(\"on",
        "setAttribute('on",
        "setAttribute(\"style",
        "setAttribute(\"href",
        "setAttribute(\"src",
    ] {
        assert!(!js.contains(bad), "{bad}");
    }
    let html = read("ui/index.html");
    assert!(!has_inline_handler(&html));
    assert!(!html.contains("<script>") && !html.contains("style=\""));
    assert!(!html.contains("<style"));
    assert!(!html.contains("javascript:"));
}

#[test]
fn no_external_resource() {
    for entry in std::fs::read_dir(ui_dir()).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for bad in ["http://", "https://", "//cdn", "url(", "@import"] {
            assert!(!text.contains(bad), "{} contains {bad}", path.display());
        }
    }
    let html = read("ui/index.html");
    let srcs = attribute_values(&html, "src");
    assert_eq!(srcs, ["app.js"]);
    let resources: Vec<String> = attribute_values(&html, "href")
        .into_iter()
        .filter(|h| !h.starts_with('#'))
        .collect();
    assert_eq!(resources, ["app.css"]);
    assert!(!html.contains("<iframe") && !html.contains("<img") && !html.contains("<object"));
}

#[test]
fn all_sections_exist() {
    let html = read("ui/index.html");
    for id in ["reglages", "machines", "ajouter", "rejoindre", "a-propos"] {
        assert!(
            html.contains(&format!("<section id=\"{id}\"")),
            "section {id}"
        );
        assert!(html.contains(&format!("href=\"#{id}\"")), "link to {id}");
    }
}

#[test]
fn every_input_has_a_label() {
    let html = read("ui/index.html");
    let ids: Vec<String> = html
        .split("<input ")
        .skip(1)
        .chain(html.split("<textarea ").skip(1))
        .map(|tag| {
            let tag = &tag[..tag.find('>').unwrap()];
            attribute_values(&format!(" {tag}"), "id")
                .into_iter()
                .next()
                .unwrap_or_else(|| panic!("input without id: {tag}"))
        })
        .collect();
    assert!(!ids.is_empty());
    for id in ids {
        assert!(
            html.contains(&format!("<label for=\"{id}\"")),
            "no label for {id}"
        );
    }
}
