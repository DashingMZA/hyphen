//! The static settings window (`ui/`): every invoked command exists, no HTML is ever
//! built from strings (peer-chosen names are text, never markup), nothing is loaded
//! from outside the application, and the five pages exist.
//!
//! The scans are plain string searches (no `regex` dependency needed).

use std::path::{Path, PathBuf};

// The commands registered by the shell.
use hyphen_app::shell::commands::COMMANDS;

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

/// `[\s/]on[a-z]+\s*=` (case-insensitive): an inline event handler attribute, also
/// in the `<svg/onload=…>` form.
fn has_inline_handler(html: &str) -> bool {
    let chars: Vec<char> = html.to_ascii_lowercase().chars().collect();
    (0..chars.len()).any(|i| {
        if !(chars[i].is_whitespace() || chars[i] == '/')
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

/// For every call `name\s*(` where `name` is not the tail of a longer identifier
/// (`window.name(` counts), the text after the parenthesis, leading spaces removed.
fn call_arguments<'a>(js: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = js[from..].find(name) {
        let at = from + pos;
        from = at + name.len();
        if js[..at].chars().next_back().is_some_and(is_ident) {
            continue;
        }
        let after = js[from..].trim_start();
        if let Some(args) = after.strip_prefix('(') {
            out.push(args.trim_start());
        }
    }
    out
}

fn starts_with_string_literal(text: &str) -> bool {
    text.starts_with(['"', '\'', '`'])
}

/// Every reason `js` could build markup or code from a string, or reach the network.
fn js_violations(js: &str) -> Vec<String> {
    let mut found = Vec::new();
    for bad in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "srcdoc",
        "createContextualFragment",
        "DOMParser",
        "WebSocket",
        "XMLHttpRequest",
        "EventSource",
    ] {
        if js.contains(bad) {
            found.push(bad.to_string());
        }
    }
    if js.to_ascii_lowercase().contains("javascript:") {
        found.push("javascript:".to_string());
    }
    for call in ["eval", "Function", "fetch"] {
        if !call_arguments(js, call).is_empty() {
            found.push(format!("{call}("));
        }
    }
    for timer in ["setTimeout", "setInterval"] {
        if call_arguments(js, timer)
            .iter()
            .any(|a| starts_with_string_literal(a))
        {
            found.push(format!("{timer} with a string"));
        }
    }
    for args in call_arguments(js, "setAttribute") {
        if !starts_with_string_literal(args) {
            continue;
        }
        let attr = args[1..].to_ascii_lowercase();
        if ["on", "style", "href", "src"]
            .iter()
            .any(|p| attr.starts_with(p))
        {
            found.push(format!(
                "setAttribute({})",
                args.chars().take(12).collect::<String>()
            ));
        }
    }
    found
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
    // One bridge: the only Tauri call is the `invoke` wrapper.
    assert_eq!(js.matches(".invoke(").count(), 1);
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

/// The window reloads its settings when a resume read the repaired config.toml
/// (`shell::tray::SETTINGS_EVENT`): a save never writes back the defaults it showed.
#[test]
fn the_window_reloads_settings_replaced_from_outside() {
    let js = read("ui/app.js");
    assert!(js.contains(r#"const EVENT_REGLAGES = "hyphen://reglages";"#));
    assert!(js.contains("T.event.listen(EVENT_REGLAGES, onReglages)"));
    let tray = read("src/shell/tray.rs");
    assert!(tray.contains(r#"pub const SETTINGS_EVENT: &str = "hyphen://reglages";"#));
}

/// A 0.1.x group set aside: the window asks the node and shows the banner text,
/// and shows on its pairing page the text the shell sends when a 0.1.x machine
/// tried to pair.
#[test]
fn the_window_reports_the_old_group_and_old_joiners() {
    let js = read("ui/app.js");
    assert!(js.contains(r#"invoke("old_group_closed")"#));
    assert!(js.contains(r#"t("ui-old-group-banner")"#));
    assert!(js.contains(r#"const EVENT_ANCIENNE_VERSION = "hyphen://ancienne-version";"#));
    assert!(js.contains("T.event.listen(EVENT_ANCIENNE_VERSION, onAncienneVersion)"));
    let tray = read("src/shell/tray.rs");
    assert!(
        tray.contains(r#"pub const OUTDATED_PAIRING_EVENT: &str = "hyphen://ancienne-version";"#)
    );
    assert!(read("ui/index.html").contains(r#"<p id="ancien-groupe" class="banner" hidden></p>"#));
}

/// The states of the group: asked from the node, again while the window is open
/// (the node reports no event when some of them end), shown above the old-group
/// banner on every page; their texts stay in Rust (`messages.rs`), and an
/// approval is confirmed with that text before it is sent.
#[test]
fn the_window_shows_the_group_states() {
    let js = read("ui/app.js");
    assert!(js.contains(r#"invoke("group_state")"#));
    assert!(js.contains("setInterval(pollGroup, GROUP_EVERY_MS)"));
    let html = read("ui/index.html");
    let banners = html
        .find(r#"<div id="bannieres-groupe"></div>"#)
        .expect("no container for the group banners");
    assert!(banners < html.find(r#"id="ancien-groupe""#).unwrap());
    assert!(banners < html.find("<section ").unwrap());
    for id in [
        "attente",
        "attente-liste",
        "attente-reste",
        "attente-autres",
    ] {
        assert!(html.contains(&format!("id=\"{id}\"")), "{id}");
    }
    let confirm = js
        .find("if (!window.confirm(device.confirm)) return;")
        .expect("no confirmation before an approval");
    assert_eq!(js.matches("api.approveSigner(").count(), 1);
    assert!(confirm < js.find("api.approveSigner(").unwrap());
    // The shell tells the window at once about the events that change these states.
    let shell = read("src/shell/mod.rs");
    assert!(shell.contains("notify::changes_window(&event)"));
}

/// Switching sharing on approves the machine: when a pending change waits for it,
/// the window asks with the text Hyphen gives, from a list read at the click, and
/// sends nothing if refused.
#[test]
fn the_sharing_switch_asks_before_an_approval() {
    let js = read("ui/app.js");
    let toggle = &js[js.find("async function toggleSharing(").unwrap()..];
    let toggle = &toggle[..toggle.find("async function revokeMember(").unwrap()];
    let read_at = toggle
        .find("await api.listMembers()")
        .expect("no fresh read");
    let asked = toggle
        .find("window.confirm(now.approveConfirm)")
        .expect("no confirmation");
    let sent = toggle.find("api.setSharing(").unwrap();
    assert!(read_at < asked && asked < sent);
    assert_eq!(js.matches("api.setSharing(").count(), 1);
}

/// Turning « Exiger un appairage direct » off applies every waiting change: when
/// one waits, the window asks with the text Hyphen gives, from a state read at the
/// click, and on a refusal puts the option back on and saves nothing.
#[test]
fn turning_strict_off_asks_when_changes_wait() {
    let js = read("ui/app.js");
    let save = &js[js.find("async function saveSettings(").unwrap()..];
    let save = &save[..save.find("onShow.reglages").unwrap()];
    let read_at = save.find("await api.groupState()").expect("no fresh read");
    let asked = save
        .find("window.confirm(group.strictOffConfirm)")
        .expect("no confirmation");
    let kept_on = save
        .find(r#"$("requireDirectPairing").checked = true;"#)
        .expect("the option is not put back on");
    let sent = save.find("api.saveSettings(").unwrap();
    assert!(read_at < asked && asked < kept_on && kept_on < sent);
    assert!(js.contains("window.confirm(group.strictOffConfirm)"));
    // `config.toml` read again during the wait: the form read before is stale and
    // is not saved over it (the reload shows the new values; the user saves again).
    let generation = save
        .find("const generation = settingsGeneration;")
        .expect("no generation taken with the form");
    let stale = save
        .find("if (generation !== settingsGeneration || !settingsLoaded)")
        .expect("no check that the form is still current");
    assert!(generation < read_at && read_at < stale && stale < asked);
    let load = &js[js.find("async function loadSettings(").unwrap()..];
    let load = &load[..load.find("async function saveSettings(").unwrap()];
    assert!(load.contains("settingsGeneration += 1;"));
    // A save Hyphen refused (a rotation waits, a full log...) leaves the option as
    // Hyphen uses it, read again, never as the refused form had it.
    let refused = save
        .find("} else if (result.message && !result.restart) {")
        .expect("no refused branch");
    assert!(save[refused..].contains("await showStrictInUse();"));
    assert!(js.contains("async function showStrictInUse()"));
}

/// « Nouvelle identité » (Task 13): the window asks Hyphen, at the click, how the
/// old identity can be retired, confirms with that text, and only then rotates;
/// the confirmation and banner texts stay in Rust (`messages.rs`), never copied
/// into the page.
#[test]
fn the_identity_rotation_is_confirmed_with_hyphens_text() {
    let js = read("ui/app.js");
    let rotate = &js[js.find("async function resetIdentity(").unwrap()..];
    let rotate = &rotate[..rotate.find("onShow.machines").unwrap()];
    let asked = rotate
        .find("await api.identityRotationInfo()")
        .expect("the confirmation is not read from Hyphen");
    let confirmed = rotate
        .find("if (!window.confirm(question.confirm)) return;")
        .expect("no confirmation");
    let sent = rotate
        .find("api.resetIdentity(question)")
        .expect("no rotation, or not with what was confirmed");
    assert!(asked < confirmed && confirmed < sent);
    assert!(rotate.contains("banner(\"machines-banniere\", answer.banner, \"ok\")"));
    // When the retirement confirmed is no longer possible, the new question is asked.
    let again = rotate
        .find("question = answer.again;")
        .expect("no new question");
    assert!(sent < again && again < rotate.find("continue;").unwrap());
    assert_eq!(js.matches("api.resetIdentity(").count(), 1);
    assert_eq!(js.matches("api.identityRotationInfo(").count(), 1);
    assert!(js.contains(r#"invoke("identity_rotation_info")"#));
    assert!(js.contains(
        r#"invoke("reset_identity", { retire: question.retire, group: question.group })"#
    ));
}

/// Every text of the window comes from the catalogs: none is copied in the page
/// or its script, in any language.
#[test]
fn the_window_holds_no_copy_of_a_catalog_text() {
    let page = format!("{}\n{}", read("ui/index.html"), read("ui/app.js"));
    // The one text shown when Hyphen cannot be asked for any.
    let page = page.replace("This page only works in the Hyphen window.", "");
    let mut checked = 0;
    for language in hyphen_app::i18n::offered() {
        // The literal parts of every message, those with variables included.
        for (key, text) in hyphen_app::i18n::literal_texts(&language.tag) {
            // Short words (« Machines ») also appear as identifiers or comments.
            if text.chars().count() >= 24 {
                checked += 1;
                assert!(
                    !page.contains(&text),
                    "{}: the window copies {key}",
                    language.tag
                );
            }
        }
    }
    assert!(checked > 200, "{checked}");
    // The check sees inside a message with variables.
    assert!(hyphen_app::i18n::literal_texts("fr")
        .iter()
        .any(|(key, text)| key == "rotation-reachable" && text.contains("Hyphen retirera")));
    // Nor through an attribute: those come from `data-i18n-…` only.
    let html = read("ui/index.html");
    for attribute in ["aria-label", "placeholder", "title", "alt"] {
        assert!(
            attribute_values(&html, attribute).is_empty(),
            "index.html writes a {attribute}"
        );
    }
}

/// The page itself holds no visible text: only `data-i18n` references.
#[test]
fn the_page_has_no_text_of_its_own() {
    let html = read("ui/index.html");
    let mut rest = html.as_str();
    let mut texts = Vec::new();
    while let Some(open) = rest.find('<') {
        let text = rest[..open].trim();
        if !text.is_empty() {
            texts.push(text.to_string());
        }
        rest = &rest[open..];
        let end = if rest.starts_with("<!--") {
            rest.find("-->").expect("unterminated comment") + 3
        } else {
            rest.find('>').expect("unterminated tag") + 1
        };
        rest = &rest[end..];
    }
    // « … » stands for a value not read yet.
    texts.retain(|text| text != "…");
    assert_eq!(
        texts,
        ["Hyphen", "This page only works in the Hyphen window."]
    );
}

/// The keys the window asks for: `data-i18n…` attributes and `t("…")` calls.
fn window_keys(html: &str, js: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for attribute in ["data-i18n", "data-i18n-label", "data-i18n-placeholder"] {
        keys.extend(attribute_values(html, attribute));
    }
    for args in call_arguments(js, "t") {
        if let Some(literal) = args.strip_prefix('"') {
            keys.push(literal[..literal.find('"').expect("unterminated key")].to_string());
        }
    }
    keys
}

#[test]
fn every_text_the_window_asks_for_exists_and_every_one_is_used() {
    let html = read("ui/index.html");
    let js = read("ui/app.js");
    let keys = window_keys(&html, &js);
    assert!(keys.len() > 60);
    let known = hyphen_app::i18n::ui_texts(&hyphen_app::i18n::load("en"));
    for key in &keys {
        assert!(known.contains_key(key), "unknown text {key}");
    }
    // `t(condition ? "a" : "b")` is not used: every key is a direct literal.
    for key in known.keys() {
        assert!(keys.contains(key), "text {key} is never shown");
    }
}

/// The placeholders of a window text are the ones its call fills.
#[test]
fn every_placeholder_of_a_window_text_is_filled() {
    let js = read("ui/app.js");
    for (key, text) in hyphen_app::i18n::ui_texts(&hyphen_app::i18n::load("en")) {
        let names: Vec<&str> = text
            .split('{')
            .skip(1)
            .filter_map(|part| part.split_once('}').map(|(name, _)| name))
            .collect();
        if names.is_empty() {
            continue;
        }
        let call = js
            .find(&format!("t(\"{key}\", {{"))
            .unwrap_or_else(|| panic!("{key} has placeholders but is not filled"));
        let values = &js[call..];
        let values = &values[..values.find('}').expect("unterminated values")];
        for name in names {
            assert!(
                values.contains(&format!(" {name}")),
                "{key}: {{{name}}} is not filled"
            );
        }
    }
}

/// The large-files box: in the page with its policy paragraph, read and filled by
/// the script (a box missing from `CHECKBOXES` would make every save fail), and
/// greyed out under the policy, whose stored choice a save then keeps.
#[test]
fn ui_has_the_large_files_field() {
    let html = read("ui/index.html").replace("\r\n", "\n");
    // The row of the box: the box, its label, the policy paragraph it points to, and
    // the place of its error, in this order (a row of the sharing group).
    assert!(html.contains(concat!(
        "      <div class=\"champ rang\">\n",
        "        <input id=\"largeFiles\" name=\"largeFiles\" type=\"checkbox\" role=\"switch\" ",
        "aria-describedby=\"large-files-verrou\">\n",
        "        <label for=\"largeFiles\" class=\"en-ligne\" data-i18n=\"ui-large-files\"></label>\n",
        "        <p id=\"large-files-verrou\" class=\"aide\" hidden ",
        "data-i18n=\"ui-large-files-locked\"></p>\n",
        "        <p id=\"err-largeFiles\" class=\"erreur-champ\" hidden></p>\n",
        "      </div>\n",
    )));
    let at = |id: &str| {
        html.find(&format!("id=\"{id}\""))
            .unwrap_or_else(|| panic!("{id}"))
    };
    // After the cap it refers to, before the next setting.
    assert!(at("err-fileCapMib") < at("largeFiles"));
    assert!(at("err-largeFiles") < at("textExpiryEnabled"));

    let js = read("ui/app.js");
    for list in ["const FIELDS = [", "const CHECKBOXES = ["] {
        let items = between(&js, list, "];");
        assert!(items.contains(r#""largeFiles""#), "{list}");
    }
    let fill = between(&js, "function fillSettings(", "function syncExpiry(");
    assert!(fill.contains(r#"$("largeFiles").disabled = !!v.largeFilesLocked;"#));
    assert!(fill.contains(r#"$("large-files-verrou").hidden = !v.largeFilesLocked;"#));

    let commands = read("src/shell/commands.rs");
    let save = between(
        &commands,
        "pub async fn save_settings(",
        "pub async fn list_members(",
    );
    let guard = save
        .find("if core.large_files_blocked()")
        .expect("the policy is not applied to a save");
    let kept = save
        .find("form.keep_stored_large_files(")
        .expect("the stored choice is not kept under the policy");
    assert!(guard < kept);
    assert!(kept < save.find("core.save_settings(form)").unwrap());
}

/// A machine the core would refuse to revoke has no button; a group of two says
/// what to do instead.
#[test]
fn the_window_offers_no_revocation_the_core_would_refuse() {
    let js = read("ui/app.js");
    let rows = &js[js.find("function memberRows(").unwrap()..];
    let rows = &rows[..rows.find("function renderMembers(").unwrap()];
    let guard = rows.find("if (m.revocable) {").expect("button not guarded");
    assert!(guard < rows.find(r#"text: t("ui-revoke")"#).unwrap());
    let render = &js[js.find("function renderMembers(").unwrap()..];
    let render = &render[..render.find("const membersShown").unwrap()];
    assert!(render.contains(
        r#"$("machines-deux").hidden = others.length === 0 || others.some((m) => m.revocable);"#
    ));
    assert!(read("ui/index.html")
        .contains(r#"<p id="machines-deux" class="aide" data-i18n="ui-two-machines" hidden></p>"#));
}

/// The map of the group: a place in the stylesheet (`.place-N`) and a line in the
/// script (`MAP_LINKS`) for each of the machines it holds, and no place beyond (that
/// machine would sit on top of this one); the icons the script copies are in the page.
#[test]
fn the_map_has_a_place_and_a_line_for_each_machine() {
    let js = read("ui/app.js");
    let lines = between(&js, "const MAP_LINKS = [", "];")
        .matches("\"M")
        .count();
    assert!(lines >= 2, "{lines}");
    assert!(js.contains("const MAP_MAX_OTHERS = MAP_LINKS.length;"));
    let css = read("ui/app.css");
    for place in 1..=lines {
        assert!(
            css.contains(&format!(".noeud.place-{place} {{")),
            "no place {place}"
        );
    }
    assert!(
        !css.contains(&format!(".noeud.place-{} {{", lines + 1)),
        "a place without a line"
    );
    let html = read("ui/index.html");
    for template in ["modele-machine", "modele-plus"] {
        assert!(
            html.contains(&format!("<template id=\"{template}\">")),
            "{template}"
        );
        assert!(js.contains(&format!("icon(\"{template}\")")), "{template}");
    }
}

/// The colors of the window's text and of the backgrounds it sits on, in both themes,
/// keep a contrast of at least 4.5:1 (WCAG AA for normal text).
#[test]
fn the_text_colors_keep_their_contrast_in_both_themes() {
    fn tokens(block: &str) -> std::collections::HashMap<String, String> {
        let block = &block[..block.find('}').expect("unterminated block")];
        block
            .lines()
            .filter_map(|line| {
                let (name, value) = line.trim().strip_prefix("--")?.split_once(':')?;
                let value = value.trim().trim_end_matches(';');
                value
                    .starts_with('#')
                    .then(|| (name.to_string(), value.to_string()))
            })
            .collect()
    }
    fn luminance(hex: &str) -> f64 {
        let channel = |i: usize| {
            let c = f64::from(u8::from_str_radix(&hex[1 + 2 * i..3 + 2 * i], 16).unwrap()) / 255.0;
            if c <= 0.03928 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2)
    }
    fn ratio(a: &str, b: &str) -> f64 {
        let (x, y) = (luminance(a), luminance(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    let css = read("ui/app.css");
    let light = &css[css.find(":root {").expect("no light theme") + ":root {".len()..];
    let dark_at = css
        .find("@media (prefers-color-scheme: dark) {")
        .expect("no dark theme");
    let dark = &css[dark_at..];
    let dark = &dark[dark.find(":root {").expect("no dark :root") + ":root {".len()..];

    // (text, background): every pair the stylesheet draws.
    let pairs = [
        ("encre", "carte"),
        ("encre", "papier"),
        ("muet", "carte"),
        ("muet", "papier"),
        ("lien", "carte"),
        ("lien", "papier"),
        ("sur-lien", "lien"),
        ("erreur", "carte"),
        ("erreur", "papier"),
        ("erreur", "erreur-fond"),
        ("attente", "carte"),
        ("encre", "info-fond"),
        ("encre", "ok-fond"),
    ];
    for (theme, block) in [("light", light), ("dark", dark)] {
        let colors = tokens(block);
        for (text, background) in pairs {
            let (a, b) = (&colors[text], &colors[background]);
            let contrast = ratio(a, b);
            assert!(
                contrast >= 4.5,
                "{theme}: {text} {a} on {background} {b} is only {contrast:.2}:1"
            );
        }
    }
}

/// The reduced-motion block is the last of the stylesheet and the only one: a rule
/// written after it could bring a transition or an animation back (the ring of the dial
/// changes every second).
#[test]
fn reduced_motion_has_the_last_word() {
    let css = read("ui/app.css");
    let at = css
        .find("@media (prefers-reduced-motion: reduce)")
        .expect("no reduced-motion block");
    let (before, block) = css.split_at(at);
    assert!(
        !before.contains("prefers-reduced-motion"),
        "more than one block"
    );
    assert_eq!(
        block.matches("@media").count(),
        1,
        "something follows the block"
    );
    // Every motion of the stylesheet is switched off in it.
    for rule in [".lien-actif", ".radar::before", ".anneau .reste"] {
        assert!(block.contains(rule), "{rule} is not switched off");
    }
    assert!(before.contains("animation:") && before.contains("transition:"));
}

/// The zoom of the window: a field in the form that the script fills and reads, and a
/// command that the script asks at start and after a save, with the scale the page
/// measures without the zoom it was last given (the answer is that zoom).
#[test]
fn the_window_zoom_is_a_setting_the_script_applies() {
    let html = read("ui/index.html");
    assert!(html.contains(
        "<input id=\"zoomPercent\" name=\"zoomPercent\" type=\"number\" min=\"50\" max=\"200\""
    ));
    assert!(html.contains("<label for=\"zoomPercent\" data-i18n=\"ui-zoom\"></label>"));
    assert!(html.contains("id=\"err-zoomPercent\""));
    let js = read("ui/app.js");
    let fields = between(&js, "const FIELDS = [", "];");
    assert!(fields.contains("\"zoomPercent\""));
    let fill = between(&js, "function fillSettings(", "function syncExpiry(");
    assert!(fill.contains("$(\"zoomPercent\").value = String(v.zoomPercent);"));
    let form = between(&js, "function readForm(", "async function loadSettings(");
    assert!(form.contains("zoomPercent: Number($(\"zoomPercent\").value),"));
    // One call to the command, with the measure taken without the last zoom.
    assert_eq!(js.matches("api.setZoom(").count(), 1);
    assert!(js.contains("api.setZoom(window.devicePixelRatio / zoomFactor)"));
    assert!(js.contains("zoomFactor = await api.setZoom("));
    // Asked again when the settings are replaced from outside (a repaired config.toml).
    let outside = between(&js, "async function onReglages(", "const oldGroupShown");
    assert!(
        outside.find("await onLangue();").unwrap() < outside.find("await applyZoom();").unwrap()
    );
    // Asked at start, and after a save once the texts are read.
    let start = between(&js, "textsRead.then(() => {", "});");
    assert!(start.contains("applyZoom();"));
    let save = between(&js, "async function saveSettings(", "onShow.reglages");
    assert!(save.find("await reloadTexts();").unwrap() < save.find("await applyZoom();").unwrap());
    // After the save itself: the setting it applies is the one just stored.
    assert!(save.find("api.saveSettings(").unwrap() < save.find("await applyZoom();").unwrap());
}

/// The text of the function or handler of `app.js` that starts at `from` and ends
/// before `to`.
fn between<'a>(js: &'a str, from: &str, to: &str) -> &'a str {
    let tail = &js[js.find(from).unwrap_or_else(|| panic!("{from}"))..];
    &tail[..tail.find(to).unwrap_or_else(|| panic!("{to}"))]
}

/// The group's buttons are on the page (no collapsed section), and « Quitter le
/// groupe » only while there is a group to leave.
#[test]
fn leaving_is_offered_only_in_a_group() {
    let html = read("ui/index.html");
    assert!(!html.contains("<details"), "the buttons are folded away");
    assert!(html.contains(
        r#"<button id="quitter-groupe" type="button" class="danger" data-i18n="ui-leave-group" hidden></button>"#
    ));
    assert!(html.contains(
        r#"<button id="nouvelle-identite" type="button" class="danger" data-i18n="ui-new-identity"></button>"#
    ));
    let js = read("ui/app.js");
    let show = between(&js, "function showMembership(", "function renderMembers(");
    assert!(show.contains(r#"$("quitter-groupe").hidden = !inGroup;"#));
    assert!(show.contains(r#"inGroup ? t("ui-alone-in-group") : t("ui-not-in-group")"#));
    let group = between(&js, "function renderGroup(", "const groupShown");
    assert!(group.contains("inGroup = group.inGroup;"));
    assert!(group.contains("showMembership();"));
}

/// Opening a pairing creates a group when there is none, and a machine with a
/// group cannot join another: only the button asks for a code, never the page.
#[test]
fn opening_the_add_page_creates_no_group() {
    let js = read("ui/app.js");
    let shown = between(&js, "onShow.ajouter = ", "onHide.ajouter = ");
    assert!(!shown.contains("startPairing") && !shown.contains("openPairing"));
    assert_eq!(
        js.matches("startPairing").count(),
        2,
        "defined, and one caller"
    );
    assert!(js.contains(r#"$("nouveau-code").addEventListener("click", startPairing);"#));
    assert_eq!(js.matches("api.openPairing(").count(), 1);
    let html = read("ui/index.html");
    assert!(html
        .contains(r#"<button id="nouveau-code" type="button" data-i18n="ui-show-code"></button>"#));
    assert!(html.contains(r#"data-i18n="ui-add-intro""#));
}

/// A machine with a group is told so as soon as the join page is shown, not after
/// a code was typed; and the page keeps no earlier result.
#[test]
fn the_join_page_says_at_once_that_the_group_must_be_left() {
    let js = read("ui/app.js");
    let show = between(&js, "function showMembership(", "function renderMembers(");
    assert!(show.contains(r#"$("rejoindre-deja").hidden = !inGroup;"#));
    assert!(show.contains(r#"$("rejoindre-form").hidden = inGroup;"#));
    let shown = between(&js, "onShow.rejoindre = ", "onHide.rejoindre = ");
    assert!(shown.contains(r#"banner("rejoindre-banniere", "");"#));
    assert!(shown.contains("refreshGroup();"));
    assert!(read("ui/index.html").contains(
        r#"<p id="rejoindre-deja" class="aide" data-i18n="ui-join-in-group" hidden></p>"#
    ));
}

/// A network of the Public profile is said on the two pairing pages, in Hyphen's
/// words, and asked again while one of them is shown: the profile is changed in
/// Windows' settings, behind the window's back.
#[test]
fn the_pairing_pages_warn_about_a_public_network() {
    let html = read("ui/index.html");
    // The text, and the two ways out: the profile is switched to Private after a
    // permission request, or the Windows settings are opened.
    assert!(html.contains(r#"<div id="reseau-public" class="banner" hidden>"#));
    assert!(html.contains(r#"<p id="reseau-public-texte"></p>"#));
    assert!(html.contains(r#"<button type="button" id="reseau-prive" class="primaire" data-i18n="ui-network-make-private"></button>"#));
    assert!(html.contains(r#"<button type="button" id="reseau-parametres" data-i18n="ui-network-open-settings"></button>"#));
    // Without the warning, the way to the Windows settings stays on those pages. It is
    // not drawn before Windows has answered (the warning would replace it at once).
    assert!(html.contains(r#"<div id="reseau-aide" hidden>"#));
    assert!(html.contains(r#"<p data-i18n="ui-network-help"></p>"#));
    assert!(html.contains(r#"<button type="button" id="reseau-parametres-aide" data-i18n="ui-network-open-settings"></button>"#));
    let js = read("ui/app.js");
    assert!(js.contains(r#"networkWarning: () => invoke("network_warning"),"#));
    let shown = between(&js, "function showNetworkWarning(", "const networkShown");
    assert!(shown.contains(r#"$("reseau-aide").hidden = "#));
    assert!(shown.contains("networkText === undefined"));
    assert!(js.contains(
        r#"$("reseau-parametres-aide").addEventListener("click", openNetworkSettings);"#
    ));
    // The window hands back the identities of the networks it showed: a click changes
    // those, not whatever Windows reports by then.
    assert!(js.contains(r#"makeNetworkPrivate: (ids) => invoke("make_network_private", { ids }),"#));
    assert!(js.contains("networkIds = warning ? warning.ids : [];"));
    assert!(js.contains(r#"openNetworkSettings: () => invoke("open_network_settings"),"#));
    // One permission request at a time, and what came of it is said on the page.
    let fix = between(&js, "async function makeNetworkPrivate(", "function show(");
    assert!(fix.contains(".disabled = true") && fix.contains(".disabled = false"));
    assert!(fix.contains(r#"t("ui-network-private-done")"#));
    assert!(fix.contains(r#"t("ui-network-private-declined")"#));
    assert!(fix.contains(r#"t("ui-network-private-failed")"#));
    assert!(fix.contains(r#"t("ui-network-private-changed")"#));
    assert!(fix.contains("api.makeNetworkPrivate(networkIds)"));
    // The warning goes as soon as Windows says so, not at the next poll.
    assert!(fix.contains("networkShown.forget();"));
    assert!(js.contains(r#"const NETWORK_PAGES = ["ajouter", "rejoindre"];"#));
    let shown = between(&js, "function showNetworkWarning(", "const networkShown");
    assert!(shown.contains("NETWORK_PAGES.includes(current)"));
    // A screen reader is told when the warning appears or changes, once: not at each
    // poll, and not before the page handler has cleared the live region.
    let announce = between(
        &js,
        "function announceNetwork(",
        "function showNetworkWarning(",
    );
    assert!(announce.contains("if (text === networkAnnounced) return;"));
    assert!(announce.contains(r#"$("annonce-polie")"#) && announce.contains("setTimeout("));
    assert!(shown.contains("announceNetwork(shown ? networkText : null);"));
    // Windows is not asked for the pages that do not show it.
    let refresh = between(&js, "async function refreshNetwork(", "function show(");
    assert!(refresh.contains("if (!NETWORK_PAGES.includes(current)) return;"));
    // On arriving on a page, then at each poll.
    let show = between(&js, "function show(", "function fromHash(");
    assert!(show.contains("showNetworkWarning();") && show.contains("refreshNetwork();"));
    let poll = between(&js, "function pollGroup(", "function refreshStates(");
    assert!(poll.contains("refreshNetwork();"));
    // Hyphen wrote the text: it is asked again in a new language.
    let reload = between(
        &js,
        "async function reloadTexts(",
        "async function onLangue(",
    );
    assert!(reload.contains("networkShown.forget();"));
    for command in [
        "network_warning",
        "make_network_private",
        "open_network_settings",
    ] {
        assert!(hyphen_app::shell::commands::COMMANDS.contains(&command));
    }
}

/// A reload of the settings reads the texts first, so that what it then says is in
/// the new language; a change of language drops the banners written before it.
#[test]
fn banners_do_not_outlive_their_language() {
    let js = read("ui/app.js");
    let reload = &js[js.find("async function onReglages(").unwrap()..];
    let reload = &reload[..reload.find("const oldGroupShown").unwrap()];
    let texts = reload.find("await onLangue();").expect("texts not read");
    assert!(texts < reload.find("await loadSettings();").unwrap());
    assert!(js.contains(r#"for (const id of BANNERS) banner(id, "");"#));
}

/// Two reads of the texts can answer out of order: an overtaken one is left
/// before anything of it is applied, and ends with the newest.
#[test]
fn an_overtaken_read_of_the_texts_is_not_applied() {
    let js = read("ui/app.js");
    let load = between(&js, "function loadTexts() {", "function errorText(");
    assert!(load.contains("latestTexts = readTexts(++textsAsked);"));
    let dropped = load
        .find("if (asked !== textsAsked) return latestTexts;")
        .expect("an old answer is applied");
    for applied in [
        "texts = strings.texts;",
        "languages = strings.languages;",
        "document.documentElement.lang = strings.language;",
        "applyTexts();",
    ] {
        assert!(dropped < load.find(applied).unwrap(), "{applied}");
    }
}

/// A language chosen elsewhere (a repaired config.toml) reaches the open window.
#[test]
fn the_window_follows_the_language() {
    let js = read("ui/app.js");
    assert!(js.contains(r#"const EVENT_LANGUE = "hyphen://langue";"#));
    assert!(js.contains("T.event.listen(EVENT_LANGUE, onLangue)"));
    assert!(js.contains(r#"invoke("ui_strings")"#));
    let tray = read("src/shell/tray.rs");
    assert!(tray.contains(r#"pub const LANGUAGE_EVENT: &str = "hyphen://langue";"#));
    // A save reads the texts again before it shows its result.
    let save = &js[js.find("async function saveSettings(").unwrap()..];
    let reload = save
        .find("await reloadTexts();")
        .expect("no reload on save");
    assert!(save.find("api.saveSettings(").unwrap() < reload);
    assert!(reload < save.find(r#"t("ui-settings-saved")"#).unwrap());
}

/// The shell follows the events from the start of the node, through the reader
/// that also wakes it for the summary of pending changes.
#[test]
fn the_shell_follows_the_events_since_start() {
    let shell = read("src/shell/mod.rs");
    assert!(shell.contains("notify::subscribe(&core)"));
    assert!(shell.contains("notify::next_followed(&mut events, notifier.summary_due())"));
    assert!(shell.contains("notify::notify_summary("));
    // After lost events, once the rest is read: the states they may have told.
    assert!(shell.contains("states_to_check && events.is_empty()"));
    assert!(shell.contains("notify::notify_untold_states("));
    assert!(!shell.contains(".events()"));
    let notify = read("src/shell/notify.rs");
    assert!(notify.contains("events_since_start()"));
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
    assert!(has_inline_handler("<svg/onload=f()>"));
    assert!(has_inline_handler("<IMG SRC=x ONERROR=f()>"));
    assert!(!has_inline_handler(r##"<p>on peut = </p><a href="#on">"##));
    assert_eq!(
        attribute_values(r##"<a href="#x"><link href="app.css">"##, "href"),
        ["#x", "app.css"]
    );
    for bad in [
        "eval (x)",
        "window.eval(x)",
        "Function('a')",
        "new Function ('a')",
        "fetch('/x')",
        "setTimeout('f()', 1)",
        "setInterval(`f()`, 1)",
        "new WebSocket(u)",
        "el.srcdoc = x",
        "r.createContextualFragment(s)",
        "new DOMParser()",
        "document.writeln(s)",
        "a.href = 'JavaScript:f()'",
        "e.setAttribute('onclick', f)",
        "e.setAttribute(\"Style\", s)",
        "e.setAttribute(`href`, u)",
        "e.setAttribute( 'src', u)",
    ] {
        assert!(!js_violations(bad).is_empty(), "{bad}");
    }
    for good in [
        "medieval(x)",
        "toFunction(x)",
        "setInterval(tick, 1000)",
        "e.setAttribute(\"aria-label\", name)",
        "prefetch(x)",
    ] {
        assert!(js_violations(good).is_empty(), "{good}");
    }
}

#[test]
fn ui_never_builds_html_from_strings() {
    let js = read("ui/app.js");
    assert_eq!(js_violations(&js), Vec::<String>::new());
    let html = read("ui/index.html");
    let lower = html.to_ascii_lowercase();
    assert!(!has_inline_handler(&html));
    // One script element, the deferred app.js; no inline style or script.
    assert_eq!(lower.matches("<script").count(), 1);
    assert!(lower.contains("<script src=\"app.js\" defer></script>"));
    assert!(!lower.contains("style="));
    assert!(!lower.contains("<style"));
    assert!(!lower.contains("javascript:"));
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
    let lower = html.to_ascii_lowercase();
    let mut ids = Vec::new();
    for element in ["<input", "<textarea", "<select"] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(element) {
            let start = from + pos + element.len();
            from = start;
            // `<inputs` or `<input>` are not this element; any whitespace may follow.
            if !lower[start..].starts_with(char::is_whitespace) {
                assert!(!lower[start..].starts_with('>'), "{element} without id");
                continue;
            }
            let end = start + html[start..].find('>').expect("unterminated tag");
            let tag: String = html[start..end]
                .chars()
                .map(|c| if c.is_whitespace() { ' ' } else { c })
                .collect();
            let id = attribute_values(&format!(" {tag}"), "id")
                .into_iter()
                .next()
                .unwrap_or_else(|| panic!("{element} without id: {tag}"));
            ids.push(id);
        }
    }
    assert!(!ids.is_empty());
    for id in ids {
        assert!(
            html.contains(&format!("<label for=\"{id}\"")),
            "no label for {id}"
        );
    }
}

/// The identifiers in `generate_handler![…]` of `shell/commands.rs`, in order.
fn handler_identifiers(src: &str) -> Vec<String> {
    let start = src
        .find("generate_handler![")
        .expect("generate_handler! not found")
        + "generate_handler![".len();
    let end = start
        + src[start..]
            .find(']')
            .expect("unterminated generate_handler!");
    src[start..end]
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn registered_handler_is_the_command_list() {
    let src = read("src/shell/commands.rs");
    assert_eq!(handler_identifiers(&src), COMMANDS);
    assert_eq!(
        handler_identifiers("x generate_handler![a,\n b , c,\n] y"),
        ["a", "b", "c"]
    );
}

/// The immediate transfer mode never applies to large files: its label says so,
/// in every catalog.
#[test]
fn the_immediate_mode_label_says_large_files_stay_on_demand() {
    let label = |tag: &str| hyphen_app::i18n::load(tag).get("ui-file-transfer-immediate");
    assert_eq!(
        label("en"),
        "as soon as received (large files stay on demand)"
    );
    assert_eq!(
        label("fr"),
        "dès la réception (les gros fichiers restent à la demande)"
    );
}

/// The application's node gets the organization's policy read at start, never a
/// fixed value (as the CLI's own check does for `hyphen`).
#[test]
fn the_app_node_gets_the_large_files_policy() {
    let shell = read("src/shell/mod.rs");
    let fixed = ["large_files_blocked: ", "false"].concat();
    assert!(!shell.contains(&fixed));
    let policy = [
        "large_files_blocked: ",
        "crate::update::large_files_blocked(),",
    ]
    .concat();
    assert_eq!(shell.matches(&policy).count(), 1);
}
