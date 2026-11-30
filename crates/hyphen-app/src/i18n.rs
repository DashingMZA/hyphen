//! The texts of the application, in every language it offers.
//!
//! Catalogs are Fluent files, `locales/<tag>/hyphen.ftl`, embedded in the binary.
//! English is the reference: [`tr!`](crate::tr) checks each key and its arguments
//! against it at compile time, and it is the fallback of every other language. A
//! language is offered only when its catalog has every English message
//! ([`offered`]), so an unfinished contributor catalog stays unused.
//!
//! The process has one current language ([`current`]), changed by [`set_language`]
//! (at start, and when the setting changes). It starts as English; in the unit
//! tests of this crate it starts as French, so that they keep proving the French
//! texts. Tests about another language use their own [`load`]er and never change
//! the process-wide one.
//!
//! Unicode isolation marks around placeables are off: the machine names placed in
//! a text are already stripped of bidirectional control characters.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, RwLock};

use fluent_syntax::ast;
use i18n_embed::fluent::FluentLanguageLoader;
use i18n_embed::unic_langid::LanguageIdentifier;
use i18n_embed::{DesktopLanguageRequester, LanguageLoader};
use rust_embed::RustEmbed;
use serde::Serialize;

#[derive(RustEmbed)]
#[folder = "locales/"]
struct Locales;

/// Name of the catalog files (`hyphen.ftl`, also set in `i18n.toml`).
const DOMAIN: &str = "hyphen";
/// The reference and fallback language.
pub const REFERENCE: &str = "en";
/// Messages with this prefix are shown by the settings window.
pub const UI_PREFIX: &str = "ui-";
const INITIAL: &str = if cfg!(test) { "fr" } else { REFERENCE };

/// One language of the list in the settings.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Language {
    /// The catalog's folder name, as stored in `config.toml`.
    pub tag: String,
    /// The language's name in itself.
    pub name: String,
}

struct Current {
    tag: String,
    loader: Arc<FluentLanguageLoader>,
}

static CURRENT: LazyLock<RwLock<Current>> = LazyLock::new(|| {
    RwLock::new(Current {
        tag: INITIAL.to_string(),
        loader: Arc::new(load(INITIAL)),
    })
});

fn reference() -> LanguageIdentifier {
    REFERENCE.parse().expect("the reference tag is valid")
}

fn new_loader() -> FluentLanguageLoader {
    FluentLanguageLoader::new(DOMAIN, reference())
}

/// A loader of the catalog `tag`, falling back to English; English alone when
/// `tag` has no usable catalog.
pub fn load(tag: &str) -> FluentLanguageLoader {
    let loader = new_loader();
    let loaded =
        catalog_id(tag).is_some_and(|wanted| loader.load_languages(&Locales, &[wanted]).is_ok());
    if !loaded {
        loader
            .load_languages(&Locales, &[reference()])
            .expect("the embedded English catalog loads (checked by the tests)");
    }
    loader.set_use_isolating(false);
    loader
}

/// The identifier of the catalog `tag`, if the binary holds it. The loader panics
/// when asked for a language it has no file of.
fn catalog_id(tag: &str) -> Option<LanguageIdentifier> {
    catalog_tags()
        .iter()
        .any(|known| known == tag)
        .then(|| tag.parse().ok())
        .flatten()
}

/// The loader of the current language.
pub fn current() -> Arc<FluentLanguageLoader> {
    CURRENT
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .loader
        .clone()
}

/// The current language's tag.
pub fn current_tag() -> String {
    CURRENT
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .tag
        .clone()
}

/// Makes `tag` the current language; `true` if it was another one.
pub fn set_language(tag: &str) -> bool {
    if current_tag() == tag {
        return false;
    }
    let loader = Arc::new(load(tag));
    let mut current = CURRENT.write().unwrap_or_else(|e| e.into_inner());
    *current = Current {
        tag: tag.to_string(),
        loader,
    };
    true
}

/// Applies the `language` setting (empty: follow the Windows display language);
/// `true` if the current language changed.
pub fn apply(setting: &str) -> bool {
    let system = DesktopLanguageRequester::requested_languages();
    set_language(&resolve(setting, &system, &offered_tags()))
}

/// The language to use: `setting` when it is offered; otherwise the first of the
/// `system` languages (preferred first) that matches an offered one, by full tag
/// then by language alone (`fr-CA` gets `fr`); otherwise English.
pub fn resolve(setting: &str, system: &[LanguageIdentifier], offered: &[String]) -> String {
    if offered.iter().any(|tag| tag == setting) {
        return setting.to_string();
    }
    let parsed: Vec<(&String, LanguageIdentifier)> = offered
        .iter()
        .filter_map(|tag| tag.parse().ok().map(|id| (tag, id)))
        .collect();
    for wanted in system {
        let found = parsed
            .iter()
            .find(|(_, id)| id == wanted)
            .or_else(|| parsed.iter().find(|(_, id)| id.language == wanted.language));
        if let Some((tag, _)) = found {
            return (*tag).clone();
        }
    }
    REFERENCE.to_string()
}

/// Every message of the catalog `tag` (not the fallback's), with the variables it
/// uses.
fn catalog_messages(tag: &str) -> BTreeMap<String, BTreeSet<String>> {
    let Some(id) = catalog_id(tag) else {
        return BTreeMap::new();
    };
    let loader = new_loader();
    if loader
        .load_languages(&Locales, std::slice::from_ref(&id))
        .is_err()
    {
        return BTreeMap::new();
    }
    loader.with_message_iter(&id, |messages| {
        messages
            .filter_map(|message| {
                let pattern = message.value.as_ref()?;
                let mut variables = BTreeSet::new();
                pattern_variables(pattern, &mut variables);
                Some((message.id.name.to_string(), variables))
            })
            .collect()
    })
}

fn pattern_variables(pattern: &ast::Pattern<&str>, found: &mut BTreeSet<String>) {
    for element in &pattern.elements {
        if let ast::PatternElement::Placeable { expression } = element {
            expression_variables(expression, found);
        }
    }
}

fn expression_variables(expression: &ast::Expression<&str>, found: &mut BTreeSet<String>) {
    match expression {
        ast::Expression::Inline(inline) => inline_variables(inline, found),
        ast::Expression::Select { selector, variants } => {
            inline_variables(selector, found);
            for variant in variants {
                pattern_variables(&variant.value, found);
            }
        }
    }
}

fn inline_variables(inline: &ast::InlineExpression<&str>, found: &mut BTreeSet<String>) {
    match inline {
        ast::InlineExpression::VariableReference { id } => {
            found.insert(id.name.to_string());
        }
        ast::InlineExpression::Placeable { expression } => expression_variables(expression, found),
        _ => {}
    }
}

/// Every catalog in the binary, complete or not.
fn catalog_tags() -> Vec<String> {
    let suffix = format!("/{DOMAIN}.ftl");
    let mut tags: Vec<String> = Locales::iter()
        .filter_map(|path| path.strip_suffix(&suffix).map(str::to_string))
        .collect();
    tags.sort();
    tags
}

/// What keeps the catalog `tag` from being complete: the English messages it
/// lacks, and the terms and messages it refers to without defining them (a
/// reference does not fall back to English: it would show as `{-name}`).
pub fn missing_messages(tag: &str) -> Vec<String> {
    let own = catalog_messages(tag);
    let mut missing: Vec<String> = catalog_messages(REFERENCE)
        .into_keys()
        .filter(|key| !own.contains_key(key))
        .collect();
    if let Some(source) = catalog_source(tag) {
        missing.extend(undefined_references(&source));
    }
    missing
}

fn catalog_source(tag: &str) -> Option<String> {
    let file = Locales::get(&format!("{tag}/{DOMAIN}.ftl"))?;
    String::from_utf8(file.data.into_owned()).ok()
}

/// The terms (`-name`) and messages that the catalog `source` refers to and does
/// not define. A `source` with a syntax error yields what could be read.
fn undefined_references(source: &str) -> BTreeSet<String> {
    let resource = match fluent_syntax::parser::parse(source) {
        Ok(resource) => resource,
        Err((resource, _)) => resource,
    };
    let mut defined = BTreeSet::new();
    let mut referred = BTreeSet::new();
    for entry in &resource.body {
        match entry {
            ast::Entry::Message(message) => {
                if let Some(pattern) = &message.value {
                    defined.insert(message.id.name.to_string());
                    pattern_references(pattern, &mut referred);
                }
            }
            ast::Entry::Term(term) => {
                defined.insert(format!("-{}", term.id.name));
                pattern_references(&term.value, &mut referred);
            }
            _ => {}
        }
    }
    referred.difference(&defined).cloned().collect()
}

fn pattern_references(pattern: &ast::Pattern<&str>, found: &mut BTreeSet<String>) {
    for element in &pattern.elements {
        if let ast::PatternElement::Placeable { expression } = element {
            expression_references(expression, found);
        }
    }
}

fn expression_references(expression: &ast::Expression<&str>, found: &mut BTreeSet<String>) {
    match expression {
        ast::Expression::Inline(inline) => inline_references(inline, found),
        ast::Expression::Select { selector, variants } => {
            inline_references(selector, found);
            for variant in variants {
                pattern_references(&variant.value, found);
            }
        }
    }
}

fn inline_references(inline: &ast::InlineExpression<&str>, found: &mut BTreeSet<String>) {
    match inline {
        ast::InlineExpression::TermReference { id, .. } => {
            found.insert(format!("-{}", id.name));
        }
        ast::InlineExpression::MessageReference { id, .. } => {
            found.insert(id.name.to_string());
        }
        ast::InlineExpression::Placeable { expression } => expression_references(expression, found),
        _ => {}
    }
}

static OFFERED: LazyLock<Vec<Language>> = LazyLock::new(|| {
    let mut languages: Vec<Language> = catalog_tags()
        .into_iter()
        .filter(|tag| missing_messages(tag).is_empty())
        .map(|tag| Language {
            name: load(&tag).get("language-name"),
            tag,
        })
        .collect();
    // English first, then by tag.
    languages.sort_by_key(|l| (l.tag != REFERENCE, l.tag.clone()));
    languages
});

/// The languages the settings offer: those whose catalog is complete.
pub fn offered() -> &'static [Language] {
    &OFFERED
}

fn offered_tags() -> Vec<String> {
    offered().iter().map(|l| l.tag.clone()).collect()
}

/// Every run of literal text written in the catalog `tag` (terms and selector
/// variants included), with the name of the entry that holds it.
pub fn literal_texts(tag: &str) -> Vec<(String, String)> {
    let Some(source) = catalog_source(tag) else {
        return Vec::new();
    };
    let resource = match fluent_syntax::parser::parse(source.as_str()) {
        Ok(resource) => resource,
        Err((resource, _)) => resource,
    };
    let mut found = Vec::new();
    for entry in &resource.body {
        let (name, pattern) = match entry {
            ast::Entry::Message(message) => (message.id.name, message.value.as_ref()),
            ast::Entry::Term(term) => (term.id.name, Some(&term.value)),
            _ => continue,
        };
        if let Some(pattern) = pattern {
            pattern_literals(pattern, name, &mut found);
        }
    }
    found
}

fn pattern_literals(pattern: &ast::Pattern<&str>, name: &str, found: &mut Vec<(String, String)>) {
    for element in &pattern.elements {
        match element {
            ast::PatternElement::TextElement { value } => {
                found.push((name.to_string(), value.trim().to_string()));
            }
            ast::PatternElement::Placeable {
                expression: ast::Expression::Select { variants, .. },
            } => {
                for variant in variants {
                    pattern_literals(&variant.value, name, found);
                }
            }
            ast::PatternElement::Placeable { .. } => {}
        }
    }
}

/// Every message of the settings window, in `loader`'s language. A message with
/// variables keeps them as `{name}` placeholders, filled by the window.
pub fn ui_texts(loader: &FluentLanguageLoader) -> BTreeMap<String, String> {
    catalog_messages(REFERENCE)
        .into_iter()
        .filter(|(key, _)| key.starts_with(UI_PREFIX))
        .map(|(key, variables)| {
            let text = if variables.is_empty() {
                loader.get(&key)
            } else {
                let placeholders: HashMap<&str, String> = variables
                    .iter()
                    .map(|name| (name.as_str(), format!("{{{name}}}")))
                    .collect();
                loader.get_args(&key, placeholders)
            };
            (key, text)
        })
        .collect()
}

/// The text of a message in the current language: `tr!("key")` or
/// `tr!("key", name = value, …)`. The key and the names of the arguments are
/// checked against the English catalog at compile time.
#[macro_export]
macro_rules! tr {
    ($key:literal $(, $name:ident = $value:expr)* $(,)?) => {
        i18n_embed_fl::fl!($crate::i18n::current(), $key $(, $name = $value)*)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn langs(tags: &[&str]) -> Vec<LanguageIdentifier> {
        tags.iter().map(|t| t.parse().unwrap()).collect()
    }

    #[test]
    fn english_and_french_are_complete_and_offered_english_first() {
        assert_eq!(missing_messages("en"), Vec::<String>::new());
        assert_eq!(missing_messages("fr"), Vec::<String>::new());
        let offered: Vec<(&str, &str)> = offered()
            .iter()
            .map(|l| (l.tag.as_str(), l.name.as_str()))
            .collect();
        assert_eq!(offered[..1], [("en", "English")]);
        assert!(offered.contains(&("fr", "Français")));
    }

    #[test]
    fn a_term_used_but_not_defined_makes_a_catalog_incomplete() {
        let source = "-known = x\na = { -known } { -lost }\nb = { $n ->\n    [one] { a }\n   *[other] { gone }\n}\n";
        assert_eq!(
            undefined_references(source).into_iter().collect::<Vec<_>>(),
            ["-lost", "gone"]
        );
        // The terms of the embedded catalogs are all defined.
        for tag in ["en", "fr"] {
            assert!(undefined_references(&catalog_source(tag).unwrap()).is_empty());
        }
    }

    /// An incomplete contributor catalog is allowed (it is not offered); this
    /// prints what it lacks.
    #[test]
    fn missing_messages_of_other_catalogs_are_reported() {
        for tag in catalog_tags() {
            let missing = missing_messages(&tag);
            if !missing.is_empty() {
                println!("catalog {tag} is not offered, it lacks: {missing:?}");
            }
        }
    }

    /// Every catalog parses, adds no message of its own and uses no variable that
    /// English does not.
    #[test]
    fn no_catalog_goes_beyond_english() {
        let reference = catalog_messages(REFERENCE);
        assert!(reference.len() > 150);
        for tag in catalog_tags() {
            let loader = new_loader();
            let id: LanguageIdentifier = tag.parse().unwrap();
            loader
                .load_languages(&Locales, std::slice::from_ref(&id))
                .unwrap_or_else(|e| panic!("catalog {tag}: {e}"));
            let path = format!("{tag}/{DOMAIN}.ftl");
            let source = Locales::get(&path).unwrap();
            let source = std::str::from_utf8(&source.data).unwrap();
            assert!(
                fluent_syntax::parser::parse(source).is_ok(),
                "catalog {tag} has a syntax error"
            );
            for (key, variables) in catalog_messages(&tag) {
                let english = reference
                    .get(&key)
                    .unwrap_or_else(|| panic!("{tag}: unknown message {key}"));
                assert!(
                    variables.is_subset(english),
                    "{tag}: {key} uses {variables:?}, English {english:?}"
                );
            }
        }
    }

    /// The window fills plain `{name}` placeholders only.
    #[test]
    fn window_messages_use_no_selector() {
        for tag in catalog_tags() {
            let loader = load(&tag);
            let id: LanguageIdentifier = tag.parse().unwrap();
            loader.with_message_iter(&id, |messages| {
                for message in messages.filter(|m| m.id.name.starts_with(UI_PREFIX)) {
                    let selects = message.value.iter().flat_map(|p| &p.elements).any(|e| {
                        matches!(
                            e,
                            ast::PatternElement::Placeable {
                                expression: ast::Expression::Select { .. }
                            }
                        )
                    });
                    assert!(!selects, "{tag}: {}", message.id.name);
                }
            });
        }
    }

    #[test]
    fn window_texts_keep_their_placeholders() {
        let english = ui_texts(&load("en"));
        assert_eq!(english["ui-save"], "Save");
        assert_eq!(english["ui-approve-name"], "Approve {name} {short}");
        let french = ui_texts(&load("fr"));
        assert_eq!(
            french["ui-code-countdown"],
            "Code valable encore {minutes} min {seconds} s."
        );
        assert_eq!(french.len(), english.len());
        assert!(english.keys().all(|k| k.starts_with(UI_PREFIX)));
    }

    #[test]
    fn no_isolation_marks_and_plurals_follow_the_language() {
        let english = load("en");
        let tooltip =
            |count: i64| english.get_args("tray-tooltip-active", HashMap::from([("count", count)]));
        assert_eq!(tooltip(1), "Hyphen — active (1 machine connected)");
        assert_eq!(tooltip(2), "Hyphen — active (2 machines connected)");
    }

    #[test]
    fn the_setting_wins_then_windows_then_english() {
        let offered = ["en".to_string(), "fr".to_string()];
        let system = langs(&["fr-CA", "en-US"]);
        assert_eq!(resolve("en", &system, &offered), "en");
        assert_eq!(resolve("", &system, &offered), "fr");
        // Unknown or no longer offered: as empty.
        assert_eq!(resolve("de", &system, &offered), "fr");
        assert_eq!(resolve("", &langs(&["de-DE", "en-GB"]), &offered), "en");
        assert_eq!(resolve("", &langs(&["de-DE"]), &offered), "en");
        assert_eq!(resolve("", &[], &offered), "en");
        // A full tag wins over the language alone.
        let offered = ["en".to_string(), "pt".to_string(), "pt-BR".to_string()];
        assert_eq!(resolve("", &langs(&["pt-BR"]), &offered), "pt-BR");
    }

    #[test]
    fn an_unusable_tag_loads_english() {
        assert_eq!(load("xx-nothing").get("tray-quit"), "Quit");
        assert_eq!(load("").get("tray-quit"), "Quit");
    }
}
