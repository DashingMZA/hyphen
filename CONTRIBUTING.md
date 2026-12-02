# Contributing to Hyphen

Thanks for your interest in Hyphen! Bug reports, fixes, documentation and ideas are all welcome.

Please read the [Code of Conduct](CODE_OF_CONDUCT.md) before taking part. To report a security
vulnerability, do **not** open a public issue: follow [SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Hyphen is deliberately small in scope (Windows 11, local network only, up to 10 machines per
  group). Changes that widen that scope (Internet relay, other platforms) need a discussion first.
- Project language is **English**: code, comments, commit messages, issues, pull requests and
  documentation. The application and its installer are available in English and French; see
  [Translating Hyphen](#translating-hyphen). The `hyphen` command-line tool is English only.

## Development setup

You need:

- Windows 11 (the app talks to the Win32 clipboard, DPAPI and the Windows firewall);
- the stable Rust toolchain with the MSVC target (`rust-toolchain.toml` pins `stable`);
- optionally [NSIS](https://nsis.sourceforge.io/) to build the installer and to run the firewall
  hook test (set `HYPHEN_MAKENSIS` to the path of `makensis.exe`, otherwise that test is skipped);
- optionally the Tauri CLI (`cargo install tauri-cli`) to build the installer with `cargo tauri build`.

Repository layout:

| Path | Content |
|---|---|
| `crates/hyphen-core` | node, pairing, membership log, transport (QUIC + mutual TLS), clipboard formats, file transfer |
| `crates/hyphen-proto` | Protocol Buffers messages and framing |
| `crates/hyphen-app` | the Tauri tray application (`hyphen-app.exe`) and its installer |
| `crates/hyphen-cli` | the `hyphen` diagnostic command-line tool |
| `fuzz/` | optional `cargo-fuzz` targets (nightly), see [`fuzz/README.md`](fuzz/README.md) |
| `spikes/` | throwaway experiments, not part of the build |
| `docs/` | user, release and manual-testing documentation; design notes under `docs/superpowers/` |

## Checks

Run what CI runs before opening a pull request:

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-features
```

On a slow machine, `HYPHEN_TEST_TIME_SCALE=3` widens the wall-clock bounds of the timing tests.

CI also runs [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) with [`deny.toml`](deny.toml):
dependency licenses must be compatible with MIT OR Apache-2.0, and known RustSec advisories are
reported. To run it locally: `cargo install cargo-deny --locked`, then `cargo deny check`.

Changes that touch the real clipboard, two-machine behaviour, the installer or updates also need
the relevant steps of [`docs/manual-testing.md`](docs/manual-testing.md). Say in the pull request
which ones you ran.

## Rules that matter here

- **Clipboard content never goes to the logs**, not even at `debug` level. Log sizes, formats and
  identifiers only.
- **No secrets in the repository**: no keys, certificates, passwords or `release.conf.json`
  (see [`docs/releasing.md`](docs/releasing.md)).
- Anything decoded from the network or from disk must be bounded and must not panic. Add a
  property test (`proptest`) for new decoders.
- Keep the wire protocol backward compatible within a major version (peers announce a major and a
  minor version), or bump the major version and tell users what to do (as 0.2.0 did: see
  [`docs/upgrading.md`](docs/upgrading.md)).
- New dependencies: prefer well-maintained crates; `aws-lc` must stay out of the dependency tree
  (CI checks it).

## Translating Hyphen

The application's texts (tray menu and tooltip, notifications, message boxes, settings window,
error messages) are [Fluent](https://projectfluent.org) catalogs, one per language:
`crates/hyphen-app/locales/<tag>/hyphen.ftl`. English (`en`) is the reference and the fallback;
French (`fr`) is also complete. Adding a language to the application needs no Rust. Logs and the
`hyphen` command-line tool are not translated.

### Adding a language

1. Copy `crates/hyphen-app/locales/en/hyphen.ftl` to
   `crates/hyphen-app/locales/<tag>/hyphen.ftl`, where `<tag>` is a language tag in its usual
   capitalisation (`de`, `pt-BR`). Read the comments for translators at the top of the English
   file and above its messages.
2. Set `language-name` to the name of the language in that language: the **Language** list shows
   it.
3. Translate the values only:
   - keep the message names (keys) as they are;
   - keep the variables, such as `{ $name }`. You may move them within their message, but not use
     a variable that the English message does not use;
   - in a selector, do not translate the values the code passes (`[yes]`, `[named]`, with their
     `*[no]` and `*[here]` defaults). For counts, use the plural categories of your language
     (`[one]`, `[few]`, …), always with one default variant marked `*`;
   - translate the terms too (the entries whose name starts with `-`, such as `-new-code`): each
     catalog needs its own definition of every term it refers to;
   - keep one message per line, because a line break is shown to the user. Only a selector spans
     several lines, and the text of each variant stays on one line. Keep the `{ " " }` spaces;
   - do not translate product, file and program names (the English file lists them), nor `port`
     in the `config.toml` line quoted by `port-in-use`;
   - a text that quotes a button or a menu item quotes it exactly as your catalog translates it;
   - messages whose name starts with `ui-` (the settings window) take plain variables only, no
     selector.
4. Run `cargo test -p hyphen-app --lib i18n -- --nocapture`.

A language is offered by the application (in the **Language** list and when it follows Windows)
only once its catalog has every English message and defines every term and message it refers to.
Until then the catalog can stay in the
repository, unused: the command above prints what it lacks (`catalog <tag> is not offered, it
lacks: [...]`). The same tests fail on a catalog that does not parse, has a message English does
not have, uses a variable that the English message does not use, or has a selector in a `ui-`
message. A new English message makes the other catalogs incomplete until it is translated.

A complete catalog is picked up when the application is built: there is no list of languages to
edit. Following Windows, Hyphen takes the first of the user's preferred languages that it offers,
matching the full tag first, then the language alone (`fr-CA` gets `fr`), else English.

### New texts in a pull request

Add every new text of the application to **both** the `en` and `fr` catalogs (if you do not
write French, say so in the pull request so the wording can be checked). Never write it as a
literal in the code or in `ui/`:

- in Rust, use `tr!("key")` or `tr!("key", name = value)`: the key and the argument names are
  checked against the English catalog at compile time;
- in the settings window, name the message `ui-…` and use a `data-i18n`, `data-i18n-label` or
  `data-i18n-placeholder` attribute in `ui/index.html`, or `t("ui-…")` with a literal key in
  `ui/app.js`. Tests check that each key asked for exists and that each `ui-` message is used.

The command-line tool's texts stay in English in `crates/hyphen-cli`.

### Installer language (optional)

The installer's language is separate from the application's: a language added to the
application works without it, and the installer then runs in English unless Windows is displayed
in one of its languages. It has English and French today. Adding one takes more than a
translation, and some Rust test code:

1. In `crates/hyphen-app/tauri.conf.json`, add the NSIS name of the language (`German`, for
   example) to `bundle.windows.nsis.languages`. Keep `English` first: it is the fallback. Tauri
   provides the texts of its own installer messages for a limited set of languages; for another
   one you would also have to supply them (`customLanguageFiles`, never tried here).
2. In `crates/hyphen-app/windows/hooks.nsh`, Hyphen's own installer texts are three pairs of
   `!define`s ending in `_EN` and `_FR`: `HYPHEN_FW_BROAD_WARNING`, `HYPHEN_FW_ADDING` and
   `HYPHEN_FW_BROAD_LOG`. Add a variant of each with your own suffix. Keep the section name
   "Broad firewall rules" in English in the warning (it is a heading of the installation guide),
   keep the backtick delimiters, and keep each string well under 1,024 characters.
3. In the same file, defining the texts is not enough: the `HYPHEN_PICK` macro only chooses
   between English and French. Define the Windows language identifier of your language next to
   `HYPHEN_LANGID_FRENCH` (German is 1031), and add to the macro an `${If}` block that copies
   your variant when `$LANGUAGE` equals that identifier. Without it, your installer shows
   Hyphen's own texts in English.
4. Update `crates/hyphen-app/tests/conf.rs`: it expects exactly `English` and `French` in
   `tauri.conf.json`. Its checks of the firewall warning name the English and French texts only:
   add yours.
5. Build the installer (`cargo tauri build`) and try it on a Windows displayed in that language,
   including the broad firewall rule warning (steps 4.10 and 5.17 of
   [`docs/manual-testing.md`](docs/manual-testing.md)).

## Commits and pull requests

- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/), with the
  crate as scope: `fix(core): …`, `feat(app): …`, `test(proto): …`, `docs: …`, `ci: …`.
- Keep a pull request focused on one change, with tests. Describe what changed and why.
- Pull requests target `main`.
- Add a line to [`CHANGELOG.md`](CHANGELOG.md) under "Unreleased" for user-visible changes.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 license, shall be dual licensed under
[MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), without any additional terms or conditions.
