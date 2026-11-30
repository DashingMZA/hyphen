# Contributing to Hyphen

Thanks for your interest in Hyphen! Bug reports, fixes, documentation and ideas are all welcome.

Please read the [Code of Conduct](CODE_OF_CONDUCT.md) before taking part. To report a security
vulnerability, do **not** open a public issue: follow [SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Hyphen is deliberately small in scope (Windows 11, local network only, up to 10 machines per
  group). Changes that widen that scope (Internet relay, other platforms) need a discussion first.
- Project language is **English**: code, comments, commit messages, issues, pull requests and
  documentation. The application interface is currently French only; translating it is tracked
  in the issue tracker (label `i18n`).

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
  "Upgrading from 0.1.x" in the README).
- New dependencies: prefer well-maintained crates; `aws-lc` must stay out of the dependency tree
  (CI checks it).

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
