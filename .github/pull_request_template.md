## What and why

<!-- What does this change do, and why? Link the issue: "Fixes #123". -->

## How it was tested

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace --all-features`
- [ ] Manual steps from `docs/manual-testing.md` (list them), if the change touches the real clipboard, two machines, the installer or updates

## Checklist

- [ ] No clipboard content in logs, no secrets in the diff
- [ ] Protocol changes stay compatible with older peers (or the protocol version is bumped)
- [ ] `CHANGELOG.md` updated for user-visible changes
- [ ] Documentation updated if behaviour changed
