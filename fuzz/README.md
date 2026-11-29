# Fuzzing (optional)

Optional, not run by CI. The property tests (`proptest`) in
`crates/hyphen-core/tests/robustness.rs`, `crates/hyphen-proto` and the
`wire` and `clipboard::windows` modules do run under `cargo test --workspace`
(and therefore in CI at every push and pull request): they are what covers the
robustness of the message decoders. This folder adds `cargo-fuzz` (libFuzzer)
targets for long campaigns.

The folder is self-contained (empty `[workspace]` table) and excluded from the
workspace: `cargo build --workspace` does not compile it.

## Installation

```sh
cargo install cargo-fuzz
rustup toolchain install nightly
```

(libFuzzer needs the nightly toolchain and a C++ compiler; on Windows, the
Visual Studio one, with the address sanitizer installed.)

## Running a target

From the repository root:

```sh
cargo +nightly fuzz run envelope -- -max_total_time=600
```

Targets: `envelope` (frame, decoding, synchronisation engine), `manifest`
(file list and image reference), `cf_html` ("HTML Format" and RTF blocks),
`png`, `dib`, `membership` (member log).

## Crashes

An input that crashes a target is written to
`fuzz/artifacts/<target>/crash-<hash>` (the corpus grows in
`fuzz/corpus/<target>/`). To replay it:

```sh
cargo +nightly fuzz run envelope fuzz/artifacts/envelope/crash-<hash>
cargo +nightly fuzz tmin envelope fuzz/artifacts/envelope/crash-<hash>
```

## Turning it into a regression test

1. Minimise the input (`fuzz tmin`), then copy its bytes into a test in the
   relevant module, named `regression_<short description>`:

   ```rust
   #[test]
   fn regression_offer_with_huge_varint() {
       use prost::Message as _;
       let input: &[u8] = &[0x1a, 0xff, 0xff, 0xff, 0x7f];
       let _ = hyphen_proto::v1::Envelope::decode(input); // must not panic
   }
   ```

2. Check that the test fails, fix the decoder, check that it passes.
3. Do not commit `fuzz/artifacts/` or `fuzz/corpus/` (see `.gitignore`); `fuzz/Cargo.lock`, on the other hand, is versioned.
