# Fuzzing (facultatif)

Facultatif, non exécuté par la CI. Les tests de propriétés (`proptest`) de
`crates/hyphen-core/tests/robustness.rs`, `crates/hyphen-proto` et des modules
`wire` et `clipboard::windows` tournent eux sous `cargo test --workspace` : ce
sont eux qui couvrent l'exigence « fuzzing du décodeur de messages ». Ce
dossier ajoute des cibles `cargo-fuzz` (libFuzzer) pour des campagnes longues.

Le dossier est autonome (table `[workspace]` vide) et exclu de l'espace de
travail : `cargo build --workspace` ne le compile pas.

## Installation

```sh
cargo install cargo-fuzz
rustup toolchain install nightly
```

(libFuzzer demande la chaîne nightly et un compilateur C++ ; sous Windows,
celui de Visual Studio, avec le sanitizer d'adresses installé.)

## Lancer une cible

Depuis la racine du dépôt :

```sh
cargo +nightly fuzz run envelope -- -max_total_time=600
```

Cibles : `envelope` (trame, décodage, moteur de synchronisation), `manifest`
(liste de fichiers et référence d'image), `cf_html` (blocs « HTML Format » et
RTF), `png`, `dib`, `membership` (journal des membres).

## Plantages

Une entrée qui fait planter une cible est écrite dans
`fuzz/artifacts/<cible>/crash-<hash>` (le corpus grandit dans
`fuzz/corpus/<cible>/`). Pour la rejouer :

```sh
cargo +nightly fuzz run envelope fuzz/artifacts/envelope/crash-<hash>
cargo +nightly fuzz tmin envelope fuzz/artifacts/envelope/crash-<hash>
```

## En faire un test de non-régression

1. Minimiser l'entrée (`fuzz tmin`), puis copier ses octets dans un test du
   module concerné, nommé `regression_<description courte>` :

   ```rust
   #[test]
   fn regression_offer_with_huge_varint() {
       use prost::Message as _;
       let input: &[u8] = &[0x1a, 0xff, 0xff, 0xff, 0x7f];
       let _ = hyphen_proto::v1::Envelope::decode(input); // ne doit pas paniquer
   }
   ```

2. Vérifier que le test échoue, corriger le décodeur, vérifier qu'il passe.
3. Ne pas committer `fuzz/artifacts/` ni `fuzz/corpus/` (voir `.gitignore`) ; `fuzz/Cargo.lock` est, lui, versionné.
