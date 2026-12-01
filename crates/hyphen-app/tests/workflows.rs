//! Invariants of the GitHub workflows: pinned actions, least privilege per job, and a
//! release where the updater signing key is only reachable by the `sign` job.
//!
//! These are text checks on the YAML files (no YAML parser): regression guards against
//! an accidental edit, not a proof of these properties. Comment lines are ignored. A job
//! is the lines from `  <name>:` under `jobs:` to the next such line.

use std::path::Path;

/// A workflow file without its comment lines, with `\n` line endings (a Windows checkout
/// may have `\r\n`).
fn workflow(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/workflows")
        .join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} not found: {e}", path.display()));
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(|line| format!("{line}\n"))
        .collect()
}

fn release() -> String {
    workflow("release.yml")
}

fn ci() -> String {
    workflow("ci.yml")
}

/// Everything before `jobs:`.
fn top_level(text: &str) -> &str {
    let at = text.find("\njobs:\n").expect("no 'jobs:' section");
    &text[..=at]
}

/// The name of the job that this line starts, if it starts one.
fn job_header(line: &str) -> Option<&str> {
    let name = line.strip_prefix("  ")?.trim_end().strip_suffix(':')?;
    let is_name = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    is_name.then_some(name)
}

/// `(name, block)` for each job, in file order.
fn jobs(text: &str) -> Vec<(String, String)> {
    let mut jobs: Vec<(String, String)> = Vec::new();
    for line in text.lines().skip_while(|line| *line != "jobs:").skip(1) {
        if let Some(name) = job_header(line) {
            jobs.push((name.to_string(), String::new()));
        }
        if let Some((_, block)) = jobs.last_mut() {
            block.push_str(line);
            block.push('\n');
        }
    }
    jobs
}

fn job(text: &str, name: &str) -> String {
    jobs(text)
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no job '{name}'"))
        .1
}

/// The steps of a job block (each starts with `      - `).
fn steps(job: &str) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    for line in job.lines() {
        if line.starts_with("      - ") {
            steps.push(String::new());
        }
        if let Some(step) = steps.last_mut() {
            step.push_str(line);
            step.push('\n');
        }
    }
    steps
}

/// The script lines of every `run:` of a workflow.
fn run_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    // Indentation of the `run: |` key whose block is being read.
    let mut block: Option<usize> = None;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        if let Some(key_indent) = block {
            if line.trim().is_empty() || indent > key_indent {
                lines.push(line);
                continue;
            }
            block = None;
        }
        let key = line.trim_start();
        let key = key.strip_prefix("- ").unwrap_or(key);
        if let Some(value) = key.strip_prefix("run:") {
            if value.trim() == "|" {
                block = Some(indent);
            } else {
                lines.push(value);
            }
        }
    }
    lines
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(needle)
        .unwrap_or_else(|| panic!("'{needle}' not found in:\n{haystack}"))
}

/// `[- ]uses: owner/repo[/path]@<40 lower-case hex> # <version>`
fn is_pinned_use(line: &str) -> bool {
    let line = line.trim_start();
    let line = line.strip_prefix("- ").unwrap_or(line);
    let Some(value) = line.strip_prefix("uses: ") else {
        return false;
    };
    let Some((reference, comment)) = value.split_once(' ') else {
        return false;
    };
    let Some((action, sha)) = reference.split_once('@') else {
        return false;
    };
    let segments: Vec<&str> = action.split('/').collect();
    segments.len() >= 2
        && segments.iter().all(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        })
        && is_lower_hex(sha, 40)
        && comment
            .strip_prefix("# ")
            .is_some_and(|version| !version.trim().is_empty())
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[test]
fn every_action_is_pinned_by_full_sha() {
    for (name, text) in [("release.yml", release()), ("ci.yml", ci())] {
        let uses: Vec<&str> = text.lines().filter(|l| l.contains("uses:")).collect();
        assert!(!uses.is_empty(), "{name}: no action found");
        for line in uses {
            assert!(is_pinned_use(line), "{name}: not pinned: {line}");
        }
    }
}

#[test]
fn signing_secrets_appear_only_in_the_sign_job() {
    let text = release();
    let sign = job(&text, "sign");
    let key = "TAURI_SIGNING_PRIVATE_KEY";
    assert!(sign.contains(key), "{sign}");
    assert_eq!(
        text.matches(key).count(),
        sign.matches(key).count(),
        "{key} is used outside the sign job"
    );
    assert!(!ci().contains(key));

    let build = job(&text, "build");
    assert!(!build.contains("secrets."), "{build}");
    assert!(build.contains("createUpdaterArtifacts = $false"), "{build}");

    assert!(sign.contains("\n    environment: release\n"), "{sign}");
    assert!(sign.contains("--app-version"), "{sign}");
    // The secrets are given to the signing step alone, not to the steps that fetch
    // the signing tool or handle files.
    let with_secrets: Vec<String> = steps(&sign)
        .into_iter()
        .filter(|s| s.contains("secrets."))
        .collect();
    assert_eq!(with_secrets.len(), 1, "{sign}");
    assert!(with_secrets[0].contains("signer sign"), "{sign}");
}

#[test]
fn jobs_declare_least_privilege() {
    let text = release();
    assert!(
        top_level(&text).contains("\npermissions: {}\n"),
        "release.yml must grant nothing at the top level"
    );
    let names: Vec<String> = jobs(&text).into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["build", "sign", "publish"]);

    let build = job(&text, "build");
    assert!(
        build.contains("\n    permissions:\n      contents: read\n"),
        "{build}"
    );
    assert!(!build.contains(": write"), "{build}");

    let sign = job(&text, "sign");
    assert!(sign.contains("\n    permissions: {}\n"), "{sign}");
    assert!(!sign.contains(": write"), "{sign}");

    let publish = job(&text, "publish");
    for permission in [
        "contents: write",
        "id-token: write",
        "attestations: write",
        "artifact-metadata: write",
    ] {
        assert!(publish.contains(permission), "{permission}: {publish}");
        assert_eq!(text.matches(permission).count(), 1, "{permission}");
    }

    let ci = ci();
    assert!(top_level(&ci).contains("\npermissions:\n  contents: read\n"));
    assert!(!ci.contains(": write"));
    for text in [&text, &ci] {
        assert!(!text.contains("write-all"));
    }
}

#[test]
fn sign_job_neither_checks_out_nor_restores_a_cache() {
    let sign = job(&release(), "sign");
    assert!(!sign.contains("actions/checkout"), "{sign}");
    assert!(!sign.contains("rust-cache"), "{sign}");
    assert!(!sign.contains("actions/cache"), "{sign}");
    // The installer is the one whose hash the build job reported.
    assert!(sign.contains("needs.build.outputs.sha256"), "{sign}");
    assert!(sign.contains("Get-FileHash"), "{sign}");
    assert!(
        position(&sign, "$env:EXPECTED_SHA256") < position(&sign, "signer sign"),
        "{sign}"
    );
}

#[test]
fn sign_job_compiles_nothing_and_pins_the_signing_tool() {
    let text = release();
    let sign = job(&text, "sign");
    for forbidden in [
        "cargo install",
        "cargo build",
        "cargo tauri",
        "rust-toolchain",
    ] {
        assert!(!sign.contains(forbidden), "{forbidden}: {sign}");
    }
    assert!(
        sign.contains(
            "https://github.com/tauri-apps/tauri/releases/download/tauri-cli-v2.12.6/\
             cargo-tauri-x86_64-pc-windows-msvc.zip"
        ),
        "{sign}"
    );
    // Same tool version as the one that builds.
    assert!(job(&text, "build").contains("cargo install tauri-cli --version 2.12.6 --locked"));
    let pins: Vec<&str> = sign
        .lines()
        .filter_map(|l| l.trim().strip_prefix("TAURI_CLI_SHA256: "))
        .collect();
    assert_eq!(pins.len(), 1, "{sign}");
    assert!(is_lower_hex(pins[0], 64), "{}", pins[0]);
    // The archive is compared with the pin before anything is extracted from it.
    assert!(
        position(&sign, "-cne $env:TAURI_CLI_SHA256") < position(&sign, "Expand-Archive"),
        "{sign}"
    );
}

#[test]
fn sign_job_takes_the_version_from_the_tag() {
    let sign = job(&release(), "sign");
    assert!(sign.contains("$env:GITHUB_REF_NAME -cnotmatch"), "{sign}");
    assert!(!sign.contains("needs.build.outputs.version"), "{sign}");
    assert!(sign.contains("version:$env:VERSION"), "{sign}");
}

#[test]
fn sign_job_refuses_a_signature_made_with_another_key() {
    let sign = job(&release(), "sign");
    let check = steps(&sign)
        .into_iter()
        .find(|s| s.contains("UPDATER_PUBKEY: ${{ vars.UPDATER_PUBKEY }}"))
        .unwrap_or_else(|| panic!("no step is given UPDATER_PUBKEY: {sign}"));
    // Lengths of the two minisign blobs, then their 8-byte key ids.
    for part in [
        "if (-not $env:UPDATER_PUBKEY) { throw",
        "Get-KeyId $signature 74",
        "Get-KeyId $env:UPDATER_PUBKEY.Trim() 42",
        "$blob[2..9]",
        "if ($signingKey -cne $expectedKey) {",
    ] {
        assert!(check.contains(part), "{part}: {check}");
    }
    // Refused before `latest.json` exists, so before anything is uploaded.
    assert!(
        position(&check, "$signingKey -cne $expectedKey")
            < position(&check, "Set-Content -Path dist/latest.json"),
        "{check}"
    );
    assert!(
        position(&sign, "$signingKey -cne $expectedKey")
            < position(&sign, "actions/upload-artifact@"),
        "{sign}"
    );
}

#[test]
fn sign_job_fetches_the_signing_tool_after_the_artifact() {
    // Nothing is unpacked over the verified tool before it signs.
    let sign = job(&release(), "sign");
    assert!(
        position(&sign, "actions/download-artifact@") < position(&sign, "$env:TAURI_CLI_URL"),
        "{sign}"
    );
    assert!(
        position(&sign, "Expand-Archive") < position(&sign, "signer sign"),
        "{sign}"
    );
}

#[test]
fn publish_checks_its_artifact_before_attesting() {
    let publish = job(&release(), "publish");
    let before_attest = &publish[..position(&publish, "actions/attest@")];
    for part in [
        "@($name, \"$name.sig\", 'latest.json', 'release-notes.md')",
        "if ($found -cne $expected) { throw",
        "needs.build.outputs.sha256",
        "if ($actual -cne $env:EXPECTED_SHA256) { throw",
        "$latest.platforms.'windows-x86_64'.signature -cne $signature",
    ] {
        assert!(before_attest.contains(part), "{part}: {publish}");
    }
}

#[test]
fn the_build_summary_names_what_will_be_signed() {
    let build = job(&release(), "build");
    let summary = steps(&build)
        .into_iter()
        .find(|s| s.contains("GITHUB_STEP_SUMMARY"))
        .unwrap_or_else(|| panic!("no job summary: {build}"));
    for value in [
        "$env:GITHUB_REF_NAME",
        "$env:GITHUB_SHA",
        "$name",
        "$sha256",
    ] {
        assert!(summary.contains(value), "{value}: {summary}");
    }
}

#[test]
fn run_scripts_take_no_expression() {
    // Values reach the scripts through `env`: an expression expanded into a script
    // would be run as code (a job output is chosen by the code that job ran).
    for text in [release(), ci()] {
        let lines = run_lines(&text);
        assert!(!lines.is_empty());
        for line in lines {
            assert!(!line.contains("${{"), "{line}");
        }
    }
}

#[test]
fn latest_json_is_written_after_signing() {
    let text = release();
    // The build only knows the address of `latest.json`, compiled into the app.
    let build = job(&text, "build");
    for line in build.lines().filter(|l| l.contains("latest.json")) {
        assert!(
            line.trim_start().starts_with("HYPHEN_UPDATE_ENDPOINT: "),
            "{line}"
        );
    }

    let sign = job(&text, "sign");
    assert!(
        position(&sign, "signer sign") < position(&sign, "Set-Content -Path dist/latest.json"),
        "{sign}"
    );

    // On a re-run, `latest.json` is replaced after the installer and its signature.
    let publish = job(&text, "publish");
    let installer = position(&publish, "gh release upload $tag \"dist/$name\"");
    let latest = position(&publish, "gh release upload $tag dist/latest.json");
    assert!(latest > installer, "{publish}");
}

#[test]
fn checkouts_do_not_persist_credentials() {
    for (name, text) in [("release.yml", release()), ("ci.yml", ci())] {
        let checkouts: Vec<String> = jobs(&text)
            .iter()
            .flat_map(|(_, block)| steps(block))
            .filter(|s| s.contains("actions/checkout@"))
            .collect();
        assert!(!checkouts.is_empty(), "{name}: no checkout found");
        for step in checkouts {
            assert!(
                step.contains("persist-credentials: false"),
                "{name}: {step}"
            );
        }
    }
}

#[test]
fn the_attestation_covers_the_published_installer() {
    let publish = job(&release(), "publish");
    assert!(
        position(&publish, "actions/attest@") < position(&publish, "gh release"),
        "{publish}"
    );
    assert!(
        publish.contains("subject-path: dist/Hyphen_*_x64-setup.exe"),
        "{publish}"
    );
}

#[test]
fn release_notes_still_join_wrapped_lines() {
    let build = job(&release(), "build");
    assert!(
        build.contains("$out[$out.Count - 1] = $prev.TrimEnd() + ' ' + $l.Trim()"),
        "{build}"
    );
}
