# Releasing a version of Hyphen

This guide describes the automatic release through GitHub Actions (§0), then the steps
of a release done by hand from a PC (specification §12). No key, certificate or
password must ever be added to the repository (`.gitignore` excludes `*.key` and
`release.conf.json`).

How updates work:

- a release build knows the address of `latest.json` and the update public key
  **at compile time** (`HYPHEN_UPDATE_ENDPOINT`, `HYPHEN_UPDATER_PUBKEY`);
  a build compiled without these variables never contacts any server
  (**Automatic updates are not configured for this version.**);
- the application checks `latest.json` 60 s after startup, then every 24 h,
  downloads the installer, **verifies its signature** with the embedded public key, then
  offers **Install update x.y.z** in the icon menu. The
  installer is not kept in memory: on click, the application downloads it again,
  **verifies it again**, then installs it (the NSIS installer runs in `passive` mode
  and relaunches the application). Nothing is installed without that click;
- what an installed version downloads is bounded: `latest.json` up to 64 KiB and the
  installer up to 200 MiB (beyond that the request stops and nothing is installed). Both
  follow at most 10 redirects and refuse one from `https` to `http`. For `latest.json`, a
  connection must open within 15 s, a server silent for 20 s is given up, and the request
  has 30 s in all. The installer, which goes through a temporary file, has 30 s to connect,
  60 s of silence and 30 minutes in all;
- accepted risk: after the signature check, the updater plugin writes the installer to the
  user's temporary folder and starts it from there. A program already running as the same
  user could replace it in between. The installer runs without elevation, and such a program
  could already change the installed application;
- 0.2.0 is a breaking release: it cannot talk to 0.1.x, and every group must be recreated
  (see README, Upgrading from 0.1.x). Installed 0.1.x copies are offered it automatically
  and show only a notification with the version number, in French since 0.1.x has no other
  language (**Mise à jour 0.2.0 prête.**, "Update 0.2.0 is ready."): `latest.json` carries no
  release notes, so the warning at the top of the CHANGELOG section is seen only on the
  Release page. Publish it when users can update all their machines;
- the signature must also cover the announced version (`requireSignedVersion`): a
  modified `latest.json` cannot make the application reinstall an older signed version;
- unchecking **Install updates automatically** also withdraws an update already offered; the
  `DisableUpdates` registry value (step 5) cuts everything off, including installing an update
  already offered.

## 0. Automatic release (GitHub Actions)

Two workflows are provided in `.github/workflows/`:

- **`ci.yml`**: on every push to `main` or `dev` and on every pull request, on
  Windows, it checks formatting, runs clippy (`-D warnings`) and `cargo test --workspace`,
  with NSIS required for the firewall hook test, then checks that aws-lc
  is not in the dependency tree; separate jobs run `cargo-deny` (`deny.toml`).
- **`release.yml`**: when a `v<version>` tag is pushed (the version in
  `crates/hyphen-app/Cargo.toml`, otherwise the workflow stops), it builds the installer with
  the address `https://github.com/<repo>/releases/latest/download/latest.json`, signs it for
  updates **once you approve**, then creates a GitHub Release that contains the installer, its
  `.sig` and `latest.json`. The Release is created as a draft and published last, so that
  `latest.json` only changes once all the files are in place. A tag with a hyphen
  (`v0.2.0-beta`) produces a pre-release, which installed applications ignore. The Release
  notes are the `## [<version>]` section of `CHANGELOG.md` (followed by GitHub's generated
  list of pull requests); the workflow stops before building if that section is missing or
  empty. It also publishes a **build provenance attestation** of the installer (Sigstore),
  which anyone can check with `gh attestation verify`
  ([`installation.md`](installation.md) §1).

The release runs in three jobs, each with only the rights it needs:

| Job | What it does | What it can reach |
|---|---|---|
| `build` | checks the tag, runs the tests, builds the **unsigned** installer, writes the tag, commit SHA, installer name and SHA-256 to the job summary | a read-only repository token; **no secret**: it never sees the signing key |
| `sign` | waits for your approval (environment `release`), derives the version from the tag, checks the installer's name and SHA-256, signs it, checks that the signature covers the version and comes from the key of `UPDATER_PUBKEY`, writes `latest.json` | the signing key; no token permission, no checkout, no cache, **no third-party code compiled** |
| `publish` | checks the files it received (names, installer SHA-256, signature in `latest.json`), attests the installer, creates and publishes the Release | a token that writes releases and attestations (and `RELEASE_TOKEN` with `RELEASE_REPO`); not the signing key |

`sign` signs with the official prebuilt `cargo-tauri` 2.12.6 (Windows x64) from the
`tauri-apps/tauri` GitHub release, and runs it only if the downloaded archive has the SHA-256
pinned in `release.yml`.

### What the separate jobs protect, and what they do not

Separating the jobs protects the signing **key**, not the **bytes** being signed. `build` runs
third-party code (build scripts and procedural macros of the dependencies, the tests, the
`tauri-cli` compiled there, NSIS). A compromised build dependency cannot read the key, so it
cannot sign anything later on its own; but it can still produce a **hostile installer and the
matching hash**, which `sign` would sign, `publish` would attest and installed applications
would accept. The job summary is written by `build` itself, and the SHA-256 check only shows
that the signed file is the one `build` reported, not that this file is trustworthy. The
attestation likewise says which workflow run and commit published the file, not that its
content is harmless.

The approval is what stands between a pushed tag and a signature. Before approving, check:

- you pushed this tag, and the commit in the job summary and in the header of the run page
  (which no job can rewrite) is the one you meant to release
  (`git rev-parse "v0.2.0^{commit}"`), on `main`, with a green CI;
- you have reviewed what changed since the previous release in `.github/` and in the
  dependencies (`Cargo.lock`). The run uses the `release.yml` **of the tagged commit**: a
  modified workflow could use the key differently, including in `sign`.

After publication, the SHA-256 of the downloaded installer
(`Get-FileHash -Algorithm SHA256`) is the one in the summary.

### One-time GitHub settings

Do all of this **before pushing the first tag** that uses these three jobs, **in this order**.
In two situations a release is signed and published with **no approval**:

- the environment does not exist: GitHub creates it on first use **without any protection**,
  and signing secrets that are still repository secrets are used;
- the environment holds the signing secrets but has **no required reviewer**.

So set the required reviewer (step 2) **before** adding the secrets to the environment
(step 4). The first tag that uses these three jobs is `v0.2.0`: do all these steps before
pushing it.

0. Check that the repository is public (or set `RELEASE_REPO` and `RELEASE_TOKEN`, see the
   table below) and that the repository variable `UPDATER_PUBKEY` is set: without it the
   build stops.
1. *Settings › Environments › New environment*: name `release`.
2. *Required reviewers*: add your account (do not enable "Prevent self-review" if you release
   alone), then **save the protection rules** and check that the reviewer is listed.
3. *Deployment branches and tags*: "Selected branches and tags", tag rule `v*`.
4. Only once the reviewer is saved: in environment `release`, *Add environment secret*:
   `TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (same values as
   before); then **delete** them from
   *Settings › Secrets and variables › Actions › Repository secrets*. A repository secret is
   readable by any job of any workflow: as long as it exists, the environment protects
   nothing.
5. *Settings › Actions › General › Workflow permissions*: "Read repository contents and
   packages permissions".
6. At each release: *Actions › Release › (the run) › Review deployments › release › Approve
   and deploy*; without approval nothing is signed or published.

GitHub never shows a stored secret again: take the values from your password manager and the
offline backup (§1).

Before anything is uploaded, `sign` compares the **key id** of the signature it has just made
with the key id of `UPDATER_PUBKEY`, the public key compiled into the application, and stops
if they differ or if the variable is empty: a wrong key pasted into the environment publishes
nothing. This compares key ids, it is **not a full verification** of the signature: after
changing the key, its password or `UPDATER_PUBKEY`, still test the update from an installed
version (last item of §4). The comparison uses the current `UPDATER_PUBKEY`, not the key
compiled into copies already installed: replacing the key pair and the variable together
passes it, and installed copies still refuse the update (§1). Define `UPDATER_PUBKEY` as a
repository variable only: an environment variable of the same name would replace it in `sign`
but not in `build`.

### Updating the pinned tools

- **Actions** are pinned by commit SHA in both workflows. To update one, edit the SHA **and**
  its version comment together; Dependabot proposes these updates
  (`.github/dependabot.yml`). Review those pull requests like code, especially for the actions
  used by `sign` and `publish`.
- **Signing tool** (Dependabot does not follow it). Change together: the `tauri-cli` version
  installed in `build`, the archive URL in `sign`, its pinned SHA-256, and the URL expected by
  `crates/hyphen-app/tests/workflows.rs`. Download the new
  `cargo-tauri-x86_64-pc-windows-msvc.zip` from the official `tauri-cli-v<version>` release
  into an empty folder, compute its SHA-256 (`Get-FileHash`), compare it with the digest
  GitHub shows for that asset, and check that this binary signs a dummy file with
  `signer sign --app-version <version>` and a **throwaway** key (the signature's trusted
  comment must contain `version:<version>`).

### Releasing a version

```powershell
# 1. Bump the version in crates/hyphen-app/Cargo.toml
# 2. In CHANGELOG.md, rename "## [Unreleased]" to "## [0.2.0] - <date>", add a new empty
#    "## [Unreleased]" above it and update the comparison links at the end of the file
# 3. Commit, merge to main, then:
git tag v0.2.0
git push origin v0.2.0
# 4. When "build" is done: read its job summary, then approve "sign" (step 6 above)
```

Approve within **24 hours** of the build: the unsigned installer is kept for one day. After
that, use *Re-run all jobs* (nothing is published yet). A signed installer waiting for
`publish` is kept for 5 days: if `publish` fails, use *Re-run failed jobs*, which publishes
the same files. Running `sign` again asks for a new approval.

**Never use *Re-run all jobs* once the release is published**, and do not run its `build` or
`sign` job again. A new build is not byte-for-byte the same: it gives another installer and
another signature under the same version, and `publish` would overwrite the published files
one after the other. Until they match again, `latest.json` carries the signature of another
installer and installed applications refuse the update (for good if the run stops half way).
The installer's SHA-256 would change under an unchanged version number, so it would no longer
be the file people downloaded or checked, and machines already on that version would never
receive the new one. To change anything, release a new version.

GitHub settings used:

| Name | Type | Scope | Content |
|---|---|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | secret | environment `release` | content of `hyphen-updater.key` |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | secret | environment `release` | its password |
| `UPDATER_PUBKEY` | variable | repository | content of `hyphen-updater.key.pub` |
| `RELEASE_REPO` | variable, optional | repository | `owner/name` of a **public** repository that hosts the Releases |
| `RELEASE_TOKEN` | secret, required with `RELEASE_REPO` | repository | token allowed to create Releases in that repository (Contents: read and write) |

**The repository must be public** so that installed applications can download
`latest.json` and the installer without credentials. The workflow refuses to publish from a
private repository without `RELEASE_REPO`. If the code repository stays private, create a public
repository **with at least one commit** (check "Add a README": an empty repository cannot hold
a tag), for example `hyphen-releases`, then set `RELEASE_REPO` and `RELEASE_TOKEN`:
the Releases are published there and the compiled address points to it.

Other rules: the tag must point to a commit on `main`; only the most recent version line
is released, since every published Release becomes "latest"; re-running
the failed jobs reuses the existing Release.
Warning: the address is compiled into the application. Changing repositories after a
first distribution means the copies already installed must be reinstalled by hand.

Releases produced by CI carry **no Authenticode signature** (see
§3): SmartScreen shows "Unknown publisher" the first time the installer is run.

## 1. Update key

On the release machine only (first install `tauri-cli`:
`cargo install tauri-cli --locked`):

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.hyphen"
cargo tauri signer generate -w "$env:USERPROFILE\.hyphen\hyphen-updater.key"
```

(in `cmd.exe`: `cargo tauri signer generate -w "%USERPROFILE%\.hyphen\hyphen-updater.key"`)

- Choose a strong password and store it in a password manager.
- Back up `hyphen-updater.key` **offline** (an encrypted USB drive in a safe, for
  example). The public file `hyphen-updater.key.pub` is not secret.
- Never copy the private key into the repository, a ticket, an email or an online
  service.
- **Losing the private key (or its password) means that installed copies can no
  longer be updated**: a version carrying a new public key will have to be reinstalled
  by hand on every machine.

## 2. Server

Any **static HTTPS** hosting that you control (the choice remains
open, §12: existing website, object storage with a domain name, etc.). The
application refuses `http://` addresses, for `latest.json` as well as for
the installer. The `latest.json` address is requested exactly as it is written: Tauri's
`{{target}}`-style variables are not replaced.

The addresses (`HYPHEN_UPDATE_ENDPOINT` and the `url` entries of `latest.json`) must carry
**no token or secret** (no `?token=`, no time-limited signed URL, no
credentials in the address): they are compiled into the application, readable by
any user and visible to the server and to proxies. The published content is public by
nature; the signature is what protects it.

Layout:

```text
https://<host>/hyphen/latest.json
https://<host>/hyphen/Hyphen_<version>_x64-setup.exe
https://<host>/hyphen/Hyphen_<version>_x64-setup.exe.sig   (reference copy)
```

`latest.json` (Tauri updater format):

```json
{
  "version": "0.2.0",
  "notes": "Fixes and improvements.",
  "pub_date": "2026-12-01T09:00:00Z",
  "platforms": {
    "windows-x86_64": {
      "signature": "<exact content of the .sig file>",
      "url": "https://<host>/hyphen/Hyphen_0.2.0_x64-setup.exe"
    }
  }
}
```

`signature` is the **content** of the `.sig` file (a single base64 line), not its
address. `version` must be the installer's version (the one in `Cargo.toml`).

## 3. Code signing (Authenticode)

For Windows SmartScreen and antivirus software to accept the installer, it must be
signed with a code signing certificate:

- OV or EV certificate (on a hardware token or HSM), or **Azure Trusted Signing**;
- the configuration goes into a local, **unversioned** file
  `crates/hyphen-app/release.conf.json`, merged with `tauri.conf.json` at
  compile time.

Certificate installed in the Windows certificate store:

```json
{
  "bundle": {
    "active": true,
    "targets": ["nsis"],
    "createUpdaterArtifacts": true,
    "windows": {
      "certificateThumbprint": "<SHA-1 thumbprint of the certificate>",
      "digestAlgorithm": "sha256",
      "timestampUrl": "http://timestamp.digicert.com"
    }
  },
  "plugins": {
    "updater": {
      "pubkey": "<exact content of hyphen-updater.key.pub (one base64 line)>"
    }
  }
}
```

`plugins.updater.pubkey`: the repository's `tauri.conf.json` leaves this key **empty**
(no key in the repository); `release.conf.json` fills it in for the release
build. This file stays **local** to the release machine (it is excluded by
`.gitignore`). It does not replace `HYPHEN_UPDATER_PUBKEY` (step 4): that variable,
compiled into the application, is what sets the key verified at run time; the value in
`release.conf.json` is used by the CLI at signing time. Both must be the same
public key, the one matching the private key used for signing: **the CLI only issues a
warning** if the private key does not match `pubkey`, it does not block the
build. Read its messages, and do the test in step 4 (update from an
installed version) before any distribution.

Online HSM (Azure Trusted Signing or other): replace the three keys
`certificateThumbprint`, `digestAlgorithm` and `timestampUrl` with a signing
command, for example:

```json
"windows": {
  "signCommand": "trusted-signing-cli -e https://<region>.codesigning.azure.net -a <account> -c <profile> %1"
}
```

## 4. Release build (PowerShell)

Run `cargo test --workspace` **before** setting these variables (or in another
window): compiled with `HYPHEN_UPDATE_ENDPOINT` / `HYPHEN_UPDATER_PUBKEY`, the tests
can no longer check that a build without a source contacts nothing, and the test
`build_without_env_is_not_configured` skips it ("skipped" message in its output).

From the repository root, on the release machine:

```powershell
$env:HYPHEN_UPDATER_PUBKEY = Get-Content -Raw "$env:USERPROFILE\.hyphen\hyphen-updater.key.pub"
$env:HYPHEN_UPDATE_ENDPOINT = "https://<host>/hyphen/latest.json"
$env:TAURI_SIGNING_PRIVATE_KEY = "$env:USERPROFILE\.hyphen\hyphen-updater.key"   # path or content
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = Read-Host "Key password" -MaskInput   # PowerShell 7

Push-Location crates\hyphen-app
cargo tauri build --config release.conf.json
Pop-Location
```

- `bundle.createUpdaterArtifacts: true` (in `release.conf.json`) produces the
  `.sig` file next to the installer, with the version in the signature.
- The installer is in the workspace's `target` folder, at the repository
  root (paths below relative to that root):
  `target\release\bundle\nsis\Hyphen_<version>_x64-setup.exe` (and `….exe.sig`).
- Verify the Authenticode signature:

  ```powershell
  signtool verify /pa /v "target\release\bundle\nsis\Hyphen_<version>_x64-setup.exe"
  ```

- Clear the variables afterwards (or close the PowerShell window):

  ```powershell
  Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY, Env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
  ```

- Upload the installer (under the same name as in `latest.json`), the `.sig`,
  then **last** the new `latest.json`.
- Test from a previously installed version: 60 s after it starts, it
  must display **Update x.y.z is ready.**, then the menu item
  **Install update x.y.z**; after the click, the installer runs and the
  application restarts in the new version (**About** page). A 0.1.x copy shows these texts
  in French.

## 5. Managed machines (Intune / GPO)

Hyphen reads two policy values, both under `Software\Policies\Hyphen` and
deployed the same way: `DisableUpdates` and `DisableLargeFiles`.

### Turning updates off (`DisableUpdates`)

To forbid automatic updates (IT then deploys the new installers
itself):

```cmd
reg add HKLM\Software\Policies\Hyphen /v DisableUpdates /t REG_DWORD /d 1 /f
```

- Intune: **Settings Catalog** profile (custom registry setting) or
  **OMA-URI** custom profile of registry type, value
  `HKLM\Software\Policies\Hyphen\DisableUpdates` = `1` (DWORD); or a
  remediation script running the command above.
- Per-user alternative: the same value under `HKCU`, **deployed by
  IT** (Intune profile assigned to users, or GPO
  "User Configuration > Preferences > Registry"), not by the user
  themselves: the `HKCU\Software\Policies` key is reserved for policies and cannot be
  modified by a standard account. Deployed value:

  ```cmd
  reg add HKCU\Software\Policies\Hyphen /v DisableUpdates /t REG_DWORD /d 1 /f
  ```

- Only the DWORD value `1` disables updates; any other value or another type is ignored.
- Effect: no check and no download; an update already downloaded
  can no longer be installed (**Update blocked by your organization's policy.**); the
  **Install updates automatically** checkbox is greyed out in the settings and the **About**
  page shows **Automatic updates are turned off by your organization's policy
  (Intune / GPO).**
- To lift the policy:
  `reg delete HKLM\Software\Policies\Hyphen /v DisableUpdates /f`.

### Turning large files off (`DisableLargeFiles`)

A file copy is pasted as large files when its total size is over the
size limit (at most 50 MiB) of the sending **or** of the receiving
machine. A sender over its own limit sends no content hashes, so every
receiver treats that copy as large. Large files are pasted in File
Explorer as virtual files, with no size limit, up to 10,000 items (see
"Large files" in the [README](../README.md#large-files)). To turn this
off:

```cmd
reg add HKLM\Software\Policies\Hyphen /v DisableLargeFiles /t REG_DWORD /d 1 /f
```

- Deploy it like `DisableUpdates` above: through Intune or a script
  under `HKLM`, or, for one user, the same value under `HKCU`,
  **deployed by IT**.
- Only the DWORD value `1` counts, in either hive; any other value or
  another type is ignored. A `1` in one hive is enough, whatever the
  other holds.
- It is read **once, at start**, by the application and by the
  `hyphen` tool: a change applies at the next start.
- Effect: large files are off, whatever `config.toml` says. This
  machine does not send a file copy that is over its own limit, and
  refuses a received one that is over its own limit **or over the
  sender's**, even if it is within its own, each time with a
  notification. A received copy that is too large or has too many items
  may therefore show a notification where 0.2.0 stayed silent. Copies
  of files within the limits of both machines are not affected, and
  neither are images. In the settings, the **Large files: above this
  size, offer them for pasting in File Explorer** box is unticked and
  greyed out, with **Set by your organization's policy.** The user's
  own choice stays stored and applies again once the policy is lifted.
- **Mark-of-the-Web.** Without this policy, large files are only partly
  marked as coming from the Internet: File Explorer marks the files at
  the root of a paste, **never the files inside a pasted folder**, and
  Hyphen cannot mark them. SmartScreen and Office Protected View do not
  apply to unmarked files. The files of a copy within the limits of
  both machines all carry the mark. Where every received file must be
  marked, apply `DisableLargeFiles` to **every machine that receives
  files**, or have their users untick the box. Applying it only to
  sending machines is not enough: they then stop sending copies over
  their own limit, but a copy within the sender's limit and over a
  receiver's would still be pasted there as large files.
- To lift the policy:
  `reg delete HKLM\Software\Policies\Hyphen /v DisableLargeFiles /f`.

## 6. Verifying rejection (before the first real release)

The automated tests (`cargo test -p hyphen-app --test updater_signature`) already
check, against a local server, that an installer that was modified or signed with another
key is rejected. Do it once more end to end with a real installed version:

1. Generate a **throwaway key** outside the repository:
   `cargo tauri signer generate -w "$env:TEMP\other.key"`.
2. Sign the published installer with this other key:
   `cargo tauri signer sign -f "$env:TEMP\other.key" --app-version <version> "<installer>"`.
3. Publish a test `latest.json` whose `signature` is the content of this new
   `.sig` (at a test address, or temporarily in place of the real one).
4. Start an installed version: after 60 s, the log
   `%LOCALAPPDATA%\HyphenData\journaux\hyphen-app.log.<date>` contains
   `update download refused` with `kind="signature"`, no "ready" notification
   appears and nothing is installed.
5. Put the real `latest.json` back and delete `other.key`.

Do the same with `DisableUpdates` = 1 (step 5): the log shows
`update check skipped` and no request reaches the server.
