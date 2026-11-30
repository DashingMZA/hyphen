# Hyphen

[![CI](https://github.com/jchable/hyphen/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jchable/hyphen/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/jchable/hyphen)](https://github.com/jchable/hyphen/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
![Platform: Windows 11](https://img.shields.io/badge/platform-Windows%2011-0078D4)

*Stay hyphenated.*

Hyphen shares the clipboard between several Windows PCs on the same local network: copy on one PC, paste on another. Traffic is encrypted and authenticated (QUIC with mutual TLS); machines trust each other through pairing with a 6-digit code.

**Status:** early version (0.1.x), Windows 11 only.

> **Note:** the application's interface is currently in French only (translation is planned). In this document, UI labels and messages are quoted in French, as the app shows them, with an English translation in parentheses.

The **Hyphen** application (`hyphen-app.exe`, an icon in the notification area plus a settings window) is the normal way to use it. The `hyphen` command-line tool described below is a diagnostic and development tool; it is not installed.

## Documentation

- [`docs/installation.md`](docs/installation.md): installing (per user, without administrator rights), firewall rule, Private network profile, automatic startup, uninstalling;
- [`docs/deskflow.md`](docs/deskflow.md): also sharing the keyboard and mouse with Deskflow;
- [`docs/releasing.md`](docs/releasing.md): publishing a signed release, updates, policy key for Intune / GPO;
- [`docs/manual-testing.md`](docs/manual-testing.md): all the manual checks (two PCs, installer, real clipboard).

## Current limits

This first version is deliberately limited:

- **text, HTML, RTF, images, files and folders**: text and images up to 2 MiB travel with the copy; images over 2 MiB, as well as files and folders (up to **50 MiB** and **10,000 items** per copy), are transferred on demand (see "Files and folders"); beyond that, nothing is shared and a message says so;
- **Windows 11 only**;
- **local network only** (no relaying over the Internet);
- **10 machines at most** per group;
- no virtual files (attachments copied from Outlook, for example): planned for a later version.

Clipboard content never appears in the logs. Copies made from known password managers (KeePass, KeePassXC, 1Password, Bitwarden; the list can be edited in the settings or in `config.toml`) are not shared.

## Upgrading from 0.1.x

Hyphen 0.2.0 uses a new group format and cannot talk to 0.1.0 or 0.1.1: a 0.1.x machine can neither connect to a 0.2.0 machine nor pair with it. When a pairing is attempted between the two, the 0.2.0 machine tells you that the other machine still runs 0.1.x (the 0.1.x machine only reports a failed pairing).

After the update, each machine leaves its old group: the old group file is kept aside in the data folder (`membership-0.1.pb.old`, never read again) and a notification and a banner say so. To share the clipboard again:

1. update Hyphen on every machine of the group;
2. on one of them, create a new group by adding a machine (**Ajouter une machine** ("Add a machine"), or `add`);
3. on each of the others, join it (**Rejoindre un groupe** ("Join a group"), or `join`).

Machine identities are kept: there is no need to reset them. The set-aside file is deleted once the machine belongs to a new group.

## Group changes and « Exiger un appairage direct »

- With **« Exiger un appairage direct »** ("Require direct pairing"), a machine introduced by another one cannot change the group on this machine (add or remove machines) until you turn sharing on with it (**Machines** page), and changes made on top of its changes wait too, even when a machine you approved made them. Only additions and removals wait: an introduced machine joining the group (its record of the history it received when paired) is not a change, so it never makes later additions or removals by your other machines wait. Each waiting change is announced and listed on the **Machines** page; approving the machine it waits for applies it (« Approuver », or turning sharing on with it; both ask first when changes wait for it, because an approval cannot be undone within the group). Another machine can sign hundreds of such changes, so the page lists twenty, with an « Approuver » button for every machine any of them waits for. Waiting changes, machines joining and machines removed are also notified only a few at a time, each of the three on its own: in each 10-minute period, three one by one, then one count of the others. What stops sharing or removes this machine is always notified, except « more than 16 machines », which another machine can end and cause again at will: it is notified at most once in 10 minutes, and its banner stays as long as it holds. The confirmation of an approval shows the machine's name and its short identifier, since two machines can have the same name. If a waiting removal means the other machines have removed this one, or pauses sharing with a machine, the window says who asked for the removal and which machine to approve. If the option cannot be turned on (a full group log, for example), a notification and a banner say so. Turning the option off applies every waiting change on this machine at once, removals included: while changes wait, **Réglages** asks first, and declining leaves the option on and saves nothing.
- A removal requested by a machine you have not approved pauses sharing with its target (and with any machine it would remove indirectly) until you decide; switching sharing back on does not lift the pause.
- A removed machine can never come back into the same group and can never add one, but a machine that has been removed (or whose key was stolen) can still remove others by naming an earlier state of the group. If that happens, leave the group on every machine and create a new one.
- A group of 10 machines refuses new ones, but simultaneous pairings on machines that cannot see each other can exceed 10. Above 16 machines, nothing is shared until you remove machines (from any member; removals keep working).
- A group whose log is full (about a thousand additions and removals, possibly caused by a hostile machine) stops sharing and must be recreated.
- Changes to the group are saved on disk before they take effect. If the disk refuses the save (full, access denied), nothing is shared until a save succeeds (Hyphen retries on its own). A damaged group file is set aside at start: pair the machine again from another one, or create a new group.

## Building

You need the stable Rust toolchain (MSVC target):

```
cargo build --release -p hyphen-app
cargo build --release -p hyphen-cli
```

The programs are produced in `target\release\hyphen-app.exe` (the application) and `target\release\hyphen.exe` (the diagnostic tool). The installer is built with `cargo tauri build` (see [`docs/installation.md`](docs/installation.md)).

## The `hyphen` diagnostic tool

The following sections, up to "Where the data lives", describe the command-line tool. With the application installed, follow [`docs/installation.md`](docs/installation.md) instead: the firewall rule there targets `hyphen-app.exe`, and pairing is done from the tray icon menu (**Ajouter une machine…** ("Add a machine…"), **Rejoindre un groupe…** ("Join a group…")). `hyphen` and the application cannot run at the same time on the same data folder: run `hyphen` with `--data-dir <other folder> --port <other port>` alongside the application.

## First use (`hyphen`)

Run `hyphen.exe` in a terminal on each PC, with the rights of a normal user (no administrator rights are needed to run it).

1. **Firewall (once per PC).** In a terminal opened **as administrator**, allow the program (replace `<path>` with the folder containing `hyphen.exe`):

   ```
   netsh advfirewall firewall add rule name="Hyphen" dir=in action=allow program="<path>\hyphen.exe" profile=private,domain remoteip=localsubnet
   ```

2. **Check that the network uses the Private profile (on each PC).** Settings > Network & internet > Wi-Fi (or Ethernet) > connected network > Network profile type: **Private**. The firewall rule above only applies to the Private and Domain profiles: on a network with the Public profile, Windows blocks incoming connections and the machines cannot find each other (`join` then fails for lack of a response). Only choose Private on a trusted network (home, office), never on public Wi-Fi.
3. **PC A**: run `hyphen`, then type `add`. The program displays a code, for example `Code : 123 456 (valable 2 minutes)` ("Code: 123 456 (valid for 2 minutes)").
4. **PC B**: run `hyphen`, type `nearby` to list the detected machines, then `join 1 123456` (1 = PC A's number in the list, followed by the code; the code can also be written `123 456` or `123-456`).
5. PC A displays "*name-of-B* a rejoint le groupe" ("*name-of-B* joined the group"). `peers` shows the other machine as connected on both sides.
6. Copy text on one PC and paste it on the other.

If automatic discovery does not work (a network that filters multicast, for example), use the address directly: `join 192.168.1.20:47600 123456`.

On later launches, the machines reconnect on their own: pairing only has to be done once. The code is valid for 2 minutes and only allows 3 attempts.

If `join` fails because the other machine does not respond, `hyphen` reminds you to check the firewall rule (step 1) and the Private profile (step 2) on both PCs.

## Commands

One command per line, typed in the `hyphen` window:

| Command | Effect |
|---|---|
| `add` | opens a pairing code (valid for 2 minutes) for another machine |
| `nearby` | numbered list of the machines detected on the local network |
| `join <no. or ip:port> <code>` | joins a machine's group; `<no.>` is the number given by the last `nearby` |
| `peers` | lists the group members and their connection state |
| `connect <ip:port>` | adds an address to contact (kept in `config.toml`) |
| `revoke <identifier prefix>` | excludes a machine from the group; the identifier is shown by `peers` (an ambiguous prefix is refused) |
| `leave` | leaves the group |
| `reset-identity` | gives this machine a new identity (asks you to type `oui`, "yes"); see "Revoked machine" |
| `pause` / `resume` | suspends / resumes synchronisation |
| `help` | shows the help |
| `quit` | quits (Ctrl+C and end of input also work) |

Launch options: `hyphen [--data-dir <folder>] [--port <n>] [--no-mdns] [--verbose]`.

- `--data-dir`: data folder (see below);
- `--port`: UDP listening port, takes precedence over `config.toml` (47600 by default);
- `--no-mdns`: disables automatic discovery;
- `--verbose`: detailed logs (`debug` level).

## Revoked machine

A machine excluded with `revoke` can never come back into the group with the same identity: a new pairing is refused with the message "Cette machine a été révoquée de ce groupe…" ("This machine has been revoked from this group…"). To add it back anyway:

1. on the revoked machine, type `reset-identity`, then `oui` to confirm: it leaves its group, its old identity is set aside (`identity.*.corrupt-…` files in the data folder, with the old group log as `group.pb.retired-…`) and a new one is created;
2. restart `hyphen` (the program exits after the reset);
3. pair it again (`add` on a machine in the group, `join` on this one).

A new identity is also how to replace a key you think was copied. On a machine that is still a member, `reset-identity` (and **Nouvelle identité** in the window) first retires the old identity: the old key signs its own permanent removal, sends it to the connected members and waits up to 10 seconds for one of them to confirm it has applied and saved it (also a member with « Exiger un appairage direct » that never approved this machine). From then on each machine of the group that receives the retirement no longer accepts the old key as a member; a copy of that key could still remove machines, so if it was stolen, create a new group. If no member is connected, or none confirms in time, nothing proves the retirement: Hyphen says so, and you should remove this machine's old entry from another machine of the group (**Machines**, « Révoquer »). Either way, this machine then has to be paired again.

## Where the data lives

Everything is stored locally in `%LOCALAPPDATA%\HyphenData` (never in the roaming profile): the machine's identity (private key protected by Windows DPAPI, tied to your account), the group log and `config.toml`.

`config.toml` is edited through the application's settings window, **Réglages** ("Settings"), or by hand with both the application and `hyphen` stopped. It contains, among other things, the machine name, the port, the list of excluded applications and the addresses added with `connect`.

## Files and folders

Files or folders copied in File Explorer on one PC can be pasted on another: in File Explorer, as an attachment (Outlook, Teams), in Word, or in a browser's file upload field. A copy is at most **50 MiB** and **10,000 items** (folders included); beyond that, it is not shared and a message says so. Images over 2 MiB (a 4K screenshot, for example) take the same path: only their description travels with the copy, and the content is sent at paste time.

**Transfer mode** (`file_transfer` in `config.toml`):

- `"differe"` (default): nothing is downloaded at copy time; Windows requests the content when an application pastes (delayed rendering), and the paste waits for the transfer (10 s at most, otherwise it fails with a message). Opening Win+V or right-clicking in a folder without pasting does not trigger any download;
- `"immediat"`: files are downloaded as soon as the copy is received, then placed on the clipboard. Choose this if the spike tests (`docs/superpowers/specs/2026-11-26-spike-results.md`) show delayed renderings triggered without any paste, or File Explorer freezing for up to 4 s during the paste. Nothing is placed before the transfer completes (60 s at most); if the transfer fails, nothing is placed and a message "Fichiers reçus non transférés : …" ("Received files not transferred: …") (or "Image reçue non transférée : …", "Received image not transferred: …") says so. A copy made in the meantime (on this PC or another) wins: the transfer in progress is abandoned, without a message. The expiry delay of the text accompanying a large image only starts once both text and image are placed.

**Where received files go.** In `%LOCALAPPDATA%\HyphenData\recus\<copy identifier>\`. Pasting in File Explorer copies them from there to the chosen folder. This folder is emptied when a new copy replaces the previous one (on this PC or another), and at the latest 24 h after reception. Exception: if you copy received files (taken from `recus`) on this PC to send them on, the folder they come from is kept as long as they are offered to the other machines. If that copy mixes files from several received folders, no folder is emptied at that point; the purge of folders older than 24 h takes care of them later.

**Security.** Every received file carries the Mark-of-the-Web (Internet zone, like a download): SmartScreen and Office Protected View apply. Dangerous names (`..`, absolute paths, reserved names such as `CON`, alternate data streams) are refused, never rewritten.

**What is shared or not at the source:**

- symbolic links and junctions are not followed: a copy that contains any is refused (a message says so);
- OneDrive files present on disk are shared; "online-only" files (not downloaded) are refused, so as not to trigger their download;
- files compressed by Windows (WOF, "compact") and deduplicated files are shared normally;
- if the source file is modified or deleted between the copy and the paste, the paste fails with a message, without leaving a partial file.

If the source machine has copied something else or has shut down, the paste fails with a notification (in under 10 s). Closing `hyphen` while a received copy has not yet been pasted empties the clipboard: no "ghost" file that cannot be pasted is left behind.

Two large screenshots taken back to back: the second one does arrive (the clipboard is read again as soon as the first one has been processed).

## Received text expiry

Text received from another machine is cleared from the clipboard after **60 seconds** (if the clipboard has not changed in the meantime), and it is not placed in the Windows clipboard history (Win+V). It is also cleared when `hyphen` stops, and at the next launch if it was still on the clipboard (abrupt shutdown, crash). The duration is set in `config.toml` (`text_expiry_secs`, between 10 and 600) and expiry is disabled with `text_expiry_enabled = false`.

Received formatting (HTML, RTF) expires with the text. A received image is not cleared: not after the delay, not when `hyphen` stops, not at the next launch; nor is it placed in the Windows history. This also holds for a large image transferred on demand: when the text accompanying it expires, the image remains available for pasting. The only exception: when `hyphen` stops, an image or files received on demand and not yet pasted are removed from the clipboard, since they could no longer be transferred. Received files do not expire (only the purge of `recus` removes them).

A machine still running a previous version receives what its version understands:

- version without rich formats (protocol 1.1): only the text of copies (no formatting or images); an image-only copy is not sent to it;
- version with rich formats but without files (protocol 1.2): text, HTML, RTF and images up to 2 MiB; it receives neither files nor folders, nor large images (a copy of files is not sent to it; from a text + large image copy, it only receives the text).

## Tests

The automated tests are run with:

```
cargo test --workspace --all-features
```

A GitHub Actions CI (`.github/workflows/ci.yml`, on `windows-latest`) checks formatting (`cargo fmt`), runs `cargo clippy` with `-D warnings` and runs `cargo test --workspace` on every push and pull request; a separate release workflow builds the releases. Property tests (`proptest`) on the decoding of messages, file lists, clipboard formats and the group log are part of that test suite, so the decoders are exercised in CI at every push and pull request. Long fuzzing campaigns with `cargo-fuzz` (nightly toolchain) are optional and described in [`fuzz/README.md`](fuzz/README.md).

## Manual tests

The checks that cannot be automated (spike, real clipboard, two-PC matrix, installer, automatic startup, idle resource usage, updates, Deskflow, DLP validation with IT) are gathered, with their commands and expected results, in [`docs/manual-testing.md`](docs/manual-testing.md).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Security

To report a vulnerability, follow [`SECURITY.md`](SECURITY.md). Please do not open a public issue for security vulnerabilities.

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT license ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
