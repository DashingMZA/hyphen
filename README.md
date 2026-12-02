# Hyphen

**Share your clipboard between your Windows 11 PCs, privately, over your local network.**
Copy on one PC, paste on another: text, formatted text, images, files and folders. No cloud, no account, no server.

[![CI](https://github.com/jchable/hyphen/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jchable/hyphen/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/jchable/hyphen)](https://github.com/jchable/hyphen/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
![Platform: Windows 11](https://img.shields.io/badge/platform-Windows%2011-0078D4)
![Built with Rust](https://img.shields.io/badge/built%20with-Rust-orange)

*Stay hyphenated.*

<p align="center">
  <img src="docs/images/machines.png" width="820" alt="The Machines page of Hyphen: a map of four PCs connected to each other, each with a switch to share the clipboard with it, a Revoke button and a dashed link showing it is connected.">
</p>
<p align="center"><sub>The group as the app shows it (sample machines).</sub></p>

## Why Hyphen?

You work on two or three PCs (a desktop and a laptop, a home PC and a work PC, a test machine) and you keep emailing yourself a snippet, a screenshot or a folder. Windows' own cloud clipboard needs a Microsoft account and sends your data through the cloud. Keyboard-and-mouse sharing tools treat the clipboard as an extra. Hyphen does one thing: **it makes your clipboard follow you from PC to PC, and keeps it between you and your machines.**

- **Private by design.** Traffic goes straight from PC to PC over your LAN, encrypted and authenticated with QUIC and mutual TLS. Nothing goes to a cloud, there is no account to create, and no server to host.
- **Pair once with a 6-digit code.** Show a code on one PC, type it on the other. The code is never sent over the network (it is verified with a PAKE, SPAKE2), and it is valid for 2 minutes and 3 attempts. Machines then reconnect on their own.
- **Files and folders, not just text.** Copy files in File Explorer on one PC and paste them on another (Explorer, Outlook, Teams, Word, a browser's upload field). By default, the content travels only when you paste. Copies over your size limit (50 MiB by default) are pasted in File Explorer **with no size limit**, fetched file by file as they are pasted. Received files carry the Mark-of-the-Web, so SmartScreen and Office Protected View apply (for a large copy, only to the files at the root of the paste: see [known risks](docs/known-risks.md)).
- **Careful with secrets.** Copies from known password managers (KeePass, KeePassXC, 1Password, Bitwarden) are never shared. Received text is cleared after 60 seconds and kept out of the Win+V history. Clipboard content never appears in the logs.
- **You stay in control of the group.** Up to 10 PCs. In a group of three or more, any member can revoke another (in a group of two, you simply leave the group), a removed machine can never come back with its old key, and **Require direct pairing** lets you approve changes made by machines you did not pair yourself.
- **Made to be deployed.** Per-user install without administrator rights, a narrow firewall rule created by the installer, signed updates, and policies for Intune / GPO.

The application sits in the notification area (a coloured icon shows whether your machines are connected) and has a settings window in English and French, with the size limits, the excluded applications and the group of machines in one place.

<p align="center">
  <img src="docs/images/settings.png" width="640" alt="The Settings page of Hyphen: language, machine name, network port, window zoom, the way files are pasted, the size limit, large files, text only, the delay after which received text is cleared, and the list of excluded applications such as KeePass.exe and 1Password.exe.">
</p>

## Get started

1. **Install.** Download `Hyphen_<version>_x64-setup.exe` from the [latest release](https://github.com/jchable/hyphen/releases/latest) and run it on each PC. No administrator rights are needed; the installer only asks for permission to add its firewall rule.
2. **Pair.** On the first PC, icon menu > **Add a machine…** > **Show a code**. On the second PC, **Join a group…**, pick the first PC in the list and type the code.
3. **Copy here, paste there.** That is all. Both icons turn green.

<p align="center">
  <img src="docs/images/add-a-machine.png" width="640" alt="The Add a machine page of Hyphen showing a 6-digit pairing code in a ring that counts down the two minutes it stays valid.">
</p>

Both PCs must be on the same network with the **Private** network profile (never on public Wi-Fi). Details, including the firewall rule and automatic startup, are in [`docs/installation.md`](docs/installation.md).

## How Hyphen compares

|  | **Hyphen** | Windows cloud clipboard (Win+V) | Mouse Without Borders (PowerToys) | Deskflow and forks | ShareMouse |
|---|---|---|---|---|---|
| Main purpose | Clipboard sharing | Clipboard history | Keyboard and mouse | Keyboard and mouse | Keyboard and mouse |
| Account or cloud | None | Microsoft account, cloud | None | None | None |
| Content | Text, HTML, RTF, images | Text, HTML, bitmaps (4 MB per item) | Clipboard and files, see Microsoft's docs | Clipboard, see its docs | Text, images, files |
| Files and folders | Yes, on paste | No | See Microsoft's docs | See its docs | Yes |
| Encryption | QUIC, mutual TLS | Microsoft cloud | Shared security key | TLS | Password |
| Trust model | Per-machine identities, revocation | Account | One shared key | Server and clients | Password |
| Cost | Free, open source | Included in Windows | Free | Free, open source | Paid editions |
| Platforms | Windows 11 | Windows | Windows | Windows, macOS, Linux | Windows, macOS |

*From the projects' public documentation, in December 2026. If something is out of date, please [open an issue](https://github.com/jchable/hyphen/issues).*

If you also want one keyboard and mouse across your PCs, use one of those tools for that and let Hyphen share the clipboard (see [`docs/deskflow.md`](docs/deskflow.md)).

### What Hyphen does not do

Hyphen is deliberately small. It is **Windows 11 only** (it relies on the Win32 clipboard, DPAPI and the Windows firewall), works on the **local network only** (no relay over the Internet), and handles **10 machines per group**. It does not share the keyboard or mouse, and it is not a clipboard history manager. A copy holds at most 10,000 items, and virtual files (an attachment copied from Outlook, for example) cannot be copied. See [limits](docs/sharing.md#current-limits) for the details.

## Documentation

| | |
|---|---|
| [`docs/installation.md`](docs/installation.md) | Installing, firewall rule, Private network profile, automatic startup, uninstalling |
| [`docs/sharing.md`](docs/sharing.md) | What is shared and how: limits, files and folders, text expiry, where the data lives |
| [`docs/groups.md`](docs/groups.md) | Pairing, approving changes (**Require direct pairing**), revoking and replacing a machine |
| [`docs/known-risks.md`](docs/known-risks.md) | Limits that are known and accepted |
| [`docs/upgrading.md`](docs/upgrading.md) | Moving from 0.1.x to 0.2 |
| [`docs/deskflow.md`](docs/deskflow.md) | Using Hyphen next to Deskflow |
| [`docs/releasing.md`](docs/releasing.md) | Signed releases, updates, policies for Intune / GPO |
| [`docs/cli.md`](docs/cli.md) | The `hyphen` command-line diagnostic tool and how to build from source |
| [`docs/manual-testing.md`](docs/manual-testing.md) | Manual checks: two PCs, installer, real clipboard |

## Status

Early version (0.3.x), Windows 11 only, in English and French. The installer follows the Windows display language, and the application's **Language** list can override it. To add a language, see [Translating Hyphen](CONTRIBUTING.md#translating-hyphen). Versions 0.1.x and 0.2 cannot talk to each other: see [`docs/upgrading.md`](docs/upgrading.md).

## Building from source

You need the stable Rust toolchain (MSVC target):

```sh
cargo build --release -p hyphen-app
```

This produces `target\release\hyphen-app.exe`. The installer is built with `cargo tauri build` (see [`docs/installation.md`](docs/installation.md)).

## Contributing and security

Bug reports, ideas and pull requests are welcome: see [`CONTRIBUTING.md`](CONTRIBUTING.md) (checks, tests, translations). To report a vulnerability, follow [`SECURITY.md`](SECURITY.md) and please do not open a public issue.

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT license ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
