# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-02

### Added

- The **Add a machine** and **Join a group** pages warn while this PC is on a network with the
  **Public** profile, and name that network. The installer's firewall rule does not apply to
  that profile, so the other machines got no answer from this PC, with nothing on it to say
  why. Only networks on a hardware adapter (Ethernet, Wi-Fi) count; VPN and Hyper-V networks
  are ignored. See `docs/installation.md` §4 for the limits of the warning.
- The warning has a **Switch to Private** button: after the permission request of Windows (UAC),
  it changes the profile of the networks the warning names, so no setting or command has to be
  looked up. A second button, **Open Windows settings**, is the way out by hand, and stays at the
  bottom of those two pages when there is no warning. Hyphen itself stays unelevated. The
  elevated command only holds numbers and identities (a network's name never reaches it as
  text), looks for its PowerShell module in the system folder only, changes only the networks
  the warning showed, and changes nothing for one that is no longer the same when it runs.

### Fixed

- `docs/installation.md` and `docs/cli.md` said that machines on a Public network do not find
  each other. They can still list each other; it is pairing that fails for lack of a response.

## [0.3.0] - 2026-12-02

### Added

- The setting **Window zoom (%, 50 to 200)** (`zoom_percent` in `config.toml`, 100 by default),
  applied when you save. On some displays (a scale of 150 % for instance) the settings window
  was drawn at that scale on top of a size it had been given without it, so it opened smaller
  and larger-looking than intended (about 614 × 427 pixels where 920 × 640 were asked, which
  showed the list instead of the map of the group). The window now takes that extra scale away,
  so 100 is the size it was drawn for on every display, and the setting makes it larger or
  smaller if needed. `hyphen` ignores it.
- Large files: a copy of files over the size limit (at most 50 MiB) of the sending **or** the
  receiving machine can now be pasted, in a File Explorer window or on the Desktop only. A copy
  over the sender's limit is now shared, with no size limit, only the limit of 10,000 items.
  Nothing is transferred until you paste; File Explorer then fetches the files one by one, shows
  its older "Copying" window, and writes them straight into the destination. Other applications
  have not been tested.
- While the source sends a file of a copy over its own limit, no application can open that file
  for writing, and a file that another application holds open for writing cannot be sent (the
  paste fails with "the files changed on the source machine").
- The setting **Large files: above this size, offer them for pasting in File Explorer**
  (`large_files` in `config.toml`), ticked by default, and the organization policy
  `DisableLargeFiles` (DWORD 1 under `HKLM` or `HKCU\Software\Policies\Hyphen`, read at start by
  the application and by `hyphen`), which forces it off.
- When the source's clipboard changes while a machine pastes a copy as large files, the source
  goes on sending it to that machine, with up to 30 seconds between two files. A pause, a
  revocation, switching sharing off or any other stop of sharing, on either machine, still stops
  the paste. This also holds for a copy within the source's limit but over the receiver's (each of
  its files keeps the ordinary 60-second limit), as long as large files are on at the source.
  Ordinary pastes, which fetch the whole copy at once, are unchanged.

### Changed

- The size limit setting is now **Maximum size of files pasted anywhere, and of large images
  (MiB, 1 to 50)**. For images, it still applies only to those sent on demand (a PNG over 2 MiB,
  or one that does not fit in the 2 MiB together with the text and formatting copied with it).
- The **as soon as received** transfer mode applies only to images sent on demand and to copies
  of files within the limits of both machines: large files are always transferred on paste. Its
  label now says so: **as soon as received (large files stay on demand)**.
- The notifications for a refused copy now mention large files. With large files off, a received
  copy that is too large or has too many items may now show a notification where 0.2.0 stayed
  silent.
- A machine still on 0.2.0 receives nothing from a copy over the sender's limit, and the
  sending application no longer shows a notification for it. Update every machine.
- The settings window has a new look: pages in an icon rail, settings grouped by topic
  (**This machine**, **Sharing**, **Security**, **Windows**) with switches instead of tick boxes,
  and a round dial around the pairing code that empties as the code expires. The **Machines**
  page now draws the group as a map, with this machine in the middle and a line of moving
  dashes to each machine that is connected; with more than four other machines, or in a narrow
  window, it stays a list. The window opens larger (920 × 640). Nothing changes in what the
  buttons do.

### Fixed

- When the clipboard is busy, Hyphen now answers other programs while it waits to try again. A
  program holding the clipboard may be waiting for Hyphen (File Explorer reading what was copied,
  for example): every attempt then failed, and the clipboard kept its previous content.

### Known limitations

- **Mark-of-the-Web is partial for large files:** only the files at the root of a paste are
  marked, never the files inside a pasted folder. Where every received file must be marked, turn
  large files off on every machine that receives files (setting or `DisableLargeFiles`).
- When Hyphen replaces a duplicate connection after a short network interruption, a long paste
  in progress on the old one fails, and File Explorer deletes the partial file.
- When one file of a pasted folder fails, the files already completed can remain.

## [0.2.0] - 2026-12-01

**Read this before updating.** Installed 0.1.x copies are offered this version automatically
(unless updates are turned off); it installs only when you click the update item in the icon
menu (version 0.1.x is in French only: **Installer la mise à jour 0.2.0**, "Install update
0.2.0"), and the application shows only the version number, not these notes. Machines running
0.1.x and 0.2.0 cannot talk to each other, and an old group is not carried over: update every
machine, create a new group on one of them (**Add a machine**), then add every other
machine again (**Join a group** on each). Machine identities are kept. Before starting
0.2.0, quit any 0.1.x `hyphen.exe` or portable copy that uses the same data folder: the two
versions do not see that the other one is running. See `docs/upgrading.md`.

### Breaking

- New group format and network protocol: 0.1.x and 0.2.0 machines cannot connect or pair, and do
  not appear in each other's list of detected machines. When a pairing is tried between them (by
  typing an address), the 0.2.0 machine says that the other one still runs 0.1.x.
- At its first start, 0.2.0 sets the old group aside (`membership-0.1.pb.old`, never read again)
  and says so with a notification and a banner; the list of machines with sharing switched off is
  cleared. The old file is deleted once a new group exists.

### Security

- A removal is permanent. A removed machine, or a stolen key, can never add a machine or come
  back, whatever dates it claims. It can still remove machines by referring to an older state of
  the group; to recover, leave the group on every machine and create a new one.
- Machines that a removed machine had added stay in the group if the machine that removed it
  already knew about them (the **Machines** page flags them). Machines it added without the
  remover knowing (while the two were cut off from each other) leave the group with it and can be
  added again.
- A group of 10 machines refuses new ones and never pushes a machine out. Pairings made at the
  same moment on machines that cannot see each other can exceed 10; above 16 machines, nothing is
  shared until machines are removed (removals keep working).
- The group log holds 1,000 entries. When it is full, no machine can be added, removed or join
  any more: create a new group. A log pushed past that (by a hostile machine, for example) stops
  the group: nothing is shared any more.
- **Require direct pairing**: an addition or a removal made by a
  machine you have not approved, and every change built on top of it, has no effect on this
  machine until you approve that machine (**Approve**, or turning sharing on with it; both ask
  first, since an approval cannot be undone while you stay in the group). A machine joining the
  group is not such a change and never makes others wait. A machine that retires its own identity
  is removed everywhere at once. A waiting removal pauses sharing with its target, and with any
  machine it would remove indirectly, also after a restart or after sharing is switched back on.
  Turning the option off applies every waiting change at once, removals included; the window asks
  first.
- Copies being sent to a machine, and downloads from it, stop as soon as sharing with it is no
  longer allowed (switched off, paused or removed). **Pause** stops file and image
  transfers already running, in both directions, and drops copies waiting to be sent.
- Each reception gets a folder of its own. A machine that reuses the identifier of another
  machine's copy can no longer reach, publish or remove that copy's received files, and a late
  download result can no longer be used for that other copy. Sending copy after copy under one
  identifier no longer keeps every earlier reception on disk: replaced folders are removed as
  usual.
- Group changes are saved to disk before they take effect. If an approval, a pairing or a new
  group cannot be saved, it is not made and sharing goes on. If a change that must not be lost
  cannot be saved (one received from another machine, a removal, turning the direct pairing option
  on or off), nothing is shared until a save succeeds; Hyphen retries on its own. A save that may
  have reached the disk without being confirmed is never reported as "nothing changed": it is kept,
  nothing is shared until Hyphen confirms it, and **New identity** says that the retirement of
  the old key may already be recorded.
- While a join request is in progress, adding a machine, creating a group, joining again, leaving
  or changing identity is refused, so the host no longer keeps a member that never arrives. A join
  request now always ends, after about two minutes at most, even if the other machine stops
  answering.
- The group file (`group.pb`, which now also holds your direct pairing approvals) is checked as a
  whole at start: a damaged file is set aside, not used, and the window says how to recover.
- **New identity** and the command-line `reset-identity` first retire the old identity when
  this machine is a member and another member is connected: the old key signs its own permanent
  removal, and Hyphen waits up to 10 seconds for a member to confirm it. Each machine refuses the
  old key once it has received the retirement; a copy of the key can then never add a machine or
  come back but, like any removed key, it can still remove machines by referring to an older state
  of the group. The confirmation says beforehand whether the retirement is possible, and asks
  again if that changes. When no machine confirms, Hyphen says so and tells you what to check from
  another machine. While it waits, nothing is shared and other group changes are refused. The old
  group log is kept as `group.pb.retired-…`.
- Data received from other machines is limited in memory, number and time: a machine that sends
  faster than it is handled, or leaves a message unfinished, is disconnected, and small messages
  never wait behind large ones. Incoming connections must prove their address before they count,
  and are limited while they are being set up. Group logs from other machines are checked one at a
  time in the background, so a large or hostile log never delays sharing.
- Releases are signed outside the build: the job that builds has no signing key, and a separate
  job signs only after manual approval, with a hash-pinned signing tool.
- The installer reports firewall rules that allow Hyphen more broadly than needed (Public profile,
  any address or any protocol), including Group Policy rules, without changing them, and still
  offers to add its own rule, limited to the local network, when that one is missing. Automatic
  updates show no warning window. The installation guide explains how to remove a broad rule, and
  the risks of rich formats (HTML, RTF).
- Only one Hyphen runs per Windows user and data folder (`hyphen` with `--data-dir` included);
  another Windows account can no longer keep Hyphen from starting. A UDP port already in use has
  its own message, naming the port and the `config.toml` in which to choose another one.
- Copied files are read, and received files written, relative to open folders: on a local disk, a
  folder renamed or replaced by a junction meanwhile can no longer redirect a read or a write.
- Each received file carries its Mark-of-the-Web before any of its data is written, and no other
  program can write the file while it is received. Received files are put on the clipboard only if
  their folder holds exactly what was received, with sizes and marks unchanged and no junction.
- The receive folder (`recus`) is private: only you, SYSTEM and Administrators can access it.
  Permissions added by other tools are removed before each reception, and a `recus` folder owned
  by another account is refused. FAT and exFAT volumes cannot be protected this way.
- Update downloads are limited: 64 KiB for the update description and 200 MiB for the installer,
  with time limits (30 seconds for the description, 30 minutes for the installer). Redirects from
  `https` to `http` are refused and at most 10 are followed. Temporary files left by an
  interrupted download are removed at a later start.
- At most four copies are prepared at the same time (image conversion, examination of copied
  files), so that a disk or network share that does not answer cannot pile up work. Likewise, a
  machine that asks again and again for files on a disk or share that stopped answering cannot
  pile up stuck work on the machine that copied them: past a few requests it is told to retry
  later.
- The risks accepted in this version are listed in `docs/known-risks.md`.

### Added

- The application is available in English as well as French: tray menu and tooltip,
  notifications, message boxes, settings window and error messages. It uses the first preferred
  Windows display language it offers, else English; the new **Language** list in the settings
  (**Same as Windows**, **English**, **Français**; `language` in `config.toml`) overrides it and
  applies on save, without a restart. `CONTRIBUTING.md` explains how to add a language.
- The installer is in English as well as French, following the Windows language, without
  asking.
- Banners on every page of the window while the group cannot be saved, is full, has more than 16
  machines or a damaged file, while this machine is revoked, no longer admitted or removed by the
  other machines, and while the direct pairing option could not be turned on.
- The **Machines** page lists the changes waiting for approval (twenty at most, with an
  **Approve** button for every machine any of them waits for), and says why sharing with a
  paused machine is suspended and who asked for it. The confirmation of an approval shows the
  machine's short identifier.
- Waiting changes, machines joining and machines removed are notified at most three at a time of
  each kind in 10 minutes, then as a count. A waiting removal is one of these changes. The states
  that stop all sharing or put this machine out of the group are always notified; "more than 16
  machines" at most once in 10 minutes.
- A notification tells when a copy is still waiting after 2 seconds because a disk or network
  share does not answer.

### Changed

- The `hyphen` command-line tool is now in English only (it was in French). To confirm
  `reset-identity`, type `yes` (it was `oui`).
- In a group of two machines, the **Machines** page no longer offers **Revoke**, which was
  always refused; it says to use **Leave the group** instead.
- The window creates a group only when you click **Show a code** on **Add a machine**; opening
  the page no longer does. **Join a group** says at once when the group must be left first.
  **Leave the group** is shown only while there is a group, and it and **New identity** are no
  longer folded under **Advanced**.
- While a copy waits to be prepared, text and other copies that need no preparation are shared at
  once and replace it. Received files transferred on receipt may then reach the clipboard up to 60
  seconds late.
- While copied files are being examined, the folders that contain them, up to the drive root,
  cannot be renamed or moved.
- The command-line `--port` applies to that run only: it is no longer saved into `config.toml`,
  and a different port in `config.toml` no longer asks for a restart.
- Self-hosted updates: the address of the update description is used exactly as written;
  `{{target}}`-style variables are no longer replaced.

### Fixed

- Resuming after an unreadable `config.toml` no longer rewrites the file you repaired.
- Received files still on the clipboard keep their folder when a later reception cannot be placed
  on the clipboard, also after a restart or after you copied them again (a copy mixing several
  received folders is not covered).
- The folder of a reception that could not be placed on the clipboard is removed with the next
  one.
- The command line (`hyphen`) shows the alerts raised at start (damaged group file, full group,
  more than 16 machines, changes waiting for approval).

## [0.1.1] - 2026-11-29

Security and correctness fixes from an adversarial review of 0.1.0. Update every machine of
a group: 0.1.0 machines still accept membership entries that 0.1.1 refuses (oversized, only a
malicious member can sign them), so a mixed group may disagree on such entries.

### Security

- A revocation learned while the group log is at its 1,000-entry cap is now saved, propagated
  and enforced (it used to be applied in memory only); offers are never sent to a machine that
  is no longer an active member.
- Membership entries are bounded in bytes (payload 512 B, device names 256 B), so a member
  cannot grow the log past one network frame and break the group.
- A member can no longer pile up connections: at most one standby connection per machine,
  closed after 30 s unused, and at most two incoming connections waiting for their greeting.
- An unreadable `config.toml` starts Hyphen paused instead of sharing with default settings;
  resuming reads the file again and applies it, or stays paused while it is still unreadable.

### Fixed

- Leaving the group or creating a new identity during a pairing cancels it; an old pairing can
  no longer add its machine to a new group.
- Received files: an older clean-up can no longer delete the folder of a newer, draining or
  still-pasted offer.
- A copy made right after Hyphen wrote received content is no longer missed (the clipboard
  sequence number is read before the clipboard is closed).
- Received text still expires when a newer write fails, when its expiry falls due before the
  write is confirmed, and when Hyphen quits.
- Updates: turning updates off (setting or `DisableUpdates` policy) during a download now
  prevents the install; a check no longer offers the update being installed.
- The command-line tool shows a cancelled pairing as its own message.

### Added

- Open-source release: dual MIT OR Apache-2.0 license, contributing guide, security policy, code
  of conduct, issue and pull request templates.
- Release installers carry a build provenance attestation (`gh attestation verify`, see
  `docs/installation.md`); release notes come from this changelog.

### Changed

- Documentation translated to English. The application interface stays in French for now.

## [0.1.0]

First version.

- Clipboard sharing between Windows 11 PCs on the same local network: text, HTML, RTF, images,
  files and folders (up to 50 MiB and 10,000 items per copy).
- QUIC transport with mutual TLS; pairing with a 6-digit code; signed group membership log with
  revocation.
- Tray application with settings, notifications, autostart and signed automatic updates.
- `hyphen` diagnostic command-line tool.

[Unreleased]: https://github.com/jchable/hyphen/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/jchable/hyphen/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jchable/hyphen/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jchable/hyphen/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/jchable/hyphen/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/jchable/hyphen/releases/tag/v0.1.0
