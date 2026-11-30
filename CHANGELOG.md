# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking

- Hyphen 0.2.0 uses a new group format and cannot talk to 0.1.0 or 0.1.1, and 0.1.x installs
  are offered this update automatically: update all machines of a group, then create a new
  group and pair them again. Each machine sets its old group aside at its first start (machine
  identities are kept) and says so; see "Upgrading from 0.1.x" in the README.

### Security

- Group entries are signed under a new context, name the entries they build on (their
  parents) and are identified by a hash of their content; the protocol version (2), the
  network protocol names (`hyphen/2`, `hyphen-pair/2`) and the discovery announcement change
  with them, so a 0.1.x machine fails at the connection and its entries never verify. A 0.1.x
  machine trying to pair is recognised and named on both sides.
- Group membership follows causal rules: an entry counts only if its signer was a member in
  the entries it built on, and only such entries are stored. A removal is permanent: a removed
  machine, or a stolen key, can never add a machine or come back, whatever dates or parents it
  forges (it can still remove machines by naming an old state of the group; to recover, leave
  the group on every machine and create a new one). Machines a removed machine had added
  before its removal stay. A group of 10 machines refuses new ones and never pushes a machine
  out (simultaneous pairings on machines that cannot see each other can still exceed 10). A
  group log flooded past 1,000 entries stops the group: nothing is shared any more and a new
  group must be created.
- The group file (`group.pb`) now also holds this machine's trust for « Exiger un appairage
  direct » and is checked whole at start (length and hash of its content, every entry valid):
  a damaged file is set aside unread instead of being partly used, and saving it replaces it
  in one step, flushed to disk. With the option, an addition or removal made by a machine you
  have not approved, and every change built on top of it, has no effect on this machine until
  you approve that machine; a machine retiring itself is applied everywhere. A machine's
  record of having joined (or any other entry that adds and removes nothing) never makes
  later changes wait.
- Every group change is saved before anything shows it (notifications, connections closed,
  copies shared or refused, logs sent to other machines); if the group cannot be saved,
  nothing is shared until a save succeeds. The trust of « Exiger un appairage direct » is kept
  with the group: a machine joining pins the history it received and approves the machine it
  actually paired with (its authenticated identity), approvals are never removed within a
  group, and an unreadable `config.toml` leaves them as they are. A pending removal pauses
  sharing with its target, also after a restart and after switching sharing back on, and
  transfers already running with it stop. A full group log, a group of more than 16
  machines, a waiting change and a damaged group file are each explained to the user.
- The window shows these states while they hold: banners on every page (group not saved,
  full log, more than 16 machines, damaged group file, this machine revoked or no longer
  admitted, this machine removed elsewhere), and on
  the **Machines** page the changes waiting for approval, each with an « Approuver » button per
  machine it waits for (confirmed first, since an approval cannot be undone within the group),
  and why sharing with a paused machine is suspended, right under its switch. Turning sharing
  on with a machine that waiting changes depend on asks the same confirmation, as does turning
  « Exiger un appairage direct » off while changes wait (they all apply at once). A direct
  pairing option that could not be turned on has its banner too, and notifications for what
  Hyphen finds at start (a damaged group file, that option, waiting changes…) now appear.
- A hostile member signing hundreds of changes cannot flood you: in each 10-minute period at
  most three waiting changes, three joins and three removals are notified one by one, then
  one notification per kind counts the others, and the **Machines** page lists twenty waiting
  changes while still offering to approve every machine any of them waits for. What stops
  sharing or removes this machine is always notified, also when its event was lost in such
  a burst; only « more than 16 machines », which can be ended and caused again at will, is
  notified at most once in 10 minutes (its banner stays while it holds).
- « Removed elsewhere » and a paused machine name who asked for the removal and, when
  different, which machine to approve; an approval's confirmation shows the machine's short
  identifier after its name; no message can quote an empty list of names any more.
- « Nouvelle identité » ("New identity", and the command-line `reset-identity`) first retires
  the old identity: in a group, the old key signs its own permanent removal, sends it to the
  connected machines and waits up to 10 s for one of them to confirm that it applied and saved
  it, also a machine with « Exiger un appairage direct » that never approved this one. A copy
  of the old key is then refused by that group for good. The confirmation says beforehand
  whether this is possible; when no machine is connected (or this machine is already removed
  elsewhere), the old key stays accepted and Hyphen says which machine to remove from another
  one, before and after (a message that stays until you close it). If that changes while the
  question is open, Hyphen asks again rather than doing less than announced. A machine that is
  no longer a member, or whose group log is full, is told so. While it waits, nothing is
  shared and leaving the group, pairing or any other group change is refused. The old
  group log is kept aside as `group.pb.retired-…` (only the latest one) with the old identity.

- Releases are signed outside the build: the build job has no secret and produces an unsigned
  installer; a separate job, run only after approval (GitHub environment `release`), signs it
  with a hash-pinned prebuilt signing tool and compiles nothing. Each release job gets only the
  permissions it needs (`docs/releasing.md` §0).
- The installer reports firewall rules that allow Hyphen more broadly than needed (Public
  profile, any address or any protocol), including rules deployed by Group Policy (it reads
  the active firewall policy), without changing them, and still offers to add its
  own rule, limited to the local network, when that one is missing or cannot be checked.
  Automatic updates show no warning window. The installation guide explains how to remove a
  broad rule and describes the risk of rich formats (HTML, RTF).
- "Hyphen is already running" is now decided per Windows user and data folder, by a lock file
  (`instance.lock`) in that folder, instead of a machine-wide named object that another
  account could create first to keep Hyphen from starting. The command-line `hyphen` takes the
  lock with `--data-dir` too. A UDP port that is already taken, for example by another
  Windows user's Hyphen, has its own message naming the port.
- Upgrading from 0.1.1: before starting 0.1.2, quit any 0.1.1 `hyphen.exe` or portable copy
  that uses the same data folder. The old and new instance locks do not see each other.
- Copied files and folders are walked, hashed and served relative to opened folder handles
  (`NtCreateFile` relative to the parent folder, one name at a time, never following a link):
  on a local disk, a folder renamed or replaced by a junction after the copy can no longer
  redirect what is read, and a folder listing stops at the entry cap while it is being
  enumerated. On a network share the file and folder identity checks and the receiver's
  BLAKE3 check still apply.
- Received files and folders are created relative to opened folder handles: once the receive
  folder is open, a folder of a download renamed or replaced by a junction while it is filled
  can no longer redirect a write outside it, and before the files are put on the clipboard
  every received folder and file must still be the one written (a folder or file replaced
  meanwhile fails the download). Each received file is created first, then its
  Mark-of-the-Web is written on that very file before any of its data, and no other program
  can write it while it is received; a mark that cannot be written still fails the download,
  and the file is removed at once.
- Update downloads are bounded. The manifest (`latest.json`) is read up to 64 KiB and the
  installer, downloaded to a temporary file, up to 200 MiB: a larger answer is refused from its
  announced size, or as soon as the received bytes go past the cap, and nothing is installed.
  Both requests refuse a redirect from `https` to `http` and follow at most 10 redirects. A
  connection must open within 30 s and a server silent for 60 s is given up; the manifest has
  30 s in all and the installer 30 minutes (its download had no time limit). Temporary files
  left by an interrupted download are removed at a later start, once an hour old. The
  signature is checked as before.
- At most four clipboard preparations (image conversion, scan and hash of copied files) run at
  once, including cancelled ones stuck on a disk or network share that does not answer: each
  new copy could otherwise leave one more running without limit. Beyond that, only the latest
  copy that needs preparing waits; text and other copies that need no preparation are shared at
  once and replace the waiting one. A notification says that a copy waits if it still does after
  2 s and would be shared (not while sharing is paused, nor for an excluded application, nor for
  a copy text-only mode refuses). While a copy waits, received content that is transferred at
  reception may reach the clipboard up to 60 s late, since the local copy is given priority.
- Received data waiting to be handled is bounded: per connection (16 MiB, 64 messages), and
  for all connections together, in two separate pools: messages up to 1 MiB (group logs,
  ordinary copies: 16 MiB) and larger ones (32 MiB, at most one such message at a time per
  machine). A message must arrive in full within 5 s plus 1 s per MiB (at most 30 s). A
  machine that sends faster than it is handled, or leaves a message unfinished, is
  disconnected; small messages never wait behind large ones, and one hostile machine cannot
  hold up group changes or another machine's copies (two colluding machines can delay copies
  over 1 MiB). Incoming connections must prove their address first, then are bounded while
  they are being established (32 at once, 8 per address or IPv6 /64, 5 s each), as are
  unknown machines presenting their group (2 per address) and the machines being sent a full
  group log (4 at once). Group logs
  received from other machines are now checked one at a time in the background, so a large or
  hostile log never delays sharing; a log checked while the group changed is checked again.
- The `recus` folder is made private to the user before each reception, and a received
  folder is pasted only if it holds exactly what was downloaded, each file with its size and
  Mark-of-the-Web unchanged and no junction in it (matters for a `--data-dir` others can write).

### Changed

- The command-line `--port` applies to that run only: later saves no longer write it into
  `config.toml`, and a different port in `config.toml` no longer asks for a restart.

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

[Unreleased]: https://github.com/jchable/hyphen/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/jchable/hyphen/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/jchable/hyphen/releases/tag/v0.1.0
