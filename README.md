# Hyphen

[![CI](https://github.com/jchable/hyphen/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jchable/hyphen/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/jchable/hyphen)](https://github.com/jchable/hyphen/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
![Platform: Windows 11](https://img.shields.io/badge/platform-Windows%2011-0078D4)

*Stay hyphenated.*

Hyphen shares the clipboard between several Windows PCs on the same local network: copy on one PC, paste on another. Traffic is encrypted and authenticated (QUIC with mutual TLS); machines trust each other through pairing with a 6-digit code.

**Status:** early version (0.2.x), Windows 11 only.

The application and its installer are available in English and French. By default the application uses the first of your preferred Windows display languages that it offers, and the installer follows the Windows display language; both fall back to English. The **Language** list in the application's settings can override the choice for the application. To add a language, see [Translating Hyphen](CONTRIBUTING.md#translating-hyphen). This document quotes the English labels and messages.

The **Hyphen** application (`hyphen-app.exe`, an icon in the notification area plus a settings window) is the normal way to use it. The `hyphen` command-line tool described below is a diagnostic and development tool; it is not installed.

## Documentation

- [`docs/installation.md`](docs/installation.md): installing (per user, without administrator rights), firewall rule, Private network profile, automatic startup, uninstalling;
- [`docs/deskflow.md`](docs/deskflow.md): also sharing the keyboard and mouse with Deskflow;
- [`docs/releasing.md`](docs/releasing.md): publishing a signed release, updates, policy values for Intune / GPO;
- [`docs/manual-testing.md`](docs/manual-testing.md): all the manual checks (two PCs, installer, real clipboard).

## Current limits

This first version is deliberately limited:

- **text, HTML, RTF, images, files and folders**: text and images up to 2 MiB travel with the copy; images over 2 MiB, as well as files and folders, are transferred on demand (see "Files and folders"). Each machine has a size limit (**50 MiB** by default, 1 to 50 MiB). Files can be pasted into any application only when they are within the limits of both the sending and the receiving machine; over either one, they can be pasted in File Explorer only (see "Large files"). For images, the limit applies only to those sent on demand: an image over it is not shared, or is refused by the receiver, and a message says so. A copy of files holds at most **10,000 items**, whatever its size;
- **Windows 11 only**;
- **local network only** (no relaying over the Internet);
- **10 machines** per group (see "Group changes" for the rare case of simultaneous pairings);
- virtual files cannot be copied: an attachment copied from a message in Outlook, for example, is not shared. For large copies, Hyphen creates virtual files on the receiving PC, but it does not read those of other applications.

Clipboard content never appears in the logs. Copies made from known password managers (KeePass, KeePassXC, 1Password, Bitwarden; the list can be edited in the settings or in `config.toml`) are not shared.

## Upgrading from 0.1.x

Hyphen 0.2.0 uses a new group format and cannot talk to 0.1.0 or 0.1.1: a 0.1.x machine can neither connect to a 0.2.0 machine nor pair with it, and the two versions do not appear in each other's list of detected machines. When a pairing is attempted between the two (by typing the other machine's address), the 0.2.0 machine tells you that the other machine still runs 0.1.x (the 0.1.x machine only reports a failed pairing).

After the update, each machine leaves its old group: the old group file is kept aside in the data folder (`membership-0.1.pb.old`, never read again) and a notification and a banner say so. The list of machines with sharing switched off belonged to the old group and is cleared. To share the clipboard again:

1. update Hyphen on every machine of the group (installed copies with automatic updates on are offered the update; it installs only when you click the update item in the icon menu, which version 0.1.x, in French only, labels **Installer la mise à jour 0.2.0** ("Install update 0.2.0"));
2. on one of them, create a new group by adding a machine (**Add a machine**, then **Show a code**; or `add`);
3. on each of the others, join it (**Join a group**, or `join`).

Machine identities are kept: there is no need to reset them. The set-aside file is deleted once the machine belongs to a new group.

Before starting 0.2.0, quit any 0.1.x `hyphen.exe` or portable copy that uses the same data folder: the old and new versions do not see each other's "already running" lock, and the two would then run at the same time.

## Group changes and "Require direct pairing"

- With **Require direct pairing**, a machine introduced by another one cannot change the group on this machine (add or remove machines) until you turn sharing on with it (**Machines** page), and changes made on top of its changes wait too, even when a machine you approved made them. Only additions and removals wait: an introduced machine joining the group (its record of the history it received when paired) is not a change, so it never makes later additions or removals by your other machines wait. Each waiting change is announced and listed on the **Machines** page; approving the machine it waits for applies it (**Approve**, or turning sharing on with it; both ask first when changes wait for it, because an approval cannot be undone within the group). Another machine can sign hundreds of such changes, so the page lists twenty, with an **Approve** button for every machine any of them waits for. Waiting changes, machines joining and machines removed are also notified only a few at a time, each of the three on its own: in each 10-minute period, three one by one, then one count of the others. The states in which Hyphen stops sharing with the whole group or this machine is no longer in it (revoked or no longer admitted, group that cannot be saved, full, damaged), and the option not being applied, are always notified; "more than 16 machines", which another machine can end and cause again at will, is notified at most once in 10 minutes, and its banner stays as long as it holds. A waiting removal, even one that pauses sharing with a machine or removes this one for the other machines, counts as a waiting change: in a burst it may only be counted in the summary, but the **Machines** page and the banners still show it. One exception to waiting: a machine that retires itself (**New identity**, see "Revoked machine") is removed at once on every machine, approved or not, together with the machines it had added that its retirement did not know about. The confirmation of an approval shows the machine's name and its short identifier, since two machines can have the same name. If a waiting removal means the other machines have removed this one, or pauses sharing with a machine, the window says who asked for the removal and which machine to approve. If the option cannot be turned on (a full group log, for example), a notification and a banner say so. Turning the option off applies every waiting change on this machine at once, removals included: while changes wait, the **Settings** page asks first, and declining leaves the option on and saves nothing. Machines whose sharing was switched off stay off: turn sharing on with each one you trust.
- With the option, a removal that waits for your approval pauses sharing with its target (and with any machine it would remove indirectly), also after a restart; switching sharing back on does not lift the pause. A waiting removal cannot be refused: the pause ends when you approve the machine it waits for (the removal then applies), when you turn the option off (the removal applies too), or when you remove the target yourself. Without the option, a removal by any member applies at once.
- A removed machine can never come back into the same group and can never add one, but a machine that has been removed (or whose key was stolen) can still remove others by naming an earlier state of the group. If that happens, leave the group on every machine and create a new one.
- Machines that a removed machine had added stay in the group if the machine that removed it already knew about them (the **Machines** page flags them). Machines it added without the remover knowing (while the two were cut off from each other) leave the group with it; they can be added again.
- A group of 10 machines refuses new ones, but simultaneous pairings on machines that cannot see each other can exceed 10. Above 16 machines, nothing is shared until you remove machines (from any member; removals keep working).
- The group log holds 1,000 entries (additions, removals and a few internal ones). When it is full, nothing can be added or removed any more and no machine can join: create a new group. If it goes past that (possibly because of a hostile machine), the group stops sharing and must be recreated.
- Changes to the group are saved on disk before they take effect. If the disk refuses the save (full, access denied), an approval, a pairing or the creation of a group is simply not made (Hyphen says so, and sharing goes on). If the change must not be lost (one received from another machine, a removal, turning **Require direct pairing** on or off), nothing is shared until a save succeeds; Hyphen retries on its own. A damaged group file is set aside at start: pair the machine again from another one, or create a new group.

## Known risks

These limits are known and accepted; they are documented here rather than fixed:

- **Update installer replaced before it starts.** After checking the signature of a downloaded update, Hyphen writes the installer to your temporary folder and starts it from there. A program already running under your Windows account could replace it in between. The installer runs without administrator rights, and such a program could already change the installed application anyway.
- **Received files changed before you paste them.** The `recus` folder is private to your Windows account, not to Hyphen: a program running under your account can change received files before you paste them (as it could after).
- **Files inside a large pasted folder are not marked as downloaded.** For a large copy (over the size limit of the sending or the receiving machine), File Explorer adds the Mark-of-the-Web only to the files at the root of the paste, never to those inside a pasted folder, and Hyphen cannot add it: it does not know where you paste. SmartScreen and Office Protected View, which rely on the mark, do not apply to the unmarked files. Where every received file must carry it, turn large files off on every machine that receives files (the **Large files: above this size, offer them for pasting in File Explorer** box, or the `DisableLargeFiles` policy; see [installation.md §11](docs/installation.md#11-large-files-and-the-mark-of-the-web)).
- **Large copies lost because of two hostile members.** Two group members acting together can hold, for about 20 seconds at a time, the memory this machine sets aside for large messages. A copy over 1 MiB sent to this machine meanwhile is lost: copy it again.
- **New connections blocked by a device on the network.** A device on the local network with several real addresses can keep this machine from accepting new connections, pairings included, for as long as it keeps at it. Connections already established keep working, and this machine can still connect to the others.
- **Very slow links.** On a link slower than about 1.7 Mbit/s, the first exchange between two machines may keep failing when the group log is large (hundreds of additions and removals).
- **New identity not confirmed.** If the connection drops while **New identity** waits for another machine, the retirement of the old key may not be confirmed. Hyphen then says so and tells you to check from another machine (see "Revoked machine").
- **Turning "Require direct pairing" off** applies every waiting change at once, removals included. The window asks first when changes wait.

## Building

You need the stable Rust toolchain (MSVC target):

```
cargo build --release -p hyphen-app
cargo build --release -p hyphen-cli
```

The programs are produced in `target\release\hyphen-app.exe` (the application) and `target\release\hyphen.exe` (the diagnostic tool). The installer is built with `cargo tauri build` (see [`docs/installation.md`](docs/installation.md)).

## The `hyphen` diagnostic tool

The following sections, up to "Where the data lives", describe the command-line tool, whose commands and messages are in English only. With the application installed, follow [`docs/installation.md`](docs/installation.md) instead: the firewall rule there targets `hyphen-app.exe`, and pairing is done from the tray icon menu (**Add a machine…**, **Join a group…**). `hyphen` and the application cannot run at the same time on the same data folder: run `hyphen` with `--data-dir <other folder> --port <other port>` alongside the application.

## First use (`hyphen`)

Run `hyphen.exe` in a terminal on each PC, with the rights of a normal user (no administrator rights are needed to run it).

1. **Firewall (once per PC).** In a terminal opened **as administrator**, allow the program (replace `<path>` with the folder containing `hyphen.exe`):

   ```
   netsh advfirewall firewall add rule name="Hyphen" dir=in action=allow protocol=UDP program="<path>\hyphen.exe" profile=private,domain remoteip=localsubnet
   ```

2. **Check that the network uses the Private profile (on each PC).** Settings > Network & internet > Wi-Fi (or Ethernet) > connected network > Network profile type: **Private**. The firewall rule above only applies to the Private and Domain profiles: on a network with the Public profile, Windows blocks incoming connections and the machines cannot find each other (`join` then fails for lack of a response). Only choose Private on a trusted network (home, office), never on public Wi-Fi.
3. **PC A**: run `hyphen`, then type `add`. The program displays a code, for example `Code: 123 456 (valid for 2 minutes)`.
4. **PC B**: run `hyphen`, type `nearby` to list the detected machines, then `join 1 123456` (1 = PC A's number in the list, followed by the code; the code can also be written `123 456` or `123-456`).
5. PC A displays "*name-of-B* joined the group." `peers` shows the other machine as connected on both sides.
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
| `join <n or ip:port> <code>` | joins a machine's group; `n` is the number given by the last `nearby` |
| `peers` | lists the group members and their connection state |
| `connect <ip:port>` | adds an address to contact (kept in `config.toml`) |
| `revoke <id prefix>` | excludes a machine from the group; the identifier is shown by `peers` (an ambiguous prefix is refused) |
| `leave` | leaves the group |
| `reset-identity` | gives this machine a new identity (asks you to type `yes`); see "Revoked machine" |
| `pause` / `resume` | suspends / resumes synchronisation |
| `help` | shows the help |
| `quit` | quits (Ctrl+C and end of input also work) |

`hyphen` has no command to approve a waiting change or to switch sharing with a machine on or off: use the application for that. It records approvals only for its own pairings (`add`, `join`).

Launch options: `hyphen [--data-dir <folder>] [--port <n>] [--no-mdns] [--verbose]`.

- `--data-dir`: data folder (see below);
- `--port`: UDP listening port for this run only, taking precedence over `config.toml` (47600 by default); it is never written to `config.toml`;
- `--no-mdns`: disables automatic discovery;
- `--verbose`: detailed logs (`debug` level).

## Revoked machine

A machine can be revoked only in a group of three or more: in a group of two, the window offers no **Revoke** button (and `revoke` is refused); to stop sharing with the other machine, leave the group (**Machines > Leave the group**, or `leave`).

A machine excluded with `revoke` can never come back into the group with the same identity: a new pairing is refused with a message that starts "This machine was revoked from this group and cannot come back with its current identity." To add it back anyway:

1. on the revoked machine, type `reset-identity`, then `yes` to confirm: it leaves its group, its old identity is set aside (`identity.*.corrupt-…` files in the data folder, with the old group log as `group.pb.retired-…`) and a new one is created;
2. restart `hyphen` (the program exits after the reset);
3. pair it again (`add` on a machine in the group, `join` on this one).

A new identity is also how to replace a key you think was copied. On a machine that is still a member, `reset-identity` (and **New identity** in the window) first retires the old identity: the old key signs its own permanent removal, sends it to the connected members and waits up to 10 seconds for one of them to confirm it has applied and saved it (also a member with **Require direct pairing** on that never approved this machine). Nothing is shared while it waits. Each machine of the group refuses the old key from the moment it receives the retirement: at once for the one that confirmed it, then the others as they exchange their group logs with it; a machine that has not received it yet still accepts the old key. A copy of the old key can then never add a machine or come back but, like any removed key, it can still remove machines by naming an earlier state of the group, passed on by a machine that has not heard of the retirement. If you believe the key was stolen, leave the group on every machine and create a new one. Machines that this one had added without the retirement knowing about them (added while cut off) leave the group too and must be added again.

If no member is connected, if the connection drops during the wait, or if none confirms in time, nothing proves the retirement: Hyphen says so (a message that stays until you close it), and you should check from another machine of the group that this machine's old entry is gone, otherwise remove it there (**Machines** page, **Revoke**). Either way, this machine then has to be paired again.

## Where the data lives

Everything is stored locally in `%LOCALAPPDATA%\HyphenData` (never in the roaming profile): the machine's identity (private key protected by Windows DPAPI, tied to your account), the group log (`group.pb`, which also holds this machine's **Require direct pairing** approvals), `config.toml`, and `instance.lock`, which keeps a second Hyphen of the same Windows user from using the same folder.

`config.toml` is edited through the **Settings** page of the application's window, or by hand with both the application and `hyphen` stopped. It contains, among other things, the machine name, the port, the list of excluded applications, the addresses added with `connect`, the size limit (`file_cap_mib`, 1 to 50), the large files switch (`large_files`, `true` by default; see "Large files") the application's language (`language`: empty to follow Windows, otherwise a language such as `en` or `fr`; `hyphen` ignores it) and the zoom of its settings window (`zoom_percent`, 50 to 200, 100 by default; `hyphen` ignores it). With `hyphen`, editing this file is the only way to change `large_files`.

## Files and folders

Files or folders copied in File Explorer on one PC can be pasted on another. Each machine has its own size limit: the **Maximum size of files pasted anywhere, and of large images (MiB, 1 to 50)** setting (`file_cap_mib` in `config.toml`, 50 by default). The total size of the files of a copy is compared with the limit of the sending machine and with that of the receiving machine:

- an **ordinary copy** is within **both** limits. It can be pasted in File Explorer, as an attachment (Outlook, Teams), in Word, or in a browser's file upload field;
- a **large copy** is over **either** limit. It is pasted as large files, in File Explorer only (see "Large files" below). A machine whose copy is over its own limit sends no content hashes, so every receiver treats that copy as large, even if it is within the receiver's limit.

A copy holds at most **10,000 items** (folders included), whatever its size; beyond that, it is not shared and a message says so.

Images over 2 MiB (a 4K screenshot, for example) are sent on demand, like the files of an ordinary copy: only their description travels with the copy, and the content is sent at paste time. So is a smaller image that does not fit in the 2 MiB together with the text and formatting copied with it. The size limit applies to images only when they are sent on demand in this way: over the sending machine's limit, the image is not shared ("Image not shared: too large."); over the receiving machine's limit, the receiver refuses the content. An image that travels with the copy is not subject to the size limit.

**Transfer mode** (`file_transfer` in `config.toml`), for ordinary copies and for images sent on demand. Large copies are always transferred on demand, in both modes.

- `"differe"` (default): nothing is downloaded at copy time; Windows requests the content when an application pastes (delayed rendering), and the paste waits for the transfer (10 s at most, otherwise it fails with a message). Opening Win+V or right-clicking in a folder without pasting does not trigger any download;
- `"immediat"`: files are downloaded as soon as the copy is received, then placed on the clipboard. Choose this if the spike tests (`docs/superpowers/specs/2026-11-26-spike-results.md`) show delayed renderings triggered without any paste, or File Explorer freezing for up to 4 s during the paste. Nothing is placed before the transfer completes (60 s at most); if the transfer fails, nothing is placed and a message "Received files not transferred: …" (or "Received image not transferred: …") says so. A copy made in the meantime (on this PC or another) wins: the transfer in progress is abandoned, without a message. The expiry delay of the text accompanying a large image only starts once both text and image are placed.

**Where received files go.** The files of an ordinary copy go to `%LOCALAPPDATA%\HyphenData\recus\<copy identifier>\`. Pasting in File Explorer copies them from there to the chosen folder. This folder is emptied when a new copy replaces the previous one (on this PC or another), and at the latest 24 h after reception. Exception: if you copy received files (taken from `recus`) on this PC to send them on, the folder they come from is kept as long as they are offered to the other machines, and, for a paste in progress that the source protects (see "Large files"), until that paste ends. The purge of folders older than 24 h still applies to them: a folder received more than about 23 h ago can be removed while it is offered or pasted. If that copy mixes files from several received folders, no folder is emptied at that point; the purge of folders older than 24 h takes care of them later. The `recus` folder is private to you (see [installation.md §2](docs/installation.md#2-where-the-program-and-the-data-go)): permissions added to it are removed before the next reception. Large copies do not go through `recus`.

**Security.** Every file received through `recus` carries the Mark-of-the-Web (Internet zone, like a download): SmartScreen and Office Protected View apply. The files of a large copy are marked only partly: File Explorer marks the files at the root of the paste, never those inside a pasted folder (see "Known risks"). Dangerous names (`..`, absolute paths, reserved names such as `CON`, alternate data streams) are refused, never rewritten, whatever the size.

**What is shared or not at the source:**

- symbolic links and junctions are not followed: a copy that contains any is refused (a message says so);
- OneDrive files present on disk are shared; "online-only" files (not downloaded) are refused, so as not to trigger their download;
- files compressed by Windows (WOF, "compact") and deduplicated files are shared normally;
- if the source file is modified or deleted between the copy and the paste, the paste fails with a message, without leaving a partial file (in a large copy of several files, those already pasted can remain: see "Large files");
- while Hyphen examines copied files (right after the copy), the folders that contain them, up to the drive root, cannot be renamed or moved.

For an ordinary copy, if the source machine has copied something else or has shut down, the paste fails with a notification (in under 10 s); for large files, see below. Closing `hyphen` while a received copy has not yet been pasted empties the clipboard: no "ghost" file that cannot be pasted is left behind. A large copy is removed from the clipboard in this way even if you have already pasted it.

Two large screenshots taken back to back: the second one does arrive (the clipboard is read again as soon as the first one has been processed).

### Large files

A large copy (over the size limit of the sending or the receiving machine) can be pasted in a File Explorer window or on the Desktop. This is the only supported destination: other applications have not been tested, and an application that does not read virtual files finds no files to paste.

- **Two cases.** How the source sends a large copy depends on the source's own limit:
  - **over the source's limit:** the source sends it as large files. No content hash, no limit on the total duration of a transfer, transfer places of their own, and protection of a paste in progress (see below);
  - **within the source's limit but over the receiver's:** the receiver still pastes it in File Explorer only (if large files are on there), and checks each file against its hash. The source, however, serves it as an ordinary copy: each file has the ordinary limit of 60 s and it uses the places of ordinary transfers. A paste in progress is protected all the same (see below).
- **Transfer.** Nothing is transferred until you paste. File Explorer then fetches the files one at a time from the source machine and writes them straight into the destination, not into `recus`. Each paste transfers them again. There is no size limit, only the limit of 10,000 items. For these pastes, File Explorer shows its older "Copying" window, not the Windows 11 one; you can cancel there. An interrupted transfer cannot be resumed.
- **Dates.** A pasted file's modification date is the time the copy was received, not that of the original.
- **Integrity.** A file is accepted only if exactly the announced number of bytes arrives and the source ends the transfer normally. The source checks, before and after sending, that it is still the same file, with the same size and modification time. A copy over the source's limit normally carries no content hash, because the source does not read the files at copy time: a change that keeps all three is not detected. To narrow that gap, while the source sends a file of such a copy, no application can open that file for writing (it gets an "in use" error), and a file that another application holds open for writing cannot be sent: the paste fails with "the files changed on the source machine".
- **Failures.** When a file fails, File Explorer reports an error and removes the partial file, and Hyphen shows "Cannot paste: …". In a folder or a copy of several files, the files already completed can remain: check the result. On the receiver, a transfer that gets nothing for 30 s fails. For a copy over the source's limit, the source also gives up after 30 s without progress, and there is no limit on the total duration; within the source's limit, each file has 60 s. So pausing File Explorer's copy window can fail the paste: after 30 s of pause for a copy over the source's limit, and for a copy within it as soon as the file being sent is not complete 60 s after it started. A file that was already entirely sent before the pause is not affected. A file that changes while it is being sent is reported as "the source machine is no longer available or has copied something else."
- **Turning it off.** The **Large files: above this size, offer them for pasting in File Explorer** box (`large_files`) is ticked by default. Unticked on the source, a copy over its limit is not shared: "Files not shared: more than 10,000 items, or over the maximum size while large files are off." Unticked on the receiver, a copy over its limit, or sent as large files, is refused: "Received content refused: over the maximum size you set, or sent as large files while large files are off here." With large files off, a received copy that is too large or has too many items may therefore show a notification where 0.2.0 stayed silent. Your organization can force the box off with the `DisableLargeFiles` policy ([releasing.md §5](docs/releasing.md#5-managed-machines-intune--gpo)): the box is then greyed out, with "Set by your organization's policy."
- **Copying something else during a paste.** The source's clipboard may change while a machine pastes a large copy from it: you copy something on the source, or it receives a copy, from the receiving machine too. The source then goes on sending the old copy to the machine that is pasting it, as long as no more than 30 s pass between the end of one file and the request for the next, whether the copy is over the source's limit or within it. Other machines can no longer paste it. This protection needs large files on at the source: with the box unticked there, the file being sent is finished and the files not yet requested fail, as with 0.2.0. Ordinary pastes (into `recus`, within both limits) are not affected: they fetch the whole copy at once. On the receiver, a change of its own clipboard does not by itself stop a paste already started; whether the paste completes depends on whether the source still sends the files (a copy made on the receiver and shared with the source changes the source's clipboard).
- **What stops a paste.**
  - On the **receiver**: **Pause**, quitting Hyphen, unticking the large files box, ticking **Text only**, switching off sharing with the source, revoking it, and every other case where Hyphen stops sharing with it (see "Group changes").
  - On the **source**: **Pause**, quitting Hyphen, switching off sharing with the receiver, revoking it, and every other case where Hyphen stops sharing with it.
  - Three settings of the source depend on the copy. For a copy **over** the source's limit, unticking the large files box or ticking **Text only** stops the paste. For a copy **within** the source's limit, after ticking **Text only**, or lowering the source's limit below the size of the copy, the file being sent is finished and the following files fail; unticking the large files box only ends the protection described above (a copy made on the source then stops the paste).
  - Losing the connection also stops a paste.

  A stopped paste does not resume by itself. Copy the files again after a pause, after ticking **Text only** on either machine, after unticking the large files box on the receiver, or on the source for a copy over its limit, or after lowering the source's limit below the size of a copy within it.
- **Limits on the source.** For copies over its own limit, a source sends at most 4 files at once, 2 of them to the same machine. These places are separate from those of other transfers; a copy within the source's limit uses the places of ordinary transfers instead. When no place is free, the paste fails: "Cannot paste: the source machine is busy, try again."
- **Known limit: reconnection.** After a short network interruption, Hyphen may replace a duplicate connection. A long paste reading over the old one then fails, and File Explorer deletes the partial file. Paste again.
- **Older versions.** A machine still on 0.2.0 receives nothing from a copy over the sender's limit, and the sending application no longer warns about it (the 0.2.0 `hyphen` tool prints "Content from … ignored: invalid message."). Nor can it paste a copy over its own limit. A copy made on the 0.2.0 machine right after a copy over the sender's limit may not arrive on the machines that received the large copy: having ignored that copy, the 0.2.0 machine's clock did not move past it, so they may take its copy for an older one. Copy again. Update every machine.

## Received text expiry

Text received from another machine is cleared from the clipboard after **60 seconds** (if the clipboard has not changed in the meantime), and it is not placed in the Windows clipboard history (Win+V). It is also cleared when `hyphen` stops, and at the next launch if it was still on the clipboard (abrupt shutdown, crash). The duration is set in `config.toml` (`text_expiry_secs`, between 10 and 600) and expiry is disabled with `text_expiry_enabled = false`.

Received formatting (HTML, RTF) expires with the text. A received image is not cleared: not after the delay, not when `hyphen` stops, not at the next launch; nor is it placed in the Windows history. This also holds for a large image transferred on demand: when the text accompanying it expires, the image remains available for pasting. The only exception: when `hyphen` stops, an image or files received on demand and not yet pasted (large files even if already pasted) are removed from the clipboard, since they could no longer be transferred. Received files do not expire (only the purge of `recus` removes them).

## Tests

The automated tests are run with:

```
cargo test --workspace --all-features
```

A GitHub Actions CI (`.github/workflows/ci.yml`, on `windows-latest`) checks formatting (`cargo fmt`), runs `cargo clippy` with `-D warnings` and runs `cargo test --workspace` on pushes to `main` and `dev`, on pull requests and on manual runs; it also checks that `aws-lc` is not in the dependency tree and runs `cargo-deny`. A separate release workflow builds the releases. Property tests (`proptest`) on the decoding of messages, file lists, clipboard formats and the group log are part of that test suite, so the decoders are exercised in CI on each of those runs. Long fuzzing campaigns with `cargo-fuzz` (nightly toolchain) are optional and described in [`fuzz/README.md`](fuzz/README.md).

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
