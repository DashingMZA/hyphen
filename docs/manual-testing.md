# Manual testing

These checks cannot be automated: the real Windows clipboard, the real notification area, two real PCs, the installer, the HKLM registry, the update server. Everything else runs in `cargo test --workspace --all-features`.

They are grouped by when to run them. Each test gives how to run it and the expected result. Tick the "OK / note" column (or write down the deviation there).

The application UI is in French: menu labels, buttons and messages are quoted here exactly as the application shows them, with an English gloss in parentheses the first time they appear.

Conventions:

- **A** is the source machine (where you copy), **B** the destination machine (where you paste). Both run Windows 11, are in the same group, on a network with the Private profile, with the firewall rule from [`installation.md`](installation.md) §3.
- "deferred" and "immediate" are the two values of the **Collage des fichiers** ("File pasting") setting (`file_transfer = "differe"` or `"immediat"` in `config.toml`).
- The application log is `%LOCALAPPDATA%\HyphenData\journaux\hyphen-app.log.<date>`. For the detailed log (`debug` lines, including "render"), run the diagnostic tool `hyphen --verbose` instead of the application (see the [README](../README.md)).
- In PowerShell, add `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"` if `cargo` is not found.

Recommended order: 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8.

| Step | When | Where |
|---|---|---|
| 1. Spike | before anything else, once | two PCs |
| 2. Real clipboard | after every change to the Windows adapter | development PC |
| 3. Development application | after every change to the interface | development PC |
| 4. Installer | for every release | development PC, then each PC |
| 5. Installed application, one PC | for every release | one PC |
| 6. Two installed PCs (§10 matrix) | for every release | two PCs (three for 6.6) |
| 7. Before the first release | once, then whenever the key or the host changes | release PC |
| 8. Before a deployment on managed workstations | once | with the IT department |
| 9. Optional | whenever you like | PC with the nightly toolchain |

---

## 1. Spike (before anything else, two PCs)

The two throwaway spikes decide the default file pasting mode and confirm that UDP/QUIC gets through the network. The full procedure, with the exact commands and the tables to fill in, is in [`superpowers/specs/2026-11-26-spike-results.md`](superpowers/specs/2026-11-26-spike-results.md).

| # | Test | How | Expected result | OK / note |
|---|---|---|---|---|
| 1.1 | Delayed rendering matrix | On one PC: `spikes\delayed-render\target\release\delayed-render.exe --delay-ms <500, 4000, 10000> --file C:\temp\test.txt`, then each row of the matrix (no action for 60 s, Win+V, right-click in a folder without pasting, Ctrl+V in File Explorer, Word, Excel, Outlook, Teams, the file upload fields of Chrome and Edge, Ditto, closing with a pending offer), with Win+V enabled then disabled | Every cell filled in: whether `WM_RENDERFORMAT` fired, and how the application behaved while waiting | |
| 1.2 | QUIC between two PCs | PC A: `spikes\quic-echo\target\release\quic-echo.exe server --port 47600`; PC B: `quic-echo.exe client <ip-de-A>:47600`; wired, then over Wi-Fi | A throughput is displayed (write it down, it is the baseline for 6.3). "délai dépassé : UDP probablement bloqué" ("timed out: UDP probably blocked") means UDP is blocked: stop and rework the transport (TCP + TLS) | |
| 1.3 | Fill in `2026-11-26-spike-results.md` | Date, machines, network, the three matrices, the throughputs, the two decisions | "Files" and "Transport" decisions written down | |
| 1.4 | Choose the default `file_transfer` mode | If a render fires **without a paste** (Win+V, right-click, Ditto) or if File Explorer freezes at 4000 ms: the default becomes `"immediat"` (change `FileTransfer::default` in `crates/hyphen-core/src/config.rs` and the README); otherwise the default stays `"differe"` | Decision written down in the spike document; the code and the README follow it | |

## 2. Real clipboard tests (development PC)

These tests overwrite the PC's clipboard. They need an interactive desktop session: run them from a normal terminal, not from a sandboxed environment (where `OpenClipboard` is denied).

```powershell
cargo test -p hyphen-core --test clipboard_windows -- --ignored --test-threads=1
```

| # | Expected result | OK / note |
|---|---|---|
| 2.1 | All tests pass (`test result: ok`, `0 failed`). They cover text (plan 1), HTML, RTF, PNG and DIB (plan 2), CF_HDROP, delayed rendering of files and large images, render failure, clearing an unrendered offer, expiry that keeps an image (plan 3) | |

## 3. Development application (development PC)

Build, then run `target\debug\hyphen-app.exe`:

```powershell
cargo build -p hyphen-app
.\target\debug\hyphen-app.exe --data-dir E:\tmp\hyphen-essai
```

`--data-dir` avoids touching `%LOCALAPPDATA%\HyphenData` and does not write the autostart value. For test 3.15 (autostart), run without `--data-dir`, then do cleanup 3.16.

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 3.1 | Launch | Grey icon in the notification area; tooltip "Hyphen — aucune machine connectée" ("Hyphen — no machine connected") | |
| 3.2 | First launch outside a group, without `--demarrage` | The window opens on **Rejoindre un groupe** ("Join a group"). With `--demarrage`: no window | |
| 3.3 | Right-click the icon | Menu: **Mettre en pause** ("Pause"), **Machines connectées** ("Connected machines") ▸ **Aucune autre machine** ("No other machine", greyed out), **Ajouter une machine…** ("Add a machine…"), **Rejoindre un groupe…** ("Join a group…"), **Réglages…** ("Settings…"), **Quitter** ("Quit") | |
| 3.4 | Left-click; then **Réglages…** with the window open; then with the window minimised | The window opens (Réglages); no second window, it comes to the foreground; the minimised window is restored | |
| 3.5 | Close the window, reopen it | The icon stays; the window reopens (new WebView) | |
| 3.6 | **Mettre en pause**, then **Reprendre** ("Resume") | Amber icon with two pause bars, label **Reprendre**; then back to the previous state | |
| 3.7 | With a paired and connected peer (`hyphen --data-dir E:\tmp\pair --port 47601` on another PC, or the application on a second PC) | Green icon, tooltip "Hyphen — actif (1 machine connectée)" ("Hyphen — active (1 machine connected)"), the machine listed as "nom — connectée" ("name — connected") under **Machines connectées** | |
| 3.8 | **Quitter** | The process stops (no more `hyphen-app.exe` in Task Manager) | |
| 3.9 | Second launch on the same data folder while the application is running | Dialog "Hyphen est déjà lancé pour votre compte Windows…" ("Hyphen is already running for your Windows account…"); the second process stops | |
| 3.10 | Log | `<data folder>\journaux\hyphen-app.log.<date>` exists; it contains only metadata (types, sizes, identifiers), never copied content | |
| 3.11 | Release build: `cargo build --release -p hyphen-app`, run `target\release\hyphen-app.exe` | No console window | |
| 3.12 | First launch of an exe that is not installed | A Windows Firewall prompt may appear (expected; installation replaces it with the rule from [`installation.md`](installation.md) §3) | |
| 3.13 | Réglages: change the port, save | The application restarts by itself and reopens Réglages; the new port is used | |
| 3.14 | Toasts (development exe): revoke the peer from another machine; then cause a paste that cannot succeed (copy a file on the peer, shut it down, paste here) | A Windows toast appears each time. Check **only** that it appears: for an exe that is not installed, Windows attributes it to another program (the "Hyphen" name is checked in 5.1) | |
| 3.15 | Autostart (launch **without** `--data-dir`): restart the PC | After sign-in, the icon is in the notification area, with no window | |
| 3.16 | **Mandatory cleanup after 3.15**: untick **Lancer Hyphen à l'ouverture de session** ("Start Hyphen at sign-in"), save; check `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` | The command answers that the property does not exist: the `target\debug\hyphen-app.exe` path is no longer in the Run key. Failing that: `Remove-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` | |
| 3.17 | Settings window with the minimal permission (`core:event:default` only, `capabilities/principale.json`): open each page (**Réglages**, **Machines**, **Ajouter une machine** ("Add a machine"), **Rejoindre un groupe** ("Join a group"), **À propos** ("About")), save a setting, then, with the window open on **Machines**, connect or disconnect the peer | Values load and saving responds (commands go through); the **Machines** page updates by itself when the peer changes state (the `hyphen://etat` and `hyphen://page` events arrive); no "not allowed" error in the WebView developer tools console (F12, debug build) | |

Tests 3.1 to 3.12 are the interface checklist (12 items). A launch without `--data-dir` also creates `%LOCALAPPDATA%\HyphenData` (the machine's identity): delete it after the tests if this PC must not keep that identity.

## 4. Installer (for every release)

| # | Test | How | Expected result | OK / note |
|---|---|---|---|---|
| 4.1 | Build the installer | `cargo install tauri-cli --locked` (once), then `cd crates\hyphen-app ; cargo tauri build` | `target\release\bundle\nsis\Hyphen_<version>_x64-setup.exe` is produced. The first run downloads NSIS: if the download is blocked (proxy), do it on a network that allows it | |
| 4.2 | Install | Run the installer in a normal user session | No elevation request (UAC); wizard in French, with no language choice | |
| 4.3 | Program location and name | `Test-Path "$env:LOCALAPPDATA\Hyphen\hyphen-app.exe"` | `True`: the program is indeed called `hyphen-app.exe` (the name used by the firewall rule and the Run key) | |
| 4.4 | Start menu | Open the Start menu, search for "Hyphen" | A "Hyphen" entry launches the application | |
| 4.5 | Firewall rule | Interactive installation: accept the UAC prompt at the end of the installation, then `Get-NetFirewallRule -DisplayName "Hyphen" \| Get-NetFirewallApplicationFilter` | The program shown is `C:\Users\<utilisateur>\AppData\Local\Hyphen\hyphen-app.exe`; on launch, no firewall prompt. Run the installer again: no new UAC prompt. Decline the prompt: the installation still completes, and the manual command from §3 creates the rule | |
| 4.6 | Network profile | Settings > Network & internet > connected network; or `Get-NetConnectionProfile` | `NetworkCategory : Private` (or `DomainAuthenticated`). With the Public profile, check that the machines do not find each other, then switch back to Private | |
| 4.7 | Uninstall | Settings > Apps > Hyphen > Uninstall, **with** the "delete the application data" box ticked | No UAC; `%LOCALAPPDATA%\Hyphen\` disappears; the autostart value is removed (`Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` answers that the property does not exist); `%LOCALAPPDATA%\HyphenData\` (identity, `config.toml`, group log) is **intact**; a reinstallation finds the group again without a new pairing | |
| 4.8 | Upgrade from 0.1.1 while it is running | With 0.1.1 installed and running (icon in the notification area), run the 0.2.0 installer (accept closing Hyphen if it asks), then start Hyphen if it is not started | The installer closes it and only 0.2.0 runs: a single `hyphen-app.exe` in Task Manager, a single icon, **À propos** ("About") shows 0.2.0. (The 0.1.x and 0.2.0 instance locks do not see each other: the old process must be gone) | |
| 4.9 | Real upgrade of a group | Two PCs A and B in a 0.1.1 group, with sharing switched off for one machine on A. Upgrade A only to 0.2.0 and restart it; then upgrade B and create a new group | On A: the old-group notification at each start while A has no group, the banner on every page of the window, `membership-0.1.pb.old` in the data folder, the list of machines with sharing off emptied, the same short identifier as before. A lists no machine; neither PC shows the other among the detected machines. Once both are on 0.2.0 and in a new group: sharing works, the banner is gone and the `.old` file is deleted on both | |
| 4.10 | Installer firewall check | Create a broad rule for the installed program (`New-NetFirewallRule -DisplayName "Hyphen large" -Direction Inbound -Action Allow -Profile Any -Program "<install path>\hyphen-app.exe"`); run the installer by hand, then with `/P` (passive), then with `/S` (silent). If possible, repeat once with the broad rule deployed by GPO, and once under a Windows account whose profile path contains an apostrophe | By hand: a French warning that names the "Broad firewall rules" section; the narrow rule is added if it was missing; the broad rule is left in place. `/P`: no warning window (one line in the installer's details). `/S`: no check and no prompt. The GPO rule is reported too. Apostrophe: the check still finds (or misses) the narrow rule correctly. Remove "Hyphen large" afterwards | |

## 5. Installed application, one PC (for every release)

| # | Test | How | Expected result | OK / note |
|---|---|---|---|---|
| 5.1 | Toast source | Cause a notification (this machine revoked from another one, a paste that cannot succeed, a new machine in the group) | The toast is titled "Hyphen", with its icon; it appears under "Hyphen" in Settings > System > Notifications | |
| 5.2 | Autostart | Leave **Lancer Hyphen à l'ouverture de session** ticked; restart; then `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` | The icon is in the notification area after sign-in, with no window; the value is `"C:\Users\<utilisateur>\AppData\Local\Hyphen\hyphen-app.exe" --demarrage` (and no longer a `target\debug` path) | |
| 5.3 | Disable autostart | Untick the box, save, run the command from 5.2 again | The `Hyphen` value no longer exists | |
| 5.4 | Idle resources | Window closed, leave the application for 10 min without copying. Task Manager (Details tab, "Memory (private working set)" and "CPU" columns), or: `Get-Process hyphen-app, msedgewebview2 -ErrorAction SilentlyContinue \| Select Name, Id, @{n='Privé (Mo)';e={[math]::Round($_.PrivateMemorySize64/1MB,1)}}, CPU` (run it twice, one minute apart) | `hyphen-app` < 50 MB private; the `CPU` column (cumulative seconds) barely moves between the two measurements (CPU ≈ 0%) | |
| 5.5 | On-demand WebView | Open Réglages, then close the window; run the command from 5.4 again within 30 s | Hyphen's `msedgewebview2` processes (those whose data folder is `HyphenData\webview`) disappear in less than 30 s | |
| 5.6 | HKLM policy key | As administrator: `reg add HKLM\Software\Policies\Hyphen /v DisableUpdates /t REG_DWORD /d 1 /f`; restart the application; open **À propos** and Réglages. Then `reg delete HKLM\Software\Policies\Hyphen /v DisableUpdates /f` | **À propos**: "Mises à jour automatiques désactivées par la stratégie de l'organisation (Intune / GPO)." ("Automatic updates disabled by the organisation's policy (Intune / GPO)."); the **Installer les mises à jour automatiquement** ("Install updates automatically") box is greyed out; the log says `update check skipped`. After deletion and restart: the text is back to normal | |
| 5.7 | HKCU policy key | The `HKCU\Software\Policies` key cannot be changed by a standard account (in production, the IT department deploys it): in an administrator PowerShell opened **with the user's account**, `reg add HKCU\Software\Policies\Hyphen /v DisableUpdates /t REG_DWORD /d 1 /f`; restart; **À propos**. Then `reg delete HKCU\Software\Policies\Hyphen /v DisableUpdates /f` | Same effect as in 5.6 | |
| 5.8 | Policy value not honoured | Same console as in 5.7: `reg add HKCU\Software\Policies\Hyphen /v DisableUpdates /t REG_SZ /d 1 /f` (string, not DWORD), restart, then delete it | No effect: only the DWORD value `1` disables updates | |
| 5.9 | Deskflow reminder | With Deskflow installed and its clipboard sharing enabled, launch the application | A reminder toast appears **once**, about 30 s after startup; it does not come back on the next launch. After disabling clipboard sharing in Deskflow (and setting `deskflow_reminder_shown = false` back in `config.toml`, with the application stopped), it does not appear. If it never fires, write down the key names in the INI file of the installed Deskflow version (to be added to `ini_hints`, `crates/hyphen-app/src/deskflow.rs`) | |
| 5.10 | Two Windows users | Two Windows accounts signed in on the same PC (fast user switching), Hyphen started in both. Then, in one account, start `hyphen-app.exe` a second time | Second account: a message names the UDP port in use and the full path of its own `config.toml`. Same account: « Hyphen est déjà lancé pour votre compte Windows… » ("Hyphen is already running for your Windows account…") | |
| 5.11 | Private receive folder | After a reception: `icacls "$env:LOCALAPPDATA\HyphenData\recus"`; add a permission for another account (`icacls … /grant <other>:M`), receive again, run `icacls` again. Then a `hyphen --data-dir` on an exFAT drive; then a `recus` folder created beforehand by another account in a shared `--data-dir` | No inherited entry; only the user, `SYSTEM` and Administrators; after the second reception the added entry is gone. exFAT: files are received, and a log line says that the folder cannot be protected. Folder owned by another account: nothing is received | |

## 6. Two installed PCs (for every release)

Before starting: both PCs have the application installed (step 4), the firewall rule, the Private profile, and are paired (A: **Ajouter une machine…**; B: **Rejoindre un groupe…**, choose A, enter the code). The icon is green on both sides.

### 6.1 §10 matrix: applications as source and as destination

Run the whole table **four times** and tick the matching column:

- **V+ D**: Win+V history enabled (Settings > System > Clipboard), deferred mode;
- **V+ I**: Win+V enabled, immediate mode;
- **V− D**: Win+V disabled, deferred mode;
- **V− I**: Win+V disabled, immediate mode.

The mode is changed in **B**'s Réglages (**Collage des fichiers**). It only affects files and images larger than 2 MiB: text, formatting and small images behave the same way in both modes. In every cell, in addition to the stated result: the received content does not appear in B's Win+V history, and received text disappears from B's clipboard 60 s after it was received (images and files stay).

**As source (copy on A, paste on B in the given application)**

| Source application (A) | Content | Paste on B into | Expected result | V+ D | V+ I | V− D | V− I |
|---|---|---|---|---|---|---|---|
| Notepad | text with accents, emoji, several lines | Notepad | Identical text | | | | |
| Word | formatted text (bold, colour, link, table) | Word | Formatting preserved | | | | |
| Word | same selection | Notepad | Plain text | | | | |
| Word | image inserted in the document | Paint | Image pasted | | | | |
| Excel | a few formatted cells | Word | Table with its formatting | | | | |
| Excel | a few cells | Excel | Cells and values | | | | |
| Excel | a few cells | Notepad | Tab-separated values | | | | |
| Outlook | formatted text from a message | Word | Formatting preserved | | | | |
| Outlook | attachment copied from a message | File Explorer | Nothing is pasted and nothing crashes: Outlook copies an attachment as a virtual file, not supported in v1 (planned for v1.1) | | | | |
| Teams | text from a message | Notepad, then Word | Text (with its formatting in Word) | | | | |
| Teams | image from a conversation (right-click > Copy image) | Paint | Image pasted | | | | |
| Chrome | text from a page with links | Word | Text with links and formatting | | | | |
| Chrome | image (right-click > Copy image) | Paint | Image pasted | | | | |
| Edge | text from a page with links | Word | Text with links and formatting | | | | |
| Edge | image (right-click > Copy image) | Paint | Image pasted | | | | |
| File Explorer | one file | File Explorer | File pasted, with the Mark-of-the-Web (Properties > "Unblock") | | | | |
| File Explorer | a folder with subfolders | File Explorer | Folder pasted identically | | | | |
| Snipping Tool | capture of a small area (< 2 MiB) | Paint | Image pasted | | | | |
| Snipping Tool | 4K full-screen capture (PNG > 2 MiB) | Paint | Image pasted (transferred on paste in deferred mode, on receipt in immediate mode) | | | | |

**As destination (copy on A from the given application, paste on B into the application of the row)**

| Destination application (B) | Content (copied on A from) | Expected result | V+ D | V+ I | V− D | V− I |
|---|---|---|---|---|---|---|
| Notepad | text (Word, Chrome) | Plain text | | | | |
| Word | formatted text (Chrome, Outlook) | Formatting preserved | | | | |
| Word | image (Snipping Tool) | Image inserted | | | | |
| Word | file (File Explorer) | File inserted in the document | | | | |
| Excel | cells (Excel) | Cells and values | | | | |
| Excel | tab-separated text (Notepad) | One value per cell | | | | |
| Outlook | formatted text (Word) in the body of a message | Formatting preserved | | | | |
| Outlook | image (Snipping Tool) in the body of a message | Image inserted | | | | |
| Outlook | file (File Explorer) in a message | Attachment added | | | | |
| Teams | text (Notepad) | Text pasted | | | | |
| Teams | image (Snipping Tool) | Image attached to the message | | | | |
| Teams | file (File Explorer) | File attached | | | | |
| Chrome | text (Notepad) in an input field | Text pasted | | | | |
| Chrome | file (File Explorer) in a file upload field | File selected for upload | | | | |
| Edge | text (Notepad) in an input field | Text pasted | | | | |
| Edge | file (File Explorer) in a file upload field | File selected for upload | | | | |
| File Explorer | files and folders (File Explorer) | Pasted identically | | | | |
| Snipping Tool | image (Chrome): Ctrl+V in the editor, if the installed version accepts pasting | Image displayed; otherwise write "n/a" | | | | |

### 6.2 Delayed rendering and files (plan 3)

Run each row in deferred mode **and** in immediate mode, unless stated otherwise, with Win+V enabled then disabled.

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.2.1 | Deferred mode: copy a file on A; on B, open Win+V, or right-click in a folder, **without pasting** | No download: `%LOCALAPPDATA%\HyphenData\recus\` does not contain the copy; with `hyphen --verbose` instead of the application on B, no "render" line | |
| 6.2.2 | Copy a file on A; quit the application on B without having pasted | B's clipboard is empty (no "ghost" file) | |
| 6.2.3 | Copy a file on A; then copy something else on A (or shut A down); paste on B | Toast "Collage impossible : …" ("Paste failed: …") on B within 10 s | |
| 6.2.4 | Copy a 50 MiB file on A, paste it on B over a wired connection, then over Wi-Fi | File pasted; write down both paste times | |
| 6.2.5 | Same 50 MiB transfer, compared with the `quic-echo` throughput (1.2) between the same PCs | Throughput at least 80% of that of `quic-echo` | |
| 6.2.6 | Copy more than 50 MiB, or more than 10,000 items, on A | Copy refused with a toast on A; nothing reaches B | |
| 6.2.7 | Copy a folder containing a symbolic link or a junction on A | Copy refused with a toast; nothing reaches B | |
| 6.2.8 | **OneDrive**: copy on A a OneDrive file present on disk ("Always keep on this device"), then an "online-only" file (cloud icon) | The first one pastes on B. The second one is refused with a toast on A, **without being downloaded** (its icon stays a cloud) | |
| 6.2.8a | **Redirected and cloud folders**: copy on A a whole OneDrive folder kept on the device ("Always keep on this device"); then a file from a redirected Desktop (folder redirection, or a Desktop reached through a junction) | Both paste on B, complete | |
| 6.2.9 | **WOF**: on A, `compact /c /exe:xpress4k <fichier>` (no rights needed on your own files), copy it, paste it on B; compare `certutil -hashfile <fichier> SHA256` on both sides. Same test with a deduplicated file if a volume with deduplication is available | Same hashes: the real content is transferred, not zeros | |
| 6.2.10 | **Two large screenshots in quick succession** on A (two 4K full-screen captures less than one second apart), paste on B | The **second** capture is pasted | |
| 6.2.11 | **Large Excel range** (several thousand cells) copied on A, pasted into Word on B; write down the delay | The text and the formatting arrive; the image of the range may be missing (toast if it exceeds the maximum size). The delay can reach a few seconds (Office produces its delayed formats when they are read); write it down | |
| 6.2.12 | **Text expiry + large image**: in B's Réglages, clearing delay 10 s; copy on A a text and a 4K capture together (from Word); wait 15 s; paste into Notepad then into Paint on B. In both modes (in immediate mode, on a slow network if possible, so that the transfer lasts longer than the expiry) | The text is gone; the image pastes | |
| 6.2.13 | **Pause during a download**, immediate mode: copy a 50 MiB file on A; during the transfer, **Mettre en pause** on B; then **Reprendre** | Nothing is placed on B during the pause; no spurious error toast; a new copy after resuming arrives normally | |
| 6.2.14 | Immediate mode: copy a 50 MiB file on A, then copy text on B during the transfer | The text copied on B stays in its clipboard (and reaches A); the files are not placed on top of it | |
| 6.2.15 | **160-unit path**: on an account with a long name (profile `C:\Users\<name of 20 characters or more>`), copy on A a folder whose longest relative path is 160 characters; paste it on B into a folder that is itself deep | Folder pasted in full from `recus` (no missing file, no path-too-long error) | |
| 6.2.16 | A source file modified or deleted on A between the copy and the paste | The paste fails with a toast, with no partial file | |
| 6.2.17 | Unresponsive network share: on A, copy files from a network share (or mapped drive) and paste them on B. Then make the share stop answering (unplug its server, or block it in its firewall), copy from it five times on A, then copy text on A | The first paste succeeds. With the share silent: after about 2 s the toast « Copie pas encore partagée : un disque ou un partage réseau ne répond pas… » ("Copy not shared yet: a disk or network share does not answer…") on A, and the text still reaches B at once | |
| 6.2.18 | **Pause during a paste**, deferred mode: copy a 500 MiB file on A, paste it on B; during the transfer, **Mettre en pause** on A (then repeat with the pause on B); then **Reprendre** | The transfer stops at once (the network activity of A drops), the paste fails with a toast on B, nothing partial is left; after resuming, the file is no longer offered on B (copy it again on A) and new copies arrive normally | |

### 6.3 Text, images, group (plans 1 and 2)

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.3.1 | Copy text in Notepad on A, paste on B; then from B to A | Text pasted, accents included, in both directions; imperceptible latency (< 300 ms) | |
| 6.3.2 | Wait 60 s on B after receiving text | B's clipboard is empty; A's is intact | |
| 6.3.3 | On A, copy text then an image; on B, wait 60 s after each receipt | The received text disappears, the received image stays | |
| 6.3.4 | Copy a password from KeePass (or KeePassXC, 1Password, Bitwarden) on A | Nothing reaches B | |
| 6.3.5 | Copy on A, then quit the application on B before 60 s | The received text disappears from B's clipboard | |
| 6.3.6 | **Mettre en pause** on B, copy on A; then **Reprendre** | Nothing reaches B during the pause; the next copy arrives after resuming | |
| 6.3.7 | Unplug B's network for 30 s, plug it back in; put B to sleep then wake it up | The connection comes back by itself within 60 s | |
| 6.3.8 | Quit the application on B, start it again | Reconnection without a new pairing | |
| 6.3.9 | Join with a wrong code, three times | Refusal "Appairage refusé : code incorrect." ("Pairing refused: wrong code."); the fourth attempt, even with the right code, is refused (too many attempts) | |
| 6.3.10 | A 0.2.0 machine A and a 0.1.1 machine (they cannot be in the same group): (a) A shows a code, the 0.1.1 machine joins by typing A's address; (b) the 0.1.1 machine shows a code, A joins by typing its address | (a) A says once that a machine with an older version (0.1) tried to join; the code still works for a 0.2.0 machine; the 0.1.1 machine reports a failed pairing. (b) A says that the other machine uses an older version (0.1). Neither machine lists the other among the detected machines | |
| 6.3.11 | Three PCs: B shut down; C joins the group through A; A shut down; B restarted | B and C find each other and connect without a new pairing (B learns of C's arrival from C itself); a copy on C reaches B | |

### 6.4 Interface and notifications

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.4.1 | First launch on a PC outside a group | The window opens on **Rejoindre un groupe** | |
| 6.4.2 | The three icon states: no machine connected, active, paused | Grey icon; green; amber with two pause bars. Tooltip correct each time | |
| 6.4.3 | **Mettre en pause** / **Reprendre** | Nothing is shared during the pause, in either direction | |
| 6.4.4 | **Machines connectées** submenu | Each member is listed as "nom — connectée" or "nom — non connectée" ("name — not connected"), up to date when B connects or disconnects | |
| 6.4.5 | Second launch | Refused with the message "Hyphen est déjà lancé pour votre compte Windows…" | |
| 6.4.6 | Change the port in B's Réglages, save | The application restarts by itself; the machines reconnect | |
| 6.4.7 | §6.7 notifications: paste failed (6.2.3); content too large (6.2.6); new machine in the group (C joins); machine revoked (revoke C from A, **Machines** page) | A toast each time, on the machine or machines concerned: "Collage impossible : …", "Fichiers non partagés : …" ("Files not shared: …"), "C a rejoint le groupe." ("C joined the group.", on every machine), "C a été révoquée du groupe." ("C was revoked from the group.") | |
| 6.4.8 | Option **Prévenir quand un contenu est reçu d'une autre machine** ("Notify me when content is received from another machine") ticked on B; copy on A | Toast "Contenu reçu de A." ("Content received from A.") on B; option unticked: no toast | |
| 6.4.9 | **Texte seul** ("Text only") ticked on B; copy on A formatted text, an image, a file | B receives plain text only; copying an image or a file on B shows "Contenu non partagé : le mode texte seul est activé." ("Content not shared: text-only mode is on.") | |
| 6.4.10 | B's **Machines** page: disable sharing with A; copy on A, then on B | Nothing goes between A and B in either direction; re-enabling it restores sharing | |
| 6.4.11 | Three PCs: **Exiger un appairage direct** ("Require direct pairing") ticked on B; A pairs C | Toast "C a rejoint le groupe via A. Partage désactivé : activez-le dans Machines si vous reconnaissez cette machine." ("C joined the group through A. Sharing disabled: enable it in Machines if you recognise this machine.") on B; C appears on B with sharing disabled; nothing goes between B and C until sharing is enabled on B (**Machines** page) | |
| 6.4.11b | Same three PCs (B requires direct pairing, sharing with C still off on B); on C, remove A (**Machines**) | Toast on B: "« C » (non approuvée) a demandé le retrait de « A ». Sans effet ici tant que vous n'avez pas activé le partage avec « C » ; par précaution, le partage avec « A » est suspendu tant que ce retrait est en attente."; A stays listed on B but nothing goes between A and B, also after enabling sharing with A ("Partage suspendu : « C » a demandé le retrait de cette machine…") and after restarting B; enabling sharing with C on B asks the same question as **Approuver** (6.4.11c): **Annuler** leaves the switch off and changes nothing, **OK** applies the removal (A leaves B's list). With nothing waiting for a machine, switching sharing on asks nothing | |
| 6.4.11c | As 6.4.11b, before sharing with C or A is enabled on B: leave B's window open on **Machines** while C removes A; resize the window to its smallest comfortable width | Without reopening it, "Changements en attente de votre approbation" ("Changes waiting for your approval") appears with the same text as the toast and an **Approuver** ("Approve") button next to C's name and short id; A's state ends with ", partage suspendu" (", sharing suspended") and "Partage suspendu : « C » a demandé le retrait de cette machine…" stands right under its switch (read out with the switch by Narrator). **Approuver** opens a real confirmation box "Approuver « C (1a2b3c4d) » ? Les changements que cette machine a signés dans le groupe, retraits compris, s'appliqueront ici. Cette approbation ne peut pas être annulée tant que vous restez dans ce groupe." (C's name followed by its short id, the one listed next to it); **Annuler** changes nothing; **OK** shows "C a été approuvée." ("C was approved."), A leaves the list and the pending section disappears. Before confirming: Tab to the button and wait 10 s, the keyboard focus stays on it | |
| 6.4.11d | New group: A, B (**Exiger un appairage direct** on B), then A pairs C (sharing with C left off on B), then C pairs a fourth machine D (wait until A lists D); B's window open; on A, remove B | On every page of B's window, within a few seconds: "Pour les autres machines du groupe, cette machine a été retirée par « A » ; ce retrait attend ici votre approbation de « C ». …" (A removed it, C is the one to approve; never empty « »); **Machines** lists the waiting removal with **Approuver** for C. Approving C applies the removal (revoked toast on B): with the window left open, that banner gives way to "Cette machine a été révoquée du groupe. Machines > Avancé > Nouvelle identité pour la rajouter." ("This machine was revoked from the group…"), which is still there after restarting Hyphen and goes once B leaves the group | |
| 6.4.11e | B in a group, window open: `attrib +r %LOCALAPPDATA%\HyphenData\group.pb`, then toggle **Exiger un appairage direct** and save; browse the pages; then `attrib -r` on the same file and touch nothing | The banner "Hyphen ne peut pas enregistrer l'état du groupe sur ce disque…" ("Hyphen cannot save the group state on this disk…") shows above every page, also on a window closed and reopened; within about 15 s of `attrib -r` it disappears by itself, with the window left open, also if the window was minimised meanwhile (restore it) | |
| 6.4.11f | Quit Hyphen on B, cut the last byte off `group.pb` (keep a copy), start Hyphen, open the window; then pair B again from A | A notification "Le fichier du groupe de cette machine est endommagé…" ("This machine's group file is damaged…") appears **once** at that start (also with `hyphen-app.exe --demarrage`, where no window opens), and the same banner shows on every page until B has joined, then disappears. (A saturated group, more than 16 machines, a flood of waiting changes and a direct pairing option that cannot be turned on need a hostile, simultaneous or very large setup: automated tests only) | |
| 6.4.11g | As 6.4.11b (a change waits on B): in B's **Réglages**, untick **Exiger un appairage direct**, save, and cancel the question; then save again and accept | A confirmation "Désactiver « Exiger un appairage direct » ? Tous les changements en attente s'appliqueront ici immédiatement, retraits compris." ("Turn off … ? Every waiting change will apply here at once, removals included."); after cancelling, the option is ticked again and nothing changed (the change still waits); after accepting, the waiting change applies on B. With no waiting change, unticking it asks nothing | |
| 6.4.12 | Réglages: maximum file size lowered to 1 MiB on B; copy a 5 MiB file on A | B refuses: "Contenu reçu non accepté : taille maximale réglée dépassée." ("Received content not accepted: configured maximum size exceeded.") | |
| 6.4.13 | Pairing: on A **Ajouter une machine…**; on B **Rejoindre un groupe…**, A in the list of detected machines, then (after **Quitter le groupe** ("Leave the group") on B) the same thing by entering A's IP address | A appears in B's list; both pairings succeed; "B a rejoint le groupe." on A; an expired code (after 2 min) is refused | |
| 6.4.14 | **Nouvelle identité** ("New identity") on B (**Machines > Avancé** ("Advanced")) while A is connected, confirm | The confirmation box reads "Créer une nouvelle identité ? Hyphen retirera d'abord l'ancienne identité de cette machine auprès de 1 machine(s) connectée(s) du groupe : …" ("… will first retire this machine's old identity with 1 connected machine(s) …"); the button greys out while it runs (a few seconds at most); then "Ancienne identité retirée (confirmé par « A »). Nouvelle identité créée : Hyphen redémarre." ("Old identity retired (confirmed by « A »). …"); a revoked toast for B on A; the application restarts by itself, outside any group (**Rejoindre un groupe** window); A no longer lists B; a new pairing works again. The old `identity.*.corrupt-…` files and one `group.pb.retired-…` remain in `%LOCALAPPDATA%\HyphenData` | |
| 6.4.14b | As 6.4.14 with A shut down (B alone online), then **Annuler** once and **OK** the second time | The confirmation reads "Aucune autre machine du groupe n'est connectée : l'ancienne identité ne peut pas être retirée maintenant et restera acceptée par les autres machines. Après l'opération, retirez « B » depuis une autre machine (page Machines, « Révoquer »). …"; **Annuler** changes nothing (B still in its group); **OK** answers at once, and a message box "Nouvelle identité créée, mais le retrait de l'ancienne n'a pas été confirmé : vérifiez depuis une autre machine du groupe que « B » n'y figure plus, sinon retirez-la. Hyphen redémarre." stays until closed; Hyphen restarts only then. Start A: B's old entry is still listed on A until revoked there | |
| 6.4.14c | Outside any group, **Nouvelle identité** | "Créer une nouvelle identité ? Les machines qui connaissaient l'ancienne ne la reconnaîtront plus. Hyphen redémarrera."; then "Nouvelle identité créée : Hyphen redémarre." and the restart | |
| 6.4.14d | CLI: two `hyphen` instances in one group (own `--data-dir` and `--port` each), `reset-identity` then `oui` on one | "Ancienne identité retirée (confirmé par « … »). Nouvelle identité créée (…). Relancez hyphen, …"; the other instance prints the revocation | |
| 6.4.14e | As 6.4.14, but make A unable to answer (A's `%LOCALAPPDATA%\HyphenData\group.pb` read-only: `attrib +r`); during the ~10 s wait on B, click **Quitter le groupe**, then **Ajouter une machine** | Each is refused with "La création d'une nouvelle identité est en cours : réessayez dans quelques secondes."; after the wait, B shows the message box "Nouvelle identité créée, mais le retrait de l'ancienne n'a pas été confirmé : …" and restarts once it is closed; `attrib -r` on A: A then lists B as revoked | |
| 6.4.14f | As 6.4.14, but shut A down while B's confirmation box is open, then **OK** | A new confirmation "Aucune autre machine du groupe n'est connectée : …" is asked; nothing happened before it | |
| 6.4.15 | Rename a machine outside a group: on B outside a group, Réglages > **Nom de la machine** ("Machine name"), save; then, in a group, try to rename | Outside a group: "Le nouveau nom sera utilisé après le redémarrage de Hyphen (automatique)." ("The new name will be used after Hyphen restarts (automatic)."), the application restarts by itself, and A sees the new name in the list of detected machines (**Rejoindre un groupe…**) then, after pairing, in its menu and its toasts. In a group: the field is greyed out or the refusal "Quittez le groupe pour renommer cette machine." ("Leave the group to rename this machine.") is shown | |

### 6.5 Deskflow

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.5.1 | Go through [`deskflow.md`](deskflow.md) on two PCs: Deskflow installed from an official source (check the `winget` identifier and the publisher before recommending it), server and clients, TLS enabled, Deskflow's clipboard sharing disabled | Keyboard and mouse move from one PC to the other; the clipboard goes through Hyphen only (a copy arrives only once); the three-item list on the **À propos** page matches the guide | |
| 6.5.2 | The Deskflow reminder: see 5.9 | See 5.9 | |

## 7. Before the first release (release PC)

Steps 0 (GitHub settings and workflow) to 6 of [`releasing.md`](releasing.md), in order.

| # | Step | Expected result | OK / note |
|---|---|---|---|
| 7.1 | Update key (`cargo tauri signer generate`) | Private key and password backed up offline; only the public key leaves the release PC; nothing in the repository (`git status` clean) | |
| 7.2 | HTTPS host chosen (§12) | `https://<hôte>/hyphen/latest.json` responds | |
| 7.3 | Code signing certificate (OV/EV or Azure Trusted Signing) and a local, unversioned `release.conf.json` | `git status` does not show `release.conf.json` | |
| 7.4 | Release build, `signtool verify /pa /v` on the installer, upload, then a test from an installed previous version | Valid Authenticode signature; 60 s after the old version starts: "Mise à jour x.y.z prête." ("Update x.y.z ready."), then **Installer la mise à jour x.y.z** ("Install update x.y.z"); after the click, the passive installer runs and the application restarts in the new version (**À propos**) | |
| 7.5 | Intune / GPO policy | See 5.6 on a managed workstation | |
| 7.6 | End-to-end refusal: installer signed with a throwaway key; then `DisableUpdates` = 1 | Log: `update download refused` with `kind="signature"`, nothing installed; with the policy: `update check skipped`, no request to the server | |
| 7.7 | Update installation failure: on the test address, publish a `latest.json` whose "installer" is a file that is not a valid executable, signed with the **real** update key (`cargo tauri signer sign`), so that verification passes and launching fails; on an installed version, click **Installer la mise à jour x.y.z** | Dialog "La mise à jour n'a pas pu être installée. Hyphen redémarre dans sa version actuelle." ("The update could not be installed. Hyphen is restarting in its current version."); the application restarts in the same version (**À propos**); the log contains `update install failed`. Then put the real `latest.json` back | |
| 7.8 | GitHub settings, before the first tag that uses the three release jobs (`releasing.md` §0, "One-time GitHub settings") | Environment `release` exists, with a required reviewer and the tag rule `v*`; the two signing secrets are environment secrets and no longer repository secrets; the repository variable `UPDATER_PUBKEY` is set; the repository is public (or `RELEASE_REPO` and `RELEASE_TOKEN` are set) | |
| 7.9 | First tag through the workflow | `sign` waits for approval; the SHA-256 in the `build` job summary equals that of the downloaded installer (`Get-FileHash`); `gh attestation verify` succeeds; the Release notes start with the upgrade warning of the CHANGELOG section and render correctly (no line broken in the middle of a sentence) | |
| 7.10 | A real installed 0.1.1 after the 0.2.0 publication | « Mise à jour 0.2.0 prête. » ("Update 0.2.0 ready."), then installation on click (GitHub redirects followed); **À propos** shows 0.2.0; then the old-group notification | |

## 8. Before a deployment on managed workstations (M11)

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 8.1 | Present Hyphen to the IT and security department: copying data between machines can bypass a DLP or classification policy. Review together the **Texte seul** mode, the `DisableUpdates` policy, the firewall rule (Private and Domain, local subnet) and the data location | Written approval from IT, with the enforced settings (for example **Texte seul**); without approval, no deployment | |

## 9. Optional: fuzzing (nightly)

The property tests (`proptest`) already run in `cargo test --workspace`; they stand in for the specification's "fuzzing in CI" (M7). For long campaigns, see [`../fuzz/README.md`](../fuzz/README.md):

```powershell
cargo install cargo-fuzz
rustup toolchain install nightly
cargo +nightly fuzz run envelope -- -max_total_time=600
```

| # | Expected result | OK / note |
|---|---|---|
| 9.1 | For each target (`envelope`, `manifest`, `cf_html`, `png`, `dib`, `membership`): no crash in `fuzz/artifacts/<cible>/`. A crash becomes a regression test (procedure in `fuzz/README.md`) | |
