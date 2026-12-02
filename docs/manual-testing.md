# Manual testing

These checks cannot be automated: the real Windows clipboard, the real notification area, two real PCs, the installer, the HKLM registry, the update server. Everything else runs in `cargo test --workspace --all-features`.

They are grouped by when to run them. Each test gives how to run it and the expected result. Tick the "OK / note" column (or write down the deviation there).

The application is available in English and French. Menu labels, buttons and messages are quoted here exactly as it shows them in English: run these checks with **Language** set to **English** in the settings (or on a Windows displayed in English), except for those about the language (5.12 to 5.18). The French texts are in `crates/hyphen-app/locales/fr/hyphen.ftl`. The buttons of Windows dialog boxes (**OK**, **Cancel**) are not Hyphen's texts: they do not follow its **Language** setting.

Conventions:

- **A** is the source machine (where you copy), **B** the destination machine (where you paste). Both run Windows 11, are in the same group, on a network with the Private profile, with the firewall rule from [`installation.md`](installation.md) §3.
- "deferred" and "immediate" are the two values of the **Pasting files** setting, shown as **on demand (recommended)** and **as soon as received (large files stay on demand)** (`file_transfer = "differe"` or `"immediat"` in `config.toml`).
- The application log is `%LOCALAPPDATA%\HyphenData\journaux\hyphen-app.log.<date>`. For the detailed log (`debug` lines, including "render"), run the diagnostic tool `hyphen --verbose` instead of the application (see [cli.md](cli.md)).
- In PowerShell, add `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"` if `cargo` is not found.

Recommended order: 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8.

| Step | When | Where |
|---|---|---|
| 1. Spike | before anything else, once | two PCs |
| 2. Real clipboard | after every change to the Windows adapter | development PC |
| 3. Development application | after every change to the interface | development PC |
| 4. Installer | for every release | development PC, then each PC |
| 5. Installed application, one PC | for every release | one PC |
| 6. Two installed PCs (§10 matrix) | for every release | two PCs (a third for some rows of 6.3, 6.4 and 6.6; a development PC for 6.6.1) |
| 7. Before the first release | once, then whenever the key or the host changes | release PC |
| 8. Before a deployment on managed workstations | once | with the IT department |
| 9. Optional | whenever you like | PC with the nightly toolchain |

---

## 1. Spike (before anything else, two PCs)

The two throwaway spikes decide the default file pasting mode and confirm that UDP/QUIC gets through the network. The full procedure, with the exact commands and the tables to fill in, is in [`superpowers/specs/2026-11-26-spike-results.md`](superpowers/specs/2026-11-26-spike-results.md).

| # | Test | How | Expected result | OK / note |
|---|---|---|---|---|
| 1.1 | Delayed rendering matrix | On one PC: `spikes\delayed-render\target\release\delayed-render.exe --delay-ms <500, 4000, 10000> --file C:\temp\test.txt`, then each row of the matrix (no action for 60 s, Win+V, right-click in a folder without pasting, Ctrl+V in File Explorer, Word, Excel, Outlook, Teams, the file upload fields of Chrome and Edge, Ditto, closing with a pending offer), with Win+V enabled then disabled | Every cell filled in: whether `WM_RENDERFORMAT` fired, and how the application behaved while waiting | |
| 1.2 | QUIC between two PCs | PC A: `spikes\quic-echo\target\release\quic-echo.exe server --port 47600`; PC B: `quic-echo.exe client <ip-of-A>:47600`; wired, then over Wi-Fi | A throughput is displayed (write it down, it is the baseline for 6.3). "délai dépassé : UDP probablement bloqué" (the throwaway spike prints in French; "timed out: UDP probably blocked") means UDP is blocked: stop and rework the transport (TCP + TLS) | |
| 1.3 | Fill in `2026-11-26-spike-results.md` | Date, machines, network, the three matrices, the throughputs, the two decisions | "Files" and "Transport" decisions written down | |
| 1.4 | Choose the default `file_transfer` mode | If a render fires **without a paste** (Win+V, right-click, Ditto) or if File Explorer freezes at 4000 ms: the default becomes `"immediat"` (change `FileTransfer::default` in `crates/hyphen-core/src/config.rs` and `docs/sharing.md`); otherwise the default stays `"differe"` | Decision written down in the spike document; the code and `docs/sharing.md` follow it | |

## 2. Real clipboard tests (development PC)

These tests overwrite the PC's clipboard. They need an interactive desktop session: run them from a normal terminal, not from a sandboxed environment (where `OpenClipboard` is denied).

```powershell
cargo test -p hyphen-core --test clipboard_windows -- --ignored --test-threads=1
```

| # | Expected result | OK / note |
|---|---|---|
| 2.1 | All tests pass (`test result: ok`, `0 failed`). They cover text (plan 1), HTML, RTF, PNG and DIB (plan 2), CF_HDROP, delayed rendering of files and large images, render failure, clearing an unrendered offer, expiry that keeps an image (plan 3), and virtual files through the real clipboard (large files) | |

## 3. Development application (development PC)

Build, then run `target\debug\hyphen-app.exe`:

```powershell
cargo build -p hyphen-app
.\target\debug\hyphen-app.exe --data-dir E:\tmp\hyphen-essai
```

`--data-dir` avoids touching `%LOCALAPPDATA%\HyphenData` and does not write the autostart value. For test 3.15 (autostart), run without `--data-dir`, then do cleanup 3.16.

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 3.1 | Launch | Grey icon in the notification area; tooltip "Hyphen — no machine connected" | |
| 3.2 | First launch outside a group, without `--demarrage` | The window opens on **Join a group**. With `--demarrage`: no window | |
| 3.3 | Right-click the icon | Menu: **Pause**, **Connected machines** ▸ **No other machine** (greyed out), **Add a machine…**, **Join a group…**, **Settings…**, **Quit** | |
| 3.4 | Left-click; then **Settings…** with the window open; then with the window minimised | The window opens (**Settings** page); no second window, it comes to the foreground; the minimised window is restored | |
| 3.5 | Close the window, reopen it | The icon stays; the window reopens (new WebView) | |
| 3.6 | **Pause**, then **Resume** | Amber icon with two pause bars, label **Resume**; then back to the previous state | |
| 3.7 | With a paired and connected peer (`hyphen --data-dir E:\tmp\pair --port 47601` on another PC, or the application on a second PC) | Green icon, tooltip "Hyphen — active (1 machine connected)", the machine listed as "name — connected" under **Connected machines** | |
| 3.8 | **Quit** | The process stops (no more `hyphen-app.exe` in Task Manager) | |
| 3.9 | Second launch on the same data folder while the application is running | Dialog "Hyphen is already running for your Windows account…"; the second process stops | |
| 3.10 | Log | `<data folder>\journaux\hyphen-app.log.<date>` exists; it contains only metadata (types, sizes, identifiers), never copied content | |
| 3.11 | Release build: `cargo build --release -p hyphen-app`, run `target\release\hyphen-app.exe` | No console window | |
| 3.12 | First launch of an exe that is not installed | A Windows Firewall prompt may appear (expected; installation replaces it with the rule from [`installation.md`](installation.md) §3) | |
| 3.13 | **Settings** page: change the port, save | The application restarts by itself and reopens **Settings**; the new port is used | |
| 3.14 | Toasts (development exe): in a group of three, revoke this machine from another one (a group of two offers no **Revoke** button, only a line saying to use **Leave the group**); then cause a paste that cannot succeed (copy a file on the peer, shut it down, paste here) | A Windows toast appears each time. Check **only** that it appears: for an exe that is not installed, Windows attributes it to another program (the "Hyphen" name is checked in 5.1) | |
| 3.15 | Autostart (launch **without** `--data-dir`): restart the PC | After sign-in, the icon is in the notification area, with no window | |
| 3.16 | **Mandatory cleanup after 3.15**: untick **Start Hyphen at sign-in**, save; check `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` | The command answers that the property does not exist: the `target\debug\hyphen-app.exe` path is no longer in the Run key. Failing that: `Remove-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` | |
| 3.17 | Settings window with the minimal permission (`core:event:default` only, `capabilities/principale.json`): open each page (**Settings**, **Machines**, **Add a machine**, **Join a group**, **About**), save a setting, then, with the window open on **Machines**, connect or disconnect the peer | Values load and saving responds (commands go through); the **Machines** page updates by itself when the peer changes state (the `hyphen://etat` and `hyphen://page` events arrive); no "not allowed" error in the WebView developer tools console (F12, debug build) | |
| 3.18 | Machines map (this machine plus 1, 2, 3, then 4 others in a group): open **Machines** at the window's first size (920×640), then drag its width down: the map must stay whole down to 900 px and give way to the list below that, then keep narrowing to the narrowest; switch the Windows theme between light and dark | With 1 to 4 other machines the page shows a map: this machine in the middle with a blue outline, the others around it, each linked to it by a line of dashes (green and moving while connected, amber and still while sharing is paused, grey dots while disconnected); a free place offers **Add a machine**; no node overlaps another or leaves the map, even with a long name, a pause explanation or "introduced by a revoked machine". With 5 or more others, and in a narrow window, the same machines are a plain list. The state is always written (a dot is never the only sign); each switch is announced as a switch and reached by Tab, followed by its **Revoke** button (read as "Revoke <name>" in Narrator); Windows' "Animation effects" off, or reduced motion, stops the dashes; both themes are readable | OK, 2026-12-02 |
| 3.19 | Window zoom, on a display with a scale above 100 % (150 % for instance) and on one at 100 %: open **Settings**, note the size of the window and of the text; set **Window zoom** to 150, save; then to 70, save; then 100, save; close the window, open it again | At 100, with 920×640 asked, the window shows the whole map from the first opening whatever the display scale (the list only if it is narrowed below about 900 CSS pixels); 150 makes the interface larger at once, without a restart, and 70 smaller; a value under 50 or over 200 is refused (the field is flagged) and nothing changes; the zoom chosen is still there after closing and reopening the window and after restarting the application | OK, 2026-12-02 |

Tests 3.1 to 3.12 are the interface checklist (12 items). A launch without `--data-dir` also creates `%LOCALAPPDATA%\HyphenData` (the machine's identity): delete it after the tests if this PC must not keep that identity.

## 4. Installer (for every release)

| # | Test | How | Expected result | OK / note |
|---|---|---|---|---|
| 4.1 | Build the installer | `cargo install tauri-cli --locked` (once), then `cd crates\hyphen-app ; cargo tauri build` | `target\release\bundle\nsis\Hyphen_<version>_x64-setup.exe` is produced. The first run downloads NSIS: if the download is blocked (proxy), do it on a network that allows it | |
| 4.2 | Install | Run the installer in a normal user session | No elevation request (UAC); wizard in French on a Windows displayed in French, in English otherwise, with no language choice (see 5.17) | |
| 4.3 | Program location and name | `Test-Path "$env:LOCALAPPDATA\Hyphen\hyphen-app.exe"` | `True`: the program is indeed called `hyphen-app.exe` (the name used by the firewall rule and the Run key) | |
| 4.4 | Start menu | Open the Start menu, search for "Hyphen" | A "Hyphen" entry launches the application | |
| 4.5 | Firewall rule | Interactive installation: accept the UAC prompt at the end of the installation, then `Get-NetFirewallRule -DisplayName "Hyphen" \| Get-NetFirewallApplicationFilter` | The program shown is `C:\Users\<user>\AppData\Local\Hyphen\hyphen-app.exe`; on launch, no firewall prompt. Run the installer again: no new UAC prompt. Decline the prompt: the installation still completes, and the manual command from §3 creates the rule | |
| 4.6 | Network profile | Settings > Network & internet > connected network; or `Get-NetConnectionProfile` | `NetworkCategory : Private` (or `DomainAuthenticated`). Then set one PC to the Public profile (no broad firewall rule for the program, see 4.10): its **Add a machine** and **Join a group** pages show the Public network profile warning with the network's name, and no other page does; the other PC may still list it, but joining it fails with "No answer from the other machine…". **Open Windows settings** opens the Windows network settings; with no warning (Private network), the two pages still show it at the bottom, under a line of help, and no other page does. **Switch to Private**: a UAC prompt appears (its program is Windows PowerShell); decline it: the message "Nothing was changed…" shows, the warning stays and both buttons work again; click it again and accept: the message "The network is now Private…" shows and the warning disappears at once, without reopening the window, and pairing works (check that no other network of the PC changed profile). Putting the network back to Public makes the warning come back within a few seconds. While the permission request is open, both buttons stay off; if the PC moves to another Wi-Fi network meanwhile (or the Wi-Fi is switched to another access point) and you accept, the message "The network changed while the request was pending…" shows and the new network is not changed | Partly OK, 2026-12-02: **Switch to Private** accepted on one PC (Public to Private, warning gone at once); the other cases and pairing between two PCs not run |
| 4.7 | Uninstall | Settings > Apps > Hyphen > Uninstall, **with** the "delete the application data" box ticked | No UAC; `%LOCALAPPDATA%\Hyphen\` disappears; the autostart value is removed (`Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` answers that the property does not exist); `%LOCALAPPDATA%\HyphenData\` (identity, `config.toml`, group log) is **intact**; a reinstallation finds the group again without a new pairing | |
| 4.8 | Upgrade from 0.1.1 while it is running | With 0.1.1 installed and running (icon in the notification area), run the 0.2.0 installer (accept closing Hyphen if it asks), then start Hyphen if it is not started | The installer closes it and only 0.2.0 runs: a single `hyphen-app.exe` in Task Manager, a single icon, **About** shows 0.2.0. (The 0.1.x and 0.2.0 instance locks do not see each other: the old process must be gone) | |
| 4.9 | Real upgrade of a group | Two PCs A and B in a 0.1.1 group, with sharing switched off for one machine on A. Upgrade A only to 0.2.0 and restart it; then upgrade B and create a new group | On A: the old-group notification at each start while A has no group, the banner on every page of the window, `membership-0.1.pb.old` in the data folder, the list of machines with sharing off emptied, the same short identifier as before. A lists no machine; neither PC shows the other among the detected machines. Once both are on 0.2.0 and in a new group: sharing works, the banner is gone and the `.old` file is deleted on both | |
| 4.10 | Installer firewall check | Create a broad rule for the installed program (`New-NetFirewallRule -DisplayName "Hyphen large" -Direction Inbound -Action Allow -Profile Any -Program "<install path>\hyphen-app.exe"`); run the installer by hand, then with `/P` (passive), then with `/S` (silent). If possible, repeat once with the broad rule deployed by GPO, and once under a Windows account whose profile path contains an apostrophe | By hand: a warning in the installer's language that names the "Broad firewall rules" section; the narrow rule is added if it was missing; the broad rule is left in place. `/P`: no warning window (one line in the installer's details). `/S`: no check and no prompt. The GPO rule is reported too. Apostrophe: the check still finds (or misses) the narrow rule correctly. Remove "Hyphen large" afterwards | |

## 5. Installed application, one PC (for every release)

| # | Test | How | Expected result | OK / note |
|---|---|---|---|---|
| 5.1 | Toast source | Cause a notification (this machine revoked from another one, a paste that cannot succeed, a new machine in the group) | The toast is titled "Hyphen", with its icon; it appears under "Hyphen" in Settings > System > Notifications | |
| 5.2 | Autostart | Leave **Start Hyphen at sign-in** ticked; restart; then `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` | The icon is in the notification area after sign-in, with no window; the value is `"C:\Users\<user>\AppData\Local\Hyphen\hyphen-app.exe" --demarrage` (and no longer a `target\debug` path) | |
| 5.3 | Disable autostart | Untick the box, save, run the command from 5.2 again | The `Hyphen` value no longer exists | |
| 5.4 | Idle resources | Window closed, leave the application for 10 min without copying. Task Manager (Details tab, "Memory (private working set)" and "CPU" columns), or: `Get-Process hyphen-app, msedgewebview2 -ErrorAction SilentlyContinue \| Select Name, Id, @{n='Private (MB)';e={[math]::Round($_.PrivateMemorySize64/1MB,1)}}, CPU` (run it twice, one minute apart) | `hyphen-app` < 50 MB private; the `CPU` column (cumulative seconds) barely moves between the two measurements (CPU ≈ 0%) | |
| 5.5 | On-demand WebView | Open the settings window, then close it; run the command from 5.4 again within 30 s | Hyphen's `msedgewebview2` processes (those whose data folder is `HyphenData\webview`) disappear in less than 30 s | |
| 5.6 | HKLM policy key | As administrator: `reg add HKLM\Software\Policies\Hyphen /v DisableUpdates /t REG_DWORD /d 1 /f`; restart the application; open **About** and **Settings**. Then `reg delete HKLM\Software\Policies\Hyphen /v DisableUpdates /f` | **About**: "Automatic updates are turned off by your organization's policy (Intune / GPO)."; the **Install updates automatically** box is greyed out; the log says `update check skipped`. After deletion and restart: the text is back to normal | |
| 5.7 | HKCU policy key | The `HKCU\Software\Policies` key cannot be changed by a standard account (in production, the IT department deploys it): in an administrator PowerShell opened **with the user's account**, `reg add HKCU\Software\Policies\Hyphen /v DisableUpdates /t REG_DWORD /d 1 /f`; restart; **About**. Then `reg delete HKCU\Software\Policies\Hyphen /v DisableUpdates /f` | Same effect as in 5.6 | |
| 5.8 | Policy value not honoured | Same console as in 5.7: `reg add HKCU\Software\Policies\Hyphen /v DisableUpdates /t REG_SZ /d 1 /f` (string, not DWORD), restart, then delete it | No effect: only the DWORD value `1` disables updates | |
| 5.9 | Deskflow reminder | With Deskflow installed and its clipboard sharing enabled, launch the application | A reminder toast appears **once**, about 30 s after startup; it does not come back on the next launch. After disabling clipboard sharing in Deskflow (and setting `deskflow_reminder_shown = false` back in `config.toml`, with the application stopped), it does not appear. If it never fires, write down the key names in the INI file of the installed Deskflow version (to be added to `ini_hints`, `crates/hyphen-app/src/deskflow.rs`) | |
| 5.10 | Two Windows users | Two Windows accounts signed in on the same PC (fast user switching), Hyphen started in both. Then, in one account, start `hyphen-app.exe` a second time | Second account: a message names the UDP port in use and the full path of its own `config.toml`. Same account: "Hyphen is already running for your Windows account…" | |
| 5.11 | Private receive folder | After a reception: `icacls "$env:LOCALAPPDATA\HyphenData\recus"`; add a permission for another account (`icacls … /grant <other>:M`), receive again, run `icacls` again. Then a `hyphen --data-dir` on an exFAT drive; then a `recus` folder created beforehand by another account in a shared `--data-dir` | No inherited entry; only the user, `SYSTEM` and Administrators; after the second reception the added entry is gone. exFAT: files are received, and a log line says that the folder cannot be protected. Folder owned by another account: nothing is received | |

### Language (for every release, and after every change to the interface or the catalogs)

These checks use the installed application, except 5.17 (the installer) and the `lang` attribute of 5.18 (a debug build). To change the Windows display language: Settings > Time & language > Language & region > Windows display language, then sign out and back in.

| # | Test | How | Expected result | OK / note |
|---|---|---|---|---|
| 5.12 | Follows Windows | With **Language** on **Same as Windows** (the default), start Hyphen on a Windows displayed in French, then in English, then in a language Hyphen does not have (German, for example), with French nowhere among the preferred languages. If possible, also put German first and French next in Windows' preferred languages. Each time, look at the menu, the tooltip, every page of the window and one notification | French; English; English; with German then French: French (Hyphen takes the first preferred language it offers). The **Language** list reads **Same as Windows** (**Comme Windows** in French), **English**, **Français**. No text of the other language is left, and no label is cut off | |
| 5.13 | Switching applies at once | With the window open (and a peer connected, if there is one), pick the other language in **Language** and click **Save**; leave the window open, right-click the icon, hover over it, then browse the pages. Switch back | Without a restart, the open window (navigation, titles, labels, the **Language** list, banners, **Machines**, the update status on **About**), the tray menu and the tooltip are all in the new language; the confirmation of the save is too ("Settings saved." / "Réglages enregistrés."). A connected peer stays connected | |
| 5.14 | The choice survives a restart | Choose the language that is not the Windows one, save, quit Hyphen and start it again; then restart the PC. Finally choose **Same as Windows**, save and restart Hyphen | The chosen language stays after both restarts, also at sign-in (`--demarrage`), and `config.toml` holds it (`language = "fr"` or `"en"`). With **Same as Windows**, `language` is empty and Hyphen follows Windows again | |
| 5.15 | First-launch message boxes | With a language chosen that is not the Windows one, start `hyphen-app.exe` a second time. Then, while Hyphen runs, start a second instance with a new, empty `--data-dir` (same default port) | Second launch: "Hyphen is already running for your Windows account…" in the chosen language. New data folder: it has no setting yet, so the box naming the port in use is in the Windows language. (The **OK** button of these boxes follows Windows) | |
| 5.16 | Language of a repaired `config.toml` | Quit Hyphen, make `config.toml` unreadable (keep a copy), start Hyphen and open the window. Repair the file with a `language` that is not the Windows one, then **Resume** from the tray | While the file is unreadable, Hyphen is paused and follows Windows. After **Resume**, the tray menu, the tooltip and the open window are in the file's language | |
| 5.17 | Installer and uninstaller language | Run the installer on a Windows displayed in French, then on one displayed in English, then in another language if possible; each time up to the end, then uninstall. Repeat 4.10 in French and in English | French on the French Windows, English on the others, with no language selector, including Hyphen's own firewall texts (the installer's details and the broad-rule warning). The uninstaller shows no language selector either and uses the language of the installation | |
| 5.18 | Screen reader and page language | With Narrator on, browse the window in English, then switch to French. In a debug build, F12 console: `document.documentElement.lang` | Narrator reads each language with its pronunciation (when Windows has a voice for it); `lang` is `en`, then `fr`, and changes on switching without reopening the window | |

## 6. Two installed PCs (for every release)

Before starting: both PCs have the application installed (step 4), the firewall rule, the Private profile, and are paired (A: **Add a machine…**, **Show a code**; B: **Join a group…**, choose A, enter the code). The icon is green on both sides.

### 6.1 §10 matrix: applications as source and as destination

Run the whole table **four times** and tick the matching column:

- **V+ D**: Win+V history enabled (Settings > System > Clipboard), deferred mode;
- **V+ I**: Win+V enabled, immediate mode;
- **V− D**: Win+V disabled, deferred mode;
- **V− I**: Win+V disabled, immediate mode.

The mode is changed on **B**'s **Settings** page (**Pasting files**). It only affects images larger than 2 MiB and ordinary copies of files (within the size limits of both PCs): text, formatting and small images behave the same way in both modes, and so do large copies (over either limit), which are always transferred on paste (6.6). The matrix uses ordinary copies. In every cell, in addition to the stated result: the received content does not appear in B's Win+V history, and received text disappears from B's clipboard 60 s after it was received (images and files stay).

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
| Outlook | attachment copied from a message | File Explorer | Nothing is pasted and nothing crashes: Outlook copies an attachment as a virtual file, and Hyphen does not read virtual files from other applications | | | | |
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

Run each row in deferred mode **and** in immediate mode, unless stated otherwise, with Win+V enabled then disabled. Unless a row says otherwise, both PCs have the default size limit (50 MiB), and the copied files are within it (a "50 MiB" file is at most 52,428,800 bytes). Copies over the limit are in 6.6.

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.2.1 | Deferred mode: copy a file on A; on B, open Win+V, or right-click in a folder, **without pasting** | No download: `%LOCALAPPDATA%\HyphenData\recus\` does not contain the copy; with `hyphen --verbose` instead of the application on B, no "render" line | |
| 6.2.2 | Copy a file on A; quit the application on B without having pasted | B's clipboard is empty (no "ghost" file) | |
| 6.2.3 | Copy a file on A; then copy something else on A (or shut A down); paste on B | Toast "Cannot paste: …" on B within 10 s | |
| 6.2.4 | Copy a 50 MiB file on A, paste it on B over a wired connection, then over Wi-Fi | File pasted; write down both paste times | |
| 6.2.5 | Same 50 MiB transfer, compared with the `quic-echo` throughput (1.2) between the same PCs | Throughput at least 80% of that of `quic-echo` | |
| 6.2.6 | On A, copy more than 10,000 items. Then untick **Large files: above this size, offer them for pasting in File Explorer** on A, save, and copy more than 50 MiB. Tick the box again afterwards | Each copy is refused with the toast "Files not shared: more than 10,000 items, or over the maximum size while large files are off." on A; nothing reaches B | |
| 6.2.7 | Copy a folder containing a symbolic link or a junction on A | Copy refused with a toast; nothing reaches B | |
| 6.2.8 | **OneDrive**: copy on A a OneDrive file present on disk ("Always keep on this device"), then an "online-only" file (cloud icon) | The first one pastes on B. The second one is refused with a toast on A, **without being downloaded** (its icon stays a cloud) | |
| 6.2.8a | **Redirected and cloud folders**: copy on A a whole OneDrive folder kept on the device ("Always keep on this device"); then a file from a redirected Desktop (folder redirection, or a Desktop reached through a junction) | Both paste on B, complete | |
| 6.2.9 | **WOF**: on A, `compact /c /exe:xpress4k <file>` (no rights needed on your own files), copy it, paste it on B; compare `certutil -hashfile <file> SHA256` on both sides. Same test with a deduplicated file if a volume with deduplication is available | Same hashes: the real content is transferred, not zeros | |
| 6.2.10 | **Two large screenshots in quick succession** on A (two 4K full-screen captures less than one second apart), paste on B | The **second** capture is pasted | |
| 6.2.11 | **Large Excel range** (several thousand cells) copied on A, pasted into Word on B; write down the delay | The text and the formatting arrive; the image of the range may be missing (toast if it exceeds the maximum size). The delay can reach a few seconds (Office produces its delayed formats when they are read); write it down | |
| 6.2.12 | **Text expiry + large image**: on B's **Settings** page, clearing delay 10 s; copy on A a text and a 4K capture together (from Word); wait 15 s; paste into Notepad then into Paint on B. In both modes (in immediate mode, on a slow network if possible, so that the transfer lasts longer than the expiry) | The text is gone; the image pastes | |
| 6.2.13 | **Pause during a download**, immediate mode: copy a 50 MiB file on A; during the transfer, **Pause** on B; then **Resume** | Nothing is placed on B during the pause; no spurious error toast; a new copy after resuming arrives normally | |
| 6.2.14 | Immediate mode: copy a 50 MiB file on A, then copy text on B during the transfer | The text copied on B stays in its clipboard (and reaches A); the files are not placed on top of it | |
| 6.2.15 | **160-unit path**: on an account with a long name (profile `C:\Users\<name of 20 characters or more>`), copy on A a folder whose longest relative path is 160 characters; paste it on B into a folder that is itself deep | Folder pasted in full from `recus` (no missing file, no path-too-long error) | |
| 6.2.16 | A source file modified or deleted on A between the copy and the paste | The paste fails with a toast, with no partial file | |
| 6.2.17 | Unresponsive network share: on A, copy files from a network share (or mapped drive) and paste them on B. Then make the share stop answering (unplug its server, or block it in its firewall), copy from it five times on A, then copy text on A | The first paste succeeds. With the share silent: after about 2 s the toast "Copy not shared yet: a disk or network share is not responding. …" on A, and the text still reaches B at once | |
| 6.2.18 | **Pause during a paste**, deferred mode: copy a 50 MiB file on A, paste it on B; during the transfer, **Pause** on A (then repeat with the pause on B); then **Resume**. A paste that finishes, or times out ("Cannot paste: the transfer timed out."), before **Pause** is pressed proves nothing: copy the file again and rerun it. To get a long enough window, the 50 MiB must take several seconds but less than 10 s (about 50 to 100 Mbit/s): use Wi-Fi, or set one PC's wired adapter to 100 Mbps full duplex (Device Manager > the adapter > Properties > Advanced > Speed & Duplex, if the driver offers it; set it back afterwards), which gives about 5 s. Have the pointer on the Hyphen icon, or someone at the other PC, before pasting. (For a large copy, see 6.6.14) | The transfer stops at once (the network activity of A drops), the paste fails with a toast on B, nothing partial is left; after resuming, the file is no longer offered on B (copy it again on A) and new copies arrive normally | |

### 6.3 Text, images, group (plans 1 and 2)

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.3.1 | Copy text in Notepad on A, paste on B; then from B to A | Text pasted, accents included, in both directions; imperceptible latency (< 300 ms) | |
| 6.3.2 | Wait 60 s on B after receiving text | B's clipboard is empty; A's is intact | |
| 6.3.3 | On A, copy text then an image; on B, wait 60 s after each receipt | The received text disappears, the received image stays | |
| 6.3.4 | Copy a password from KeePass (or KeePassXC, 1Password, Bitwarden) on A | Nothing reaches B | |
| 6.3.5 | Copy on A, then quit the application on B before 60 s | The received text disappears from B's clipboard | |
| 6.3.6 | **Pause** on B, copy on A; then **Resume** | Nothing reaches B during the pause; the next copy arrives after resuming | |
| 6.3.7 | Unplug B's network for 30 s, plug it back in; put B to sleep then wake it up | The connection comes back by itself within 60 s | |
| 6.3.8 | Quit the application on B, start it again | Reconnection without a new pairing | |
| 6.3.9 | Join with a wrong code, three times | Refusal "Pairing refused: wrong code."; the fourth attempt, even with the right code, is refused (too many attempts) | |
| 6.3.10 | A 0.2.0 machine A and a 0.1.1 machine (they cannot be in the same group): (a) A shows a code, the 0.1.1 machine joins by typing A's address; (b) the 0.1.1 machine shows a code, A joins by typing its address | (a) A says once that a machine with an older version (0.1) tried to join; the code still works for a 0.2.0 machine; the 0.1.1 machine reports a failed pairing. (b) A says that the other machine uses an older version (0.1). Neither machine lists the other among the detected machines | |
| 6.3.11 | Three PCs: B shut down; C joins the group through A; A shut down; B restarted | B and C find each other and connect without a new pairing (B learns of C's arrival from C itself); a copy on C reaches B | |

### 6.4 Interface and notifications

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.4.1 | First launch on a PC outside a group | The window opens on **Join a group** | |
| 6.4.2 | The three icon states: no machine connected, active, paused | Grey icon; green; amber with two pause bars. Tooltip correct each time | |
| 6.4.3 | **Pause** / **Resume** | Nothing is shared during the pause, in either direction | |
| 6.4.4 | **Connected machines** submenu | Each member is listed as "name — connected" or "name — not connected", up to date when B connects or disconnects | |
| 6.4.5 | Second launch | Refused with the message "Hyphen is already running for your Windows account…" | |
| 6.4.6 | Change the port on B's **Settings** page, save | The application restarts by itself; the machines reconnect | |
| 6.4.7 | §6.7 notifications: paste failed (6.2.3); files not shared (6.2.6); new machine in the group (C joins); machine revoked (revoke C from A, **Machines** page) | A toast each time, on the machine or machines concerned: "Cannot paste: …", "Files not shared: …", "C joined the group." (on every machine), "C was revoked from the group." | |
| 6.4.8 | Option **Notify me when content is received from another machine** ticked on B; copy on A | Toast "Content received from A." on B; option unticked: no toast | |
| 6.4.9 | **Text only** ticked on B; copy on A formatted text, an image, a file | B receives plain text only; copying an image or a file on B shows "Content not shared: text-only mode is on." | |
| 6.4.10 | B's **Machines** page: disable sharing with A; copy on A, then on B | Nothing goes between A and B in either direction; re-enabling it restores sharing | |
| 6.4.11 | Three PCs: **Require direct pairing** ticked on B; A pairs C | Toast "C joined the group through A. Sharing is off: turn it on in Machines if you recognize this machine." on B; C appears on B with sharing disabled; nothing goes between B and C until sharing is enabled on B (**Machines** page) | |
| 6.4.11b | Same three PCs (B requires direct pairing, sharing with C still off on B); on C, remove A (**Machines**) | Toast on B: *"C" (not approved) requested the removal of "A". No effect here until you turn on sharing with "C"; as a precaution, sharing with "A" is paused while this removal is pending.*; A stays listed on B but nothing goes between A and B, also after enabling sharing with A (*Sharing paused: "C" requested the removal of this machine…*) and after restarting B; enabling sharing with C on B asks the same question as **Approve** (6.4.11c): **Cancel** leaves the switch off and changes nothing, **OK** applies the removal (A leaves B's list). With nothing waiting for a machine, switching sharing on asks nothing | |
| 6.4.11c | As 6.4.11b, before sharing with C or A is enabled on B: leave B's window open on **Machines** while C removes A; resize the window to its smallest comfortable width | Without reopening it, "Changes waiting for your approval" appears with the same text as the toast and an **Approve** button next to C's name and short id; A's state ends with ", sharing paused" and *Sharing paused: "C" requested the removal of this machine…* stands right under its switch (read out with the switch by Narrator). **Approve** opens a real confirmation box *Approve "C (1a2b3c4d)"? The changes this machine has signed in the group, removals included, will apply here. This approval cannot be undone while you stay in this group.* (C's name followed by its short id, the one listed next to it); **Cancel** changes nothing; **OK** shows "C has been approved.", A leaves the list and the pending section disappears. Before confirming: Tab to the button and wait 10 s, the keyboard focus stays on it | |
| 6.4.11d | New group: A, B (**Require direct pairing** on B), then A pairs C (sharing with C left off on B), then C pairs a fourth machine D (wait until A lists D); B's window open; on A, remove B | On every page of B's window, within a few seconds: *For the other machines of the group, this machine has been removed by "A"; that removal is waiting here for your approval of "C". …* (A removed it, C is the one to approve; never empty quotes `""`); **Machines** lists the waiting removal with **Approve** for C. Approving C applies the removal (revoked toast on B): with the window left open, that banner gives way to "This machine was revoked from the group. Machines > New identity to add it again.", which is still there after restarting Hyphen and goes once B leaves the group | |
| 6.4.11e | B in a group, window open: `attrib +r %LOCALAPPDATA%\HyphenData\group.pb`, then toggle **Require direct pairing** and save; browse the pages; then `attrib -r` on the same file and touch nothing | The banner "Hyphen cannot save the state of the group on this disk…" shows above every page, also on a window closed and reopened; within about 15 s of `attrib -r` it disappears by itself, with the window left open, also if the window was minimised meanwhile (restore it) | |
| 6.4.11f | Quit Hyphen on B, cut the last byte off `group.pb` (keep a copy), start Hyphen, open the window; then pair B again from A | A notification "The group file of this machine is damaged…" appears **once** at that start (also with `hyphen-app.exe --demarrage`, where no window opens), and the same banner shows on every page until B has joined, then disappears. (A saturated group, more than 16 machines, a flood of waiting changes and a direct pairing option that cannot be turned on need a hostile, simultaneous or very large setup: automated tests only) | |
| 6.4.11g | As 6.4.11b (a change waits on B): on B's **Settings** page, untick **Require direct pairing**, save, and cancel the question; then save again and accept | A confirmation *Turn off "Require direct pairing"? All pending changes will apply here immediately, removals included.*; after cancelling, the option is ticked again and nothing changed (the change still waits); after accepting, the waiting change applies on B. With no waiting change, unticking it asks nothing | |
| 6.4.12 | **Settings** page: **Maximum size of files pasted anywhere, and of large images** lowered to 1 MiB on B (A keeps 50); with B's large files box ticked, copy a 5 MiB file on A and paste it on B in File Explorer. Then untick **Large files: above this size, offer them for pasting in File Explorer** on B, save, and copy the file again on A. Restore B's settings | With the box ticked: no toast at copy time; the file pastes in File Explorer, complete. With the box unticked: B refuses with "Received content refused: over the maximum size you set, or sent as large files while large files are off here.", and its clipboard keeps its previous content | |
| 6.4.13 | Pairing: on A **Add a machine…**, then **Show a code** (opening the page alone shows no code and creates no group: on a machine with no group, **Machines** offers no **Leave the group**, before and after opening it); on B **Join a group…**, A in the list of detected machines, then (after **Leave the group** on B) the same thing by entering A's IP address | A appears in B's list; both pairings succeed; "B joined the group." on A; an expired code (after 2 min) is refused | |
| 6.4.14 | **New identity** on B (**Machines** page) while A is connected, confirm | The confirmation box reads "Create a new identity? Hyphen will first retire the old identity of this machine with 1 connected machine(s) of the group: …"; the button greys out while it runs (a few seconds at most); then *Old identity retired (confirmed by "A"). New identity created: Hyphen is restarting.*; a revoked toast for B on A; the application restarts by itself, outside any group (**Join a group** window); A no longer lists B; a new pairing works again. The old `identity.*.corrupt-…` files and one `group.pb.retired-…` remain in `%LOCALAPPDATA%\HyphenData` | |
| 6.4.14b | As 6.4.14 with A shut down (B alone online), then **Cancel** once and **OK** the second time | The confirmation reads *No other machine of the group is connected: the old identity cannot be retired now and the other machines will keep accepting it. Afterwards, remove "B" from another machine (Machines page, "Revoke"). …*; **Cancel** changes nothing (B still in its group); **OK** answers at once, and a message box *New identity created, but the retirement of the old one was not confirmed: check from another machine of the group that "B" is no longer listed, otherwise remove it. Hyphen is restarting.* stays until closed; Hyphen restarts only then. Start A: B's old entry is still listed on A until revoked there | |
| 6.4.14c | Outside any group, **New identity** | "Create a new identity? The machines that knew the old one will no longer recognize it. Hyphen will restart."; then "New identity created: Hyphen is restarting." and the restart | |
| 6.4.14d | CLI: two `hyphen` instances in one group (own `--data-dir` and `--port` each), `reset-identity` then `yes` on one | *Old identity retired (confirmed by "…"). New identity created (…). Restart hyphen, then pair this machine with `add` or `join`.*; the other instance prints the revocation | |
| 6.4.14e | As 6.4.14, but make A unable to answer (A's `%LOCALAPPDATA%\HyphenData\group.pb` read-only: `attrib +r`); during the ~10 s wait on B, click **Leave the group** and confirm, then open **Add a machine** and click **Show a code** | Leaving and asking for a code are each refused with "A new identity is being created: try again in a few seconds." (the page itself opens); after the wait, B shows the message box "New identity created, but the retirement of the old one was not confirmed: …" and restarts once it is closed; `attrib -r` on A: A then lists B as revoked | |
| 6.4.14f | As 6.4.14, but shut A down while B's confirmation box is open, then **OK** | A new confirmation "No other machine of the group is connected: …" is asked; nothing happened before it | |
| 6.4.15 | Rename a machine outside a group: on B outside a group, **Settings** > **Machine name**, save; then, in a group, try to rename | Outside a group: "The new name will be used after Hyphen restarts (automatic).", the application restarts by itself, and A sees the new name in the list of detected machines (**Join a group…**) then, after pairing, in its menu and its toasts. In a group: the field is greyed out or the refusal "Leave the group to rename this machine." is shown | |

### 6.5 Deskflow

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.5.1 | Go through [`deskflow.md`](deskflow.md) on two PCs: Deskflow installed from an official source (check the `winget` identifier and the publisher before recommending it), server and clients, TLS enabled, Deskflow's clipboard sharing disabled | Keyboard and mouse move from one PC to the other; the clipboard goes through Hyphen only (a copy arrives only once); the three-item list on the **About** page matches the guide | |
| 6.5.2 | The Deskflow reminder: see 5.9 | See 5.9 | |

### 6.6 Large files

A **large copy** is a copy of files whose total size is over the size limit (**Maximum size of files pasted anywhere, and of large images**, 50 MiB by default) of the sending **or** the receiving PC. It is pasted in File Explorer as virtual files. CI pastes nothing in File Explorer and skips the real clipboard tests: apart from 6.4.12 (one large file pasted from the settings checks), the checks below are the only checks of pasting large files in File Explorer.

With the default limits on both PCs, as below, a large copy is one over 50 MiB: it is over A's limit. A protects a paste in progress of any large copy (over its own limit or only over B's) while large files are on at A. Unless a row says otherwise, A and B have the default limit, **Large files: above this size, offer them for pasting in File Explorer** is ticked on both, and B is in deferred mode. Paste into a File Explorer window. To see that a file is being read, watch the network activity in Task Manager, or run `hyphen --verbose` instead of the application on B: it logs `large file offer placed as virtual files` at reception and `virtual file stream started` for each file read.

Test data on A: a 5 GB file of random bytes (a file of zeros would not show missing data), and a folder holding several files of a few hundred MB each, subfolders, an empty folder, an empty file and names with accents.

```powershell
New-Item -ItemType Directory -Force C:\temp | Out-Null
$r = [Random]::new(); $b = [byte[]]::new(1MB)
$f = [IO.File]::Create('C:\temp\big.bin')
1..5120 | ForEach-Object { $r.NextBytes($b); $f.Write($b, 0, $b.Length) }
$f.Close()
```

To compare a file, run `Get-FileHash <file>` on both PCs. To compare a folder, run this on both PCs and compare the two outputs:

```powershell
function Get-TreeHashes($root) {
  $base = (Resolve-Path -LiteralPath $root).Path
  Get-ChildItem -LiteralPath $base -Recurse -Force | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($base.Length)
    if ($_.PSIsContainer) { "$rel\" } else { "$rel $((Get-FileHash -LiteralPath $_.FullName).Hash)" }
  }
}
```

**Real clipboard and non-regression.** The clipboard thread now initializes OLE: text, images and ordinary copies of files must behave as before.

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.6.1 | **Real Windows clipboard** (development PC; overwrites its clipboard). CI never runs these tests (`#[ignore]`): `cargo test -p hyphen-core --test clipboard_windows -- --ignored --test-threads=1` | All pass, `0 failed`, among them: text (`local_copy_produces_a_snapshot`, `remote_write_is_tagged_and_excluded_from_history`), images (`local_html_rtf_and_png_are_read`, `local_dib_is_read_when_there_is_no_png`, `deferred_image_renders_png_and_dibv5`), delayed file paste (`deferred_files_render_on_first_read_only`, `clear_unrendered_and_closing_never_render`), text expiry (`expire_text_if_origin_respects_newer_content`, `expire_text_if_any_origin_clears_only_tagged_content`, `expiry_keeps_received_image`, `expiry_keeps_a_delayed_image_unrendered`, `expiry_keeps_a_rendered_image`) and virtual files (`virtual_offer_serves_descriptor_and_contents`, `virtual_offer_never_offers_hdrop`, `clear_unrendered_empties_a_virtual_offer`, `a_later_write_replaces_the_virtual_offer`, `virtual_files_with_content_are_refused_without_touching_the_clipboard`, `a_held_virtual_object_stays_readable_after_newer_writes`, `a_win32_read_of_file_contents_opens_nothing_when_entry_0_is_a_file`) | |
| 6.6.2 | **Non-regression**, installed application, ordinary copies (within both limits): the 6.1 matrix, then 6.2.1, 6.2.2, 6.2.12 and 6.3.1 to 6.3.3. Also set the limit on A to 1 MiB and, with the Snipping Tool, copy a 4K full-screen capture of a detailed screen, so that its PNG is over 2 MiB (an image small enough to travel with the copy is not subject to the limit). Restore the limit | Same results as before large files. The image sent on demand and over the limit is not shared: "Image not shared: too large." on A | |

**Pasting in File Explorer.**

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.6.3 | **No transfer without a paste**: copy the 5 GB file on A. On B, open Win+V, right-click in a folder and on the Desktop without pasting, press Ctrl+V in Notepad and in a browser's text field, then wait 60 s (also with Ditto or another clipboard manager, if installed). Run `hyphen --verbose` on A instead of the application (own `--data-dir`, see 5.7) to see its requests | No notification on A or B at copy time. Nothing is read (no `virtual file stream started` on B, no fetch request logged on A, no network traffic). Notepad and the browser paste nothing. The copy is not in the Win+V history | |
| 6.6.4 | Paste the 5 GB file into a folder on B, then onto B's Desktop | Each time, File Explorer shows its older "Copying" window, with progress, and stays usable. Hashes match. The data crosses the network once per paste. Nothing is added to `%LOCALAPPDATA%\HyphenData\recus\`. The modification date is the time the copy was received | |
| 6.6.5 | Copy the folder on A; paste it on B into a folder window, then onto the Desktop | The whole tree is recreated, the empty folder and the empty file included; both `Get-TreeHashes` outputs are identical | |
| 6.6.6 | Two successive pastes of one copy into two different folders, the second after the first has ended; then two pastes running at the same time; then three at the same time | Two at once: all complete and identical. Three at once: the third fails at once, "Cannot paste: the source machine is busy, try again.", and the other two complete | |
| 6.6.7 | Paste into a folder that already holds a file of the same name: choose to replace it; paste again and choose to skip it | File Explorer's own dialog appears. Replace gives the complete new file; Skip keeps the old one. No Hyphen notification | |
| 6.6.8 | **Cancel** halfway through the paste, then at once start two pastes at the same time | The partial file is removed; A's disk and network activity stop at once; no Hyphen notification on B. The cancelled paste freed its place on A: neither new paste is "busy", both complete | |
| 6.6.9 | **Source stopped** during the paste: quit Hyphen on A. Then, in another run, disconnect A from the network | File Explorer reports an error and removes the partial file. Toast on B: "Cannot paste: the source machine is no longer available or has copied something else." (after a network cut, within about 30 s, possibly "Cannot paste: the transfer timed out.") | |
| 6.6.10 | Copy a large file on A, modify it, then paste on B | The paste fails, "Cannot paste: the files changed on the source machine."; no partial file is left | |
| 6.6.11 | **Files modified during the transfer**: while B pastes the 5 GB file, on A run `Add-Content -LiteralPath C:\temp\big.bin -Value x`. Then paste the folder and, while it runs, run the same command on a file of the folder that is **not being sent yet**. Finally, copy the 5 GB file again on A, open it on A in an application that keeps it open for writing (or run `$h = [IO.File]::Open('C:\temp\big.bin', 'Open', 'ReadWrite', 'ReadWrite')`, then `$h.Close()` afterwards) and paste on B | The `Add-Content` on the file being sent fails on A with an error saying the file is in use; that paste completes and the hashes match. The folder paste fails no later than the modified file, which is not left on B: "Cannot paste: the files changed on the source machine." (or "the source machine is no longer available or has copied something else."); files already completed may remain. The file held open for writing cannot be pasted: "Cannot paste: the files changed on the source machine.", no partial file | |

**Copies and stops during a paste.** Use a folder large enough for the paste to last more than a minute. Make a fresh copy before each run.

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.6.12 | **Protected paste** (three PCs): copy the folder on A and paste it on B. While it runs, copy a text on A, then one on B, then one on C, a few seconds apart | **The paste completes**, and both `Get-TreeHashes` outputs are identical. The three texts are shared as usual | |
| 6.6.13 | **Protection is for the pasting PC only, and ends** (three PCs): copy the folder on A and paste it on B. While it runs, copy on A something Hyphen does not share (a password from KeePass, or text from a program listed in **Excluded applications**), so that B and C keep the large copy on their clipboards. Then paste on C. After B's paste has ended, wait more than 30 s and paste again on B into another folder | C's paste fails, "Cannot paste: the source machine is no longer available or has copied something else."; B's first paste completes. B's second paste fails with the same toast, and leaves no partial file | |
| 6.6.14 | **Pause** during a large paste: **Pause** on A; in another run, **Pause** on B. Each time, **Resume**, paste again, then copy again on A and paste | Each time the transfer stops at once, File Explorer removes the partial file, and B shows "Cannot paste: …". After resuming, the old copy cannot be pasted (after the pause on B, it is no longer on B's clipboard); the new copy pastes | |
| 6.6.15 | **Other stops**, one run each, first on A then on B: switch off sharing with the other PC (**Machines** page); untick the large files box and save; tick **Text only** and save. Then, in a group of three, revoke B from C while B pastes from A. Restore the settings after each run | Each time the paste stops, with no partial file left, and B shows "Cannot paste: …". After large files or **Text only** is changed back, the old copy cannot be pasted; a new copy can | |
| 6.6.16 | **Quit on B**: quit Hyphen on B during a large paste. Start it again, copy again on A, paste it completely on B, then quit Hyphen on B again | First: the paste fails and the partial file is removed. Both times, the large copy is no longer on B's clipboard after quitting, even after a complete paste | |

**Marking, limits and settings.**

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.6.17 | **Mark-of-the-Web**: with one large copy of a file at the root and a folder holding files (select both on A), paste on B onto an NTFS drive. Check with `Get-Content -LiteralPath <file> -Stream Zone.Identifier`, and Properties > "Unblock". Then paste an ordinary copy (within both limits) made of the same kinds of items | Large copy: the file at the root is marked (`ZoneId=3`); **files inside the folder are not marked** (accepted limit). Ordinary copy: every file is marked | |
| 6.6.18 | **Different limits**: (a) limit 1 MiB on B and 50 on A, copy on A a 5 MiB file and a folder of 5 MiB; (b) limit 1 MiB on A and 50 on B, same copies. Restore the limits | In both cases, no toast at copy time and both paste in File Explorer on B, complete | |
| 6.6.19 | **Immediate mode** on B: copy the 5 GB file on A; wait; then paste on B | Nothing is transferred until the paste; the paste completes | |
| 6.6.20 | **Box unticked**: (a) untick the large files box on A and copy more than 50 MiB; (b) tick it on A, untick it on B, copy again. In both states, also copy and paste a file within the limit. Tick the box again | (a) Toast on A "Files not shared: more than 10,000 items, or over the maximum size while large files are off."; nothing reaches B. (b) Toast on B "Received content refused: over the maximum size you set, or sent as large files while large files are off here."; B's clipboard is unchanged. Files within the limit work as usual | |
| 6.6.21 | **Policy, HKLM**: with the box ticked, as administrator on B: `reg add HKLM\Software\Policies\Hyphen /v DisableLargeFiles /t REG_DWORD /d 1 /f`; restart Hyphen; open **Settings**; copy a large file on A, then one on B; change another setting and save. Then `reg delete HKLM\Software\Policies\Hyphen /v DisableLargeFiles /f` and restart | With the policy: the box is unticked and greyed out, with "Set by your organization's policy."; B refuses A's copy and does not share its own, with the toasts of 6.6.20. After deletion and restart: the box is available and ticked again (the save did not change the stored choice), and large copies work | |
| 6.6.22 | **Policy, HKCU, and values not honoured** (console as in 5.7). While Hyphen runs on B: `reg add HKCU\Software\Policies\Hyphen /v DisableLargeFiles /t REG_DWORD /d 1 /f`; open **Settings** and copy a large file on B; restart Hyphen and do both again. Then `reg delete HKCU\Software\Policies\Hyphen /v DisableLargeFiles /f`. Next, `reg add HKCU\Software\Policies\Hyphen /v DisableLargeFiles /t REG_SZ /d 1 /f` (string, not DWORD), restart, check, run the same `reg delete` and restart | While Hyphen runs: no change. After the restart: same effect as 6.6.21. `REG_SZ`: no effect | |
| 6.6.23 | **Policy and `hyphen`**: with the HKLM value of 6.6.21, run `hyphen` (own `--data-dir` and `--port`) in a group, then copy more than 50 MiB. Delete the value afterwards | "Files not shared: more than 10,000 items, or over the configured size limit while large files are off." | |

**Other peers and applications.**

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.6.24 | **A machine still on 0.2.0**: build 0.2.0 without large files from commit `ff5e8be` (the head of branch `feat/v0.1.2` at the time of writing): `git worktree add ..\hyphen-0.2.0 ff5e8be`, then in `..\hyphen-0.2.0\crates\hyphen-app` run `cargo tauri build` (see 4.1), and install the result on C. The new build may show the same version number: check which installer C got. In the same group, A runs the new version. Copy a text on C, then a large file on A (over 50 MiB); later, a file within both A's and C's limits | Large copy: C receives nothing, its clipboard is unchanged, and neither A's nor C's application shows a notification. B pastes it. The ordinary copy reaches C | |
| 6.6.25 | **Other applications** (information only, not a pass criterion): with a large copy on B's clipboard, try to paste into Outlook, Teams, a browser's file upload field, VS Code and Word | Write down for each one what happens, and whether anything is read before you paste. A read without any paste is a defect | |
| 6.6.26 | **Logs**: after these checks, search the logs of A and B for the names of the test files and folders | No file name and no path of a copied or pasted file | |

**Robustness of a paste.** None of these is verified yet.

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 6.6.27 | **Changes on B during a folder paste** (three PCs): copy the folder on A and paste it on B. While it runs: copy a text on B; then copy a text on C (an offer reaching A and B); then, on B, copy text in an application listed in **Excluded applications** (Hyphen does not share it) | **The paste completes**; both `Get-TreeHashes` outputs are identical | |
| 6.6.28 | **Mixed limits, protected**: limit 1 MiB on B, 50 on A. Copy on A a folder of 20 MiB (several files); paste it on B, and while it runs copy a text on A, then one on B. Restore the limit | The folder is pasted as large files and **completes**; hashes identical | |
| 6.6.29 | **Conflict dialog left open**: paste the folder on B into a folder that already holds its second file. When File Explorer's dialog appears, leave it open 40 s while you copy a text on A, then choose **Skip** | The files after the dialog fail: "Cannot paste: the source machine is no longer available or has copied something else." (the protection lasts 30 s after the last file sent). Files already pasted remain; no partial file | |
| 6.6.30 | **Copy window paused**: during a large paste, click File Explorer's pause button, wait 40 s, then resume. Then do the same with a copy within A's limit and over B's (limits as in 6.6.28), paused 70 s | Over A's limit: the paste fails after the resume (A gave up after 30 s without being able to send). Within A's limit: the file being sent fails if it was not complete 60 s after it started. No partial file | |
| 6.6.31 | **Names and sizes**: a folder holding a 0-byte file, a file whose name has accents and non-Latin letters (e.g. `été 東京.txt`), and a subfolder chain whose relative path is close to 160 characters. Paste it on B into a deep destination folder (its own path over 120 characters) | The tree is complete and identical, or File Explorer reports its own error for a path it cannot create (write down which); no Hyphen failure | |
| 6.6.32 | **Quit and kill**: (a) quit Hyphen on A during a large paste; (b) on B, with a large copy on the clipboard, end `hyphen-app.exe` in Task Manager, then paste in File Explorer, then start Hyphen again | (a) As 6.6.9. (b) The paste pastes nothing or File Explorer reports an error, with no partial file; Hyphen starts normally and the next copy on A can be pasted | |

## 7. Before the first release (release PC)

Steps 0 (GitHub settings and workflow) to 6 of [`releasing.md`](releasing.md), in order.

| # | Step | Expected result | OK / note |
|---|---|---|---|
| 7.1 | Update key (`cargo tauri signer generate`) | Private key and password backed up offline; only the public key leaves the release PC; nothing in the repository (`git status` clean) | |
| 7.2 | HTTPS host chosen (§12) | `https://<host>/hyphen/latest.json` responds | |
| 7.3 | Code signing certificate (OV/EV or Azure Trusted Signing) and a local, unversioned `release.conf.json` | `git status` does not show `release.conf.json` | |
| 7.4 | Release build, `signtool verify /pa /v` on the installer, upload, then a test from an installed previous version | Valid Authenticode signature; 60 s after the old version starts: "Update x.y.z is ready.", then **Install update x.y.z**; after the click, the passive installer runs and the application restarts in the new version (**About**). A 0.1.x copy shows these texts in French | |
| 7.5 | Intune / GPO policy | See 5.6 on a managed workstation | |
| 7.6 | End-to-end refusal: installer signed with a throwaway key; then `DisableUpdates` = 1 | Log: `update download refused` with `kind="signature"`, nothing installed; with the policy: `update check skipped`, no request to the server | |
| 7.7 | Update installation failure: on the test address, publish a `latest.json` whose "installer" is a file that is not a valid executable, signed with the **real** update key (`cargo tauri signer sign`), so that verification passes and launching fails; on an installed version, click **Install update x.y.z** | Dialog "The update could not be installed. Hyphen restarts in its current version."; the application restarts in the same version (**About**); the log contains `update install failed`. Then put the real `latest.json` back | |
| 7.8 | GitHub settings, before the first tag that uses the three release jobs (`releasing.md` §0, "One-time GitHub settings") | Environment `release` exists, with a required reviewer and the tag rule `v*`; the two signing secrets are environment secrets and no longer repository secrets; the repository variable `UPDATER_PUBKEY` is set; the repository is public (or `RELEASE_REPO` and `RELEASE_TOKEN` are set) | |
| 7.9 | First tag through the workflow | `sign` waits for approval; the SHA-256 in the `build` job summary equals that of the downloaded installer (`Get-FileHash`); `gh attestation verify` succeeds; the Release notes start with the upgrade warning of the CHANGELOG section and render correctly (no line broken in the middle of a sentence) | |
| 7.10 | A real installed 0.1.1 after the 0.2.0 publication | The toast comes from 0.1.1, in French only: « Mise à jour 0.2.0 prête. » ("Update 0.2.0 is ready."), then installation on click (GitHub redirects followed); **About** of the new version shows 0.2.0; then the old-group notification | |

## 8. Before a deployment on managed workstations (M11)

| # | Test | Expected result | OK / note |
|---|---|---|---|
| 8.1 | Present Hyphen to the IT and security department: copying data between machines can bypass a DLP or classification policy. Review together the **Text only** mode, large files (copies of any size, pasted in File Explorer) and their **partial Mark-of-the-Web** (files inside a pasted folder are not marked; [`installation.md`](installation.md) §11), the `DisableUpdates` and `DisableLargeFiles` policies, the firewall rule (Private and Domain, local subnet) and the data location | Written approval from IT, with the enforced settings (for example **Text only** or `DisableLargeFiles`); without approval, no deployment | |

## 9. Optional: fuzzing (nightly)

The property tests (`proptest`) already run in `cargo test --workspace`; they stand in for the specification's "fuzzing in CI" (M7). For long campaigns, see [`../fuzz/README.md`](../fuzz/README.md):

```powershell
cargo install cargo-fuzz
rustup toolchain install nightly
cargo +nightly fuzz run envelope -- -max_total_time=600
```

| # | Expected result | OK / note |
|---|---|---|
| 9.1 | For each target (`envelope`, `manifest`, `cf_html`, `png`, `dib`, `membership`): no crash in `fuzz/artifacts/<target>/`. A crash becomes a regression test (procedure in `fuzz/README.md`) | |
