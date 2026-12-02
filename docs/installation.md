# Installing Hyphen

Hyphen installs **per user**, without administrator rights. Only the firewall rule (once per PC) requires elevation.

## 1. Install

Run `Hyphen_<version>_x64-setup.exe` from the session of the user who will use it.

- No elevation prompt (UAC) appears: the NSIS installer runs in "current user" mode.
- The installer is in French when Windows is displayed in French, and in English otherwise. It does not ask for a language.
- WebView2 is already present on Windows 11. If it were missing, the installer downloads and runs Microsoft's official installer, silently.
- A "Hyphen" entry is added to the Start menu.

**Checking a downloaded installer (optional).** Each installer published on the
[Releases page](https://github.com/jchable/hyphen/releases) carries a build provenance
attestation: it shows that the file was published by this repository's release workflow, in a
run for the tagged commit. It does not show that its content is harmless (see
[`releasing.md`](releasing.md), "What the separate jobs protect, and what they do not"). With
the [GitHub CLI](https://cli.github.com/):

```powershell
gh attestation verify .\Hyphen_<version>_x64-setup.exe --repo jchable/hyphen
```

The command must end with a successful verification; any other result means the file did not
come from that workflow: do not run it. (Releases made before 0.1.1 have no attestation.)

To build the installer yourself (development machine):

```powershell
cargo install tauri-cli --locked
cd crates\hyphen-app
cargo tauri build
```

The installer is produced in `target\release\bundle\nsis\Hyphen_<version>_x64-setup.exe`. The first `cargo tauri build` downloads NSIS and its plugins. This installer is not signed. The release version, signed and with updates, is built as described in [`releasing.md`](releasing.md).

## 2. Where the program and the data go

| What | Where |
|---|---|
| Program | `%LOCALAPPDATA%\Hyphen\hyphen-app.exe`, with the uninstaller next to it |
| Data | `%LOCALAPPDATA%\HyphenData\`: machine identity (private key protected by DPAPI), group log (`group.pb`, with this machine's **Require direct pairing** approvals), `config.toml`, `instance.lock`, received files (`recus\`), logs (`journaux\`), WebView2 profile (`webview\`) |

The two folders are separate: **`Hyphen`** holds the program, **`HyphenData`** holds the data. Nothing is written to the roaming profile.

Hyphen creates the `recus` folder private, and makes it private again before each reception: only the user, `SYSTEM` and the Administrators group can access it, whatever the rights of the data folder above it (which Hyphen never changes). Any other permission added on `recus` (by a backup or sync agent, or for a second account) is therefore removed before the next reception: an account that can write there could change received files, or slip in files without the Mark-of-the-Web, before they are pasted. Back up or sync the received files elsewhere, or run such an agent as `SYSTEM` or an administrator. A `recus` folder owned by another account is refused (nothing is received). On a FAT or exFAT volume, which keeps no access rights, this is impossible: files are still received, and the logs say so. The folder is private to your Windows account, not to Hyphen: a program running under your own account can still change received files before you paste them (accepted risk: such a program could equally change them once pasted).

## 3. Firewall rule (only once per PC)

**The installer takes care of it.** At the end of the installation, if it finds no narrow rule for this program (an enabled inbound allow rule for UDP, not on the Public or "Any" profile, with a restricted remote address), it asks for administrator permission (UAC) and creates the rule described below. The check reads the active firewall policy (`-PolicyStore ActiveStore`), so rules deployed by Group Policy count too, not only the rules stored on the PC. Once that rule exists, updates do not ask again; while it is missing, or if the check fails, even an automatic update may show the administrator prompt. If the installer cannot complete the check, it treats the narrow rule as missing: it asks for permission and reports nothing about other rules. If it finds a [broader rule](#broad-firewall-rules), it says so but leaves that rule in place. A silent installation (`/S`, managed deployment) neither checks nor creates rules: IT deploys the rule through GPO or Intune. If the user declines the prompt, or has no administrator account, the manual command below still applies.

Manual command:
Open **PowerShell as administrator from the session of the user concerned**, so that `$env:LOCALAPPDATA` points to their profile, then run:

```powershell
New-NetFirewallRule -DisplayName "Hyphen" -Direction Inbound -Action Allow -Protocol UDP -Profile Private,Domain -RemoteAddress LocalSubnet -Program "$env:LOCALAPPDATA\Hyphen\hyphen-app.exe"
```

- The rule applies to this program only, to the Private and Domain network profiles only, and to the local subnet only.
- If elevation uses **another account** (separate administrator account), `$env:LOCALAPPDATA` points to that account's profile. You must then write the full path: `-Program "C:\Users\<user>\AppData\Local\Hyphen\hyphen-app.exe"`.
- **Intune / GPO**: the same rule, with the path expanded for each user (`C:\Users\<user>\AppData\Local\Hyphen\hyphen-app.exe`).
- Check:

  ```powershell
  Get-NetFirewallRule -DisplayName "Hyphen" | Get-NetFirewallApplicationFilter
  ```

  The path shown must be that of `hyphen-app.exe` in the user's profile.
- Remove the rule (as administrator): `Remove-NetFirewallRule -DisplayName "Hyphen"`.

Without this rule, Windows blocks inbound connections. It may also show a firewall prompt on first launch, which a user without rights cannot answer.

### Broad firewall rules

The installer warns when an enabled inbound allow rule for Hyphen applies to the **Public** profile (or to any profile), accepts **any remote address**, or covers **any protocol**. Accepting the Windows firewall prompt can create such a rule. It matters because the Public profile, or "any remote address", exposes Hyphen's port to any network, public Wi-Fi included, instead of the local subnet of a trusted network only. Windows applies allow rules together: adding the narrow rule does not restrict a broader one. The installer never changes or deletes it. As long as it is there, an installer run by hand shows the warning at each installation or update. An automatic update (passive installation) opens no warning window, so that it does not wait for a click: it only adds a line to the installer's details. A silent installation does not check. After automatic updates, use the commands below to find such a rule.

The check has limits. Only the value `Any` counts as "any remote address": a UDP rule on the Private or Domain profile that allows a keyword (such as `Internet`) or a very wide address range is not reported, and counts as the narrow rule. A rule whose program path uses a per-user environment variable (such as `%LOCALAPPDATA%`) may not be matched: the check, like the first command below, searches for the full path (the active policy shows machine-wide variables such as `%ProgramFiles%` as full paths).

The check reads only whether a rule is enabled (`Enabled`), never whether Windows actually enforces it (`PrimaryStatus`, `EnforcementStatus`). When a Group Policy forbids merging local rules (*Windows Defender Firewall* > *Customize settings* > *Apply local firewall rules: No*), the rules stored on the PC still appear in the active policy, enabled but not enforced: a local narrow rule then counts as present although inbound connections stay blocked (and the installer adds none), and a local broad rule is reported although it has no effect. The same goes for a rule that applies to no active profile. On such a PC, IT must deploy the rule by GPO or Intune. To see whether a rule is enforced:

```powershell
Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName "<name>" | Format-Table DisplayName, Enabled, PrimaryStatus, EnforcementStatus, PolicyStoreSourceType
```

List the rules for the program (replace `<install path>` with the program folder, `%LOCALAPPDATA%\Hyphen` written in full, for example `C:\Users\<user>\AppData\Local\Hyphen`):

```powershell
Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -Program "<install path>\hyphen-app.exe" | Get-NetFirewallRule | Format-Table DisplayName, Profile, Enabled, Direction, Action
```

This table does not show the remote address or the protocol. To see them for the rules of one name:

```powershell
Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName "<name>" | Get-NetFirewallAddressFilter
Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName "<name>" | Get-NetFirewallPortFilter
```

Remove a broad rule as administrator, either with `Remove-NetFirewallRule -DisplayName "<name>"`, or in *Windows Defender Firewall* > *Advanced settings* > *Inbound Rules*, by deleting the rule there. The command removes **every** rule with that name, in any direction and for any program. If the broad rule is also called `Hyphen`, delete only that one in the console, or run the command and then create the narrow rule again with the manual command above. A rule deployed by GPO or Intune must be changed by IT.

## 4. Private network profile

On each PC, the easiest way is Hyphen's own warning (below): its **Switch to Private** button does the change.

By hand: Settings > Network & internet > Wi-Fi (or Ethernet) > connected network > Network profile type: **Private**.

Or, in PowerShell as administrator (`Get-NetConnectionProfile` lists the networks and their interface alias):

```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
```

The rule above does not apply to the Public profile: Windows then blocks what the other machines send to this PC. The machines may still show up in each other's list of detected machines, which makes the cause easy to miss, but pairing fails for lack of a response ("No answer from the other machine…") and the other machines cannot connect to this PC. Windows often classes a new network as Public, so check both PCs. Only choose Private on a trusted network (home, office), never on public Wi-Fi. On a company machine joined to the domain, the Domain profile is fine.

Hyphen says so itself: while a network of this PC has the Public profile, the **Add a machine** and **Join a group** pages show a warning that names it, with two buttons:

- **Switch to Private** changes the profile of the networks the warning names, after the permission request of Windows (a UAC prompt, asking for an administrator's password if the account is not one). It changes the networks the warning showed when you clicked, not another one that appeared since, and it checks again, just before changing each one, that its Wi-Fi or Ethernet adapter still carries the same network: if it does not (the PC moved to another access point while the prompt was open), nothing is changed for that network and Hyphen says so. It runs `Set-NetConnectionProfile` from the Windows PowerShell of the system folder, which looks for its module in the system folder only, and nothing else; Hyphen itself stays unelevated. If you decline the prompt, nothing is changed. Only one request runs at a time: Hyphen waits for the command to end before it answers. A PC where IT manages the network profile may refuse the change. Only click it on a network you trust.
- **Open Windows settings** opens the Windows network settings, for the manual way above. It stays on those two pages when there is no warning (at the bottom, with a line reminding that the network must be Private on both PCs), for the machine that still cannot be found or does not answer.

The warning goes away a few seconds after the profile is changed, by either way. Both PCs need it: the button changes this PC only. The warning has limits:

- It only looks at networks on a hardware adapter (Ethernet, Wi-Fi, a USB adapter). A VPN, Hyper-V or WSL network is ignored, because it is often Public while the local network is Private. If the local network goes through a virtual adapter (a Hyper-V external switch), there is no warning.
- It does not read the firewall rules. With a [broader rule](#broad-firewall-rules) that lets Hyphen through on the Public profile, the warning is shown although pairing works.
- It only knows about this PC: the profile of the other machine is shown on that machine.

## 5. First launch and pairing

1. Launch Hyphen from the Start menu. The icon appears in the notification area (grey: no machine connected). If the machine is in no group, the window opens on **Join a group**.
2. On the first PC (A): icon menu > **Add a machine…**, then **Show a code**. A 6-digit code is displayed; it is valid for 2 minutes. The first code creates the group: do this on one PC only, and never on the PC being added (a PC that has a group, even alone in it, must leave it before it can join another).
3. On the second PC (B): **Join a group…**, choose A in the list of detected machines (or enter its address, for example `192.168.1.20` or `office-pc:47600`), then enter the code.
4. **B joined the group.** is displayed on A. The icon turns green on both sides.

On subsequent launches, the machines reconnect on their own.

By default the application uses the first of your preferred Windows display languages that it offers (English or French), and English if it offers none of them. To choose the language yourself, pick it in the **Language** list of the **Settings** page (**Same as Windows**, **English** or **Français**) and click **Save**: it applies at once, without a restart.

Each Windows user of a PC runs their own Hyphen, with their own data folder. Two users signed in at the same time cannot share a UDP port: the second Hyphen to start shows a message naming the port in use and the `config.toml` in which to choose another one.

## 6. Updates and policy keys

The release version checks for updates 60 s after startup, then every 24 h. It downloads the installer, verifies its signature, then offers **Install update x.y.z** in the icon menu. Updates can be disabled:

- by the user, with the **Install updates automatically** checkbox in the settings;
- by IT, with the value `DisableUpdates` = 1 (DWORD) under `HKLM\Software\Policies\Hyphen`. The same value under `HKCU\Software\Policies\Hyphen`, also deployed by IT (a standard account cannot write under `Policies`), has the same effect for a single user.

The commands, the exact effect and how versions are released are described in [`releasing.md`](releasing.md) (steps 5 and 4), with one accepted risk: between the signature check and its start, the downloaded installer sits in your temporary folder, where a program already running under your account could replace it.

A second policy value, `DisableLargeFiles` = 1 (DWORD), goes under the same key, in `HKLM` or `HKCU`. It turns large files off (§11): the **Large files: above this size, offer them for pasting in File Explorer** box is unticked and greyed out, with **Set by your organization's policy.** Only the DWORD value `1` counts. The application and the `hyphen` tool read it once, at start: a change applies at the next start. See [`releasing.md`](releasing.md), step 5.

## 7. Automatic startup

The **Start Hyphen at sign-in** checkbox in the settings is checked by default. It writes, for the user only, the value `Hyphen` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, with the data `"<program folder>\hyphen-app.exe" --demarrage`. At session startup, the application then sits in the notification area without opening a window.

Check:

```powershell
Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen
```

Unchecking the box and saving removes the value.

## 8. Uninstall

1. Quit Hyphen (icon menu > **Quit**).
2. Settings > Apps > Installed apps > Hyphen > Uninstall (no administrator rights are requested).

The uninstaller also removes the `Hyphen` automatic startup value from `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (NSIS hook `crates/hyphen-app/windows/hooks.nsh`): Windows no longer tries to launch a deleted program. Check: `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Hyphen` reports that the property does not exist. If an update goes through this same uninstaller, the relaunched application writes the value again at startup, as long as the **Start Hyphen at sign-in** checkbox is checked.

The uninstaller's **Delete the application data** checkbox only removes the folders specific to WebView2 and Tauri (`%LOCALAPPDATA%\fr.hyphen.desktop`, `%APPDATA%\fr.hyphen.desktop`). It **never touches** `%LOCALAPPDATA%\HyphenData\`: the identity, the group and the settings remain, and a reinstallation finds the group again (except a 0.1.x group, which 0.2.0 no longer uses: see [Upgrading from 0.1.x](upgrading.md)).

To erase everything:

1. before uninstalling, leave the group (**Machines** > **Leave the group**), or revoke the machine from another one;
2. after uninstalling, delete the `%LOCALAPPDATA%\HyphenData` folder;
3. as administrator, remove the firewall rule (`Remove-NetFirewallRule -DisplayName "Hyphen"`).

## 9. `hyphen`, the diagnostic tool

`hyphen.exe` (command line, see [cli.md](cli.md)) is **not installed**: it is a diagnostic and development tool, built with `cargo build --release -p hyphen-cli`. It uses the same data folder as the application and cannot run at the same time as it, except with another folder (`hyphen --data-dir <folder> --port <other port>`). Launched from another folder, it needs its own firewall rule (see [cli.md](cli.md)).

## 10. Rich formats (HTML, RTF)

Hyphen passes HTML and RTF on as they were copied: it does not filter their content. They can contain links to external images or pages (loaded by the application that pastes, which reveals your address to the site concerned) and, for RTF, objects or fields that some word processors interpret. A compromised machine of the group could take advantage of this. If you often paste into applications that interpret these formats, or if you trust one member of the group less, turn on **Text only** in the settings: only plain text is then sent and accepted.

## 11. Large files and the Mark-of-the-Web

Each machine has its own size limit for copied files: **Maximum size of files pasted anywhere, and of large images (MiB, 1 to 50)**, 50 by default. The total size of a copy is compared with the limits of both the sending and the receiving machine:

- an **ordinary copy** is within **both** limits, and can be pasted into any application;
- a **large copy** is over **either** limit. A machine whose copy is over its own limit sends no content hashes, so every receiver treats that copy as large, even if it is within the receiver's limit.

A large copy can be pasted in a File Explorer window or on the Desktop only; other applications have not been tested. Nothing is transferred until you paste, there is no size limit, and a copy holds at most 10,000 items. The **Large files: above this size, offer them for pasting in File Explorer** box, ticked by default, turns this on or off. The [sharing guide](sharing.md#large-files) describes how these pastes behave.

**Not every pasted file is marked as coming from the Internet.** Windows adds the Mark-of-the-Web to downloaded files, so that SmartScreen and Office Protected View can warn you before they are opened.

- The files received from an **ordinary copy** all carry the mark.
- For a **large copy**, File Explorer marks **only the files at the root of the paste**. Files **inside a pasted folder are never marked**, and Hyphen cannot mark them: it does not know where you paste. Windows then treats them like files created on this PC. This includes a copy that is within this machine's limit but over the sender's.

Treat the files of a large pasted folder with the same care as a download. To check a file: `Get-Content -LiteralPath <file> -Stream Zone.Identifier` shows `ZoneId=3` if it is marked, and reports an error if it is not.

**For IT.** Where every received file must carry the mark, turn large files off with the `DisableLargeFiles` policy (§6) on every machine that receives files. Users can also untick the box themselves. Turning it off only on sending machines is not enough: they then stop sending copies over their own limit, but a copy within the sender's limit and over a receiver's would still be pasted there as large files.
