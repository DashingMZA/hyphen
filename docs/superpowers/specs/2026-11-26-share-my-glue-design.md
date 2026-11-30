# share-my-glue — v1 Specification

Date: 2026-11-26 · Status: draft, to be validated

## 1. Intent

Copy something (text, image, file) on one machine and paste it on another machine of the same group, with the usual shortcuts (Ctrl+C / Ctrl+V), without going through a third-party cloud.

Existing tools do not cover this need:

- The Windows cloud clipboard does not transfer files and goes through Microsoft.
- Mouse Without Borders handles a single file, on Windows only.
- Deskflow does not transfer files.
- KDE Connect only transfers text through the clipboard.

Copying and pasting files is therefore the real added value.

### Roadmap

| Version | Content |
|---|---|
| **v1** | Shared clipboard Windows ↔ Windows, local network, text, images and files |
| **v1.5** | Shared keyboard and mouse, provided by **Deskflow installed alongside** (no in-house development, see §9) |
| **v2** | Linux ↔ Windows (X11 and Wayland) |
| **Later** | Remote machines (outside the local network, across NAT) |

## 2. Goals, non-goals, anti-goals

**v1 goals**

- Text copied on A can be pasted on B in less than 300 ms on a local network.
- Copied images (screenshot, image from a browser) can be pasted on B.
- Files and folders copied in File Explorer on A can be pasted in File Explorer on B, up to **50 MB in total** (user's decision: a low cap rather than virtual files in v1).
- Pairing is explicit, encryption is end-to-end and each machine can be revoked individually.
- A group gathers **the machines of a single person** (user's decision), up to 10 machines.
  - *Amendment, 2026-11-30 (v0.2.0):* a full group of 10 refuses new machines and never pushes one out; simultaneous pairings on machines that cannot see each other can exceed 10, and above 16 nothing is shared until machines are removed.

**v1 non-goals**

- Linux and macOS (planned for v2).
- Machines outside the local network.
- Files larger than 50 MB: virtual files, with no cap, are planned for **v1.1** (see §6.4).
- Groups shared between several people.
- Clipboard history.
- Drag and drop between machines.
- Mobile.

**Anti-goals**: the tool is a failure, even if it "works", if it:

- leaks passwords copied from a password manager;
- lets an unapproved machine read or write the clipboard;
- freezes File Explorer or an application at paste time;
- fills the disk or uses the network without the user having pasted anything;
- requires administrator rights for day-to-day operation.

## 3. Constraints and assumptions

- **Personal use**: the machines of a single person, with no commercial distribution.
- **A single local network**: all machines are on the same subnet (confirmed by the user). mDNS discovery is enough; manual entry of an IP address remains a fallback.
- **Windows 11** workstations only (*author's choice*: Windows 10 support ended in October 2025), including managed Windows 11 Enterprise workstations. The firewall, antivirus/EDR and group policies may restrict the tool.
- The tool runs in the user's session, without elevated privileges.
- **Per-user installation** (*author's choice*), in `%LOCALAPPDATA%`, so that updates do not require elevation.
- **Per-program firewall rule**, not per-port. It therefore survives a port change. It is created once with elevation, or deployed by IT (GPO/Intune), because local rule merging is often disabled on managed workstations.
- **Out of v1 scope** (*author's choice*): RDP sessions and multi-session machines. A single instance per machine.
  - *Amendment, 2026-11-29:* since v0.2.0 the single-instance guard is a per-user lock file in the data folder (`instance.lock`), not one per machine. Another Windows user's instance is met only at the UDP port.
- The stack must remain portable to Linux without rewriting the core.

## 4. Approaches considered

| Approach | Summary | Verdict |
|---|---|---|
| A. Fork Deskflow | Add files to Deskflow's clipboard (C++, GPL-2.0) | Rejected: the hard part (on-demand files on Windows) remains untouched. The protocol is not designed for large volumes, the server/clients model does not fit, and the fork would have to be maintained under the GPL. |
| B. Write everything, keyboard/mouse included | A single integrated product | Rejected for now: keyboard/mouse represents several months of work, especially with Linux. |
| **C. Dedicated clipboard tool, Deskflow alongside for keyboard/mouse** | We only develop what is missing | **Chosen by the user.** |

**Stack chosen by the user: Rust.** C# was faster for v1 alone, but weak for Linux in v2. Go is uncomfortable with COM on Windows.

## 5. Architecture

```
┌──────────────────────── Machine A ─────────────────────────┐
│  Tauri (notification icon + settings window)               │
│        │                                                    │
│  smg-core (Rust library, no interface)                     │
│   ├─ clipboard/  per-OS adapter (v1: Windows)              │
│   ├─ protocol/   versioned Protobuf messages               │
│   ├─ transport/  QUIC (quinn) + mutual TLS 1.3 (rustls)    │
│   ├─ discovery/  mDNS                                      │
│   ├─ pairing/    PAKE (SPAKE2) + certificate pinning       │
│   ├─ transfer/   sending and receiving files               │
│   └─ store/      identity, peers, settings (DPAPI)         │
└─────────────────────────────────────────────────────────────┘
          ▲ QUIC/TLS, UDP, configurable port ▼
                      Machine B, C, …
```

- **A single process in v1**: the Tauri application hosts the core. *Author's choice*: it is simpler than a separate service, and the clipboard belongs to the user's session anyway. The core remains a separate crate, testable without an interface and reusable in v2.
- **Mesh topology**: each machine connects directly to each known peer. There is neither a central server nor a master machine.
- **One instance per machine** (global named lock). RDP and multi-session sessions are out of v1 scope.
  - *Amendment, 2026-11-29:* since v0.2.0 the single-instance guard is a per-user lock file in the data folder (`instance.lock`), which replaces the global named lock.
- **WebView created on demand**: the application normally runs as a notification icon, without a WebView. The settings window is created when opened and destroyed when closed, to stay within the memory budget.

### Anticipated crates

`windows` (Win32/COM API), `tokio`, `quinn`, `rustls`, `rcgen` (self-signed certificates), `spake2`, `mdns-sd`, `prost`, `zeroize`, `tracing`, `tauri` 2 (with its updater and autostart plugins). The builder may substitute an equivalent crate if they justify it.

## 6. Behaviour

### 6.1 Lifecycle of a copy-paste

1. The user copies on A. A receives `WM_CLIPBOARDUPDATE` (via `AddClipboardFormatListener`).
2. A reads the available formats and applies the filters of §6.5.
3. A sends an **offer** to all connected peers. The content of the offer depends on the type:
   - **text and small images (≤ 2 MB)**: the content is attached directly to the offer. *Author's choice*: the threshold goes from 10 to 2 MB to limit what is sent to every peer on each copy;
   - **files, folders and large images**: only the metadata (names, sizes, hash) is sent.
4. B receives the offer and places it in its local clipboard:
   - **attached content**: it is placed directly;
   - **files**: B declares `CF_HDROP` with **delayed rendering** (see §6.4).
5. At paste time on B, Windows requests the data. For a file, B then downloads its content from A.

**Conflict rule**: the last offer received or the last local copy wins. There is no merging.

### 6.2 Formats supported in v1

| Windows format | Transmission |
|---|---|
| `CF_UNICODETEXT` | Attached to the offer |
| `HTML Format` | Attached to the offer (accompanies the text when present) |
| `Rich Text Format` | Attached to the offer |
| `CF_DIBV5` / `PNG` | Normalised to PNG for transport, attached to the offer up to 2 MB, otherwise on demand |
| `CF_HDROP` (files and folders) | Metadata in the offer, content on demand |

Other formats are ignored. The pivot format is independent of Windows (UTF-8 text, HTML, RTF, PNG, file list), to prepare for v2.

Amendment (milestone 2): Images > 2 MB: notification in milestone 2, on-demand transfer in milestone 3.

### 6.3 Loop prevention

When B writes received content to its clipboard, it adds a private format `ShareMyGlue.Origin` (the offer identifier) and records the sequence number (`GetClipboardSequenceNumber`). An update carrying this marker or this number is not rebroadcast.

### 6.4 Files: delayed rendering (v1) and virtual files (later)

- **v1 — `CF_HDROP` with delayed rendering.**
  - B calls `SetClipboardData(CF_HDROP, NULL)`.
  - On paste, B receives `WM_RENDERFORMAT`. It then downloads the files into a temporary folder specific to the offer, then provides the local paths.
  - So data is transferred only to the machine that pastes, and only at paste time.
  - The download blocks the pasting application. Hence the **50 MB cap**, about 0.5 s over gigabit and 4 s over Wi-Fi. A maximum delay of 10 s is added: beyond it, the paste fails cleanly and a notification explains why.
- **Risk to be cleared by a spike before any development.** Some applications may request rendering without a paste taking place:
  - the Win+V history, normally avoided by the `CanIncludeInClipboardHistory = 0` marker;
  - clipboard managers, normally avoided by `ExcludeClipboardContentFromMonitorProcessing`;
  - File Explorer when a context menu opens.

  The spike confirms these assumptions instead of starting from the worst case.
  - **Fallback if the spike fails**: immediate transfer when the offer is received, with the same 50 MB cap. Beyond it, nothing is transferred and pasting shows a notification.
- **Application shutdown**: when the clipboard owner closes (including on a restart after an update), Windows sends `WM_RENDERALLFORMATS`. The application **downloads nothing** in this case: it clears unrendered remote offers from the clipboard before closing.
- **v1.1 — virtual files** (`CFSTR_FILEDESCRIPTORW` / `CFSTR_FILECONTENTS` via OLE `IDataObject`). File Explorer then downloads on its own thread, with its progress bar, which allows cancellation and lifts the cap. Out of v1 scope. The v1 protocol (metadata in the offer, content on demand as a stream) is designed to serve as is in v1.1.
- **Cleanup of received files**: the temporary folder is purged when a new offer replaces the previous one, and at the latest 24 h after receipt.
- **Source availability**: if A is shut down or has copied something else in the meantime, the paste on B fails with a notification. A keeps an offer available as long as it is the current content of its clipboard.

### 6.5 Source filters

A does **not** broadcast in the following cases:

- The content carries one of the markers set by password managers (KeePass, 1Password, Bitwarden as a desktop application…):
  - `ExcludeClipboardContentFromMonitorProcessing`;
  - `Clipboard Viewer Ignore`;
  - `CanIncludeInClipboardHistory` set to 0;
  - `CanUploadToCloudClipboard` set to 0.
- The originating application is in a configurable exclusion list (for example `KeePass.exe`). This check is **best-effort** and is not a security measure: `GetClipboardOwner` often returns NULL or an intermediate window.
- Sharing is paused (toggle in the notification icon).
- The content exceeds the caps (files > 50 MB in total, more than 10,000 entries). A notification informs the user on A.

Received content is placed on B with `CanIncludeInClipboardHistory = 0` and `CanUploadToCloudClipboard = 0`. It therefore ends up neither in the Win+V history nor in the Microsoft cloud.

**Expiry of received text** (user's decision). The browser extensions of password managers set no marker; those passwords therefore pass the filters above. To compensate:

- On the **receiving** machines, received text is removed from the clipboard **60 seconds** after receipt, if it is still the current content (checked by sequence number and the `ShareMyGlue.Origin` marker).
- The source machine is not affected.
- Setting enabled by default, duration configurable from 10 s to 10 min, or can be disabled.
- Received images and files are not affected.
- If the user has copied this text again locally on B, it is no longer received content and it is not cleared.

### 6.6 Discovery, pairing, group

- **Discovery**: mDNS (`_sharemyglue._udp.local`) announces the machine's name, its port and the fingerprint of its public key. Discovery grants no trust: a discovered but unpaired peer is ignored.
- **Manual entry**: an IP address or a host name can be entered, because mDNS does not cross subnets and VLANs (for example separate wired and Wi-Fi networks).
- **Identity**: on first launch, each machine generates an Ed25519 key pair and a self-signed certificate. The private key is stored encrypted with DPAPI in `%LOCALAPPDATA%`, **never in the roaming profile**: with FSLogix or a roaming profile, two machines would otherwise inherit the same identity.
- **Separate pairing mode**: a machine being paired is not pinned yet. This mode therefore uses a separate QUIC ALPN (`smg-pair/1`), is accepted only while a code is displayed, and binds the SPAKE2 key to the fingerprints of both certificates. Since the `spake2` crate has not been audited, the builder may replace it with an audited PAKE implementation if they find one, for example CPace or OPAQUE.
  - *Amendment, 2026-11-30 (v0.2.0):* the ALPNs are `hyphen/2` (sync) and `hyphen-pair/2` (pairing); `hyphen-pair/1` is only recognised, to name an outdated (0.1.x) machine.
- **Initial pairing**, between a new machine N and a group member M:
  1. M displays a 6-digit code valid for 2 minutes.
  2. The user enters this code on N.
  3. A SPAKE2 exchange derived from this code authenticates the exchange of certificates.
  4. Each machine pins the other's certificate.
  5. Failures: 3 attempts per code. Beyond that, the code is invalidated.
- **Extension to the group** (*author's choice, to be validated*):
  1. Once N is paired with M, M sends the other members a **signed introduction** of N.
  2. The other members accept it automatically and display a notification ("N a rejoint le groupe via M", "N joined the group through M").
  3. This avoids doing n×(n−1)/2 manual pairings, at the cost of transitive trust (see §8, threat M4).
- **Revocation**: any member can remove a machine. The signed revocation is propagated and persisted by all. A revoked machine is refused at connection.
- **Member list** (*author's choice*): it is a signed, versioned log of introductions and revocations, exchanged on each connection. A machine that was offline catches up this way.
  - In case of conflict, a revocation always wins over an introduction.
  - Revoking a machine **does not cancel** the introductions it made, but they are flagged in the peer list for manual review.
  - A machine cannot revoke itself, nor revoke the last other machine of the group.
  - *Amendment, 2026-11-30 (v0.2.0):* the log is a signed graph (each entry names the entries its signer saw); an entry counts only if its signer was a member in its own past. Removals are permanent: a removed or stolen key can never add a machine or come back, but can still remove others by naming an old state of the group. Introductions made by a revoked machine stay only if the revocation had seen them (they are flagged); the others are cancelled. With "require direct pairing", changes from machines this one has not approved wait. A new identity first signs the old one's permanent retirement (a self-revocation, which applies on every machine and has no last-machine rule).
- **Connections**: QUIC on a configurable UDP port (default 47600), mutual TLS 1.3, certificate checked against the pinned list. There are no certificate authorities.

### 6.7 Interface

- **Icon in the notification area**, with three states: active, paused, no peer connected.
- **Icon menu**:
  - pause or resume;
  - view the connected machines;
  - **Ajouter une machine** ("Add a machine", shows the code);
  - **Rejoindre un groupe** ("Join a group", code entry);
  - Settings;
  - Quit.
- **Settings**:
  - machine name;
  - port;
  - caps;
  - per-application exclusions;
  - autostart;
  - peer list with revocation.
- **Windows notifications**: paste failed, content too large, new machine in the group, machine revoked.

### 6.8 Errors and robustness

| Situation | Behaviour |
|---|---|
| Peer disconnected | Reconnection with exponential backoff (1 s → 60 s) |
| Network change or sleep | Rediscovery and reconnection on wake-up |
| Pasting an offer whose source has disappeared | Clean failure and notification, with no blocking beyond the maximum delay |
| Clipboard locked by another application (`OpenClipboard` fails) | Short, bounded retry |

## 7. Non-functional requirements

- **Text latency**: < 300 ms end to end on a local network.
- **File throughput**: ≥ 80% of the available network throughput.
- **Idle consumption**: CPU ≈ 0% and memory < 50 MB, settings window closed. The WebView exists only while the settings window is open.
- **Message size**: 16 MB maximum for a control message. Files go through dedicated QUIC streams, so that a transfer never blocks text.
- **Protocol compatibility**: each protocol version is announced on connection. Two different minor versions remain compatible; an incompatibility is refused with a clear message.
  - *Amendment, 2026-11-30 (v0.2.0):* 0.1.x and 0.2.0 machines fail at the TLS handshake (no common ALPN) without a message; only a pairing attempt between them is explained.
- **Logs**: metadata only (types, sizes, peers), **never content**.
- **Distribution**: signed installer, per-user installation. Automatic updates are signed (Tauri signing key) and verified before installation. They can be disabled by a setting or a policy registry key, for workstations where IT deploys itself through Intune.
- **Code signing and update server**: open question, see §12.

## 8. Security analysis

### 8.1 What we protect

- The clipboard content: passwords, tokens, customer data, documents.
- The integrity of what the user pastes.
- The machines' identity keys.
- The availability of the workstation (disk, File Explorer).

### 8.2 Threats and mitigations

| # | Threat | Mitigations |
|---|---|---|
| M1 | **Intruder on the local network** who eavesdrops or impersonates a peer (mDNS spoofing, man-in-the-middle attack) | Mutual TLS 1.3 with pinned certificates. mDNS grants no trust. PAKE pairing: an active attacker cannot guess the code offline, and only has 3 attempts. |
| M2 | **Leak of copied secrets** (passwords) to all machines | Exclusion formats honoured (§6.5), per-application exclusion list, pause button. Received text expires after 60 s, which covers browser extensions that set no marker. No persistent history. Received content is excluded from Win+V and the cloud. Sensitive buffers are wiped after use (`zeroize`). |
| M3 | **Compromised group machine** (malware on a workstation) | It can read everything copied elsewhere and inject content, for example replace a command or an IBAN at paste time ("pastejacking"). Mitigations: immediate revocation, optional "content received from X" notification, sharing that can be enabled peer by peer. **Accepted residual risk**: it is the very nature of a shared clipboard. |
| M4 | **Transitive trust**: a compromised member introduces a malicious machine | Risk reduced, because a group only gathers the machines of a single person. Notification on all machines on each arrival, and revocation possible by all. A "require direct pairing" setting disables introduction. *Amendment, 2026-11-30 (v0.2.0):* with that setting, introduced machines are still introduced but get no sharing, and their group changes wait for approval (a machine's retirement of its own old identity excepted). |
| M5 | **Booby-trapped received file** | Sanitised file names: rejection of `..`, absolute paths, reserved names (`CON`, `NUL`…), alternate data streams (`:`) and control characters. Writing confined to the offer's temporary folder. The **Mark-of-the-Web** (`Zone.Identifier`, Internet zone) is set on each received file, so that SmartScreen and Office warnings apply. The antivirus scans the file normally. |
| M6 | **Saturation**: disk filled, bursts of offers, giant image | Size and entry-count caps, checked on the sender side **and** on the receiver side. Disk space check before download. Dimension limit for decoded images. Per-peer offer rate limit. |
| M7 | **Malformed network data** | Rust (no memory errors), Protobuf with a maximum size, image decoding by a maintained Rust library. Fuzzing of the message decoder in CI. |
| M8 | **Theft of a machine's private key** | DPAPI: the key can only be read by the same Windows user. If a workstation is stolen, the machine is revoked from another one. *Amendment, 2026-11-30 (v0.2.0):* a revoked key can still remove machines; if it may be used, leave the group on every machine and create a new one. |
| M9 | **Exposed network surface** | Listening only on the "Private" and "Domain" network profiles. The per-program firewall rule is restricted to the local subnet. No clipboard data is exchanged before TLS authentication against a pinned certificate. The only exchange with an unpinned machine is pairing mode (§6.6), open only while a code is displayed. |
| M10 | **Malicious update** | Signed updates, verified before installation, over an HTTPS channel. Binary signed with a code signing certificate. |
| M11 | **Enterprise compliance** (managed Windows 11 Enterprise workstations) | On these workstations, copying data between machines can bypass a data loss prevention (DLP) or classification policy. **To be validated with the IT/security team before deployment.** A "text-only" mode is planned for workstations where files are forbidden. |

### 8.3 On the Deskflow side (v1.5)

- **The nature of the risk changes**: Deskflow gives a machine the power to **type on the keyboard** of the others, which amounts to a full takeover. The Deskflow server becomes a valuable target.
- **Mandatory measures**:
  - enable TLS and check the certificate fingerprint on the first pairing;
  - disable Deskflow's clipboard sharing, to avoid conflicts with share-my-glue;
  - do not expose it outside the local network.
- **Service mode**: making it work on the lock screen and UAC windows requires service mode, with elevated privileges. Enable it only if necessary.

### 8.4 For later (remote machines)

- Going through the Internet adds relays. With end-to-end QUIC/TLS, a relay only sees ciphertext, like `iroh`, to be evaluated.
- M6 (relay abuse) and M9 (no more "local subnet" to rely on for protection) will have to be revisited.

## 9. Integration with Deskflow (v1.5)

- **No code** in v1.5: a documentation page explains how to install and configure Deskflow (TLS enabled, clipboard disabled, screen layout).
- **Optional**: share-my-glue detects whether Deskflow is installed and reminds the user to disable its clipboard sharing.

## 10. Delivery and verification

1. **Spike (2 to 3 days, throwaway)**:
   - check delayed rendering of `CF_HDROP` with File Explorer, Win+V enabled, Office, Outlook, Teams, a browser and a clipboard manager;
   - measure the actual blocking time for 50 MB;
   - check that a QUIC/UDP stream gets through between two workstations on the network.

   The result chooses between nominal §6.4 and the fallback.
2. **Milestone 1**: identity, pairing, transport, discovery, text. Integration tests with two instances on the same machine (different ports).
3. **Milestone 2**: HTML, RTF and images.
4. **Milestone 3**: files and folders.
5. **Milestone 4**: complete interface, installer, update, hardening (fuzzing, manual test matrix on two real PCs).

**Manual test matrix**: Notepad, Word, Excel, Outlook, Teams, Chrome, Edge, File Explorer and the Snipping Tool. Each application is tested as source and as destination, with Win+V enabled then disabled.

## 11. Left to the builder

- The organisation of crates and modules beyond the split of §5.
- The precise choice of an equivalent crate (for example for mDNS or image decoding).
- The exact format of the Protobuf messages, within §6 and the versioning rules.
- The visual design of the settings window.
- The choice between MSI and NSIS.

## 12. Open questions

- **Code signing**: is a certificate available? Where to host the update server? This only blocks milestone 4.
- **UDP/QUIC on the managed network**: to be checked during the spike. If it is blocked, add a TCP + TLS fallback.
- **DLP policy** on managed workstations (M11): to be validated with IT before deployment.
