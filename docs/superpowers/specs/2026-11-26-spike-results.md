# Spike results (Task 0)

Document to be completed by a person in front of two Windows 11 PCs. The spikes are throwaway: they decide
(1) the file pasting mechanism (plan 3) and (2) whether UDP/QUIC is viable on the network (Task 4).

Measurement date: _to be completed_ — Machines: _to be completed_ — Network: _to be completed_

## How to run

Build (already done, redo if needed):

```powershell
cd E:\Sources\share-my-glue\spikes\delayed-render ; cargo build --release
cd E:\Sources\share-my-glue\spikes\quic-echo      ; cargo build --release
```

### Delayed rendering (`delayed-render`)

A single PC. Pick any file to offer (for example `C:\temp\test.txt`), then run, for each
delay of 500, 4000 and 10000:

```powershell
E:\Sources\share-my-glue\spikes\delayed-render\target\release\delayed-render.exe --delay-ms 500 --file C:\temp\test.txt
E:\Sources\share-my-glue\spikes\delayed-render\target\release\delayed-render.exe --delay-ms 4000 --file C:\temp\test.txt
E:\Sources\share-my-glue\spikes\delayed-render\target\release\delayed-render.exe --delay-ms 10000 --file C:\temp\test.txt
```

The console logs each `WM_RENDERFORMAT` (time and foreground process), `WM_RENDERALLFORMATS` and
`WM_DESTROYCLIPBOARD`. Ctrl+C closes the window cleanly (row "Close the spike while the offer is
pending"). Redo the matrix with the Win+V history enabled, then disabled
(Settings > System > Clipboard).

### QUIC (`quic-echo`)

PC A (server) then PC B (client), wired then over Wi-Fi. Allow `quic-echo.exe` in Windows Firewall
(inbound UDP) on PC A if a prompt appears.

```powershell
# PC A
E:\Sources\share-my-glue\spikes\quic-echo\target\release\quic-echo.exe server --port 47600

# PC B
E:\Sources\share-my-glue\spikes\quic-echo\target\release\quic-echo.exe client <ip-de-A>:47600
```

A displayed throughput means QUIC gets through. "délai dépassé : UDP probablement bloqué" ("timed out: UDP probably blocked", after 10 s) means UDP is blocked.

## Paste matrix

For each row, note whether `WM_RENDERFORMAT` fires and what the application does while waiting.

### `--delay-ms 500`

| Action | With Win+V enabled | With Win+V disabled |
|---|---|---|
| No action for 60 s | | |
| Open the Win+V history | | |
| Right-click in a File Explorer folder, without pasting | | |
| Ctrl+V in File Explorer | | |
| Ctrl+V in Word, Excel, Outlook (attachment), Teams | | |
| Ctrl+V in a file upload field in Chrome and Edge | | |
| An installed clipboard manager (Ditto) | | |
| Close the spike while the offer is pending | | |

### `--delay-ms 4000`

| Action | With Win+V enabled | With Win+V disabled |
|---|---|---|
| No action for 60 s | | |
| Open the Win+V history | | |
| Right-click in a File Explorer folder, without pasting | | |
| Ctrl+V in File Explorer | | |
| Ctrl+V in Word, Excel, Outlook (attachment), Teams | | |
| Ctrl+V in a file upload field in Chrome and Edge | | |
| An installed clipboard manager (Ditto) | | |
| Close the spike while the offer is pending | | |

### `--delay-ms 10000`

| Action | With Win+V enabled | With Win+V disabled |
|---|---|---|
| No action for 60 s | | |
| Open the Win+V history | | |
| Right-click in a File Explorer folder, without pasting | | |
| Ctrl+V in File Explorer | | |
| Ctrl+V in Word, Excel, Outlook (attachment), Teams | | |
| Ctrl+V in a file upload field in Chrome and Edge | | |
| An installed clipboard manager (Ditto) | | |
| Close the spike while the offer is pending | | |

## Measured throughputs

| Link | Throughput (MB/s) | Notes |
|---|---|---|
| Wired | | |
| Wi-Fi | | |

Additional measurement by the developer (50 MiB, `127.0.0.1`, server and client on the same machine):
190 MB/s (about 1523 Mbit/s) — **local loopback, not representative** of the real network; it only proves
that the binary works.

## Decisions

- **Files**: To be completed — "delayed rendering" (spec §6.4 nominal) or "fallback: transfer on receipt".
  The fallback is required if a render fires without a paste, or if File Explorer freezes at 4000 ms.
- **Transport**: To be completed — "QUIC" or "UDP blocked".
  If "UDP blocked": stop executing the plan; Task 4 must be rewritten for TCP + TLS.

## Preliminary finding (not manual)

Automated test on a single machine: `delayed-render --delay-ms 500` does place the offer, and a
`GetFileDropList` read triggers `WM_RENDERFORMAT` (format 15 = CF_HDROP) then the rendering provided after 500 ms.
This validates the spike, not the matrix above.
