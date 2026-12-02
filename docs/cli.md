# The `hyphen` diagnostic tool

The **Hyphen** application is the normal way to use Hyphen (see [installation.md](installation.md)). `hyphen.exe` is a command-line diagnostic and development tool; it is not installed. Its commands and messages are in English only.

With the application installed, follow [`installation.md`](installation.md) instead of the steps below: the firewall rule there targets `hyphen-app.exe`, and pairing is done from the tray icon menu (**Add a machine…**, **Join a group…**). `hyphen` and the application cannot run at the same time on the same data folder: run `hyphen` with `--data-dir <other folder> --port <other port>` alongside the application.

## Building

You need the stable Rust toolchain (MSVC target):

```
cargo build --release -p hyphen-app
cargo build --release -p hyphen-cli
```

The programs are produced in `target\release\hyphen-app.exe` (the application) and `target\release\hyphen.exe` (the diagnostic tool). The installer is built with `cargo tauri build` (see [`docs/installation.md`](installation.md)).

## First use (`hyphen`)

Run `hyphen.exe` in a terminal on each PC, with the rights of a normal user (no administrator rights are needed to run it).

1. **Firewall (once per PC).** In a terminal opened **as administrator**, allow the program (replace `<path>` with the folder containing `hyphen.exe`):

   ```
   netsh advfirewall firewall add rule name="Hyphen" dir=in action=allow protocol=UDP program="<path>\hyphen.exe" profile=private,domain remoteip=localsubnet
   ```

2. **Check that the network uses the Private profile (on each PC).** Settings > Network & internet > Wi-Fi (or Ethernet) > connected network > Network profile type: **Private**. The firewall rule above only applies to the Private and Domain profiles: on a network with the Public profile, Windows blocks incoming connections. The machines may still detect each other, but `join` then fails for lack of a response. Only choose Private on a trusted network (home, office), never on public Wi-Fi.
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
| `reset-identity` | gives this machine a new identity (asks you to type `yes`); see [Revoked machine](groups.md#revoked-machine) |
| `pause` / `resume` | suspends / resumes synchronisation |
| `help` | shows the help |
| `quit` | quits (Ctrl+C and end of input also work) |

`hyphen` has no command to approve a waiting change or to switch sharing with a machine on or off: use the application for that. It records approvals only for its own pairings (`add`, `join`).

Launch options: `hyphen [--data-dir <folder>] [--port <n>] [--no-mdns] [--verbose]`.

- `--data-dir`: data folder (see [Where the data lives](sharing.md#where-the-data-lives));
- `--port`: UDP listening port for this run only, taking precedence over `config.toml` (47600 by default); it is never written to `config.toml`;
- `--no-mdns`: disables automatic discovery;
- `--verbose`: detailed logs (`debug` level).
