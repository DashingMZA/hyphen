# Deskflow with Hyphen

This guide explains how to share the keyboard and mouse between several PCs with Deskflow, while keeping Hyphen for the clipboard.

## Why Deskflow

Hyphen shares the clipboard, not the keyboard or the mouse. To use a single keyboard and a single mouse on several PCs, Hyphen version 1.5 relies on a separate tool: [Deskflow](https://github.com/deskflow/deskflow). Hyphen contains no keyboard or mouse sharing code: it does not launch Deskflow, does not configure it and never changes its settings. The two programs are independent and complement each other.

Both tools can share the clipboard. Only one of them should do it: Hyphen (see below).

## Installation

Install Deskflow on each PC involved, from an official source:

- the official Deskflow website, or the project's releases page: <https://github.com/deskflow/deskflow/releases>;
- or with `winget search Deskflow`. Check the package identifier and its publisher in the result before installing (`winget install --id <identifier>`), and only install it if it matches the Deskflow project.

Use the same version of Deskflow on all PCs.

## Server and client roles

- The **server** is the PC whose keyboard and mouse are physically used. It types on the other machines.
- The **clients** are the other PCs: they receive the keyboard and mouse from the server.

Choose a single server. Launch Deskflow on the server, choose "Server", then launch Deskflow on each client, choose "Client" and enter the server's address.

## TLS enabled

Enable TLS encryption in the Deskflow settings, on the server and on the clients. Without TLS, what you type on the keyboard (passwords included) travels in clear text over the network.

On first pairing, Deskflow displays the server's **certificate fingerprint**. Compare this fingerprint on both PCs (the one shown on the client and the server's own): they must be identical. If they differ, refuse the connection: another device may be impersonating the server. Only accept a fingerprint after this comparison.

## Clipboard sharing disabled

This is the most important setting. If Deskflow and Hyphen both share the clipboard, each one writes to the clipboard when it receives a copy and they can bounce copies back and forth endlessly.

Disable it **on the Deskflow server**:

- in the interface: in the server settings, uncheck the clipboard sharing option. This is the reliable way: the checkbox maps to the `enableClipboard` key of the `[server]` group in the Deskflow settings file (`%APPDATA%\Deskflow\Deskflow.conf`, or `C:\ProgramData\Deskflow\Deskflow.conf`), and the exact name of this key may change from one version to another;
- or, for Synergy, Barrier and Input Leap, if you use a server configuration file, in the options section:

```text
section: options
    clipboardSharing = false
end
```

The `clipboardSharing` option of a text configuration file applies to Synergy, Barrier and Input Leap; with Deskflow, use the checkbox in the interface.

Restart the Deskflow server after the change. Hyphen then handles the clipboard on its own.

## Screen layout

In the server settings, place the screen icons the way your screens are arranged on your desk: the server PC in the centre, the others to the left, right, above or below. The name of each icon must be exactly the client's screen name (visible in its Deskflow settings). Then move the mouse off the edge of the screen to go from one PC to another.

## Firewall

Deskflow listens on TCP port **24800** by default (check the port in its settings). Allow this port on the server **on the Private network profile only**, never on the Public profile or towards the Internet: the port must only be reachable from the local network. If Windows asks for permission on first launch, uncheck "Public networks".

Never forward this port from your Internet router.

## The risk to be aware of

The Deskflow server can type on the keyboard and move the mouse on the other machines: it is a **full takeover** of each client. Anyone who takes control of the server, or impersonates it to a client, can act as you on those PCs. Hence the instructions above: TLS enabled, fingerprint verified, local network only, and a server protected like full access (session locked when you step away, protected account).

## Service mode (only if necessary)

By default, Deskflow runs in your session and cannot act on the lock screen or on User Account Control (UAC) windows. "Service mode" lifts this limit, but it runs Deskflow with elevated privileges. Do not enable this mode unless you really need it.

## Hyphen's reminder

If Hyphen detects Deskflow (or Synergy, Barrier, Input Leap) installed on the machine, with clipboard sharing enabled or not found, it displays a notification **only once** reminding you to disable this sharing. This detection only reads these tools' settings files and the list of programs installed on the machine (Windows registry, folders in your profile, `ProgramData` and Program Files); it changes nothing.

To see the reminder again, stop Hyphen, open `%LOCALAPPDATA%\HyphenData\config.toml`, set `deskflow_reminder_shown = false`, save, then restart Hyphen: the reminder may appear again, about thirty seconds after startup, as long as the other tool's clipboard sharing is not disabled.
