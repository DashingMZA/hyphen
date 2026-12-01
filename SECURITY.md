# Security policy

Hyphen moves clipboard content and files between machines and pairs them with a short code, so
security reports are taken seriously.

## Supported versions

Only the latest released version receives security fixes. Installed apps update themselves
through signed updates (see [`docs/releasing.md`](docs/releasing.md)).

| Version | Supported |
|---|---|
| 0.2.x (latest) | yes |
| older (0.1.x included) | no |

Known risks that are accepted rather than fixed are listed in [`docs/known-risks.md`](docs/known-risks.md).

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/jchable/hyphen/security/advisories/new)
(repository "Security" tab, "Advisories", "Report a vulnerability").

Please include:

- the affected version and Windows build;
- what an attacker needs (same network, a paired machine, a revoked machine, local access…);
- steps to reproduce, or a proof of concept;
- the impact you expect.

You can expect an acknowledgement within 7 days and an assessment within 30 days. We will agree
with you on a disclosure date once a fix is available, and credit you in the advisory unless you
prefer otherwise.

## Scope

In scope, for example:

- pairing (6-digit code, attempt limits), group membership log, revocation;
- transport: QUIC with mutual TLS, peer authentication;
- message, file-list and clipboard-format decoding;
- received files: path validation, Mark-of-the-Web, the `recus` folder;
- clipboard content leaking (logs, Windows clipboard history, excluded password managers);
- the updater: signature and version checks, `latest.json` handling;
- the installer and its firewall rule.

Out of scope: attacks that need administrator rights or full control of the user's account on a
group member, and networks in the Windows "Public" profile (Hyphen documents that it must not be
used there).
