# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/jchable/hyphen/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/jchable/hyphen/releases/tag/v0.1.0
