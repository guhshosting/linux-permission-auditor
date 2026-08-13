# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project's version number is centralized in
`include/lpa/Version.hpp`.

## [1.0.0] - 2026-08-12

### Added

- Initial release of `linux-permission-auditor`.
- Commands: `audit`, `report`, `files`, `suid`, `sgid`, `world-writable`,
  `version`.
- Read-only filesystem traversal with symlink safety (not followed by
  default; `--follow-symlinks` with cycle detection), mount-boundary
  awareness (`find -xdev` semantics by default; `--cross-filesystem` to
  opt in), and default exclusions for `/proc`, `/sys`, `/dev`, `/run`
  (extendable via `--exclude`).
- Permission analysis engine covering SUID/SGID/sticky bits,
  world-writable files and directories, ownership (including unresolvable
  UID/GID), sensitive well-known files (`/etc/shadow`, `/etc/sudoers`,
  SSH keys, etc.), and POSIX ACL entries that broaden access.
- Conservative, context-aware severity classification (`CRITICAL` /
  `WARNING` / `INFO`) with a curated knowledge base of common system
  locations and recognized SUID binaries to avoid false positives.
- Per-finding recommendation text, kept separate from observed facts.
- Text (with auto-disabling ANSI color), JSON, and Markdown output
  formats.
- POSIX ACL detection via the real `libacl` API, isolated behind an
  abstraction with a no-op fallback backend when unavailable.
- Custom dependency-free unit test harness and fixture-based unit tests;
  integration tests driving the compiled binary against a realistic
  fixture tree.
- Debian and RPM packaging (binary + man page only; no daemon or service).
- `README.md`, `docs/ARCHITECTURE.md`, and a man page
  (`man/linux-permission-auditor.1`).
