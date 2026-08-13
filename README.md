# linux-permission-auditor

A read-only, Linux-only command-line utility that audits filesystem
permissions, ownership, special permission bits (SUID/SGID/sticky), and
POSIX ACLs, and explains *why* a given configuration might matter — without
ever changing anything on disk.

It is intentionally more than a wrapper around `find -perm`: it has a real
analysis engine that distinguishes between genuinely concerning findings and
normal, expected Linux filesystem configuration (e.g. `/tmp` being
world-writable-with-sticky-bit is not a vulnerability).

## Safety philosophy

- **Completely read-only.** linux-permission-auditor never modifies
  permissions, ownership, ACLs, or any other filesystem attribute. It only
  calls `lstat`/`stat`, `readdir`, `readlink`, `getpwuid_r`/`getgrgid_r`, and
  ACL *query* functions. There is no code path that writes to an audited
  file.
- **No false confidence, no false alarms.** Every finding distinguishes an
  observed fact ("mode is 0777") from a judgment ("this directory is missing
  the sticky bit, so any user can delete files owned by others"). Findings
  are conservative — the tool will not call something "vulnerable" unless
  the evidence supports it, and it will never claim a SUID/SGID binary is
  malicious merely because it carries the bit.
- **Context-aware.** Locations that are normally unusual (`/tmp`, `/dev`,
  `/proc`, `/sys`, `/run`, recognized system SUID binaries such as `sudo` or
  `passwd`) are recognized as expected and reported at `INFO` severity
  rather than treated as warnings or critical findings.

## Features

- `audit` / `report` — general-purpose audits with a severity-ranked
  findings list (`report` includes full detail, permission errors, and the
  scan configuration used).
- `files` — a raw, unfiltered inventory of every scanned path (no risk
  analysis), useful for building your own downstream tooling.
- `suid`, `sgid`, `world-writable` — targeted views focused on one category
  of interesting permission state.
- `version` — print the version and exit.
- Human-readable text output (with ANSI color, auto-disabled on non-TTY
  stdout or when writing to a file) as well as structured JSON and Markdown
  output for scripting and reporting.
- Symlinks are never followed by default (the symlink itself is audited);
  `--follow-symlinks` opts in, with cycle detection.
- Mount boundaries are respected by default (comparable to `find -xdev`);
  `--cross-filesystem` opts into crossing into other mounted filesystems.
- POSIX ACL detection via the real `libacl` API (no shelling out to
  `getfacl`) when built with ACL support; degrades gracefully when
  unavailable.
- Designed to scale to large trees: streaming traversal, no unnecessary
  syscalls, no following of symlinks by default, bounded memory use for the
  `audit`/`report`/`suid`/`sgid`/`world-writable` commands.

## Installation

### Build from source

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
sudo cmake --install build
```

This installs `linux-permission-auditor` to `/usr/local/bin` (or your
configured prefix) and the man page to
`/usr/local/share/man/man1/linux-permission-auditor.1`.

### CMake options

| Option              | Default | Description                                     |
|----------------------|---------|--------------------------------------------------|
| `LPA_WITH_ACL`       | `ON`    | Build with POSIX ACL support via `libacl`, if available. Falls back to a stub backend (reports ACLs as "unsupported") if `libacl`/`sys/acl.h` are not found. |
| `LPA_BUILD_TESTS`    | `ON`    | Build the unit and integration test suites.      |
| `LPA_ENABLE_WARNINGS`| `ON`    | Build with `-Wall -Wextra -Wpedantic`.           |

### Packages

See [Packaging](#packaging) below for building `.deb` and `.rpm` packages.

## Requirements

- Linux only. The tool relies on `/proc/self/mountinfo` for mount-boundary
  awareness and refuses to configure on non-Linux systems.
- A C++17 compiler (developed and tested against GCC).
- CMake >= 3.16.
- Optional: `libacl` development headers (`libacl1-dev` on Debian/Ubuntu,
  `libacl-devel` on Fedora/RHEL) for POSIX ACL support. Without it, the tool
  still builds and runs; ACL fields simply report `unsupported`.

## Supported environments

Developed and tested on Debian/Ubuntu-family Linux with `ext4`/`tmpfs`
filesystems, GCC, and `libacl1-dev` installed. The permission model, SUID/
SGID/sticky handling, and mount-boundary logic use standard POSIX/Linux APIs
and are expected to work across mainstream Linux distributions and
filesystems that implement standard Unix permission semantics (`ext4`,
`xfs`, `btrfs`, `tmpfs`, etc.). Filesystems without POSIX ACL support (e.g.
plain `vfat`) are handled gracefully — ACL status is reported as
`unavailable` rather than causing an error.

## Usage

```
Usage: linux-permission-auditor <audit|files|suid|sgid|world-writable|report|version> [PATH] [OPTIONS]
```

```sh
# General audit of the whole filesystem (default path is /)
sudo linux-permission-auditor audit

# Audit a specific directory
linux-permission-auditor audit /opt/myapp

# Full detailed report, including informational findings and scan config
linux-permission-auditor report /srv --format markdown --output /tmp/report.md

# Just the SUID binaries, as JSON, for scripting
linux-permission-auditor suid / --format json | jq '.findings[] | select(.severity=="critical")'

# Raw inventory of a directory tree, no analysis
linux-permission-auditor files /home/alice --format json

# Follow symlinks and cross filesystem boundaries (use with care on /)
linux-permission-auditor audit / --follow-symlinks --cross-filesystem

# Exclude additional paths beyond the built-in defaults
linux-permission-auditor audit / --exclude /mnt --exclude /media
```

### Options

| Option | Applies to | Description |
|---|---|---|
| `PATH` | all scan commands | Root path to scan (default `/`) |
| `--follow-symlinks` | all scan commands | Follow symlinked directories during traversal (cycle-safe) |
| `--cross-filesystem` | all scan commands | Descend into other mounted filesystems instead of stopping at mount boundaries |
| `--exclude PATH` | all scan commands | Exclude `PATH` and everything beneath it; may be repeated |
| `--format text\|json\|markdown` | all scan commands | Output format (default `text`) |
| `--output FILE` | all scan commands | Write output to `FILE` instead of stdout |
| `--verbose` | all scan commands | Print extra progress detail to stderr |
| `--quiet` | all scan commands | Reduce informational detail in text output |
| `--no-color` | all scan commands | Disable ANSI color (also auto-disabled when stdout is not a terminal, or `--output` is used) |
| `-h`, `--help` | global / per-command | Show help |
| `--version` | global | Show version and exit |

## Example output

```
$ linux-permission-auditor audit /opt/example

Linux Permission Auditor 1.0.0

Audit Summary
  Path:               /opt/example
  Files scanned:      184
  Directories:        22
  Permission errors:  0

Findings:
  CRITICAL: 1
  WARNING:  1
  INFO:     3

Critical Findings
  [CRITICAL] SUID executable writable by group/other
    Path: /opt/example/legacy-tool
    Mode 4757, owner root: a non-owner can overwrite this file's
    contents, and the replacement will run with root's privileges the
    next time it is invoked.
    Recommendation: Remove group/other write access (e.g. chmod o-w,g-w)
    or drop the SUID bit if it is not required.

Warnings
  [WARNING] SUID executable found outside common system locations
    Path: /opt/example/tool
    Mode 4755, owner root: this SUID binary lives outside the usual
    system executable directories (/bin, /usr/bin, /usr/sbin, ...),
    which is worth a second look even though nothing else about it is
    unusual.
    Recommendation: Confirm this binary is intentionally installed with
    the SUID bit and is not left over from testing or a compromised
    package.
```

No output values above are hardcoded by the tool — every count, mode, and
severity is produced by the analysis engine against the actual filesystem
state at scan time.

## JSON output

```sh
$ linux-permission-auditor audit /opt/example --format json | jq .
```

```json
{
  "auditor": { "name": "linux-permission-auditor", "version": "1.0.0" },
  "timestamp": "2026-01-01T12:00:00Z",
  "command": "audit",
  "root_path": "/opt/example",
  "scan_configuration": {
    "root_path": "/opt/example",
    "follow_symlinks": false,
    "cross_filesystem": false,
    "exclusions": ["/proc", "/sys", "/dev", "/run"]
  },
  "statistics": {
    "files_scanned": 184,
    "directories_scanned": 22,
    "symlinks_scanned": 3,
    "other_scanned": 0,
    "permission_errors": 0,
    "mount_boundaries_skipped": 0,
    "excluded_paths": 0,
    "scan_duration_ms": 12
  },
  "summary": { "critical": 1, "warning": 1, "info": 3 },
  "findings": [
    {
      "severity": "critical",
      "code": "suid_writable_by_others",
      "title": "SUID executable writable by group/other",
      "details": "Mode 4757, owner root: ...",
      "recommendation": "Remove group/other write access ...",
      "file": {
        "path": "/opt/example/legacy-tool",
        "file_type": "regular",
        "uid": 0,
        "gid": 0,
        "username": "root",
        "groupname": "root",
        "mode_octal": "4757",
        "mode_symbolic": "-rwsr-xrwx",
        "suid": true,
        "sgid": false,
        "sticky": false,
        "size_bytes": 20480,
        "acl": { "status": "none", "entries": [] }
      }
    }
  ],
  "permission_errors": []
}
```

JSON output is a structured document — never human-readable text wrapped in
a string — so it can be piped directly into `jq` or ingested by other
tooling. By default it does not expose anything beyond what is needed to
describe the finding (e.g. it does not print full file contents or attempt
to dump directory listings beyond the audited paths).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed; no CRITICAL or WARNING findings |
| `1` | Scan completed; at least one CRITICAL or WARNING finding was detected |
| `2` | Usage or argument error (bad flag, unknown command, missing value) |
| `3` | Environment or capability error (e.g. the root path does not exist or is inaccessible, or the `--output` file could not be opened) |

Permission-denied errors encountered *during* a scan (e.g. an unreadable
subdirectory) are recorded and reported, but do not by themselves change the
exit code — they are an environmental limitation of the scan, not a finding
requiring action. This makes the tool safe to use in scripts, e.g.:

```sh
linux-permission-auditor audit /srv --format json --output /tmp/audit.json
case $? in
  0) echo "clean" ;;
  1) echo "findings detected — see /tmp/audit.json" ;;
  *) echo "audit could not run" ;;
esac
```

## Default exclusions

The following paths are always excluded from traversal, because they are
pseudo-filesystems or highly dynamic locations where "unusual" permissions
are normal and produce no actionable findings:

- `/proc`
- `/sys`
- `/dev`
- `/run`

Add more with `--exclude PATH` (repeatable). Excluded paths are always
listed in the `report` command's "Scan Configuration" section and in the
JSON `scan_configuration.exclusions` field, so the effective configuration
is never hidden.

## Permission model

linux-permission-auditor interprets the standard 12-bit Unix permission
field (owner/group/other read-write-execute plus SUID, SGID, and sticky)
using the same semantics as `stat(2)` and `chmod(1)`:

- Octal mode is always rendered as 4 digits (e.g. `0644`, `4755`, `1777`).
- Symbolic mode follows `ls -l` conventions, including the special-bit
  letters (`s`/`S` for SUID and SGID depending on whether the corresponding
  execute bit is set, `t`/`T` for sticky).
- SUID, SGID, and sticky are detected independently of file type, but the
  *meaning* the analysis engine assigns to them depends on file type (e.g.
  SGID on a directory means new files inherit the directory's group; SGID
  on a regular file changes the effective group ID at execution).

## ACL behavior

When built with `LPA_WITH_ACL=ON` (the default) and `libacl` is available
at build time, linux-permission-auditor queries POSIX.1e ACLs directly via
`acl_extended_file`, `acl_get_file`, `acl_get_entry`, `acl_get_tag_type`,
`acl_get_qualifier`, and `acl_get_permset`/`acl_get_perm` — it never shells
out to the `getfacl` command-line tool. This is isolated behind a small
internal interface (`include/lpa/Acl.hpp`) with two backends:

- `src/acl/AclLibacl.cpp` — the real implementation, linked against
  `libacl.so` (**this is the one external library dependency this project
  has, and it is optional**).
- `src/acl/AclUnsupported.cpp` — a stub used when ACL support is disabled
  or `libacl`/`sys/acl.h` are not found at configure time; it always
  reports ACL status as `unsupported`.

ACL support is never required: filesystems or builds without it simply
report `"status": "unsupported"` (compiled without support) or
`"status": "unavailable"`/`"error"` (compiled with support, but the
specific filesystem doesn't implement ACLs or the query failed) — this
never fails a scan.

## Limitations

- Linux-only; does not run on macOS, BSD, or Windows.
- Does not audit extended attributes other than POSIX ACLs (e.g. SELinux
  contexts, capabilities) — that is a deliberate scope boundary, not an
  oversight.
- Ownership resolution (`getpwuid_r`/`getgrgid_r`) reflects whatever
  identity sources are configured on the running system (`/etc/passwd`,
  NSS, LDAP, etc.); it does not second-guess or validate that
  configuration.
- Does not itself modify anything — if a finding needs remediation, an
  administrator applies it deliberately with `chmod`/`chown`/`setfacl`.

## Development

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
```

Source layout:

```
include/lpa/       Public headers (data model + module interfaces)
src/permissions/   Mode parsing/formatting, ownership resolution
src/filesystem/    Mount table, exclusions, the traversal scanner
src/acl/           ACL abstraction (libacl backend + unsupported stub)
src/analysis/      Finding/severity model, curated system-path knowledge,
                   the Analyzer rule engine, report summarization, and the
                   Scanner+Analyzer pipeline
src/recommendations/  Conservative, per-finding-code recommendation text
src/output/        JSON writer, text/JSON/Markdown formatters
src/cli/           Argument parsing, the `files` streaming command
src/main.cpp       Entry point
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design
rationale.

## Testing

```sh
cmake -S . -B build -DLPA_BUILD_TESTS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

- **Unit tests** (`tests/unit/`) use a small, dependency-free test harness
  (no Catch2/GoogleTest) and run against controlled temporary filesystem
  fixtures (created with `mkdtemp`) rather than the developer's real
  filesystem.
- **Integration tests** (`tests/integration/run_integration_tests.sh`) drive
  the *compiled* binary against a realistic fixture tree (0644/0755/0777
  files, a sticky and non-sticky world-writable directory, 4755/4757 SUID,
  2755/2775 SGID, a good symlink, a broken symlink, a permission-denied
  directory, and — where the environment allows — ACL entries and a real
  mount boundary). Tests that require privileges unavailable in a given
  environment (creating a test mount, `chown`-ing to an arbitrary UID) are
  skipped individually and reported clearly rather than failing the whole
  suite.

## Static analysis

The project builds warning-clean with `-Wall -Wextra -Wpedantic` and is
regularly checked with [cppcheck](http://cppcheck.sourceforge.net/):

```sh
cppcheck --enable=warning,style,performance,portability --std=c++17 \
  -I include src/
```

## Packaging

### Debian

```sh
cd packaging/debian
dpkg-buildpackage -us -uc -b
```

or use the helper script:

```sh
packaging/debian/build.sh
```

Installs `/usr/bin/linux-permission-auditor` and
`/usr/share/man/man1/linux-permission-auditor.1`.

### RPM

```sh
rpmbuild -bb packaging/rpm/linux-permission-auditor.spec
```

Both packages install only the binary and its man page — there is no
daemon, service unit, or background process of any kind.

## License

MIT — see [LICENSE](LICENSE).
