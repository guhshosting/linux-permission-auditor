# Architecture

This document explains the internal design of linux-permission-auditor and
the reasoning behind its key technical decisions. It is aimed at
contributors and reviewers, not end users (see [README.md](../README.md)
for usage).

## Design goals recap

1. Read-only, always. No code path may write to an audited file's
   permissions, ownership, ACLs, or contents.
2. A real analysis engine, not a `find -perm` wrapper — context determines
   severity, not the mere presence of an unusual bit.
3. Correct, safe handling of symlinks, mount boundaries, permission
   errors, and special bits.
4. Scales to large trees (hundreds of thousands to millions of files)
   without unbounded memory growth or unnecessary syscalls.
5. No unnecessary external dependencies; the one optional dependency
   (`libacl`) is isolated behind an abstraction and documented.

## Module overview

```
Cli            → parses argv into CliOptions (command, path, flags)
Scanner        → traverses the filesystem, produces FileRecord per entry
Analyzer       → turns a FileRecord into zero or more Findings
Pipeline       → wires Scanner → Analyzer in one traversal pass,
                 aggregates results into a PipelineResult
Report         → severity counting/summarization, CommandKind naming
Recommendations → conservative, per-FindingCode remediation text
Output         → renders a PipelineResult as text/JSON/Markdown
FilesCommand   → a separate streaming path for the `files` inventory
                 command (bypasses Analyzer entirely — pure inventory)
```

Each module has a single, narrow responsibility, and the data flowing
between them (`FileRecord`, `Finding`, `PipelineResult`) is plain data —
there are no hidden side effects or shared mutable global state.

## Traversal: why raw POSIX APIs instead of `std::filesystem`/`nftw`

The scanner (`src/filesystem/Scanner.cpp`) walks the tree using `lstat`,
`opendir`/`readdir`, and `readlink` directly, rather than
`std::filesystem::recursive_directory_iterator`, `nftw(3)`, or `fts(3)`.

This is a deliberate choice:

- `std::filesystem`'s recursive iterator follows symlinks by default in
  some usages and its error-handling/skip semantics for permission-denied
  directories are less precise than handling `opendir`/`readdir` failures
  directly.
- `nftw`/`fts` are good general-purpose tools, but this project needs
  fine-grained control over exactly when `stat` vs `lstat` is called (to
  implement "never follow symlinks by default, but allow opt-in following
  with cycle protection"), and exactly when a directory descent is skipped
  for mount-boundary reasons — both are easier to reason about and test
  with an explicit, self-contained recursive walk.
- Raw APIs make the syscall count predictable and auditable, which matters
  for a tool whose own trustworthiness (read-only, no surprises) is part of
  its value proposition.

### Traversal algorithm (`Scanner::walk`)

For each path, in order:

1. `lstat(path)` — never `stat`, so the entry itself (not a followed
   symlink target) is what gets classified. Failure is recorded as a
   `ScanError` and traversal continues with siblings.
2. Build a `FileRecord` (`buildRecord`): file type, mode, uid/gid,
   size/dev/ino/nlink, ACL info (if enabled), symlink metadata (target,
   broken/cycle flags) if it's a symlink.
3. If it's a symlink and `--follow-symlinks` is set, resolve the target
   with `stat` and, if it is itself a directory, recurse into it — subject
   to cycle protection (see below).
4. If it's a directory (or a followed symlink-to-directory), check mount
   boundary and exclusion rules before descending (see below), then
   `opendir`/`readdir` its children and recurse.
5. Every `FileRecord` produced is delivered to a callback (`onRecord`)
   rather than being accumulated in memory — the caller (`Pipeline` or
   `FilesCommand`) decides what, if anything, to retain.

### The `errno` pitfall in the `readdir` loop

An early version of the scanner reset `errno = 0` once before the
`readdir` loop and checked it once after the loop exited (the classic
"was that `NULL` an end-of-directory or a real error?" pattern). This is
correct *only* if nothing else touches `errno` between the reset and the
final check. In this codebase, nothing simple: each loop iteration
recurses into `walk()` for the child (which can call `lstat`, `readlink`,
ACL query functions, etc.), any of which can set `errno` on failure paths
that are otherwise handled — for example `acl_extended_file` frequently
sets `errno = ENODATA` on filesystems/files without extended attributes,
which is an entirely normal, handled condition, not a scan error.

Because `errno` is not reset per-iteration, that leftover `ENODATA` (or
any other value) was still sitting in `errno` when the loop finally
exhausted the directory and checked `errno != 0` — producing a spurious
"permission denied" style error attributed to the *parent* directory, even
though nothing had actually gone wrong.

The fix: reset `errno = 0` immediately before *each* `readdir()` call and
check it immediately after, with no other syscalls executed in between:

```cpp
for (;;) {
  errno = 0;
  struct dirent *const entry = readdir(dir);
  if (entry == nullptr) {
    if (errno != 0) { /* real readdir() failure */ }
    break;
  }
  // ... process entry, possibly clobbering errno via nested syscalls ...
}
```

This is covered by `tests/integration/run_integration_tests.sh`, which
asserts that a scan over a fixture tree with ACL-bearing files and no
actual permission errors reports zero `permission_errors`.

## Symlink handling

- **Default behavior**: symlinks are never followed. `lstat` classifies
  the symlink itself (`FileType::Symlink`), and its target is recorded
  (via `readlink`) purely as metadata (`symlinkTarget`), along with whether
  the target exists (`symlinkBroken`). The analyzer treats a broken
  symlink as `INFO`, not a warning — a dangling symlink is common and
  rarely actionable on its own.
- **`--follow-symlinks`**: when a symlink points to a directory, the
  scanner will `stat` the target and, if unvisited, recurse into it as
  though it were a normal subdirectory.
- **Cycle protection**: every directory that is entered — whether through
  normal descent or through a followed symlink — has its `(st_dev,
  st_ino)` pair combined into a 64-bit key (`Scanner::inodeKey`) and
  recorded in a visited set for the lifetime of the scan. Before following
  a symlink into a directory, the scanner checks whether that key has
  already been visited; if so, it flags the entry with `symlinkIsCycle =
  true` and does not descend, guaranteeing termination regardless of how
  the target was reached (a direct self-loop, an indirect cycle through
  several symlinks, or the same real directory reachable by two different
  symlink paths).

## Mount boundaries

Two complementary mechanisms are used:

1. **Boundary enforcement** (`find -xdev`-equivalent): the scanner records
   the `st_dev` of the scan root at depth 0. Before descending into any
   subdirectory, it compares that subdirectory's `st_dev` to the root's.
   If they differ and `--cross-filesystem` was not given, the scanner
   records the directory itself (so it still appears as an entry/finding
   target if relevant) but does not descend into it, and increments
   `mount_boundaries_skipped` in the scan statistics.
2. **Boundary annotation** (`MountTable`, `src/filesystem/MountTable.cpp`):
   parsed from `/proc/self/mountinfo` at scanner construction time,
   purely to attach a human-readable mount point path and filesystem type
   (e.g. `tmpfs`, `ext4`) to directories that happen to be mount points —
   used in verbose/report output so a user can see *why* traversal
   stopped, not just *that* it stopped.

Device IDs are the actual enforcement mechanism (matching kernel/`find`
semantics exactly), while `/proc/self/mountinfo` is consulted only for
explaining that decision — the two are deliberately decoupled. This
matters because device IDs alone can be misleading in one specific case:
a bind mount of a directory onto another location within the *same*
underlying filesystem shares the same `st_dev` as its source (this is
standard Linux behavior, and `find -xdev` has the identical property) —
`MountTable` lets verbose output still note "this path is a bind-mounted
entry per mountinfo" even when device-ID-based boundary detection
correctly does not treat it as a separate filesystem to stop at.

Verified in this project's integration tests using a real `tmpfs` mount:
the default scan does not descend into it, and `--cross-filesystem` does.

## Sensitive/default-excluded locations

`/proc`, `/sys`, `/dev`, and `/run` are excluded by default
(`ExclusionSet::addDefaults`, `src/filesystem/Exclusions.cpp`). These are
pseudo-filesystems where "unusual" permissions (e.g. world-readable
`/proc/<pid>/...` entries, `/dev` device node permissions) are the normal,
expected state and produce no actionable findings — including them would
only generate noise. `--exclude PATH` extends this list; excluded paths
are always echoed back in the report/JSON scan configuration so the
effective set is never hidden from the user.

## Permission metadata collection

`include/lpa/Mode.hpp` / `src/permissions/Mode.cpp` implement:

- Bit predicates (`hasSuid`, `hasSgid`, `hasSticky`, `isWorldWritable`,
  `isGroupWritable`, `isAnyExecutable`, etc.) operating on the raw `mode_t`
  permission bits (masked with `07777`, i.e. independent of the file-type
  bits also present in `st_mode`).
- `toOctalString` — always 4 digits (e.g. `0644`, `4755`), matching common
  Unix convention for describing modes including special bits.
- `toSymbolicString` — `ls -l`-style rendering, including the special-bit
  letters: lowercase `s`/`t` when the corresponding execute bit is also
  set, uppercase `S`/`T` when it is not (e.g. `4644` → `-rwSr--r--`).

Ownership (`include/lpa/Ownership.hpp` /
`src/permissions/Ownership.cpp`) wraps `getpwuid_r`/`getgrgid_r` with a
growing-buffer retry loop (handling `ERANGE`) and a small in-memory cache
keyed by uid/gid, since the same handful of owners/groups recur across a
huge tree and repeated NSS/`/etc/passwd` lookups would otherwise dominate
scan time on large filesystems. An unresolvable uid/gid returns
`std::nullopt` rather than an error — this is treated by the analyzer as a
`WARNING` ("owned by a nonexistent user/group"), never assumed malicious.

## ACL detection

`include/lpa/Acl.hpp` defines the abstraction:

```cpp
enum class AclStatus { NotChecked, Unsupported, Unavailable, ErrorChecking, None, Present };
struct AclEntry { AclEntryKind kind; canRead/canWrite/canExecute; ... };
struct AclInfo  { AclStatus status; std::vector<AclEntry> entries; };
bool aclSupportCompiledIn();
AclInfo queryAcl(const std::string &path, bool isDirectory);
```

Two backends implement it:

- `src/acl/AclLibacl.cpp` (compiled when `LPA_WITH_ACL=ON` and
  `libacl`/`sys/acl.h` are found by CMake): uses the real POSIX.1e API —
  `acl_extended_file` to cheaply check whether a path has any ACL beyond
  the trivial permission-bit-equivalent one, then `acl_get_file`,
  `acl_get_entry`, `acl_get_tag_type`, `acl_get_qualifier`,
  `acl_get_permset`, and `acl_get_perm` to enumerate named-user, named-
  group, mask, and (for directories) default-ACL entries. **This never
  shells out to the `getfacl` command-line tool.**
- `src/acl/AclUnsupported.cpp`: a stub that always reports
  `AclStatus::Unsupported` and `aclSupportCompiledIn() == false`, used when
  ACL support is disabled or unavailable at configure time.

This isolation means the rest of the codebase (`Analyzer`, output
formatters) never needs to know or care which backend is active — it just
reads `AclInfo.status` and reacts appropriately, including the
`Unsupported`/`Unavailable`/`ErrorChecking` cases, none of which are ever
escalated to a finding on their own (only `Present` entries that broaden
access are).

## Risk/severity engine

`src/analysis/Analyzer.cpp` implements a small set of independent rule
checks, each operating on a single `FileRecord` with no dependency on
scan-wide state (this keeps the engine trivially testable with hand-built
fixtures — see `tests/unit/test_analyzer.cpp`):

| Check | Representative rule |
|---|---|
| `checkWorldWritable` | World-writable executable → `CRITICAL`. World-writable directory without sticky bit → `WARNING` (or `INFO` if the path is a curated "expected" location). World-writable directory *with* sticky bit → `INFO` (expected pattern). World-writable non-executable file owned by root → `WARNING`. |
| `checkSuidSgid` | SUID/SGID writable by group or other → `CRITICAL` (the bit is what makes group/other write dangerous here — anyone who can write the file controls what it runs as). SUID/SGID owned by a non-system account (uid/gid ≥ 1000) → `CRITICAL`. Recognized system SUID binary (e.g. `/usr/bin/sudo`) in a common system location → `INFO`. Otherwise, SUID/SGID outside common system locations → `WARNING`. SGID directory → `INFO`, with an explicit note about group-inheritance semantics for new files. |
| `checkOwnership` | Unresolvable uid or gid → `WARNING` ("owned by a nonexistent user/group" — never assumed malicious). Root-owned file/dir with a non-system group and no other flags raised → `WARNING` (worth a look, not alarming on its own). |
| `checkSensitiveFile` | A curated table (`KnownPaths::sensitiveFileRuleFor`) of exact paths (`/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/passwd`, `/etc/group`) and patterns (SSH host keys, personal `~/.ssh` private keys) with an expected maximum permission mode; exceeding it → `CRITICAL`. |
| `checkAcl` | An ACL entry (named user/group) granting write where the base permission bits alone would not → `WARNING`. An ACL present but not broadening access → `INFO`. |
| `checkSymlink` | Broken symlink → `INFO`. Symlink cycle (only possible with `--follow-symlinks`) → `INFO`. |

Every finding carries: `severity`, a stable machine-readable `code`
(snake_case, e.g. `suid_writable_by_others`), a human `title`, `details`
describing the *observed facts* (always includes the concrete mode and
relevant context), and a separately-generated `recommendation` (see
below) — deliberately keeping "what we observed" and "what we suggest"
in distinct fields, per the spec's requirement to distinguish facts from
recommendations.

### Curated knowledge (`KnownPaths`)

`src/analysis/KnownPaths.cpp` centralizes the small amount of "domain
knowledge" the engine needs to avoid false positives:

- Common system executable directories (`/bin`, `/usr/bin`, `/usr/sbin`,
  `/usr/local/bin`, etc.).
- A list of widely-recognized SUID binary basenames (`sudo`, `passwd`,
  `su`, `mount`, `ping`, ...) — matched by filename only, and only used to
  assign `INFO` instead of `WARNING`/`CRITICAL`, never to *suppress* a
  finding that would otherwise apply (e.g. a recognized binary that is
  *also* group-writable is still flagged `CRITICAL`).
- Locations where a world-writable sticky directory is expected (`/tmp`,
  `/var/tmp`, `/dev/shm`, `/var/lock`).
- Sensitive file rules (exact paths and glob-like patterns) with their
  expected maximum permission mode.

This list is intentionally small and conservative — the goal is to avoid
flooding the user with expected, well-known configurations, not to build
an exhaustive "known good/bad" database.

## Recommendation engine

`src/recommendations/Recommendations.cpp` maps each `FindingCode` to a
fixed, conservative recommendation string via `recommendationFor(code,
path)`. Recommendations for benign/expected findings explicitly say "No
action needed" rather than being silent (silence could be read as "we
didn't think about this case"). Recommendations never claim a file is
"malicious," "compromised," or similarly loaded language — they describe
what changed the risk calculus and what an administrator might want to
verify or adjust, consistent with the spec's requirement to never assert
maliciousness merely from the presence of a SUID/SGID bit.

## Output architecture

`include/lpa/OutputFormatter.hpp` declares three render functions sharing
one signature — `renderText`, `renderJson`, `renderMarkdown` — each taking
the `CommandKind`, the `PipelineResult`, the `PipelineOptions` (for echoing
scan configuration), and `OutputOptions` (color/verbose/quiet).

- **Text** (`src/output/TextFormatter.cpp`): the primary human-facing
  format. `audit` prints a summary plus full detail for `CRITICAL`/
  `WARNING` findings (informational findings are counted only); `report`
  additionally expands informational findings, lists permission errors,
  and echoes the scan configuration. `suid`/`sgid`/`world-writable` print
  a table-like listing of the relevant records plus any findings raised
  against them. ANSI color is applied only when explicitly enabled by
  `main()` (which itself only enables it when stdout is a terminal and
  `--no-color` was not given).
- **JSON** (`src/output/JsonFormatter.cpp`): built entirely with the
  project's own dependency-free `JsonWriter`
  (`src/output/JsonWriter.cpp`) — a small streaming writer supporting
  `beginObject`/`endObject`/`beginArray`/`endArray`/`key`/`value`/`field`
  with correct comma placement tracked via a `pendingKey_` flag (are we
  mid key-value pair?) and a stack of `firstElementStack_` booleans (is
  this the first child emitted inside the current object/array?). The
  resulting document is a single structured JSON object — never a
  human-readable string wrapped in JSON — with the schema documented in
  the [README](../README.md#json-output).
- **Markdown** (`src/output/MarkdownFormatter.cpp`): a report-style
  document with `## Summary`, `## Statistics`, category-specific tables
  for `suid`/`sgid`/`world-writable`, `## Critical Findings`, `##
  Warnings`, `## Informational Findings`, `## Permission Errors`, and `##
  Scan Configuration` sections — intended to be dropped directly into an
  issue tracker or wiki page.

## Security considerations

- **No privilege escalation logic of any kind.** The tool does not `exec`
  anything, does not read file *contents* (only metadata), and does not
  attempt to elevate its own privileges — if a user wants to audit paths
  they cannot read, they run the tool as a user who can (e.g. `sudo`), and
  the tool itself never performs that elevation.
- **No external command execution in the hot path.** Aside from the
  optional dependency on `libacl` (a library, not a subprocess), no
  external command (`getfacl`, `find`, `stat`, etc.) is ever spawned to
  answer a per-file question — everything goes through direct POSIX/Linux
  APIs.
- **Output can reveal filesystem structure.** JSON/Markdown output
  reflects real paths, owners, and modes on the audited system. The tool
  does not redact this by default (that is its purpose), but it also does
  not expose anything beyond what `ls -la`/`stat` would already reveal to
  the invoking user — it never dumps file contents, and ACL details are
  only included for paths actually being reported on, not the whole tree.
- **Bounded resource use.** `Pipeline` retains only `findings` (bounded by
  how many rules actually match, not total files scanned) plus three small
  subsets (`suidRecords`, `sgidRecords`, `worldWritableRecords`) — all
  realistically tiny even on a filesystem with millions of files. The
  `files` command is the deliberate exception (it *is* a full inventory by
  design) and streams records directly to the output writer without
  buffering the whole tree in memory.
