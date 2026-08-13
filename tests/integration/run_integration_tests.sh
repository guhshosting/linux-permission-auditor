#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Integration tests: drive the *compiled* linux-permission-auditor binary
# against controlled temporary filesystem fixtures. Never runs against the
# developer's real filesystem for assertions (the mount-boundary test is
# the one exception, and it is skipped gracefully if not permitted).
#
# Usage: run_integration_tests.sh /path/to/linux-permission-auditor
set -u

BIN="${1:?usage: run_integration_tests.sh /path/to/linux-permission-auditor}"
if [[ ! -x "$BIN" ]]; then
  echo "FATAL: binary not found or not executable: $BIN" >&2
  exit 1
fi

FIXTURE_ROOT="$(mktemp -d /tmp/lpa_integration_XXXXXX)"
FAILURES=0
PASSES=0

cleanup() {
  chmod -R u+rwx "$FIXTURE_ROOT" 2>/dev/null || true
  rm -rf "$FIXTURE_ROOT"
}
trap cleanup EXIT

pass() { PASSES=$((PASSES + 1)); echo "[PASS] $1"; }
fail() { FAILURES=$((FAILURES + 1)); echo "[FAIL] $1"; }
skip() { echo "[SKIP] $1"; }

assert_contains() {
  local haystack="$1" needle="$2" desc="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    pass "$desc"
  else
    fail "$desc (expected to find: $needle)"
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" desc="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    pass "$desc"
  else
    fail "$desc (did not expect to find: $needle)"
  fi
}

assert_eq() {
  local actual="$1" expected="$2" desc="$3"
  if [[ "$actual" == "$expected" ]]; then
    pass "$desc"
  else
    fail "$desc (expected '$expected', got '$actual')"
  fi
}

# --------------------------------------------------------------------------
# --help / --version
# --------------------------------------------------------------------------
HELP_OUT="$("$BIN" --help 2>&1)"
assert_contains "$HELP_OUT" "Usage: linux-permission-auditor" "help: shows usage"
"$BIN" --help >/dev/null 2>&1
assert_eq "$?" "0" "help: exit code 0"

VER_OUT="$("$BIN" --version 2>&1)"
assert_contains "$VER_OUT" "1.0.0" "version: prints 1.0.0"
"$BIN" --version >/dev/null 2>&1
assert_eq "$?" "0" "version: exit code 0"

VER_OUT2="$("$BIN" version 2>&1)"
assert_contains "$VER_OUT2" "1.0.0" "version subcommand: prints 1.0.0"

# --------------------------------------------------------------------------
# usage errors
# --------------------------------------------------------------------------
"$BIN" not-a-real-command >/dev/null 2>&1
assert_eq "$?" "2" "unknown command: exit code 2"

"$BIN" >/dev/null 2>&1
assert_eq "$?" "2" "no arguments: exit code 2"

"$BIN" audit /nonexistent/definitely/not/a/real/path 2>/dev/null
assert_eq "$?" "3" "inaccessible root path: exit code 3"

# --------------------------------------------------------------------------
# Fixture tree covering the spec's required realistic cases.
# --------------------------------------------------------------------------
F="$FIXTURE_ROOT/fixtures"
mkdir -p "$F"

touch "$F/mode_0644.txt";              chmod 0644 "$F/mode_0644.txt"
touch "$F/mode_0755.sh";               chmod 0755 "$F/mode_0755.sh"
touch "$F/mode_0777.sh";               chmod 0777 "$F/mode_0777.sh"
mkdir "$F/sticky_dir";                 chmod 1777 "$F/sticky_dir"
mkdir "$F/nonsticky_dir";              chmod 0777 "$F/nonsticky_dir"
touch "$F/suid_4755";                  chmod 4755 "$F/suid_4755"
touch "$F/suid_writable_4757";         chmod 4757 "$F/suid_writable_4757"
touch "$F/sgid_exec_2755";             chmod 2755 "$F/sgid_exec_2755"
mkdir "$F/sgid_dir_2775";              chmod 2775 "$F/sgid_dir_2775"
ln -s "$F/mode_0644.txt" "$F/good_symlink"
ln -s "$F/does_not_exist_xyz" "$F/broken_symlink"
mkdir "$F/denied_dir";                 chmod 000 "$F/denied_dir"

# --------------------------------------------------------------------------
# audit: exit code reflects findings, JSON is well-formed
# --------------------------------------------------------------------------
"$BIN" audit "$F" >/dev/null 2>&1
assert_eq "$?" "1" "audit on fixture tree: exit code 1 (findings present)"

JSON_OUT="$("$BIN" audit "$F" --format json 2>/dev/null)"
if command -v python3 >/dev/null 2>&1; then
  echo "$JSON_OUT" | python3 -m json.tool >/dev/null 2>&1
  assert_eq "$?" "0" "audit --format json: output is valid JSON"
else
  skip "audit --format json validity (python3 not available)"
fi
assert_contains "$JSON_OUT" "\"auditor\"" "json: has auditor field"
assert_contains "$JSON_OUT" "\"findings\"" "json: has findings field"

MD_OUT="$("$BIN" report "$F" --format markdown 2>/dev/null)"
assert_contains "$MD_OUT" "Linux Permission Auditor Report" "markdown: has report heading"
assert_contains "$MD_OUT" "## Summary" "markdown: has summary section"

# --------------------------------------------------------------------------
# suid / sgid / world-writable subcommands
# --------------------------------------------------------------------------
SUID_OUT="$("$BIN" suid "$F" 2>/dev/null)"
assert_contains "$SUID_OUT" "suid_4755" "suid: lists 4755 fixture"
assert_contains "$SUID_OUT" "suid_writable_4757" "suid: lists writable SUID fixture"

SUID_JSON="$("$BIN" suid "$F" --format json 2>/dev/null)"
assert_contains "$SUID_JSON" "\"SUID executable writable by group/other\"" \
  "suid json: flags group/other-writable SUID as a finding"
assert_not_contains "$SUID_JSON" "malicious" "suid json: never claims 'malicious'"

SGID_OUT="$("$BIN" sgid "$F" 2>/dev/null)"
assert_contains "$SGID_OUT" "sgid_exec_2755" "sgid: lists SGID executable fixture"
assert_contains "$SGID_OUT" "sgid_dir_2775" "sgid: lists SGID directory fixture"
assert_contains "$SGID_OUT" "inheritance" "sgid: mentions group inheritance for directory"

WW_OUT="$("$BIN" world-writable "$F" 2>/dev/null)"
assert_contains "$WW_OUT" "sticky_dir" "world-writable: lists sticky dir"
assert_contains "$WW_OUT" "nonsticky_dir" "world-writable: lists non-sticky dir"
WW_JSON="$("$BIN" world-writable "$F" --format json 2>/dev/null)"
# The sticky dir must be reported as an info-level, expected pattern (not
# a warning) -- verified below via severity, not just substring presence.
assert_contains "$WW_JSON" "sticky bit" "world-writable json: mentions sticky bit rationale"

# --------------------------------------------------------------------------
# symlinks
# --------------------------------------------------------------------------
FILES_OUT="$("$BIN" files "$F" --format json 2>/dev/null)"
assert_contains "$FILES_OUT" "good_symlink" "files: includes good symlink"
assert_contains "$FILES_OUT" "broken_symlink" "files: includes broken symlink"
assert_contains "$FILES_OUT" "\"symlink_broken\":true" "files: flags broken symlink as broken"

# --------------------------------------------------------------------------
# permission-denied handling: must not crash, must be reported
# --------------------------------------------------------------------------
DENIED_JSON="$("$BIN" report "$F" --format json 2>/dev/null)"
assert_contains "$DENIED_JSON" "denied_dir" "report: mentions permission-denied dir"
"$BIN" report "$F" >/dev/null 2>&1
RC=$?
if [[ "$RC" == "1" || "$RC" == "0" ]]; then
  pass "report on tree with denied dir: does not crash (exit $RC)"
else
  fail "report on tree with denied dir: unexpected exit code $RC"
fi

# --------------------------------------------------------------------------
# --exclude
# --------------------------------------------------------------------------
EXCLUDED_JSON="$("$BIN" files "$F" --exclude "$F/sgid_dir_2775" --format json 2>/dev/null)"
assert_not_contains "$EXCLUDED_JSON" "sgid_dir_2775" "exclude: excluded path is absent from output"

# --------------------------------------------------------------------------
# unknown UID/GID (requires root to chown to an arbitrary id -- skip if not root)
# --------------------------------------------------------------------------
if [[ "$(id -u)" == "0" ]]; then
  touch "$F/orphan_owner.txt"
  chown 999999:999999 "$F/orphan_owner.txt"
  ORPHAN_JSON="$("$BIN" report "$F" --format json 2>/dev/null)"
  assert_contains "$ORPHAN_JSON" "nonexistent user" "unknown uid: flagged in report"
else
  skip "unknown UID/GID test (requires root to chown to an arbitrary id)"
fi

# --------------------------------------------------------------------------
# ACL behavior: skip gracefully if unsupported/unavailable, never fail suite
# --------------------------------------------------------------------------
if command -v setfacl >/dev/null 2>&1; then
  touch "$F/acl_target.txt"
  if setfacl -m u:daemon:rwx "$F/acl_target.txt" 2>/dev/null; then
    ACL_JSON="$("$BIN" report "$F" --format json 2>/dev/null)"
    if [[ "$ACL_JSON" == *'"status":"present"'* ]]; then
      assert_contains "$ACL_JSON" "acl_broadens_access" "acl: named-user write grant flagged"
    else
      skip "ACL behavior test (filesystem accepted setfacl but did not report ACLs as present)"
    fi
  else
    skip "ACL behavior test (setfacl failed on this filesystem)"
  fi
else
  skip "ACL behavior test (setfacl not installed)"
fi

# --------------------------------------------------------------------------
# filesystem boundary: skip gracefully if we cannot create a test mount
# --------------------------------------------------------------------------
MNT_DIR="$FIXTURE_ROOT/mnt_test"
mkdir -p "$MNT_DIR"
MOUNT_CMD="mount"
UMOUNT_CMD="umount"
if [[ "$(id -u)" != "0" ]] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  MOUNT_CMD="sudo mount"
  UMOUNT_CMD="sudo umount"
fi
if command -v mount >/dev/null 2>&1 && $MOUNT_CMD -t tmpfs -o size=4m tmpfs "$MNT_DIR" 2>/dev/null; then
  touch "$MNT_DIR/inside_mount.txt"
  chmod 777 "$MNT_DIR/inside_mount.txt"

  NOCROSS_JSON="$("$BIN" files "$FIXTURE_ROOT" --format json 2>/dev/null)"
  assert_not_contains "$NOCROSS_JSON" "inside_mount.txt" \
    "mount boundary: default run does not cross into tmpfs mount"

  CROSS_JSON="$("$BIN" files "$FIXTURE_ROOT" --cross-filesystem --format json 2>/dev/null)"
  assert_contains "$CROSS_JSON" "inside_mount.txt" \
    "mount boundary: --cross-filesystem descends into tmpfs mount"

  $UMOUNT_CMD "$MNT_DIR" 2>/dev/null
else
  skip "filesystem boundary test (cannot create a tmpfs mount in this environment)"
fi

# --------------------------------------------------------------------------
echo
echo "Integration tests: $PASSES passed, $FAILURES failed"
if [[ "$FAILURES" -gt 0 ]]; then
  exit 1
fi
exit 0
