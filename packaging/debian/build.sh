#!/bin/sh
# Convenience wrapper for building the .deb package.
# Run from anywhere; it locates the project root relative to this script.
#
# dpkg-buildpackage requires the packaging metadata at <project-root>/debian/,
# but this project keeps it at packaging/debian/ (alongside packaging/rpm/) to
# avoid cluttering the project root. This script creates a temporary symlink
# debian -> packaging/debian for the duration of the build and removes it
# afterwards.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PROJECT_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

cd "$PROJECT_ROOT"

CREATED_LINK=0
if [ ! -e debian ]; then
  ln -s packaging/debian debian
  CREATED_LINK=1
fi
cleanup() {
  if [ "$CREATED_LINK" = 1 ]; then
    rm -f debian
  fi
}
trap cleanup EXIT

dpkg-buildpackage -us -uc -b

echo "Package(s) built in $(dirname "$PROJECT_ROOT"):"
ls -1 "$PROJECT_ROOT"/../linux-permission-auditor_*.deb 2>/dev/null || true
