// SPDX-License-Identifier: MIT
// Reads Linux mount information from /proc/self/mountinfo so the scanner
// can report *why* a filesystem boundary was skipped (mount point path and
// filesystem type), instead of only knowing that a device ID changed.
#pragma once

#include <sys/types.h>

#include <optional>
#include <string>
#include <vector>

namespace lpa {

struct MountEntry {
  dev_t dev = 0;
  std::string mountPoint;
  std::string fsType;
};

class MountTable {
public:
  // Parses /proc/self/mountinfo. If it cannot be read (e.g. no /proc on
  // this system, unusual containers, permission issues) the table is left
  // empty and lookups simply return std::nullopt -- callers must not treat
  // that as fatal, mount-boundary detection still works via st_dev
  // comparison alone.
  static MountTable load();

  std::optional<MountEntry> findByDevice(dev_t dev) const;

private:
  std::vector<MountEntry> entries_;
};

} // namespace lpa
