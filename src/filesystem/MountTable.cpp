// SPDX-License-Identifier: MIT
#include "lpa/MountTable.hpp"

#include <sys/sysmacros.h>

#include <fstream>
#include <sstream>

namespace lpa {

// /proc/self/mountinfo line format (see proc(5)):
//   36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
// Fields, space separated: mountId parentId major:minor root mountPoint
// options... optional-fields(terminated by "-") fsType mountSource
// superOptions
MountTable MountTable::load() {
  MountTable table;
  std::ifstream in("/proc/self/mountinfo");
  if (!in.is_open()) {
    return table;
  }

  std::string line;
  while (std::getline(in, line)) {
    std::istringstream iss(line);
    std::string mountId, parentId, majMin, root, mountPoint, options;
    if (!(iss >> mountId >> parentId >> majMin >> root >> mountPoint >>
          options)) {
      continue;
    }

    // Skip optional fields up to the "-" separator.
    std::string token;
    bool foundSeparator = false;
    while (iss >> token) {
      if (token == "-") {
        foundSeparator = true;
        break;
      }
    }
    if (!foundSeparator) {
      continue;
    }

    std::string fsType, mountSource;
    if (!(iss >> fsType >> mountSource)) {
      continue;
    }

    auto colon = majMin.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    unsigned int maj = 0;
    unsigned int min = 0;
    try {
      maj = static_cast<unsigned int>(std::stoul(majMin.substr(0, colon)));
      min = static_cast<unsigned int>(std::stoul(majMin.substr(colon + 1)));
    } catch (const std::exception &) {
      continue;
    }

    MountEntry entry;
    entry.dev = makedev(maj, min);
    entry.mountPoint = mountPoint;
    entry.fsType = fsType;
    table.entries_.push_back(std::move(entry));
  }

  return table;
}

std::optional<MountEntry> MountTable::findByDevice(dev_t dev) const {
  // Later entries in mountinfo represent more-recently-mounted filesystems;
  // for a given device there should be exactly one active mount, but in
  // case of overlaps we prefer the last (most specific/most recent) match.
  std::optional<MountEntry> found;
  for (const auto &entry : entries_) {
    if (entry.dev == dev) {
      found = entry;
    }
  }
  return found;
}

} // namespace lpa
