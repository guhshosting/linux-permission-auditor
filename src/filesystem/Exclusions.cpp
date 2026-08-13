// SPDX-License-Identifier: MIT
#include "lpa/Exclusions.hpp"

namespace lpa {

std::vector<std::string> defaultExclusions() {
  // /proc, /sys, /dev and /run are pseudo/virtual filesystems: their
  // "files" do not represent on-disk permission configuration at all
  // (many entries report sizes/perms that have no real security meaning,
  // e.g. /proc/<pid>/mem, /proc/kcore). Auditing them produces enormous
  // noise without real signal. They are excluded by default; pass an
  // explicit path under one of these trees as the audit root if you
  // specifically want to inspect it.
  return {"/proc", "/sys", "/dev", "/run"};
}

std::string normalizePath(const std::string &path) {
  if (path.empty()) {
    return path;
  }
  std::string out = path;
  while (out.size() > 1 && out.back() == '/') {
    out.pop_back();
  }
  return out;
}

void ExclusionSet::add(const std::string &path) {
  normalized_.push_back(normalizePath(path));
}

void ExclusionSet::addDefaults() {
  for (const auto &p : defaultExclusions()) {
    add(p);
  }
}

bool ExclusionSet::isExcluded(const std::string &path) const {
  const std::string norm = normalizePath(path);
  for (const auto &excl : normalized_) {
    if (excl.empty()) {
      continue;
    }
    if (norm == excl) {
      return true;
    }
    // norm is nested under excl if it starts with "excl/"
    if (norm.size() > excl.size() && norm.compare(0, excl.size(), excl) == 0 &&
        norm[excl.size()] == '/') {
      return true;
    }
  }
  return false;
}

} // namespace lpa
