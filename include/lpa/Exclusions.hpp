// SPDX-License-Identifier: MIT
// Path-prefix exclusion matching. Used both for the built-in default
// exclusions (pseudo filesystems that generate noise, not risk) and for
// user-supplied --exclude PATH options.
#pragma once

#include <string>
#include <vector>

namespace lpa {

// Default exclusions applied unless the caller clears them. These are
// virtual/pseudo filesystems whose "unusual" permissions are normal kernel
// behavior, not audit-worthy findings. Documented in README.md.
std::vector<std::string> defaultExclusions();

class ExclusionSet {
public:
  void add(const std::string &path);
  void addDefaults();

  // True if `path` is exactly one of, or nested beneath, an excluded
  // path. Comparison is purely lexical on normalized (trailing-slash
  // stripped) absolute paths -- callers are expected to pass already
  // normalized/absolute paths.
  bool isExcluded(const std::string &path) const;

  const std::vector<std::string> &entries() const { return normalized_; }

private:
  std::vector<std::string> normalized_;
};

std::string normalizePath(const std::string &path);

} // namespace lpa
