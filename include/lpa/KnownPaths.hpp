// SPDX-License-Identifier: MIT
// Curated knowledge about "normal" Linux filesystem configuration. This is
// what lets the analysis engine distinguish genuinely concerning findings
// from expected system behavior, instead of flagging everything unusual.
// All lists here are intentionally conservative and documented in
// docs/ARCHITECTURE.md / README.md so operators can audit our assumptions.
#pragma once

#include <optional>
#include <string>
#include <vector>

#include <sys/stat.h>

namespace lpa {

// Directories where SUID/SGID binaries are commonly and legitimately
// installed by the base system and package managers.
bool isCommonSystemLocation(const std::string &path);

// Well-known SUID binaries shipped by mainstream Linux distributions.
// Matched by basename only (the directory check above already constrains
// location). Presence here means "expected", not "safe regardless of
// permissions" -- other rules (e.g. writable-by-others) still apply.
bool isRecognizedSystemSuidBinary(const std::string &basename);

// Directories that are expected to be world-writable with the sticky bit
// set (e.g. /tmp). Reported as INFO/"expected" rather than WARNING.
bool isExpectedWorldWritableSticky(const std::string &path);

struct SensitiveFileRule {
  std::string pathOrPattern; // exact path, or a simple '*' glob (basename)
  bool isGlob = false;
  mode_t maxAllowedPerm = 0; // permission bits that must not be exceeded
  std::string description;
};

// Returns the sensitive-file rule that applies to `path`, if any. `path`
// must be the absolute, normalized path being audited.
std::optional<SensitiveFileRule> sensitiveFileRuleFor(const std::string &path);

// Threshold below which a UID/GID is considered part of the "system"
// range on typical Debian/RPM-based distributions (as opposed to a human
// login account). Configurable only via this single constant.
constexpr unsigned int kSystemIdThreshold = 1000;

} // namespace lpa
