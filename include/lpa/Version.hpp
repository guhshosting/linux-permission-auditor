// SPDX-License-Identifier: MIT
// Centralized version information for linux-permission-auditor.
#pragma once

namespace lpa {

// Semantic version. Bump here only; every component (--version, JSON output,
// man page generation, packaging) reads from this single source of truth.
constexpr const char *kAppName = "linux-permission-auditor";
constexpr const char *kAppDisplayName = "Linux Permission Auditor";
constexpr int kVersionMajor = 1;
constexpr int kVersionMinor = 0;
constexpr int kVersionPatch = 0;
constexpr const char *kVersionString = "1.0.0";

} // namespace lpa
