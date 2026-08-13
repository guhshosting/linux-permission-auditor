// SPDX-License-Identifier: MIT
// Centralized, conservative recommendation text for each finding code.
// Kept separate from the analysis engine so wording can be reviewed/tested
// independently of severity logic, and so recommendations stay consistent
// across the audit/report/suid/sgid/world-writable commands.
#pragma once

#include "lpa/Finding.hpp"

namespace lpa {

// Returns the recommendation text for a finding code. `path` is included
// so the text can conservatively refer to the specific file when useful.
std::string recommendationFor(FindingCode code, const std::string &path);

} // namespace lpa
