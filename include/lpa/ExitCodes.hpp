// SPDX-License-Identifier: MIT
// Documented, conventional Unix exit codes. See README.md/man page for the
// user-facing explanation.
#pragma once

namespace lpa::ExitCode {
constexpr int Clean = 0;             // no findings requiring attention
constexpr int FindingsDetected = 1;  // CRITICAL and/or WARNING findings present
constexpr int UsageError = 2;        // bad arguments / usage error
constexpr int EnvironmentError = 3;  // could not access root path, output file, etc.
} // namespace lpa::ExitCode
