// SPDX-License-Identifier: MIT
// The `files` command is the one place we stream output record-by-record
// during traversal instead of buffering a result set, since by definition
// it must report every scanned entry (potentially millions) rather than a
// small, risk-bounded subset. See docs/ARCHITECTURE.md.
#pragma once

#include <ostream>
#include <string>

#include "lpa/OutputFormatter.hpp"
#include "lpa/Pipeline.hpp"
#include "lpa/Scanner.hpp"

namespace lpa {

ScanStats runFilesCommand(const PipelineOptions &options,
                           const std::string &format, std::ostream &out,
                           const OutputOptions &outOpts,
                           const VerboseSink &verboseSink = {});

} // namespace lpa
