// SPDX-License-Identifier: MIT
// Ties the scanner and analyzer together in a single traversal pass. Every
// CLI command (audit/report/suid/sgid/world-writable) runs the exact same
// pipeline and simply chooses which parts of PipelineResult to display --
// this guarantees consistent analysis regardless of which subcommand the
// user invokes.
#pragma once

#include <string>
#include <vector>

#include "lpa/Finding.hpp"
#include "lpa/Mode.hpp"
#include "lpa/Scanner.hpp"

namespace lpa {

struct PipelineOptions {
  std::string rootPath = "/";
  bool followSymlinks = false;
  bool crossFilesystem = false;
  std::vector<std::string> extraExclusions;
  bool verbose = false;
};

struct PipelineResult {
  ScanStats stats;
  std::vector<ScanError> errors;
  std::vector<Finding> findings; // every finding raised across the whole scan

  // Convenience subsets, populated during the same pass (bounded in size
  // for any realistically configured system -- see docs/ARCHITECTURE.md).
  std::vector<FileRecord> suidRecords;
  std::vector<FileRecord> sgidRecords;
  std::vector<FileRecord> worldWritableRecords;

  long long durationMs = 0;
};

using VerboseSink = std::function<void(const std::string &)>;

PipelineResult runPipeline(const PipelineOptions &options,
                            const VerboseSink &verboseSink = {});

} // namespace lpa
