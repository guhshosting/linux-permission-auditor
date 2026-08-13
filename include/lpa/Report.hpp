// SPDX-License-Identifier: MIT
// The data model shared by every output formatter (text/json/markdown).
// The pipeline (see Pipeline.hpp) fills one of these; formatters only
// ever read from it, never touch the scanner/analyzer directly.
#pragma once

#include <chrono>
#include <string>
#include <vector>

#include "lpa/Finding.hpp"
#include "lpa/Scanner.hpp"

namespace lpa {

enum class CommandKind { Audit, Files, Suid, Sgid, WorldWritable, Report };

std::string commandKindName(CommandKind k);

struct ScanConfigSummary {
  std::string rootPath;
  bool followSymlinks = false;
  bool crossFilesystem = false;
  std::vector<std::string> exclusions;
};

struct AuditResult {
  CommandKind command = CommandKind::Audit;
  ScanConfigSummary config;
  ScanStats stats;
  std::vector<ScanError> errors;
  std::vector<Finding> findings;
  long long durationMs = 0;
  std::chrono::system_clock::time_point timestamp;
};

struct Summary {
  unsigned long long critical = 0;
  unsigned long long warning = 0;
  unsigned long long info = 0;
};

Summary summarize(const std::vector<Finding> &findings);

} // namespace lpa
