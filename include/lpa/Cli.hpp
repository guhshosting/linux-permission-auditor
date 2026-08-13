// SPDX-License-Identifier: MIT
// Command-line argument parsing. Deliberately hand-rolled (no external
// arg-parsing dependency) since the option surface is small and fixed.
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "lpa/Pipeline.hpp"
#include "lpa/Report.hpp"

namespace lpa {

enum class Action { Help, Version, UsageError, Run };

struct CliOptions {
  Action action = Action::Help;
  CommandKind command = CommandKind::Audit;
  std::string helpTopic; // empty => global help

  PipelineOptions pipeline;
  bool colorForced = true; // false if --no-color was passed
  bool verbose = false;
  bool quiet = false;
  std::string format = "text"; // text | json | markdown
  std::optional<std::string> outputFile;

  std::string errorMessage; // set when action == UsageError
};

// Parses argv[1..argc-1]. Always returns a fully-formed CliOptions; check
// `.action` to decide what to do next (main() handles dispatch/exit codes).
CliOptions parseArgs(int argc, char **argv);

std::string globalHelpText();
std::string commandHelpText(const std::string &command);
std::string usageLine();

} // namespace lpa
