// SPDX-License-Identifier: MIT
// linux-permission-auditor: a read-only Linux filesystem permission,
// ownership, and special-bit auditor. See README.md and
// docs/ARCHITECTURE.md for design rationale.
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>

#include "lpa/Acl.hpp"
#include "lpa/Cli.hpp"
#include "lpa/ExitCodes.hpp"
#include "lpa/FilesCommand.hpp"
#include "lpa/OutputFormatter.hpp"
#include "lpa/Pipeline.hpp"
#include "lpa/Report.hpp"
#include "lpa/Version.hpp"

namespace {

bool pathIsAccessible(const std::string &path, std::string &errorOut) {
  struct stat st{};
  if (lstat(path.c_str(), &st) != 0) {
    errorOut = "cannot access '" + path + "': " + std::strerror(errno);
    return false;
  }
  return true;
}

} // namespace

int main(int argc, char **argv) {
  lpa::CliOptions opts = lpa::parseArgs(argc, argv);

  switch (opts.action) {
  case lpa::Action::Help:
    if (opts.helpTopic.empty()) {
      std::cout << lpa::globalHelpText();
    } else {
      std::cout << lpa::commandHelpText(opts.helpTopic);
    }
    return lpa::ExitCode::Clean;

  case lpa::Action::Version:
    std::cout << lpa::kAppDisplayName << " " << lpa::kVersionString << "\n";
    return lpa::ExitCode::Clean;

  case lpa::Action::UsageError:
    std::cerr << "linux-permission-auditor: " << opts.errorMessage << "\n";
    std::cerr << lpa::usageLine() << "\n";
    return lpa::ExitCode::UsageError;

  case lpa::Action::Run:
    break;
  }

  std::string accessError;
  if (!pathIsAccessible(opts.pipeline.rootPath, accessError)) {
    std::cerr << "linux-permission-auditor: " << accessError << "\n";
    return lpa::ExitCode::EnvironmentError;
  }

  std::ofstream fileStream;
  std::ostream *outPtr = &std::cout;
  if (opts.outputFile.has_value()) {
    fileStream.open(*opts.outputFile);
    if (!fileStream.is_open()) {
      std::cerr << "linux-permission-auditor: cannot open output file '"
                << *opts.outputFile << "'\n";
      return lpa::ExitCode::EnvironmentError;
    }
    outPtr = &fileStream;
  }
  std::ostream &out = *outPtr;

  lpa::OutputOptions outOpts;
  outOpts.verbose = opts.verbose;
  outOpts.quiet = opts.quiet;
  const bool isTerminal = !opts.outputFile.has_value() && isatty(STDOUT_FILENO) != 0;
  outOpts.color = opts.colorForced && isTerminal;

  auto verboseSink = [&](const std::string &msg) {
    if (opts.verbose) {
      std::cerr << "[verbose] " << msg << "\n";
    }
  };

  if (opts.command == lpa::CommandKind::Files) {
    lpa::runFilesCommand(opts.pipeline, opts.format, out, outOpts, verboseSink);
    return lpa::ExitCode::Clean;
  }

  lpa::PipelineResult result = lpa::runPipeline(opts.pipeline, verboseSink);

  if (opts.format == "json") {
    lpa::renderJson(out, opts.command, result, opts.pipeline, outOpts);
  } else if (opts.format == "markdown") {
    lpa::renderMarkdown(out, opts.command, result, opts.pipeline, outOpts);
  } else {
    lpa::renderText(out, opts.command, result, opts.pipeline, outOpts);
  }

  lpa::Summary summary = lpa::summarize(result.findings);
  if (summary.critical > 0 || summary.warning > 0) {
    return lpa::ExitCode::FindingsDetected;
  }
  return lpa::ExitCode::Clean;
}
