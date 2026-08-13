// SPDX-License-Identifier: MIT
#include "lpa/Cli.hpp"

#include <cstring>
#include <sstream>

#include "lpa/Version.hpp"

namespace lpa {

namespace {

bool takeValue(int argc, char **argv, int &i, const std::string &flag,
               std::string &out) {
  std::string arg = argv[i];
  auto eq = arg.find('=');
  if (eq != std::string::npos && arg.substr(0, eq) == flag) {
    out = arg.substr(eq + 1);
    return true;
  }
  if (arg == flag) {
    if (i + 1 >= argc) {
      return false;
    }
    out = argv[++i];
    return true;
  }
  return false;
}

std::optional<CommandKind> commandFromString(const std::string &s) {
  if (s == "audit") return CommandKind::Audit;
  if (s == "files") return CommandKind::Files;
  if (s == "suid") return CommandKind::Suid;
  if (s == "sgid") return CommandKind::Sgid;
  if (s == "world-writable") return CommandKind::WorldWritable;
  if (s == "report") return CommandKind::Report;
  return std::nullopt;
}

} // namespace

std::string usageLine() {
  return "Usage: linux-permission-auditor <audit|files|suid|sgid|"
         "world-writable|report|version> [PATH] [OPTIONS]";
}

std::string globalHelpText() {
  std::ostringstream o;
  o << kAppDisplayName << " " << kVersionString << "\n\n";
  o << usageLine() << "\n\n";
  o << "A read-only Linux filesystem permission, ownership, and special-bit\n"
       "auditor. It never modifies permissions, ownership, ACLs, or\n"
       "filesystem attributes.\n\n";
  o << "Commands:\n"
       "  audit           Run a general permission/ownership audit and show\n"
       "                  a summary plus critical/warning findings.\n"
       "  report          Like audit, but emit the full detailed report\n"
       "                  (including informational findings, permission\n"
       "                  errors, and scan configuration) -- suitable for\n"
       "                  attaching to a bug report or security review.\n"
       "  files           List every scanned file/directory with its\n"
       "                  ownership and permission metadata (no severity\n"
       "                  analysis; a raw inventory dump).\n"
       "  suid            List SUID files and any related findings.\n"
       "  sgid            List SGID files/directories and any related\n"
       "                  findings.\n"
       "  world-writable  List world-writable files/directories and\n"
       "                  classify each as expected or a warning.\n"
       "  version         Print the version number and exit.\n\n";
  o << "Options (audit/report/files/suid/sgid/world-writable):\n"
       "  PATH                   Root path to scan (default: /)\n"
       "  --follow-symlinks      Follow symlinked directories (cycle-safe)\n"
       "  --cross-filesystem     Descend into other mounted filesystems\n"
       "  --exclude PATH         Exclude PATH (and everything beneath it);\n"
       "                         may be given multiple times\n"
       "  --format text|json|markdown   Output format (default: text)\n"
       "  --output FILE          Write output to FILE instead of stdout\n"
       "  --verbose              Print extra progress detail to stderr\n"
       "  --quiet                Reduce informational detail in output\n"
       "  --no-color             Disable ANSI color (auto-disabled when\n"
       "                         stdout is not a terminal, or --output is\n"
       "                         used)\n\n";
  o << "Global options:\n"
       "  -h, --help             Show this help (or 'COMMAND --help')\n"
       "  --version              Show version and exit\n\n";
  o << "Default exclusions (always applied): /proc, /sys, /dev, /run\n\n";
  o << "Exit codes:\n"
       "  0  no findings requiring attention\n"
       "  1  CRITICAL and/or WARNING findings were detected\n"
       "  2  usage/argument error\n"
       "  3  environment or capability error (e.g. root path inaccessible)\n";
  return o.str();
}

std::string commandHelpText(const std::string &command) {
  std::ostringstream o;
  o << usageLine() << "\n\n";
  o << "linux-permission-auditor " << command
    << " [PATH] [--follow-symlinks] [--cross-filesystem] [--exclude PATH]\n"
       "    [--format text|json|markdown] [--output FILE] [--verbose]\n"
       "    [--quiet] [--no-color]\n\n";
  if (command == "audit") {
    o << "Runs a general permission/ownership audit of PATH (default /).\n"
         "Prints a summary and the full detail of CRITICAL and WARNING\n"
         "findings; informational findings are counted but not expanded.\n";
  } else if (command == "report") {
    o << "Runs the same analysis as 'audit' but produces the complete\n"
         "report: every severity level in full, permission errors, and the\n"
         "scan configuration used. Intended for archiving or attaching to\n"
         "a review.\n";
  } else if (command == "files") {
    o << "Streams a raw inventory of every scanned file/directory with its\n"
         "ownership and permission metadata. No severity classification.\n";
  } else if (command == "suid") {
    o << "Lists every file with the SUID bit set beneath PATH, along with\n"
         "any related findings (unexpected ownership, writability, or\n"
         "location).\n";
  } else if (command == "sgid") {
    o << "Lists every file/directory with the SGID bit set beneath PATH.\n"
         "For directories, explains that newly created entries inherit the\n"
         "directory's group.\n";
  } else if (command == "world-writable") {
    o << "Lists every world-writable file/directory beneath PATH and\n"
         "classifies each as expected (e.g. a sticky /tmp-style directory)\n"
         "or a warning.\n";
  }
  return o.str();
}

CliOptions parseArgs(int argc, char **argv) {
  CliOptions opts;

  if (argc < 2) {
    opts.action = Action::UsageError;
    opts.errorMessage = "no command given";
    return opts;
  }

  std::string first = argv[1];
  if (first == "-h" || first == "--help") {
    opts.action = Action::Help;
    return opts;
  }
  if (first == "--version") {
    opts.action = Action::Version;
    return opts;
  }
  if (first == "version") {
    opts.action = Action::Version;
    return opts;
  }

  auto cmd = commandFromString(first);
  if (!cmd.has_value()) {
    opts.action = Action::UsageError;
    opts.errorMessage = "unknown command: " + first;
    return opts;
  }
  opts.command = *cmd;
  opts.action = Action::Run;

  bool positionalSet = false;

  for (int i = 2; i < argc; ++i) {
    std::string arg = argv[i];
    std::string val;

    if (arg == "-h" || arg == "--help") {
      opts.action = Action::Help;
      opts.helpTopic = first;
      return opts;
    }
    if (arg == "--follow-symlinks") {
      opts.pipeline.followSymlinks = true;
    } else if (arg == "--cross-filesystem") {
      opts.pipeline.crossFilesystem = true;
    } else if (arg == "--verbose") {
      opts.verbose = true;
    } else if (arg == "--quiet") {
      opts.quiet = true;
    } else if (arg == "--no-color") {
      opts.colorForced = false;
    } else if (takeValue(argc, argv, i, "--exclude", val)) {
      opts.pipeline.extraExclusions.push_back(val);
    } else if (takeValue(argc, argv, i, "--format", val)) {
      if (val != "text" && val != "json" && val != "markdown") {
        opts.action = Action::UsageError;
        opts.errorMessage = "invalid --format value: " + val +
                             " (expected text, json, or markdown)";
        return opts;
      }
      opts.format = val;
    } else if (takeValue(argc, argv, i, "--output", val)) {
      opts.outputFile = val;
    } else if (!arg.empty() && arg[0] == '-') {
      opts.action = Action::UsageError;
      opts.errorMessage = "unknown option: " + arg;
      return opts;
    } else {
      if (positionalSet) {
        opts.action = Action::UsageError;
        opts.errorMessage = "unexpected extra argument: " + arg;
        return opts;
      }
      opts.pipeline.rootPath = arg;
      positionalSet = true;
    }
  }

  return opts;
}

} // namespace lpa
