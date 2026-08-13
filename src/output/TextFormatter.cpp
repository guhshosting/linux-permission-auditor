// SPDX-License-Identifier: MIT
#include "lpa/OutputFormatter.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>

#include "lpa/Mode.hpp"
#include "lpa/Version.hpp"

namespace lpa {

namespace {

constexpr const char *kReset = "\033[0m";
constexpr const char *kRed = "\033[31m";
constexpr const char *kYellow = "\033[33m";
constexpr const char *kCyan = "\033[36m";
constexpr const char *kBold = "\033[1m";

std::string colorize(const std::string &s, const char *color, bool enabled) {
  if (!enabled) {
    return s;
  }
  return std::string(color) + s + kReset;
}

const char *severityColor(Severity s) {
  switch (s) {
  case Severity::Critical:
    return kRed;
  case Severity::Warning:
    return kYellow;
  case Severity::Info:
  default:
    return kCyan;
  }
}

void printRule(std::ostream &out, const std::string &title) {
  out << title << "\n" << std::string(title.size(), '-') << "\n";
}

void printFinding(std::ostream &out, const Finding &f, bool color) {
  out << "[" << colorize(severityName(f.severity), severityColor(f.severity), color)
      << "] " << f.title << "\n";
  out << "Path: " << f.record.path << "\n";
  out << "Permissions: " << toOctalString(f.record.mode) << " ("
      << toSymbolicString(f.record.mode, f.record.type) << ")\n";
  out << "Owner: " << f.record.userName.value_or("uid:" + std::to_string(f.record.uid))
      << "\n";
  out << "Group: " << f.record.groupName.value_or("gid:" + std::to_string(f.record.gid))
      << "\n";
  out << "Details: " << f.details << "\n";
  out << "Recommendation: " << f.recommendation << "\n";
  out << "\n";
}

void printFindingsOfSeverity(std::ostream &out, const std::vector<Finding> &all,
                              Severity sev, bool color) {
  for (const auto &f : all) {
    if (f.severity == sev) {
      printFinding(out, f, color);
    }
  }
}

void printSummaryBlock(std::ostream &out, const PipelineResult &result,
                        const PipelineOptions &opts) {
  out << kAppDisplayName << " " << kVersionString << "\n";
  printRule(out, "Audit Summary");
  out << "Path:                 " << opts.rootPath << "\n";
  out << "Files scanned:        " << result.stats.filesScanned << "\n";
  out << "Directories scanned:  " << result.stats.directoriesScanned << "\n";
  out << "Symlinks scanned:     " << result.stats.symlinksScanned << "\n";
  out << "Permission errors:    " << result.stats.permissionErrors << "\n";
  out << "Mount points skipped: " << result.stats.mountBoundariesSkipped;
  if (!opts.crossFilesystem) {
    out << " (use --cross-filesystem to include)";
  }
  out << "\n";
  out << "Scan duration:        " << result.durationMs << " ms\n";
  out << "\n";
}

void printFindingsCounts(std::ostream &out, const Summary &s, bool color) {
  printRule(out, "Findings");
  out << colorize("CRITICAL", kRed, color) << "    " << s.critical << "\n";
  out << colorize("WARNING", kYellow, color) << "     " << s.warning << "\n";
  out << colorize("INFO", kCyan, color) << "        " << s.info << "\n";
  out << "\n";
}

void renderAuditOrReport(std::ostream &out, CommandKind cmd,
                          const PipelineResult &result,
                          const PipelineOptions &opts,
                          const OutputOptions &outOpts) {
  printSummaryBlock(out, result, opts);
  Summary summary = summarize(result.findings);
  printFindingsCounts(out, summary, outOpts.color);

  if (summary.critical > 0) {
    printRule(out, "Critical Findings");
    printFindingsOfSeverity(out, result.findings, Severity::Critical,
                             outOpts.color);
  }
  if (summary.warning > 0) {
    printRule(out, "Warnings");
    printFindingsOfSeverity(out, result.findings, Severity::Warning,
                             outOpts.color);
  }

  if (cmd == CommandKind::Report) {
    if (summary.info > 0 && !outOpts.quiet) {
      printRule(out, "Informational Findings");
      printFindingsOfSeverity(out, result.findings, Severity::Info,
                               outOpts.color);
    }
    if (!result.errors.empty()) {
      printRule(out, "Permission Errors");
      for (const auto &e : result.errors) {
        out << e.path << ": " << e.message << "\n";
      }
      out << "\n";
    }
    printRule(out, "Scan Configuration");
    out << "Root path:         " << opts.rootPath << "\n";
    out << "Follow symlinks:   " << (opts.followSymlinks ? "yes" : "no") << "\n";
    out << "Cross filesystem:  " << (opts.crossFilesystem ? "yes" : "no") << "\n";
    out << "Exclusions:\n";
    for (const auto &excl : opts.extraExclusions) {
      out << "  " << excl << " (user-specified)\n";
    }
    for (const auto &excl : std::vector<std::string>{"/proc", "/sys", "/dev",
                                                       "/run"}) {
      out << "  " << excl << " (default)\n";
    }
    out << "\n";
  } else {
    if (summary.info > 0) {
      out << "(" << summary.info
          << " informational finding(s) not shown -- use 'report' or "
             "--format json/markdown for full detail)\n\n";
    }
  }
}

void renderSuidOrSgid(std::ostream &out, CommandKind cmd,
                       const PipelineResult &result,
                       const OutputOptions &outOpts) {
  const bool isSuid = (cmd == CommandKind::Suid);
  const auto &records = isSuid ? result.suidRecords : result.sgidRecords;

  printRule(out, isSuid ? "SUID Files" : "SGID Files/Directories");
  for (const auto &rec : records) {
    out << toOctalString(rec.mode) << " "
        << rec.userName.value_or("uid:" + std::to_string(rec.uid)) << " "
        << rec.groupName.value_or("gid:" + std::to_string(rec.gid)) << " "
        << rec.path << "\n";
  }
  out << "\n";

  if (!isSuid) {
    bool any = false;
    for (const auto &rec : records) {
      if (rec.type == FileType::Directory) {
        if (!any) {
          printRule(out, "SGID Directory Notes");
          any = true;
        }
        out << "Path: " << rec.path << "\n";
        out << "Mode: " << toOctalString(rec.mode) << "\n";
        out << "Group: " << rec.groupName.value_or("gid:" + std::to_string(rec.gid))
            << "\n";
        out << "Group inheritance is enabled: new files/directories created "
               "inside will inherit this group.\n\n";
      }
    }
  }

  // Show any related findings (unexpected ownership, writable-by-others,
  // outside system locations, etc.) for context.
  std::vector<Finding> relevant;
  for (const auto &f : result.findings) {
    if ((isSuid && f.record.suid) || (!isSuid && f.record.sgid)) {
      if (f.severity != Severity::Info || outOpts.verbose) {
        relevant.push_back(f);
      }
    }
  }
  if (!relevant.empty()) {
    printRule(out, "Related Findings");
    for (const auto &f : relevant) {
      printFinding(out, f, outOpts.color);
    }
  }
}

void renderWorldWritable(std::ostream &out, const PipelineResult &result,
                          const OutputOptions & /*outOpts*/) {
  printRule(out, "World-Writable Paths");
  for (const auto &rec : result.worldWritableRecords) {
    out << rec.path << "\n";
    out << "  Type: " << fileTypeName(rec.type) << "\n";
    out << "  Mode: " << toOctalString(rec.mode) << " ("
        << toSymbolicString(rec.mode, rec.type) << ")\n";

    // Find the matching finding produced for this exact record to reuse
    // its severity/details rather than recomputing classification here.
    const Finding *match = nullptr;
    for (const auto &f : result.findings) {
      if (f.record.path == rec.path &&
          (f.code == FindingCode::WorldWritableDirNoSticky ||
           f.code == FindingCode::WorldWritableDirStickyExpected ||
           f.code == FindingCode::WorldWritableExecutable ||
           f.code == FindingCode::WorldWritableFileOwnedByRoot)) {
        match = &f;
        break;
      }
    }
    if (match != nullptr) {
      out << "  Status: " << severityName(match->severity) << "\n";
      out << "  Reason: " << match->details << "\n";
    } else {
      out << "  Status: INFO\n";
      out << "  Reason: world-writable file; no additional risk factors "
             "observed.\n";
    }
    out << "\n";
  }
}

} // namespace

void renderText(std::ostream &out, CommandKind cmd,
                 const PipelineResult &result, const PipelineOptions &opts,
                 const OutputOptions &outOpts) {
  switch (cmd) {
  case CommandKind::Audit:
  case CommandKind::Report:
    renderAuditOrReport(out, cmd, result, opts, outOpts);
    break;
  case CommandKind::Suid:
  case CommandKind::Sgid:
    renderSuidOrSgid(out, cmd, result, outOpts);
    break;
  case CommandKind::WorldWritable:
    renderWorldWritable(out, result, outOpts);
    break;
  case CommandKind::Files:
    // The `files` command is handled by a dedicated streaming path (see
    // FilesCommand.cpp) and never reaches this formatter.
    break;
  }
}

} // namespace lpa
