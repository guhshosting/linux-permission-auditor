// SPDX-License-Identifier: MIT
#include "lpa/Report.hpp"

namespace lpa {

std::string commandKindName(CommandKind k) {
  switch (k) {
  case CommandKind::Audit:
    return "audit";
  case CommandKind::Files:
    return "files";
  case CommandKind::Suid:
    return "suid";
  case CommandKind::Sgid:
    return "sgid";
  case CommandKind::WorldWritable:
    return "world-writable";
  case CommandKind::Report:
    return "report";
  }
  return "unknown";
}

Summary summarize(const std::vector<Finding> &findings) {
  Summary s;
  for (const auto &f : findings) {
    switch (f.severity) {
    case Severity::Critical:
      s.critical++;
      break;
    case Severity::Warning:
      s.warning++;
      break;
    case Severity::Info:
      s.info++;
      break;
    }
  }
  return s;
}

} // namespace lpa
