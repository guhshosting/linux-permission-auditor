// SPDX-License-Identifier: MIT
#pragma once

#include <string>

#include "lpa/FileRecord.hpp"

namespace lpa {

enum class Severity { Info, Warning, Critical };

inline const char *severityName(Severity s) {
  switch (s) {
  case Severity::Critical:
    return "CRITICAL";
  case Severity::Warning:
    return "WARNING";
  case Severity::Info:
  default:
    return "INFO";
  }
}

// Stable machine-readable identifiers for every rule the analysis engine
// can raise. Used by JSON output, recommendation lookup, and tests.
enum class FindingCode {
  WorldWritableExecutable,
  WorldWritableFileOwnedByRoot,
  WorldWritableDirNoSticky,
  WorldWritableDirStickyExpected,
  SuidWritableByOthers,
  SgidWritableByOthers,
  SuidOutsideSystemLocations,
  SgidOutsideSystemLocations,
  SuidUnexpectedOwner,
  SuidRecognizedSystemBinary,
  SgidDirectoryInheritance,
  UnknownOwnerUid,
  UnknownOwnerGid,
  RootOwnedNonSystemGroup,
  SensitiveFileExposed,
  AclBroadensAccess,
  AclPresentNoBroadenedAccess,
  SymlinkCycleDetected,
  SymlinkBroken,
};

std::string findingCodeToString(FindingCode code);

struct Finding {
  Severity severity = Severity::Info;
  FindingCode code = FindingCode::SuidRecognizedSystemBinary;
  std::string title;
  std::string details;        // observed facts / why this was flagged
  std::string recommendation; // conservative, actionable (or "no action")
  FileRecord record;          // the file this finding pertains to
};

} // namespace lpa
