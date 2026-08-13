// SPDX-License-Identifier: MIT
#include "lpa/Analyzer.hpp"

#include "lpa/KnownPaths.hpp"
#include "lpa/Mode.hpp"
#include "lpa/Recommendations.hpp"

namespace lpa {

namespace {

Finding makeFinding(Severity sev, FindingCode code, std::string title,
                     std::string details, const FileRecord &rec) {
  Finding f;
  f.severity = sev;
  f.code = code;
  f.title = std::move(title);
  f.details = std::move(details);
  f.recommendation = recommendationFor(code, rec.path);
  f.record = rec;
  return f;
}

std::string ownerLabel(const FileRecord &rec) {
  return rec.userName.value_or("uid:" + std::to_string(rec.uid));
}

std::string groupLabel(const FileRecord &rec) {
  return rec.groupName.value_or("gid:" + std::to_string(rec.gid));
}

} // namespace

void Analyzer::checkWorldWritable(const FileRecord &rec,
                                   std::vector<Finding> &out) const {
  if (!isWorldWritable(rec.mode)) {
    return;
  }

  if (rec.type == FileType::Directory) {
    if (hasSticky(rec.mode)) {
      out.push_back(makeFinding(
          Severity::Info, FindingCode::WorldWritableDirStickyExpected,
          "World-writable directory with sticky bit",
          "Mode " + toOctalString(rec.mode) +
              ": the sticky bit prevents users from removing or renaming "
              "files they do not own, which is the standard, safe pattern "
              "for shared writable directories such as /tmp.",
          rec));
    } else {
      Severity sev = isExpectedWorldWritableSticky(rec.path)
                          ? Severity::Info
                          : Severity::Warning;
      out.push_back(makeFinding(
          sev, FindingCode::WorldWritableDirNoSticky,
          "World-writable directory without sticky bit",
          "Mode " + toOctalString(rec.mode) +
              ": any local user can write into this directory, and "
              "without the sticky bit any user can also delete or rename "
              "files owned by other users.",
          rec));
    }
    return;
  }

  if (rec.type != FileType::Regular) {
    return; // world-writable device/fifo/socket nodes are not evaluated here
  }

  if (isAnyExecutable(rec.mode)) {
    out.push_back(makeFinding(
        Severity::Critical, FindingCode::WorldWritableExecutable,
        "World-writable executable",
        "Mode " + toOctalString(rec.mode) +
            ": this executable can be overwritten by any local user, and "
            "the replacement will run with whatever privileges invoke it "
            "next.",
        rec));
  } else if (rec.uid == 0) {
    out.push_back(makeFinding(
        Severity::Warning, FindingCode::WorldWritableFileOwnedByRoot,
        "World-writable file owned by root",
        "Mode " + toOctalString(rec.mode) +
            ": a root-owned file that any local user can modify is worth "
            "a second look, even though it is not executable.",
        rec));
  }
}

void Analyzer::checkSuidSgid(const FileRecord &rec,
                              std::vector<Finding> &out) const {
  if (!rec.suid && !rec.sgid) {
    return;
  }

  const bool writableByOthers = isGroupWritable(rec.mode) || isWorldWritable(rec.mode);
  const bool inSystemLocation = isCommonSystemLocation(rec.path);

  if (rec.suid && rec.type == FileType::Regular) {
    if (writableByOthers) {
      out.push_back(makeFinding(
          Severity::Critical, FindingCode::SuidWritableByOthers,
          "SUID executable writable by group/other",
          "Mode " + toOctalString(rec.mode) + ", owner " + ownerLabel(rec) +
              ": a non-owner can overwrite this file's contents, and the "
              "replacement will execute with the SUID privilege of " +
              ownerLabel(rec) + ".",
          rec));
    } else if (rec.uid != 0 && rec.uid >= kSystemIdThreshold) {
      out.push_back(makeFinding(
          Severity::Critical, FindingCode::SuidUnexpectedOwner,
          "SUID executable owned by a non-system user account",
          "Mode " + toOctalString(rec.mode) + ", owner " + ownerLabel(rec) +
              " (uid " + std::to_string(rec.uid) +
              "): SUID binaries owned by an ordinary human user account "
              "are unusual on most systems.",
          rec));
    } else if (!inSystemLocation) {
      out.push_back(makeFinding(
          Severity::Warning, FindingCode::SuidOutsideSystemLocations,
          "SUID executable found outside common system locations",
          "Mode " + toOctalString(rec.mode) + ", owner " + ownerLabel(rec) +
              ", group " + groupLabel(rec) +
              ": this path is not one of the standard system binary "
              "directories.",
          rec));
    } else if (isRecognizedSystemSuidBinary(
                   rec.path.substr(rec.path.find_last_of('/') + 1))) {
      out.push_back(makeFinding(
          Severity::Info, FindingCode::SuidRecognizedSystemBinary,
          "Recognized system SUID binary",
          "Mode " + toOctalString(rec.mode) + ", owner " + ownerLabel(rec) +
              ": matches a well-known distribution-provided SUID binary in "
              "a standard system location.",
          rec));
    }
  }

  if (rec.sgid && rec.type == FileType::Regular) {
    if (writableByOthers) {
      out.push_back(makeFinding(
          Severity::Critical, FindingCode::SgidWritableByOthers,
          "SGID executable writable by group/other",
          "Mode " + toOctalString(rec.mode) + ", group " + groupLabel(rec) +
              ": a non-owner can overwrite this file's contents, and the "
              "replacement will execute with the SGID privilege of group " +
              groupLabel(rec) + ".",
          rec));
    } else if (!inSystemLocation) {
      out.push_back(makeFinding(
          Severity::Warning, FindingCode::SgidOutsideSystemLocations,
          "SGID executable found outside common system locations",
          "Mode " + toOctalString(rec.mode) + ", group " + groupLabel(rec) +
              ": this path is not one of the standard system binary "
              "directories.",
          rec));
    }
  }

  if (rec.sgid && rec.type == FileType::Directory) {
    out.push_back(makeFinding(
        Severity::Info, FindingCode::SgidDirectoryInheritance,
        "SGID directory (group inheritance enabled)",
        "Mode " + toOctalString(rec.mode) + ", group " + groupLabel(rec) +
            ": newly created files and subdirectories inside this "
            "directory will inherit its group ownership (" +
            groupLabel(rec) + ") instead of the creating user's primary "
            "group.",
        rec));
  }
}

void Analyzer::checkOwnership(const FileRecord &rec,
                               std::vector<Finding> &out) const {
  if (!rec.userName.has_value()) {
    out.push_back(makeFinding(
        Severity::Warning, FindingCode::UnknownOwnerUid,
        "File owned by a nonexistent user",
        "UID " + std::to_string(rec.uid) +
            " does not resolve to any account in the system user database.",
        rec));
  }
  if (!rec.groupName.has_value()) {
    out.push_back(makeFinding(
        Severity::Warning, FindingCode::UnknownOwnerGid,
        "File owned by a nonexistent group",
        "GID " + std::to_string(rec.gid) +
            " does not resolve to any group in the system group database.",
        rec));
  }

  // A root-owned path whose group is a regular ("human") account rather
  // than a system group is unusual (though not necessarily wrong) --
  // typically the result of an accidental chgrp.
  if (rec.uid == 0 && rec.gid != 0 && rec.gid >= kSystemIdThreshold &&
      !rec.suid && !rec.sgid && !isWorldWritable(rec.mode)) {
    out.push_back(makeFinding(
        Severity::Warning, FindingCode::RootOwnedNonSystemGroup,
        "Unexpected group ownership",
        "Owner is root, but group " + groupLabel(rec) + " (gid " +
            std::to_string(rec.gid) +
            ") is in the range normally reserved for human user accounts, "
            "not system groups.",
        rec));
  }
}

void Analyzer::checkSensitiveFile(const FileRecord &rec,
                                   std::vector<Finding> &out) const {
  if (rec.type != FileType::Regular) {
    return;
  }
  auto rule = sensitiveFileRuleFor(rec.path);
  if (!rule.has_value()) {
    return;
  }

  const unsigned int actual = permissionBits(rec.mode) & 0777u; // ignore special bits here
  const unsigned int maxAllowed =
      static_cast<unsigned int>(rule->maxAllowedPerm) & 0777u;

  // Any bit set in `actual` that is not set in `maxAllowed` represents
  // permission broader than expected for this sensitive file.
  if ((actual & ~maxAllowed) != 0) {
    out.push_back(makeFinding(
        Severity::Critical, FindingCode::SensitiveFileExposed,
        "Sensitive file has broader permissions than expected",
        rule->description + " Actual mode " + toOctalString(rec.mode) +
            " exceeds the expected maximum of " +
            toOctalString(static_cast<mode_t>(maxAllowed)) + ".",
        rec));
  }
}

void Analyzer::checkAcl(const FileRecord &rec, std::vector<Finding> &out) const {
  if (rec.acl.status != AclStatus::Present) {
    return; // NotChecked/Unsupported/Unavailable/None/ErrorChecking: nothing to report
  }

  bool broadensWrite = false;
  for (const auto &entry : rec.acl.entries) {
    if ((entry.kind == AclEntryKind::NamedUser ||
         entry.kind == AclEntryKind::NamedGroup) &&
        entry.canWrite) {
      broadensWrite = true;
      break;
    }
  }

  if (broadensWrite) {
    out.push_back(makeFinding(
        Severity::Warning, FindingCode::AclBroadensAccess,
        "Extended ACL grants additional write access",
        "This path has POSIX ACL entries for named users/groups beyond "
        "the standard owner/group/other model, at least one of which "
        "grants write access.",
        rec));
  } else {
    out.push_back(makeFinding(
        Severity::Info, FindingCode::AclPresentNoBroadenedAccess,
        "Extended ACL present",
        "This path has POSIX ACL entries beyond the standard "
        "owner/group/other model, but none observed grant additional "
        "write access.",
        rec));
  }
}

void Analyzer::checkSymlink(const FileRecord &rec,
                             std::vector<Finding> &out) const {
  if (rec.type != FileType::Symlink) {
    return;
  }
  if (rec.symlinkIsCycle) {
    out.push_back(makeFinding(
        Severity::Info, FindingCode::SymlinkCycleDetected,
        "Symlink cycle detected", "Traversal stopped to avoid an infinite loop.",
        rec));
  } else if (rec.symlinkBroken) {
    out.push_back(makeFinding(
        Severity::Info, FindingCode::SymlinkBroken, "Broken symlink",
        "Target " + rec.symlinkTarget.value_or("(unresolvable)") +
            " could not be accessed.",
        rec));
  }
}

std::vector<Finding> Analyzer::analyze(const FileRecord &rec) const {
  std::vector<Finding> out;
  checkWorldWritable(rec, out);
  checkSuidSgid(rec, out);
  checkOwnership(rec, out);
  checkSensitiveFile(rec, out);
  checkAcl(rec, out);
  checkSymlink(rec, out);
  return out;
}

} // namespace lpa
