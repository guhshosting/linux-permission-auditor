// SPDX-License-Identifier: MIT
#include "lpa/Recommendations.hpp"

namespace lpa {

std::string recommendationFor(FindingCode code, const std::string &path) {
  switch (code) {
  case FindingCode::WorldWritableExecutable:
    return "Remove write permission for group/other unless every local "
           "user is fully trusted, or move this executable somewhere that "
           "is not writable by unprivileged users. Verify who last "
           "modified " +
           path + " before doing anything else.";
  case FindingCode::WorldWritableFileOwnedByRoot:
    return "Confirm this file is intended to be writable by any local "
           "user. If not, remove the world-write bit (chmod o-w).";
  case FindingCode::WorldWritableDirNoSticky:
    return "If multiple users are expected to write into this directory, "
           "consider setting the sticky bit (chmod +t) so users cannot "
           "delete or rename each other's files. If shared write access "
           "was not intended, remove the world-write bit.";
  case FindingCode::WorldWritableDirStickyExpected:
    return "No action needed: this is the expected configuration for a "
           "shared temporary directory.";
  case FindingCode::SuidWritableByOthers:
    return "This is a high-risk combination: any user who can write to "
           "this file can replace it with arbitrary code that will then "
           "run with elevated privileges. Remove group/other write "
           "permission immediately unless you have a very specific reason "
           "for this configuration.";
  case FindingCode::SgidWritableByOthers:
    return "Any user who can write to this file can replace it with code "
           "that runs with the file's group privileges. Remove group/other "
           "write permission unless intentional.";
  case FindingCode::SuidOutsideSystemLocations:
    return "Review whether this SUID permission is intentional. If this "
           "binary does not need to run with elevated privileges for all "
           "users, remove the SUID bit (chmod u-s).";
  case FindingCode::SgidOutsideSystemLocations:
    return "Review whether this SGID permission is intentional. If group "
           "privilege elevation is not required, remove the SGID bit "
           "(chmod g-s).";
  case FindingCode::SuidUnexpectedOwner:
    return "SUID executables owned by non-system accounts only elevate to "
           "that account's privileges, but this is still unusual. Confirm "
           "this was set up intentionally; if not, remove the SUID bit.";
  case FindingCode::SuidRecognizedSystemBinary:
    return "No action needed: this matches a well-known system SUID "
           "binary and its permissions look normal.";
  case FindingCode::SgidDirectoryInheritance:
    return "No action needed unless group inheritance was not intended for "
           "this directory. If unintended, remove the SGID bit (chmod g-s) "
           "on the directory -- this only affects newly created files, not "
           "existing ones.";
  case FindingCode::UnknownOwnerUid:
    return "Investigate why this file is owned by a UID with no "
           "corresponding user account -- this often happens after a user "
           "was deleted, during container/image mismatches, or after "
           "restoring a backup on a different system. Reassign ownership "
           "to a valid account if appropriate.";
  case FindingCode::UnknownOwnerGid:
    return "Investigate why this file is owned by a GID with no "
           "corresponding group -- reassign to a valid group if "
           "appropriate.";
  case FindingCode::RootOwnedNonSystemGroup:
    return "Confirm this group ownership was set intentionally. If it was "
           "the result of an accidental chgrp, consider restoring group "
           "ownership to root or another appropriate system group.";
  case FindingCode::SensitiveFileExposed:
    return "Restrict permissions on " + path +
           " to match the expected access model for this file "
           "(typically owner-only, or owner+a dedicated system group). "
           "Exposure of this file can leak credentials or allow privilege "
           "escalation.";
  case FindingCode::AclBroadensAccess:
    return "Review the extended ACL entries on " + path +
           " -- they grant access beyond the classic owner/group/other "
           "model. Remove entries that are no longer needed (setfacl -x).";
  case FindingCode::AclPresentNoBroadenedAccess:
    return "No action needed: an extended ACL is present but does not "
           "appear to broaden write access beyond the base permissions.";
  case FindingCode::SymlinkCycleDetected:
    return "This symlink is part of a cycle. No action is required for the "
           "audit itself, but review whether the cycle is intentional.";
  case FindingCode::SymlinkBroken:
    return "This symlink points to a target that does not exist or is not "
           "accessible. Remove or repair it if it is no longer needed.";
  }
  return "Review this finding and determine whether action is warranted.";
}

} // namespace lpa
