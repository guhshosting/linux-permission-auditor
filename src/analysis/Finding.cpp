// SPDX-License-Identifier: MIT
#include "lpa/Finding.hpp"

namespace lpa {

std::string findingCodeToString(FindingCode code) {
  switch (code) {
  case FindingCode::WorldWritableExecutable:
    return "world_writable_executable";
  case FindingCode::WorldWritableFileOwnedByRoot:
    return "world_writable_file_owned_by_root";
  case FindingCode::WorldWritableDirNoSticky:
    return "world_writable_dir_no_sticky";
  case FindingCode::WorldWritableDirStickyExpected:
    return "world_writable_dir_sticky_expected";
  case FindingCode::SuidWritableByOthers:
    return "suid_writable_by_others";
  case FindingCode::SgidWritableByOthers:
    return "sgid_writable_by_others";
  case FindingCode::SuidOutsideSystemLocations:
    return "suid_outside_system_locations";
  case FindingCode::SgidOutsideSystemLocations:
    return "sgid_outside_system_locations";
  case FindingCode::SuidUnexpectedOwner:
    return "suid_unexpected_owner";
  case FindingCode::SuidRecognizedSystemBinary:
    return "suid_recognized_system_binary";
  case FindingCode::SgidDirectoryInheritance:
    return "sgid_directory_inheritance";
  case FindingCode::UnknownOwnerUid:
    return "unknown_owner_uid";
  case FindingCode::UnknownOwnerGid:
    return "unknown_owner_gid";
  case FindingCode::RootOwnedNonSystemGroup:
    return "root_owned_non_system_group";
  case FindingCode::SensitiveFileExposed:
    return "sensitive_file_exposed";
  case FindingCode::AclBroadensAccess:
    return "acl_broadens_access";
  case FindingCode::AclPresentNoBroadenedAccess:
    return "acl_present_no_broadened_access";
  case FindingCode::SymlinkCycleDetected:
    return "symlink_cycle_detected";
  case FindingCode::SymlinkBroken:
    return "symlink_broken";
  }
  return "unknown";
}

} // namespace lpa
